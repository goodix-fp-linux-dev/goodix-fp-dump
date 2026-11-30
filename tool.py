import socket
import ssl
import threading
import time

import goodix


def warning(text: str):
    decorator = "#" * len(max(text.split("\n"), key=len))
    return f"\033[31;5m{decorator}\n{text}\n{decorator}\033[0m"


class LoopbackPskServer:
    """A local TLS-PSK server used in place of shelling out to
    `openssl s_server`.

    The drivers' TLS-PSK flow relies on a local server that decrypts the
    application data forwarded from the sensor's TLS client (via
    `connect_device()` below) and hands back the plaintext. Historically
    that server was `openssl s_server ... -quiet`, with its decrypted
    output read back from its stdout. On current OpenSSL builds, `-quiet`
    means "no server output at all" (see `openssl s_server -help`), so
    that approach silently produces zero bytes and the caller hangs
    forever reading a fixed-size chunk from an empty pipe.

    This class does the same job in-process with the standard library's
    own TLS-PSK support (`ssl.SSLContext.set_psk_server_callback`,
    available since Python 3.13), avoiding the external-tool dependency
    and its behavior differences across OpenSSL versions entirely.
    """

    def __init__(self, psk: bytes):
        self._received = bytearray()
        self._eof = False
        self._condition = threading.Condition()

        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.set_ciphers("PSK-AES128-CBC-SHA256")
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        context.maximum_version = ssl.TLSVersion.TLSv1_2
        context.set_psk_server_callback(lambda identity_hint: psk, None)
        self._context = context

        self._listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._listener.bind(("127.0.0.1", 0))
        self._listener.listen(1)
        self.port: int = self._listener.getsockname()[1]

        self._thread = threading.Thread(target=self._accept_loop,
                                        daemon=True)
        self._thread.start()

    def _accept_loop(self):
        raw_connection, _ = self._listener.accept()
        connection = self._context.wrap_socket(raw_connection,
                                               server_side=True)
        while True:
            try:
                chunk = connection.recv(4096)
            except OSError:
                chunk = b""

            if not chunk:
                with self._condition:
                    self._eof = True
                    self._condition.notify_all()
                break

            with self._condition:
                self._received.extend(chunk)
                self._condition.notify_all()

    def read(self, size: int, timeout: float = 15.0) -> bytes:
        """Block (up to `timeout` seconds total) until at least `size`
        decrypted bytes have been received, then return exactly that
        many bytes (mirroring the blocking-read interface the drivers
        previously used against the openssl subprocess's stdout)."""
        deadline = time.monotonic() + timeout
        with self._condition:
            while len(self._received) < size:
                if self._eof:
                    raise TimeoutError(
                        f"Connection closed with only "
                        f"{len(self._received)} of {size} expected bytes "
                        f"received")

                remaining = deadline - time.monotonic()
                if remaining <= 0 or not self._condition.wait(remaining):
                    raise TimeoutError(
                        f"Only received {len(self._received)} of {size} "
                        f"expected bytes from the TLS-PSK session within "
                        f"{timeout}s")

            data = bytes(self._received[:size])
            del self._received[:size]
            return data

    def close(self):
        self._listener.close()


def connect_device(device: goodix.Device, tls_client: socket.socket):
    tls_client.sendall(device.request_tls_connection())

    device.protocol.write(
        goodix.encode_message_pack(tls_client.recv(1024),
                                   goodix.FLAGS_TRANSPORT_LAYER_SECURITY))

    tls_client.sendall(
        goodix.check_message_pack(device.protocol.read(),
                                  goodix.FLAGS_TRANSPORT_LAYER_SECURITY))
    tls_client.sendall(
        goodix.check_message_pack(device.protocol.read(),
                                  goodix.FLAGS_TRANSPORT_LAYER_SECURITY))
    tls_client.sendall(
        goodix.check_message_pack(device.protocol.read(),
                                  goodix.FLAGS_TRANSPORT_LAYER_SECURITY))

    device.protocol.write(
        goodix.encode_message_pack(tls_client.recv(1024),
                                   goodix.FLAGS_TRANSPORT_LAYER_SECURITY))

    time.sleep(0.01)  # Important otherwise an USBTimeout error occur


def decode_image(data: bytes):
    image: list[int] = []
    for i in range(0, len(data), 6):
        chunk = data[i:i + 6]

        image.append(((chunk[0] & 0xf) << 8) + chunk[1])
        image.append((chunk[3] << 4) + (chunk[0] >> 4))
        image.append(((chunk[5] & 0xf) << 8) + chunk[2])
        image.append((chunk[4] << 4) + (chunk[5] >> 4))

    return image


def write_pgm(image: list[int], width: int, height: int, path: str):
    img_str = ""
    print(f"image: {width} x {height}, length: {len(image)}")
    for i in range(len(image)):
        if (i % height) == 0:
            img_str += "\n"
        img_str += "%4d" % image[i] + " "

    file = open(path, "w")
    file.write(f"P2\n{height} {width}\n4095\n")
    file.write("\n" + img_str)

def read_pgm(path: str):
    with open(path, "r") as file:
        data = file.readlines()

    # It isn't compliant with PGM spec, but can read files produced
    # by write_pgm()
    header = data[0].split()
    if header[0] != "P2":
        return None
    dimensions = data[1].split()
    (width, height) = (int(dimensions[0]), int(dimensions[1]))
    depth = int(data[2].split()[0])
    image = []
    for line in data[3:]:
        for num in line.split():
            image.append(int(num))

    return (width, height, depth, image)
