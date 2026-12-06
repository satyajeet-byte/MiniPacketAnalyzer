"""Windows IPv4 raw-socket capture. Run the terminal as Administrator."""
import socket
import time


def get_default_ipv4():
    """Detect the local IPv4 address used by the default network route."""
    probe = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        # UDP connect selects a route; it does not send application data.
        probe.connect(("8.8.8.8", 80))
        return probe.getsockname()[0]
    except OSError:
        # Fallback: first non-loopback IPv4 address returned by hostname lookup.
        for address in socket.getaddrinfo(socket.gethostname(), None, socket.AF_INET):
            ip = address[4][0]
            if not ip.startswith("127."):
                return ip
        raise RuntimeError("Could not detect a local IPv4 address. Use --ip to specify one.")
    finally:
        probe.close()


class PacketCapture:
    def __init__(self, interface_ip=None):
        self.interface_ip = interface_ip
        self.sock = None

    def start(self):
        if not hasattr(socket, "SIO_RCVALL"):
            raise RuntimeError("This capture implementation is for Windows raw sockets.")
        if not self.interface_ip:
            self.interface_ip = get_default_ipv4()
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_IP)
        self.sock.bind((self.interface_ip, 0))
        self.sock.ioctl(socket.SIO_RCVALL, socket.RCVALL_ON)
        self.sock.settimeout(1.0)
        print(f"Capturing IPv4 packets on {self.interface_ip}. Press Ctrl+C to stop.")

    def receive(self):
        """Return (raw_bytes, epoch_timestamp), or None on timeout."""
        if self.sock is None:
            self.start()
        try:
            raw, _address = self.sock.recvfrom(65535)
            return raw, time.time()
        except socket.timeout:
            return None

    def stop(self):
        if self.sock is not None:
            try:
                self.sock.ioctl(socket.SIO_RCVALL, socket.RCVALL_OFF)
            except OSError:
                pass
            self.sock.close()
            self.sock = None
