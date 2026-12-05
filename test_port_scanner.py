"""Unit tests for port_scanner.py. Run with:  python -m unittest -v"""

import socket
import threading
import unittest

from port_scanner import parse_ports, is_private_target, scan_port, scan, main


def start_listener(banner=b""):
    """Open a listener on a random free localhost port; return (port, stop_fn)."""
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", 0))
    srv.listen(8)
    srv.settimeout(0.2)
    stop = threading.Event()

    def run():
        while not stop.is_set():
            try:
                conn, _ = srv.accept()
            except socket.timeout:
                continue
            with conn:
                if banner:
                    conn.sendall(banner)
        srv.close()

    threading.Thread(target=run, daemon=True).start()
    return srv.getsockname()[1], stop.set


def free_closed_port():
    """A port that is (almost certainly) closed: bind, read the number, release it."""
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


class TestParsePorts(unittest.TestCase):
    def test_list_and_range(self):
        self.assertEqual(parse_ports("22,80,8000-8002"), [22, 80, 8000, 8001, 8002])

    def test_duplicates_and_reversed_range(self):
        self.assertEqual(parse_ports("25-23,24"), [23, 24, 25])

    def test_top(self):
        ports = parse_ports("top")
        self.assertIn(22, ports)
        self.assertIn(3389, ports)

    def test_invalid(self):
        with self.assertRaises(ValueError):
            parse_ports("0,70000")


class TestSafety(unittest.TestCase):
    def test_private_targets(self):
        for ip in ("127.0.0.1", "10.1.2.3", "192.168.1.10", "172.16.5.5"):
            self.assertTrue(is_private_target(ip), ip)

    def test_public_target(self):
        self.assertFalse(is_private_target("8.8.8.8"))

    def test_refuses_public_without_authorized(self):
        self.assertEqual(main(["8.8.8.8", "-p", "53"]), 3)


class TestScanning(unittest.TestCase):
    def test_open_port_with_banner(self):
        port, stop = start_listener(b"SSH-2.0-OpenSSH_9.0\r\n")
        try:
            res = scan_port("127.0.0.1", port, 1.0)
        finally:
            stop()
        self.assertIsNotNone(res)
        self.assertEqual(res.banner, "SSH-2.0-OpenSSH_9.0")

    def test_closed_port(self):
        self.assertIsNone(scan_port("127.0.0.1", free_closed_port(), 0.5))

    def test_full_scan_finds_only_open(self):
        port, stop = start_listener()
        closed = free_closed_port()
        try:
            rep = scan("127.0.0.1", [port, closed], timeout=0.5, progress=False)
        finally:
            stop()
        self.assertEqual([r.port for r in rep.open_ports], [port])
        self.assertEqual(rep.ports_scanned, 2)


if __name__ == "__main__":
    unittest.main()
