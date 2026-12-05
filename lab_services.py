"""
Start a safe practice lab of fake network services on your own machine,
so you can test port_scanner.py without touching anyone else's systems.

Each listener just accepts a connection, sends a realistic banner, and closes.
Nothing is actually exposed: by default everything binds to 127.0.0.1 (localhost).

Usage:
    python lab_services.py                 # start the lab (Ctrl+C to stop)
    python port_scanner.py 127.0.0.1       # in a second terminal, scan it

Ports below 1024 may need admin/root on Linux and macOS. Use --high to shift
every port up by 10000 if that's a problem.
"""

import argparse
import socket
import threading
import time

LAB = {
    21:   b"220 (vsFTPd 3.0.3)\r\n",
    22:   b"SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.6\r\n",
    23:   b"\xff\xfd\x18\xff\xfd\x20Ubuntu 22.04 LTS\r\nlogin: ",
    80:   b"HTTP/1.1 200 OK\r\nServer: Apache/2.4.52 (Ubuntu)\r\nContent-Length: 0\r\n\r\n",
    3306: b"J\x00\x00\x00\n8.0.36-0ubuntu0.22.04.1\x00",
    6379: b"-NOAUTH Authentication required.\r\n",
}


def serve(host, port, banner, stop):
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    try:
        srv.bind((host, port))
    except OSError as err:
        print(f"  could not open {port}: {err}")
        return
    srv.listen(16)
    srv.settimeout(0.5)
    print(f"  listening on {host}:{port}")
    while not stop.is_set():
        try:
            conn, _ = srv.accept()
        except socket.timeout:
            continue
        with conn:
            try:
                conn.settimeout(0.3)
                try:
                    conn.recv(256)          # read a request if the client sends one first
                except socket.timeout:
                    pass
                conn.sendall(banner)
            except OSError:
                pass
    srv.close()


def start_lab(host="127.0.0.1", offset=0):
    stop = threading.Event()
    threads = [threading.Thread(target=serve, args=(host, port + offset, banner, stop), daemon=True)
               for port, banner in LAB.items()]
    for t in threads:
        t.start()
    return stop


def main():
    p = argparse.ArgumentParser(description="Run fake services locally for scanner practice.")
    p.add_argument("--host", default="127.0.0.1")
    p.add_argument("--high", action="store_true", help="Add 10000 to every port (no admin rights needed)")
    args = p.parse_args()

    print("Starting practice lab (Ctrl+C to stop):")
    stop = start_lab(args.host, 10000 if args.high else 0)
    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        stop.set()
        print("\nLab stopped.")


if __name__ == "__main__":
    main()
