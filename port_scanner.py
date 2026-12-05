"""
Python Port Scanner with Service Risk Assessment.

A multithreaded TCP connect scanner that finds open ports, identifies the
service behind each one, grabs service banners, and rates each finding with a
plain-English security recommendation.

ONLY scan systems you own or have written permission to test. Scanning public
addresses requires the --authorized flag as a deliberate confirmation.

Usage:
    python port_scanner.py 127.0.0.1                    # scan the 100 most common ports
    python port_scanner.py 192.168.1.10 -p 1-1024       # scan a range
    python port_scanner.py 192.168.1.10 -p 22,80,443,3389 --markdown report.md --json results.json

Only uses the Python standard library.
"""

import argparse
import ipaddress
import json
import socket
import sys
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, asdict, field
from datetime import datetime

# Most commonly open / most commonly attacked TCP ports
TOP_PORTS = [
    20, 21, 22, 23, 25, 53, 69, 80, 81, 88, 110, 111, 119, 135, 137, 139, 143, 161,
    389, 443, 445, 465, 514, 515, 548, 554, 587, 631, 636, 873, 902, 989, 990, 993,
    995, 1025, 1080, 1194, 1433, 1521, 1723, 1883, 2049, 2082, 2083, 2181, 2375,
    2376, 3000, 3128, 3268, 3306, 3389, 3690, 4444, 4848, 5000, 5060, 5432, 5601,
    5672, 5800, 5900, 5984, 5985, 5986, 6379, 6443, 6667, 7001, 7070, 8000, 8008,
    8080, 8081, 8088, 8443, 8888, 9000, 9042, 9090, 9092, 9200, 9300, 9418, 9999,
    10000, 11211, 15672, 27017, 27018, 28017, 50000, 50070,
]

# port -> (service, risk level, recommendation)
SERVICE_RISK = {
    21:    ("FTP", "HIGH", "Sends credentials and files in plaintext. Replace with SFTP/FTPS or disable."),
    22:    ("SSH", "LOW", "Encrypted remote access. Use key-based auth, disable root login, rate-limit (fail2ban)."),
    23:    ("Telnet", "CRITICAL", "Plaintext remote login; credentials can be sniffed. Disable and use SSH."),
    25:    ("SMTP", "MEDIUM", "Mail relay. Make sure it isn't an open relay; require STARTTLS."),
    53:    ("DNS", "MEDIUM", "If public, restrict recursion to prevent DNS amplification abuse."),
    80:    ("HTTP", "MEDIUM", "Unencrypted web traffic. Redirect to HTTPS (443)."),
    110:   ("POP3", "HIGH", "Plaintext mail retrieval. Use POP3S (995)."),
    111:   ("RPCbind", "HIGH", "Exposes RPC service map; often abused for recon. Block externally."),
    135:   ("MS-RPC", "HIGH", "Windows RPC endpoint mapper. Should never be exposed to the internet."),
    139:   ("NetBIOS", "HIGH", "Legacy Windows file sharing. Block externally."),
    143:   ("IMAP", "HIGH", "Plaintext mail access. Use IMAPS (993)."),
    161:   ("SNMP", "HIGH", "Often uses default community strings. Use SNMPv3 or restrict access."),
    389:   ("LDAP", "HIGH", "Directory queries in plaintext. Use LDAPS (636) and restrict access."),
    443:   ("HTTPS", "LOW", "Encrypted web traffic. Keep TLS config and certificates current."),
    445:   ("SMB", "CRITICAL", "Windows file sharing; exploited by WannaCry/EternalBlue. Never expose externally."),
    1433:  ("MS SQL Server", "HIGH", "Database port. Should only be reachable from application servers."),
    1521:  ("Oracle DB", "HIGH", "Database port. Restrict to internal application servers."),
    2375:  ("Docker API", "CRITICAL", "Unauthenticated Docker API gives full host control. Disable or require TLS (2376)."),
    3306:  ("MySQL", "HIGH", "Database port. Bind to localhost or restrict with a firewall."),
    3389:  ("RDP", "CRITICAL", "Remote Desktop is a top ransomware entry point. Put behind VPN, require NLA + MFA."),
    4444:  ("Metasploit default", "CRITICAL", "Default port for Metasploit reverse shells. Investigate immediately."),
    5432:  ("PostgreSQL", "HIGH", "Database port. Restrict to trusted hosts in pg_hba.conf and firewall."),
    5900:  ("VNC", "CRITICAL", "Remote desktop often with weak/no auth. Tunnel over SSH/VPN."),
    5985:  ("WinRM (HTTP)", "HIGH", "Windows remote management. Restrict to admin networks; prefer HTTPS (5986)."),
    6379:  ("Redis", "CRITICAL", "Often has no authentication by default. Bind to localhost and set a password."),
    8080:  ("HTTP-alt / proxy", "MEDIUM", "Often a dev server or admin panel. Confirm it should be exposed."),
    8443:  ("HTTPS-alt", "LOW", "Alternate HTTPS. Confirm it's intended and patched."),
    9200:  ("Elasticsearch", "CRITICAL", "Frequently exposed without auth, leading to data leaks. Enable security and restrict."),
    11211: ("Memcached", "CRITICAL", "No auth; abused for huge DDoS amplification. Bind to localhost."),
    27017: ("MongoDB", "CRITICAL", "Historically exposed without auth, causing mass data theft. Enable auth and restrict."),
}

RISK_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}


@dataclass
class PortResult:
    port: int
    service: str
    risk: str
    recommendation: str
    banner: str = ""


@dataclass
class ScanReport:
    target: str
    resolved_ip: str
    started: str
    duration_sec: float
    ports_scanned: int
    open_ports: list = field(default_factory=list)


# ----------------------------------------------------------------------------
# Input handling
# ----------------------------------------------------------------------------
def parse_ports(spec):
    """'22,80,8000-8010' -> sorted list of unique ints. 'top' -> TOP_PORTS."""
    if spec == "top":
        return list(TOP_PORTS)
    ports = set()
    for part in spec.split(","):
        part = part.strip()
        if "-" in part:
            lo, hi = (int(x) for x in part.split("-", 1))
            if lo > hi:
                lo, hi = hi, lo
            ports.update(range(lo, hi + 1))
        elif part:
            ports.add(int(part))
    bad = [p for p in ports if not 1 <= p <= 65535]
    if bad:
        raise ValueError(f"Invalid port(s): {bad[:5]}")
    return sorted(ports)


def is_private_target(ip):
    """True for loopback / private / link-local addresses (safe lab targets)."""
    addr = ipaddress.ip_address(ip)
    return addr.is_loopback or addr.is_private or addr.is_link_local


# ----------------------------------------------------------------------------
# Scanning
# ----------------------------------------------------------------------------
def grab_banner(sock, port):
    """Read whatever the service announces. For web ports, send a minimal HEAD request."""
    try:
        if port in (80, 8000, 8008, 8080, 8081, 8088, 8888):
            sock.sendall(b"HEAD / HTTP/1.0\r\n\r\n")
        data = sock.recv(256)
        # Many protocols (Telnet, MySQL) send binary bytes before any text, so keep
        # only printable ASCII and collapse everything else into single spaces.
        text = "".join(chr(b) if 32 <= b < 127 else " " for b in data)
        return " ".join(text.split())[:120]
    except (socket.timeout, OSError):
        return ""


def scan_port(ip, port, timeout):
    """TCP connect scan of one port. Returns PortResult if open, else None."""
    try:
        with socket.create_connection((ip, port), timeout=timeout) as sock:
            sock.settimeout(timeout)
            banner = grab_banner(sock, port)
    except (socket.timeout, ConnectionRefusedError, OSError):
        return None

    if port in SERVICE_RISK:
        service, risk, rec = SERVICE_RISK[port]
    else:
        try:
            service = socket.getservbyport(port, "tcp")
        except OSError:
            service = "unknown"
        risk, rec = "INFO", "Unrecognized open port. Confirm what's listening (netstat -ano / ss -tlnp) and whether it should be."
    return PortResult(port, service, risk, rec, banner)


def scan(target, ports, timeout=0.5, workers=100, progress=True):
    ip = socket.gethostbyname(target)
    started = datetime.now()
    t0 = time.perf_counter()
    results = []

    with ThreadPoolExecutor(max_workers=workers) as pool:
        futures = {pool.submit(scan_port, ip, p, timeout): p for p in ports}
        for done, fut in enumerate(as_completed(futures), 1):
            res = fut.result()
            if res:
                results.append(res)
            if progress and (done % 250 == 0 or done == len(ports)):
                print(f"\r  scanned {done}/{len(ports)} ports...", end="", file=sys.stderr)
    if progress:
        print(file=sys.stderr)

    results.sort(key=lambda r: (RISK_ORDER[r.risk], r.port))
    return ScanReport(target, ip, started.strftime("%Y-%m-%d %H:%M:%S"),
                      round(time.perf_counter() - t0, 2), len(ports), results)


# ----------------------------------------------------------------------------
# Output
# ----------------------------------------------------------------------------
def print_report(rep):
    line = "=" * 78
    print(line)
    print(f"PORT SCAN REPORT  |  target: {rep.target} ({rep.resolved_ip})")
    print(f"Started {rep.started}  |  {rep.ports_scanned} ports in {rep.duration_sec}s  |  "
          f"{len(rep.open_ports)} open")
    print(line)
    if not rep.open_ports:
        print("No open ports found.")
    else:
        print(f"{'PORT':<7}{'SERVICE':<18}{'RISK':<10}BANNER")
        for r in rep.open_ports:
            print(f"{r.port:<7}{r.service:<18}{r.risk:<10}{r.banner or '-'}")
        print("\nRECOMMENDATIONS")
        for r in rep.open_ports:
            print(f"  [{r.risk}] {r.port}/{r.service}: {r.recommendation}")
    print(line)


def write_json(path, rep):
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(asdict(rep), fh, indent=2)


def write_markdown(path, rep):
    out = [
        f"# Port Scan Report: {rep.target}",
        "",
        f"**Resolved IP:** {rep.resolved_ip}  ",
        f"**Scan started:** {rep.started}  ",
        f"**Ports scanned:** {rep.ports_scanned} in {rep.duration_sec}s  ",
        f"**Open ports:** {len(rep.open_ports)}",
        "",
        "| Port | Service | Risk | Banner | Recommendation |",
        "|---|---|---|---|---|",
    ]
    for r in rep.open_ports:
        banner = (r.banner or "-").replace("|", "\\|")
        out.append(f"| {r.port} | {r.service} | {r.risk} | `{banner}` | {r.recommendation} |")
    with open(path, "w", encoding="utf-8") as fh:
        fh.write("\n".join(out) + "\n")


def main(argv=None):
    p = argparse.ArgumentParser(description="TCP port scanner with service risk assessment.")
    p.add_argument("target", help="Hostname or IP to scan (only systems you own or are authorized to test)")
    p.add_argument("-p", "--ports", default="top",
                   help="'top' (default, ~100 common ports), a list '22,80,443', or a range '1-1024'")
    p.add_argument("-t", "--timeout", type=float, default=0.5, help="Seconds to wait per port (default 0.5)")
    p.add_argument("-w", "--workers", type=int, default=100, help="Concurrent threads (default 100)")
    p.add_argument("--authorized", action="store_true",
                   help="Confirm you have permission to scan a non-private (public) address")
    p.add_argument("--json", help="Save results as JSON")
    p.add_argument("--markdown", help="Save a Markdown report")
    args = p.parse_args(argv)

    try:
        ports = parse_ports(args.ports)
        ip = socket.gethostbyname(args.target)
    except ValueError as err:
        print(f"Error: {err}", file=sys.stderr)
        return 2
    except socket.gaierror:
        print(f"Error: could not resolve {args.target}", file=sys.stderr)
        return 2

    if not is_private_target(ip) and not args.authorized:
        print(f"Refusing to scan public address {ip} without --authorized.\n"
              "Only scan systems you own or have written permission to test.", file=sys.stderr)
        return 3

    rep = scan(args.target, ports, args.timeout, args.workers)
    print_report(rep)
    if args.json:
        write_json(args.json, rep)
    if args.markdown:
        write_markdown(args.markdown, rep)
    return 0


if __name__ == "__main__":
    sys.exit(main())
