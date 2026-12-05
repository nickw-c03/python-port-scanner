# Python Port Scanner with Service Risk Assessment

A multithreaded TCP port scanner that finds open ports, identifies the service on each one, grabs its banner (software and version), and rates the exposure with a plain-English security recommendation. Think of it as a small, explainable version of the first step in a vulnerability assessment: *what's listening, and should it be?*

It uses only the Python standard library.

> **Authorized use only.** Only scan systems you own or have written permission to test. Unauthorized scanning can violate laws such as the U.S. Computer Fraud and Abuse Act. By default the scanner **refuses public IP addresses** unless you pass `--authorized` as a deliberate confirmation. A built-in practice lab lets you try it safely on your own machine.

## Example output

The scan below runs against the included practice lab, six fake services running on localhost:

```
==============================================================================
PORT SCAN REPORT  |  target: 127.0.0.1 (127.0.0.1)
Started 2026-12-05 12:10:11  |  94 ports in 0.32s  |  6 open
==============================================================================
PORT   SERVICE           RISK      BANNER
23     Telnet            CRITICAL  Ubuntu 22.04 LTS login:
6379   Redis             CRITICAL  -NOAUTH Authentication required.
21     FTP               HIGH      220 (vsFTPd 3.0.3)
3306   MySQL             HIGH      J 8.0.36-0ubuntu0.22.04.1
80     HTTP              MEDIUM    HTTP/1.1 200 OK Server: Apache/2.4.52 (Ubuntu) Content-Length: 0
22     SSH               LOW       SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.6

RECOMMENDATIONS
  [CRITICAL] 23/Telnet: Plaintext remote login; credentials can be sniffed. Disable and use SSH.
  [CRITICAL] 6379/Redis: Often has no authentication by default. Bind to localhost and set a password.
  [HIGH] 21/FTP: Sends credentials and files in plaintext. Replace with SFTP/FTPS or disable.
  [HIGH] 3306/MySQL: Database port. Bind to localhost or restrict with a firewall.
  [MEDIUM] 80/HTTP: Unencrypted web traffic. Redirect to HTTPS (443).
  [LOW] 22/SSH: Encrypted remote access. Use key-based auth, disable root login, rate-limit (fail2ban).
==============================================================================
```

The banners reveal exact software versions (vsFTPd 3.0.3, OpenSSH 8.9p1, Apache 2.4.52, MySQL 8.0.36). An attacker would look those up against known CVEs, which is why exposing version information is itself a finding. There's also a [Markdown version of the report](sample_output/report.md).

## Try it safely

```bash
# Terminal 1: start the practice lab (fake FTP, SSH, Telnet, HTTP, MySQL, Redis on localhost)
python lab_services.py          # add --high if you can't open ports below 1024

# Terminal 2: scan it
python port_scanner.py 127.0.0.1
```

## Usage

```bash
python port_scanner.py 127.0.0.1                          # ~100 most common ports (default)
python port_scanner.py 192.168.1.10 -p 1-1024             # a range on your home network
python port_scanner.py 192.168.1.10 -p 22,80,443,3389     # specific ports
python port_scanner.py 192.168.1.10 --markdown report.md --json results.json
```

| Option | Default | Purpose |
|---|---|---|
| `-p`, `--ports` | `top` | `top`, a list (`22,80,443`) or a range (`1-1024`) |
| `-t`, `--timeout` | 0.5 | Seconds to wait for each port |
| `-w`, `--workers` | 100 | Number of ports scanned in parallel |
| `--authorized` | off | Required to scan a public (non-private) IP address |
| `--json` / `--markdown` | | Save the results |

## How it works

1. **TCP connect scan:** for each port, the scanner attempts a full TCP three-way handshake (`SYN → SYN-ACK → ACK`) with `socket.create_connection`. If the handshake completes, the port is **open**. A refused connection (`RST`) or a timeout means it's closed or filtered by a firewall.
2. **Concurrency:** a `ThreadPoolExecutor` checks 100 ports at a time, so 10,000 ports take about a second on localhost instead of minutes.
3. **Banner grabbing:** after connecting, it reads the first bytes the service sends. Web ports get a minimal `HEAD` request so the server responds. Binary bytes (Telnet negotiation, the MySQL handshake) are stripped so only readable text remains.
4. **Risk assessment:** about 30 well-known ports are mapped to a service, a risk level and a fix. For example, it flags plaintext protocols (Telnet, FTP), databases that should never face the internet (MySQL, MongoDB, Redis) and remote-access services that ransomware targets (RDP, SMB, VNC). Unrecognized open ports are flagged `INFO` for follow-up.
5. **Safety check:** the target is resolved and checked with Python's `ipaddress` module. Loopback, private (10.x, 172.16–31.x, 192.168.x) and link-local addresses are allowed. Anything else requires `--authorized`.

**How this compares to Nmap:** Nmap's default scan as root is a *SYN (half-open) scan*, which never completes the handshake and needs raw-socket privileges. A connect scan like this one works without admin rights, but it's more visible in the target's logs. Nmap also does far deeper service and version detection. This project focuses on clearly showing the fundamentals.

## Tests

```bash
python -m unittest -v      # 10 tests
```

The tests spin up temporary listeners on random localhost ports to check open and closed detection and banner capture, plus port parsing and the public-IP safety refusal.

## Files

| File | Purpose |
|---|---|
| `port_scanner.py` | The scanner, risk database and reports |
| `lab_services.py` | A practice lab of fake services on localhost |
| `test_port_scanner.py` | Unit tests |
| `sample_output/report.md` | Example Markdown report |

## Possible next steps
- UDP scanning (DNS 53, SNMP 161)
- Look up banner versions against the NVD CVE database
- Scan a whole subnet (`192.168.1.0/24`) to discover live hosts
- Compare two scans to alert on newly opened ports

## Tech
Python 3 · `socket` · `concurrent.futures` · `ipaddress` · `argparse` · `unittest` · TCP/IP · vulnerability assessment
