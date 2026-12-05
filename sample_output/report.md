# Port Scan Report: 127.0.0.1

**Resolved IP:** 127.0.0.1  
**Scan started:** 2026-12-05 12:10:11  
**Ports scanned:** 94 in 0.32s  
**Open ports:** 6

| Port | Service | Risk | Banner | Recommendation |
|---|---|---|---|---|
| 23 | Telnet | CRITICAL | `Ubuntu 22.04 LTS login:` | Plaintext remote login; credentials can be sniffed. Disable and use SSH. |
| 6379 | Redis | CRITICAL | `-NOAUTH Authentication required.` | Often has no authentication by default. Bind to localhost and set a password. |
| 21 | FTP | HIGH | `220 (vsFTPd 3.0.3)` | Sends credentials and files in plaintext. Replace with SFTP/FTPS or disable. |
| 3306 | MySQL | HIGH | `J 8.0.36-0ubuntu0.22.04.1` | Database port. Bind to localhost or restrict with a firewall. |
| 80 | HTTP | MEDIUM | `HTTP/1.1 200 OK Server: Apache/2.4.52 (Ubuntu) Content-Length: 0` | Unencrypted web traffic. Redirect to HTTPS (443). |
| 22 | SSH | LOW | `SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.6` | Encrypted remote access. Use key-based auth, disable root login, rate-limit (fail2ban). |
