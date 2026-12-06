# port-scanner

An asyncio-based TCP connect scanner written in Python 3. Beyond finding open ports, it grabs banners, fingerprints services, inspects TLS certificates, and diffs scans over time for attack-surface monitoring.

> ⚠️ **Only scan hosts you own or have explicit permission to test.** Unauthorized scanning may be illegal.

## Features

- **Fast async scanning:** configurable ports, concurrency, timeouts, and retries, with automatic backoff when local resources run low
- **Banner grabbing:** passive banner reads, plus active probes with `--fingerprint` (HTTP, TLS, Redis, PostgreSQL)
- **Service fingerprinting:** SSH, HTTP, TLS, MySQL/MariaDB, VNC, SMTP, FTP, IMAP, POP3, IRC, Redis, PostgreSQL, telnet, and unauthenticated shells. Suspected bindshells are flagged.
- **TLS inspection:** protocol, cipher, subject, issuer, expiry, SANs, and SHA-256 fingerprint (self-signed certs included)
- **Reports:** JSON or Markdown, to a file or stdout
- **Scan diffing:** compares two JSON scans to show newly open, closed, and changed ports. Exit codes (`0` no change, `1` changes, `2` error) make it cron-friendly.

## Requirements

- Python 3.8+
- No third-party dependencies (standard library only)

## Usage

```bash
python3 portscan.py --help
python3 portscan.py <target>
python3 portscan.py <target> --fingerprint
```

## Example: monitoring for changes

```bash
# Baseline scan, then a later scan, then diff them
python3 portscan.py <target> <json-output-flag> baseline.json
python3 portscan.py <target> <json-output-flag> today.json
python3 portscan.py <diff-flag> baseline.json today.json
```

## Lab use

Built and tested against VMs in my home lab while studying for Security+ and working toward OSCP.

## License

MIT
