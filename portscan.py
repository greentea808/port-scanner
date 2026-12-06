#!/usr/bin/env python3
"""Async TCP connect port scanner with banner grabbing, service/version
fingerprinting, JSON / Markdown reports, and scan-to-scan diffing.

Only scan hosts you own or have explicit permission to test.

Scan:
    python3 portscan.py 127.0.0.1
    python3 portscan.py 10.0.0.5 -p 1-65535 --concurrency 2000
    python3 portscan.py 10.0.0.5 -p 1-65535 --fingerprint --json scan.json --md scan.md

Diff two scans (attack-surface monitoring):
    python3 portscan.py --diff monday.json tuesday.json --md changes.md
    Exit code: 0 = no changes, 1 = changes found, 2 = error. Handy in cron:
      python3 portscan.py HOST -p 1-65535 --fingerprint --json new.json &&
      python3 portscan.py --diff last.json new.json || echo "attack surface changed"
"""
import argparse
import asyncio
import errno
import hashlib
import json
import re
import resource
import socket
import ssl
import sys
import time
from datetime import datetime, timezone

REPORT_VERSION = 3
COMMON_PORTS = [
    21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 443, 445, 993, 995,
    1433, 1521, 2049, 3306, 3389, 5432, 5900, 6379, 8000, 8080, 8443, 9200, 27017,
]
TLS_PORTS = {443, 465, 636, 853, 993, 995, 8443, 9443}

HTTP_PROBE = b"GET / HTTP/1.0\r\nHost: {host}\r\nUser-Agent: portscan\r\nConnection: close\r\n\r\n"
REDIS_PROBE = b"PING\r\n"
POSTGRES_SSL_REQUEST = bytes.fromhex("0000000804d2162f")

# Local resource errors: the scanner ran out of sockets/ports, not the target's fault.
LOCAL_ERRNOS = {errno.EMFILE, errno.ENFILE, errno.EADDRNOTAVAIL, errno.ENOBUFS, errno.EAGAIN}


# ─── Ports ──────────────────────────────────────────────────────────────────

def parse_ports(spec: str) -> list[int]:
    """Parse '22,80,1000-2000' into a sorted list of unique ports."""
    ports = set()
    for part in spec.split(","):
        part = part.strip()
        if not part:
            continue
        if "-" in part:
            lo, hi = (int(x) for x in part.split("-", 1))
            if lo > hi:
                lo, hi = hi, lo
            ports.update(range(lo, hi + 1))
        else:
            ports.add(int(part))
    bad = [p for p in ports if not 1 <= p <= 65535]
    if bad:
        raise ValueError(f"ports out of range 1-65535: {bad[:5]}")
    return sorted(ports)


def ports_from_report(report: dict) -> set[int] | None:
    """Which ports a saved scan covered. None = unknown (older report format)."""
    spec = report.get("port_spec")
    if spec is None:
        return None
    return set(COMMON_PORTS) if spec == "common" else set(parse_ports(spec))


def service_name(port: int) -> str:
    try:
        return socket.getservbyport(port, "tcp")
    except OSError:
        return "unknown"


# ─── Fingerprinting (pure functions: bytes in, facts out) ───────────────────

def to_text(data: bytes) -> str:
    return data.decode("utf-8", errors="replace")


def strip_telnet(data: bytes) -> bytes:
    """Remove telnet IAC negotiation sequences (0xFF ...) so the text is readable."""
    return re.sub(rb"\xff[\xfb-\xfe].|\xff\xfa.*?\xff\xf0|\xff[\xf0-\xfa]", b"", data, flags=re.S)


def first_line(data: bytes, width: int = 120) -> str:
    text = to_text(strip_telnet(data)).strip()
    line = text.splitlines()[0] if text else ""
    return "".join(c if c.isprintable() else "." for c in line)[:width]


def split_product(s: str):
    """'nginx/1.25.3' -> ('nginx', '1.25.3');  'OpenSSH_9.6p1' -> ('OpenSSH', '9.6p1')."""
    m = re.match(r"([A-Za-z][\w.+-]*?)[/_ -]v?(\d[\w.+-]*)", s)
    return (m.group(1), m.group(2)) if m else (s.split()[0] if s else None, None)


def fingerprint(data: bytes, probe: str) -> dict | None:
    """Identify a service from the bytes it sent. Returns None if nothing matched."""
    text = to_text(data)
    clean = to_text(strip_telnet(data)).strip()

    if m := re.match(r"SSH-([\d.]+)-(\S+)", text):
        product, version = split_product(m.group(2))
        return {"service": "ssh", "product": product, "version": version,
                "info": f"protocol {m.group(1)}"}

    if m := re.match(r"HTTP/(\d\.\d) (\d{3})", text):
        fp = {"service": "http", "product": None, "version": None, "info": f"status {m.group(2)}"}
        if srv := re.search(r"^Server:\s*(.+?)\s*$", text, re.I | re.M):
            fp["product"], fp["version"] = split_product(srv.group(1))
            fp["server_header"] = srv.group(1)
        if title := re.search(r"<title[^>]*>(.*?)</title>", text, re.I | re.S):
            fp["title"] = " ".join(title.group(1).split())[:100]
        return fp

    # A shell prompt with no login in front of it (e.g. a backdoor "bindshell").
    if re.search(r"(^|\n)[\w.-]+@[\w.-]+:[^\n]*[#$]\s*$", clean) or re.fullmatch(r"(sh|bash)-[\d.]+[#$]", clean):
        return {"service": "shell", "product": None, "version": None,
                "info": "UNAUTHENTICATED SHELL" + (" (root)" if clean.endswith("#") else ""),
                "warning": True}

    if data[:1] == b"\xff" and len(data) > 1 and data[1] in (0xFB, 0xFC, 0xFD, 0xFE):
        return {"service": "telnet", "product": None, "version": None,
                "info": first_line(data, 80) or "telnet negotiation"}

    if re.match(r":\S+ (NOTICE|0\d\d) ", text):
        product = version = None
        if m := re.search(r"(Unreal|InspIRCd|ircd-hybrid|ngircd|charybdis)[\w-]*?[ v]?(\d[\w.]*)?", text, re.I):
            product, version = m.group(1), m.group(2)
        return {"service": "irc", "product": product, "version": version, "info": first_line(data, 80)}

    if probe == "redis" and re.match(r"[+-](PONG|NOAUTH|DENIED|ERR)", text):
        return {"service": "redis", "product": "Redis", "version": None,
                "info": "auth required" if "NOAUTH" in text else "responds to PING"}

    if probe == "postgres" and data[:1] in (b"S", b"N") and len(data) == 1:
        return {"service": "postgresql", "product": "PostgreSQL", "version": None,
                "info": "TLS supported" if data == b"S" else "TLS not offered"}

    # MySQL / MariaDB greeting: 4-byte header, protocol 10, NUL-terminated version
    if len(data) > 6 and data[4] == 10 and b"\0" in data[5:64]:
        version = data[5:data.index(b"\0", 5)].decode(errors="replace")
        product = "MariaDB" if "MariaDB" in version else "MySQL"
        return {"service": "mysql", "product": product, "version": version.split("-")[0], "info": version}

    if m := re.match(r"RFB (\d{3}\.\d{3})", text):
        return {"service": "vnc", "product": None, "version": None, "info": f"RFB {m.group(1)}"}

    # Line-based protocols: (service, detector, known products that may appear in the greeting)
    text_rules = [
        ("smtp", r"220[ -].*\bE?SMTP\b", r"(Postfix|Exim|Sendmail|Microsoft ESMTP MAIL Service|OpenSMTPD)"),
        ("ftp", r"220[ -]", r"(vsFTPd|ProFTPD|FileZilla Server|Pure-FTPd|Microsoft FTP Service)"),
        ("imap", r"\* OK", r"(Dovecot|Cyrus|Courier)"),
        ("pop3", r"\+OK", r"(Dovecot|Cyrus|Courier)"),
    ]
    for service, detector, products in text_rules:
        if re.match(detector, text, re.I):
            product = version = None
            if m := re.search(products + r"[ /(]*v?(\d[\w.]*)?", text, re.I):
                product, version = m.group(1), m.group(2)
            return {"service": service, "product": product, "version": version, "info": first_line(data, 80)}
    return None


# ─── Async scanner ──────────────────────────────────────────────────────────

async def close(writer) -> None:
    writer.close()
    try:
        await asyncio.wait_for(writer.wait_closed(), 1)
    except Exception:
        pass


async def recv_some(reader, wait: float, limit: int = 4096) -> bytes:
    """Read until the peer closes, goes quiet for `wait` seconds, or `limit` bytes."""
    data = b""
    while len(data) < limit:
        try:
            chunk = await asyncio.wait_for(reader.read(limit - len(data)), wait)
        except (TimeoutError, OSError):
            break
        if not chunk:
            break
        data += chunk
    return data


class Scanner:
    def __init__(self, host: str, family: int, ip: str, args):
        self.host, self.family, self.ip, self.args = host, family, ip, args
        self.sem = asyncio.Semaphore(args.concurrency)
        self.counts = {"open": 0, "closed": 0, "filtered": 0, "error": 0}

    def http_probe(self, port: int, tls: bool = False) -> bytes:
        """GET / with a Host header naming the real host:port (port omitted only when
        it's the scheme default), so name/port-based virtual hosts answer correctly."""
        host = f"[{self.host}]" if ":" in self.host else self.host   # IPv6 literals need brackets
        if port != (443 if tls else 80):
            host = f"{host}:{port}"
        return HTTP_PROBE.replace(b"{host}", host.encode())

    async def open_conn(self, port: int, tls_ctx=None):
        kw = {"ssl": tls_ctx, "server_hostname": self.host} if tls_ctx else {}
        timeout = self.args.timeout + (self.args.wait if tls_ctx else 0)
        return await asyncio.wait_for(
            asyncio.open_connection(self.ip, port, family=self.family, **kw), timeout)

    async def check_port(self, port: int) -> dict | None:
        """Connect once (with retries on timeout). Returns a result dict for open ports."""
        async with self.sem:
            outcome = "filtered"
            for attempt in range(self.args.retries + 1):
                try:
                    reader, writer = await self.open_conn(port)
                except ConnectionRefusedError:
                    outcome = "closed"
                    break
                except TimeoutError:
                    outcome = "filtered"          # no answer: firewall drop or packet loss
                    continue
                except OSError as e:
                    if e.errno in LOCAL_ERRNOS:   # our side ran out of resources: back off, retry
                        outcome = "error"
                        await asyncio.sleep(0.1 * (attempt + 1))
                        continue
                    outcome = "filtered"          # host/network unreachable and similar
                    break
                self.counts["open"] += 1
                if self.args.banner:
                    return await self.probe(port, reader, writer)
                await close(writer)
                return self.empty_result(port)
            self.counts[outcome] += 1
            return None

    def empty_result(self, port: int) -> dict:
        return {"port": port, "state": "open", "service": service_name(port),
                "product": None, "version": None, "banner": None, "tls": None, "probe": None}

    async def exchange(self, port: int, payload: bytes | None) -> bytes:
        """Open a fresh connection, send `payload`, return the reply."""
        try:
            reader, writer = await self.open_conn(port)
        except (TimeoutError, OSError):
            return b""
        try:
            if payload:
                writer.write(payload)
                await writer.drain()
            return await recv_some(reader, self.args.wait)
        except OSError:
            return b""
        finally:
            await close(writer)

    async def tls_probe(self, port: int):
        """TLS handshake + HTTP over TLS. Returns (tls_info, reply) or (None, b"")."""
        for verify in (True, False):
            ctx = ssl.create_default_context()
            if not verify:
                ctx.check_hostname = False
                ctx.verify_mode = ssl.CERT_NONE
            try:
                reader, writer = await self.open_conn(port, ctx)
            except ssl.SSLCertVerificationError:
                continue  # retry unverified so self-signed certs still get fingerprinted
            except (ssl.SSLError, TimeoutError, OSError):
                return None, b""
            info = None
            try:
                sslobj = writer.get_extra_info("ssl_object")
                der = sslobj.getpeercert(binary_form=True) or b""
                cipher = sslobj.cipher()
                info = {"version": sslobj.version(), "cipher": cipher[0] if cipher else None,
                        "cert_verified": verify,
                        "cert_sha256": hashlib.sha256(der).hexdigest() if der else None}
                if verify:
                    cert = sslobj.getpeercert()
                    name = lambda rdns: ", ".join(f"{k}={v}" for rdn in rdns for k, v in rdn)
                    info.update(subject=name(cert.get("subject", ())), issuer=name(cert.get("issuer", ())),
                                not_after=cert.get("notAfter"),
                                san=[v for k, v in cert.get("subjectAltName", ()) if k == "DNS"][:10])
                writer.write(self.http_probe(port, tls=True))
                await writer.drain()
                return info, await recv_some(reader, self.args.wait)
            except OSError:
                return info, b""
            finally:
                await close(writer)
        return None, b""

    async def probe(self, port: int, reader, writer) -> dict:
        """Banner-grab and (optionally) fingerprint an open port."""
        result = self.empty_result(port)

        # 1. Passive banner on the connection we already have: SSH, FTP, SMTP,
        #    MySQL, telnet, IRC and shells all speak first.
        try:
            banner = await recv_some(reader, self.args.wait)
        finally:
            await close(writer)
        if banner:
            result["banner"], result["probe"] = first_line(banner) or None, "passive"
            if fp := fingerprint(banner, "passive"):
                result.update(fp)
                return result
        if not self.args.fingerprint:
            if not banner:   # plain --banner: one nudge so HTTP servers say something
                result["banner"] = first_line(await self.exchange(port, self.http_probe(port))) or None
            return result

        # 2. Active probes, most likely first for this port number.
        order = ["http", "tls", "redis", "postgres"]
        for hint, probe in ((port in TLS_PORTS, "tls"), (port == 6379, "redis"), (port == 5432, "postgres")):
            if hint:
                order.remove(probe)
                order.insert(0, probe)

        for probe in order:
            if probe == "tls":
                tls, reply = await self.tls_probe(port)
                if tls is None:
                    continue
                result["tls"], result["probe"] = tls, "tls"
                fp = fingerprint(reply, "http") if reply else None
                if fp:
                    fp["service"] = "https" if fp["service"] == "http" else fp["service"]
                    result.update(fp)
                else:
                    result["service"] = "tls"
                result["banner"] = result["banner"] or first_line(reply) or None
                return result
            payload = {"http": self.http_probe(port), "redis": REDIS_PROBE,
                       "postgres": POSTGRES_SSL_REQUEST}[probe]
            reply = await self.exchange(port, payload)
            if reply and (fp := fingerprint(reply, probe)):
                result.update(fp)
                result["banner"] = result["banner"] or first_line(reply)
                result["probe"] = probe
                return result
        return result

    async def run(self, ports: list[int], log) -> list[dict]:
        tasks = [asyncio.create_task(self.check_port(p)) for p in ports]
        found = []
        for next_done in asyncio.as_completed(tasks):
            r = await next_done
            if not r:
                continue
            found.append(r)
            ident = " ".join(x for x in (r["product"], r["version"]) if x)
            extra = r.get("title") or r.get("info") if r.get("warning") else r.get("title") or r["banner"] or ""
            flag = "  ⚠" if r.get("warning") else ""
            print(f"  [+] {r['port']}/tcp open  {r['service']:<12} {ident:<24} {extra}{flag}".rstrip(), file=log)
        return sorted(found, key=lambda r: r["port"])


def raise_fd_limit(wanted: int) -> int:
    """Try to allow `wanted` open files. Returns the limit we actually have."""
    soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
    target = wanted if hard == resource.RLIM_INFINITY else min(wanted, hard)
    if soft != resource.RLIM_INFINITY and soft < target:
        try:
            resource.setrlimit(resource.RLIMIT_NOFILE, (target, hard))
            soft = target
        except (ValueError, OSError):
            pass
    return soft if soft != resource.RLIM_INFINITY else wanted


# ─── Reports ────────────────────────────────────────────────────────────────

def md_cell(value) -> str:
    return str(value).replace("|", "\\|").replace("\n", " ") if value else "–"


def markdown_report(report: dict) -> str:
    c = report["counts"]
    lines = [
        f"# Port scan report: {report['target']}", "",
        f"- **Target:** {report['target']} ({report['ip']})",
        f"- **Started:** {report['started']}",
        f"- **Duration:** {report['duration_s']} s",
        f"- **Ports scanned:** {report['ports_scanned']} ({report['port_spec']})",
        f"- **Results:** {c['open']} open, {c['closed']} closed, {c['filtered']} filtered"
        + (f", {c['error']} local errors" if c["error"] else ""),
        f"- **Mode:** {report['mode']} · concurrency {report['concurrency']} · "
        f"timeout {report['timeout_s']} s · retries {report['retries']}", "",
    ]
    if not report["open_ports"]:
        return "\n".join(lines + ["No open ports found."]) + "\n"

    warnings = [r for r in report["open_ports"] if r.get("warning")]
    if warnings:
        lines += ["## ⚠ Warnings", ""]
        lines += [f"- **{r['port']}/tcp:** {r['info']}" for r in warnings]
        lines.append("")

    lines += ["## Open ports", "",
              "| Port | Service | Product | Version | Details | Banner |",
              "|---:|---|---|---|---|---|"]
    for r in report["open_ports"]:
        details = r.get("title") or r.get("info")
        banner = f"`{md_cell(r['banner'])}`" if r["banner"] else "–"
        lines.append(f"| {r['port']}/tcp | {md_cell(r['service'])} | {md_cell(r['product'])} | "
                     f"{md_cell(r['version'])} | {md_cell(details)} | {banner} |")

    tls_rows = [r for r in report["open_ports"] if r.get("tls")]
    if tls_rows:
        lines += ["", "## TLS", ""]
        for r in tls_rows:
            t = r["tls"]
            lines += [f"### Port {r['port']}", f"- **Protocol / cipher:** {t['version']} / {t['cipher']}"]
            if t["cert_verified"]:
                lines += [f"- **Subject:** {t.get('subject') or '–'}", f"- **Issuer:** {t.get('issuer') or '–'}",
                          f"- **Expires:** {t.get('not_after') or '–'}"]
                if t.get("san"):
                    lines.append(f"- **Names:** {', '.join(t['san'])}")
            else:
                lines.append("- **Certificate:** not trusted (self-signed, expired, or wrong name)")
            lines += [f"- **SHA-256:** `{t['cert_sha256']}`", ""]
    return "\n".join(lines).rstrip() + "\n"


# ─── Diff ───────────────────────────────────────────────────────────────────

def describe(r: dict) -> str:
    ident = " ".join(x for x in (r.get("product"), r.get("version")) if x)
    return f"{r['service']}" + (f" ({ident})" if ident else "")


def diff_reports(old: dict, new: dict) -> dict:
    """Compare two scan reports. Only fields both scans actually measured are compared."""
    o = {r["port"]: r for r in old["open_ports"]}
    n = {r["port"]: r for r in new["open_ports"]}
    new_scanned = ports_from_report(new)
    old_scanned = ports_from_report(old)

    def was_scanned(port, scanned):
        return scanned is None or port in scanned

    opened = [n[p] for p in sorted(n.keys() - o.keys()) if was_scanned(p, old_scanned)]
    closed = [o[p] for p in sorted(o.keys() - n.keys()) if was_scanned(p, new_scanned)]
    not_rescanned = sorted(p for p in o.keys() - n.keys() if not was_scanned(p, new_scanned))
    not_in_baseline = sorted(p for p in n.keys() - o.keys() if not was_scanned(p, old_scanned))

    both_fp = old.get("mode") == new.get("mode") == "fingerprint"
    both_banner = old.get("mode") in ("banner", "fingerprint") and new.get("mode") in ("banner", "fingerprint")
    fields = (["service", "product", "version"] if both_fp else []) + (["banner"] if both_banner else [])

    changed = []
    for p in sorted(o.keys() & n.keys()):
        changes = {f: {"old": o[p].get(f), "new": n[p].get(f)} for f in fields if o[p].get(f) != n[p].get(f)}
        if both_fp:
            old_cert = (o[p].get("tls") or {}).get("cert_sha256")
            new_cert = (n[p].get("tls") or {}).get("cert_sha256")
            if old_cert != new_cert:
                changes["tls_cert"] = {"old": old_cert, "new": new_cert}
        if changes:
            changed.append({"port": p, "changes": changes})

    notes = []
    if old.get("ip") != new.get("ip") or old.get("target") != new.get("target"):
        notes.append(f"Targets differ: {old.get('target')} ({old.get('ip')}) vs {new.get('target')} ({new.get('ip')})")
    if not both_fp:
        notes.append(f"Service/version not compared: scan modes are {old.get('mode')} → {new.get('mode')} "
                     "(both must be fingerprint)")
    if not_rescanned:
        notes.append(f"{len(not_rescanned)} previously open port(s) were outside the new scan's range: "
                     + ", ".join(map(str, not_rescanned[:20])))
    if not_in_baseline:
        notes.append(f"{len(not_in_baseline)} open port(s) weren't covered by the old scan, so can't tell if "
                     "they're new: " + ", ".join(map(str, not_in_baseline[:20])))

    return {
        "old": {k: old.get(k) for k in ("target", "ip", "started", "mode", "port_spec")},
        "new": {k: new.get(k) for k in ("target", "ip", "started", "mode", "port_spec")},
        "compared_fields": fields + (["tls_cert"] if both_fp else []),
        "new_open": opened, "no_longer_open": closed, "changed": changed,
        "unchanged_open": len(o.keys() & n.keys()) - len(changed),
        "has_changes": bool(opened or closed or changed),
        "notes": notes,
    }


def diff_markdown(d: dict) -> str:
    lines = [f"# Attack surface diff: {d['new']['target']}", "",
             f"- **Before:** {d['old']['started']} ({d['old']['mode']}, ports {d['old']['port_spec']})",
             f"- **After:** {d['new']['started']} ({d['new']['mode']}, ports {d['new']['port_spec']})",
             f"- **Summary:** {len(d['new_open'])} new, {len(d['no_longer_open'])} no longer open, "
             f"{len(d['changed'])} changed, {d['unchanged_open']} unchanged", ""]
    for note in d["notes"]:
        lines.append(f"> ⚠ {note}")
    if d["notes"]:
        lines.append("")
    if not d["has_changes"]:
        return "\n".join(lines + ["✅ No changes."]) + "\n"
    if d["new_open"]:
        lines += ["## 🆕 Newly open", "", "| Port | Service | Banner |", "|---:|---|---|"]
        lines += [f"| {r['port']}/tcp | {md_cell(describe(r))}{' ⚠' if r.get('warning') else ''} | "
                  f"{md_cell(r.get('banner'))} |" for r in d["new_open"]]
        lines.append("")
    if d["no_longer_open"]:
        lines += ["## 🔒 No longer open", "", "| Port | Was |", "|---:|---|"]
        lines += [f"| {r['port']}/tcp | {md_cell(describe(r))} |" for r in d["no_longer_open"]]
        lines.append("")
    if d["changed"]:
        lines += ["## 🔄 Changed", "", "| Port | Field | Before | After |", "|---:|---|---|---|"]
        for c in d["changed"]:
            for field, v in c["changes"].items():
                lines.append(f"| {c['port']}/tcp | {field} | {md_cell(v['old'])} | {md_cell(v['new'])} |")
    return "\n".join(lines).rstrip() + "\n"


def print_diff(d: dict, log) -> None:
    for note in d["notes"]:
        print(f"  ⚠ {note}", file=log)
    for r in d["new_open"]:
        print(f"  [NEW]     {r['port']}/tcp  {describe(r)}{'  ⚠ ' + r['info'] if r.get('warning') else ''}", file=log)
    for r in d["no_longer_open"]:
        print(f"  [CLOSED]  {r['port']}/tcp  was {describe(r)}", file=log)
    for c in d["changed"]:
        for field, v in c["changes"].items():
            print(f"  [CHANGED] {c['port']}/tcp  {field}: {v['old']!r} → {v['new']!r}", file=log)
    print(f"\n{len(d['new_open'])} new, {len(d['no_longer_open'])} no longer open, "
          f"{len(d['changed'])} changed, {d['unchanged_open']} unchanged", file=log)


# ─── Main ───────────────────────────────────────────────────────────────────

def write_outputs(args, payload: dict, md_text: str, log) -> None:
    for path, text in ((args.json, lambda: json.dumps(payload, indent=2) + "\n"), (args.md, lambda: md_text)):
        if not path:
            continue
        if path == "-":
            sys.stdout.write(text())
        else:
            with open(path, "w", encoding="utf-8") as f:
                f.write(text())
            print(f"Wrote {path}", file=log)


def main() -> int:
    ap = argparse.ArgumentParser(description="Async TCP port scanner",
                                 formatter_class=argparse.RawDescriptionHelpFormatter, epilog=__doc__)
    ap.add_argument("host", nargs="?", help="hostname or IP address")
    ap.add_argument("-p", "--ports", help="e.g. 22,80,443,8000-8100 (default: common ports)")
    ap.add_argument("-c", "--concurrency", type=int, default=1000,
                    help="max connections in flight (default 1000)")
    ap.add_argument("-t", "--threads", type=int, dest="concurrency", help=argparse.SUPPRESS)  # old name
    ap.add_argument("--timeout", type=float, default=1.0, help="connect timeout seconds (default 1.0)")
    ap.add_argument("--retries", type=int, default=1, help="retries for ports that time out (default 1)")
    ap.add_argument("--wait", type=float, default=1.5, help="seconds to wait for a service reply (default 1.5)")
    ap.add_argument("--banner", action="store_true", help="grab service banners")
    ap.add_argument("--fingerprint", action="store_true", help="identify services with active probes (implies --banner)")
    ap.add_argument("--json", metavar="FILE", help="write a JSON report ('-' for stdout)")
    ap.add_argument("--md", metavar="FILE", help="write a Markdown report ('-' for stdout)")
    ap.add_argument("--diff", nargs=2, metavar=("OLD", "NEW"),
                    help="compare two JSON scan reports instead of scanning")
    args = ap.parse_args()
    log = sys.stderr if "-" in (args.json, args.md) else sys.stdout

    # ── Diff mode ──
    if args.diff:
        try:
            old, new = (json.load(open(p, encoding="utf-8")) for p in args.diff)
            d = diff_reports(old, new)
        except (OSError, ValueError, KeyError) as e:
            print(f"Can't diff: {e}", file=sys.stderr)
            return 2
        print(f"Diff {args.diff[0]} → {args.diff[1]}", file=log)
        print_diff(d, log)
        write_outputs(args, d, diff_markdown(d), log)
        return 1 if d["has_changes"] else 0

    # ── Scan mode ──
    if not args.host:
        ap.error("a host is required (or use --diff OLD NEW)")
    args.banner = args.banner or args.fingerprint
    try:
        ports = parse_ports(args.ports) if args.ports else COMMON_PORTS
    except ValueError as e:
        ap.error(str(e))
    if args.concurrency < 1:
        ap.error("--concurrency must be at least 1")

    try:
        family, _, _, _, addr = socket.getaddrinfo(args.host, None, proto=socket.IPPROTO_TCP)[0]
    except socket.gaierror as e:
        print(f"Cannot resolve {args.host}: {e}", file=sys.stderr)
        return 2

    # Each connection is a file descriptor; banner mode can hold two per port.
    per_conn = 2 if args.banner else 1
    limit = raise_fd_limit(args.concurrency * per_conn + 64)
    if args.concurrency * per_conn + 64 > limit:
        capped = max(1, (limit - 64) // per_conn)
        print(f"Note: open-file limit is {limit}; lowering concurrency {args.concurrency} → {capped}", file=sys.stderr)
        args.concurrency = capped

    mode = "fingerprint" if args.fingerprint else "banner" if args.banner else "connect"
    print(f"Scanning {args.host} ({addr[0]}) — {len(ports)} ports, concurrency {args.concurrency}, mode: {mode}",
          file=log)
    started = datetime.now(timezone.utc)
    start = time.perf_counter()

    scanner = Scanner(args.host, family, addr[0], args)
    try:
        open_ports = asyncio.run(scanner.run(ports, log))
    except KeyboardInterrupt:
        print("\nInterrupted.", file=sys.stderr)
        return 130

    elapsed = round(time.perf_counter() - start, 2)
    c = scanner.counts
    print(f"\nDone in {elapsed}s — {c['open']} open, {c['closed']} closed, {c['filtered']} filtered"
          + (f", {c['error']} local errors (try lower --concurrency)" if c["error"] else ""), file=log)

    report = {
        "report_version": REPORT_VERSION,
        "target": args.host, "ip": addr[0],
        "started": started.isoformat(timespec="seconds"), "duration_s": elapsed,
        "mode": mode, "port_spec": args.ports or "common", "ports_scanned": len(ports),
        "concurrency": args.concurrency, "timeout_s": args.timeout, "retries": args.retries,
        "counts": c, "open_ports": open_ports,
    }
    write_outputs(args, report, markdown_report(report), log)
    return 0


if __name__ == "__main__":
    sys.exit(main())
