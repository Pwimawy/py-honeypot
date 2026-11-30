#!/usr/bin/env python3
"""
PyHoneypot - a low-interaction, multi-service honeypot (stdlib only).

Services
  * SSH     - banner-only decoy (logs client version string, then disconnects)
  * Telnet  - fake login + fake shell; logs credentials and every command
  * HTTP    - fake admin login page; logs requests, credentials, scanner paths

Every event is written as one JSON object per line (JSONL), ready for ingestion
by a SIEM (Wazuh, Splunk, ELK). Nothing attacker-supplied is ever executed.

Usage
  python honeypot.py run --host 127.0.0.1          # safe local testing
  python honeypot.py run --host 0.0.0.0            # exposed (isolated VM only!)
  python honeypot.py report --log logs/honeypot.jsonl
"""
import argparse
import asyncio
import json
import logging
import logging.handlers
import re
import sys
import time
import uuid
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

HOSTNAME = "web-srv-01"
SSH_BANNER = b"SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.6\r\n"
SESSION_TIMEOUT = 120        # hard cap per connection (seconds)
IDLE_TIMEOUT = 30            # max wait for attacker input
MAX_PER_IP = 5               # concurrent connections per source IP
MAX_TOTAL = 100              # concurrent connections overall
MAX_COMMANDS = 50            # commands per telnet session
MAX_LINE = 1024              # bytes per input line
MAX_BODY = 4096              # bytes of HTTP body we will read

# ----------------------------------------------------------------- logging --
log = logging.getLogger("honeypot.events")


def setup_logging(path: Path, console: bool) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    log.setLevel(logging.INFO)
    fh = logging.handlers.RotatingFileHandler(path, maxBytes=10_000_000, backupCount=5)
    fh.setFormatter(logging.Formatter("%(message)s"))
    log.addHandler(fh)
    if console:
        ch = logging.StreamHandler(sys.stdout)
        ch.setFormatter(logging.Formatter("%(message)s"))
        log.addHandler(ch)


def emit(ctx: dict, event: str, **data) -> None:
    record = {
        "timestamp": datetime.now(timezone.utc).isoformat(timespec="milliseconds"),
        "event": event,
        "service": ctx["service"],
        "session": ctx["session"],
        "src_ip": ctx["ip"],
        "src_port": ctx["port"],
        "dst_port": ctx["dport"],
        **data,
    }
    log.info(json.dumps(record, ensure_ascii=True, default=str))


# ------------------------------------------------------------- signatures ---
# Light tagging, mapped to MITRE ATT&CK, to make logs triage-friendly.
CMD_SIGNATURES = [
    (re.compile(r"\b(wget|curl|tftp|ftpget)\b", re.I), "ingress-tool-transfer", "T1105"),
    (re.compile(r"/etc/(passwd|shadow)", re.I), "credential-file-access", "T1003"),
    (re.compile(r"\b(uname|whoami|id|hostname|ifconfig|ip a|lscpu)\b", re.I), "system-discovery", "T1082"),
    (re.compile(r"\b(chmod\s+\+?x|chmod\s+7)", re.I), "make-executable", "T1222"),
    (re.compile(r"(crontab|/etc/cron|systemctl enable)", re.I), "persistence", "T1053"),
    (re.compile(r"(rm\s+-rf|history\s+-c|unset HISTFILE)", re.I), "defense-evasion", "T1070"),
    (re.compile(r"(xmrig|minerd|stratum\+tcp)", re.I), "cryptominer", "T1496"),
]
HTTP_SIGNATURES = [
    (re.compile(r"(\.\./|%2e%2e)", re.I), "path-traversal", "T1190"),
    (re.compile(r"(wp-login|wp-admin|xmlrpc)", re.I), "wordpress-probe", "T1595"),
    (re.compile(r"(phpmyadmin|/pma|/mysql)", re.I), "phpmyadmin-probe", "T1595"),
    (re.compile(r"(\.env|\.git/|config\.php|id_rsa)", re.I), "sensitive-file-probe", "T1083"),
    (re.compile(r"(\$\{jndi:|<script|union\s+select|;\s*cat\s)", re.I), "injection-attempt", "T1190"),
    (re.compile(r"(/cgi-bin/|/boaform/|/HNAP1|/GponForm)", re.I), "iot-exploit-probe", "T1190"),
]


def tag(text: str, sigs) -> list:
    return [{"tag": t, "attack_id": a} for rx, t, a in sigs if rx.search(text)]


# ----------------------------------------------------------------- telnet ---
IAC = 0xFF


def strip_telnet(data: bytes) -> str:
    """Remove Telnet IAC negotiation bytes and return printable text."""
    out, i = bytearray(), 0
    while i < len(data):
        if data[i] == IAC:
            i += 3 if i + 1 < len(data) and 251 <= data[i + 1] <= 254 else 2
            continue
        out.append(data[i])
        i += 1
    return out.decode("utf-8", errors="replace")


async def read_line(reader, timeout=IDLE_TIMEOUT) -> str:
    raw = await asyncio.wait_for(reader.readline(), timeout)
    if not raw:
        raise ConnectionResetError("client closed")
    return strip_telnet(raw).strip()


FAKE_PASSWD = (
    "root:x:0:0:root:/root:/bin/bash\r\n"
    "daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\r\n"
    "www-data:x:33:33:www-data:/var/www:/usr/sbin/nologin\r\n"
    "ubuntu:x:1000:1000:Ubuntu:/home/ubuntu:/bin/bash\r\n"
)


def fake_shell(cmd: str) -> str:
    """Canned, harmless responses. Nothing is ever executed."""
    base = cmd.split()[0] if cmd.split() else ""
    if base == "whoami":
        return "root\r\n"
    if base == "id":
        return "uid=0(root) gid=0(root) groups=0(root)\r\n"
    if base == "pwd":
        return "/root\r\n"
    if base == "hostname":
        return f"{HOSTNAME}\r\n"
    if base == "uname":
        return f"Linux {HOSTNAME} 5.15.0-91-generic #101-Ubuntu SMP x86_64 GNU/Linux\r\n"
    if base == "ls":
        return "backup.tar.gz  notes.txt\r\n"
    if base == "cat" and "passwd" in cmd:
        return FAKE_PASSWD
    if base in ("wget", "curl", "tftp"):
        return "Connection timed out.\r\n"
    if base in ("sudo", "su"):
        return ""
    return f"bash: {base}: command not found\r\n"


async def telnet_handler(reader, writer, ctx):
    writer.write(f"\r\nUbuntu 20.04.6 LTS\r\n{HOSTNAME} login: ".encode())
    await writer.drain()
    for attempt in range(1, 4):
        user = await read_line(reader)
        writer.write(b"Password: ")
        await writer.drain()
        pwd = await read_line(reader)
        emit(ctx, "auth_attempt", username=user[:128], password=pwd[:128], attempt=attempt)
        if attempt >= 2:  # let them in on the 2nd try so we can observe behaviour
            break
        writer.write(b"\r\nLogin incorrect\r\n" + f"{HOSTNAME} login: ".encode())
        await writer.drain()
    writer.write(b"\r\nWelcome to Ubuntu 20.04.6 LTS\r\n")
    for _ in range(MAX_COMMANDS):
        writer.write(f"root@{HOSTNAME}:~# ".encode())
        await writer.drain()
        cmd = await read_line(reader)
        if not cmd:
            continue
        emit(ctx, "command", command=cmd[:512], tags=tag(cmd, CMD_SIGNATURES))
        if cmd.split()[0] in ("exit", "logout", "quit"):
            break
        writer.write(fake_shell(cmd).encode())


# -------------------------------------------------------------------- ssh ---
async def ssh_handler(reader, writer, ctx):
    writer.write(SSH_BANNER)
    await writer.drain()
    banner = await asyncio.wait_for(reader.readline(), IDLE_TIMEOUT)
    emit(ctx, "ssh_client_banner", client_version=banner.decode("utf-8", "replace").strip()[:200])
    # Banner-only: we intentionally do not implement key exchange.


# ------------------------------------------------------------------- http ---
LOGIN_PAGE = b"""<!doctype html><html><head><title>Router Admin</title></head>
<body style="font-family:sans-serif;max-width:320px;margin:80px auto">
<h3>Network Gateway Login</h3>
<form method="POST" action="/login">
<input name="username" placeholder="Username"><br><br>
<input name="password" type="password" placeholder="Password"><br><br>
<button>Sign in</button></form></body></html>"""


def http_response(status: str, body: bytes) -> bytes:
    head = (f"HTTP/1.1 {status}\r\nServer: Apache/2.4.41 (Ubuntu)\r\n"
            f"Content-Type: text/html\r\nContent-Length: {len(body)}\r\n"
            "Connection: close\r\n\r\n")
    return head.encode() + body


async def http_handler(reader, writer, ctx):
    request_line = (await asyncio.wait_for(reader.readline(), IDLE_TIMEOUT)).decode("latin-1").strip()
    parts = request_line.split()
    if len(parts) < 2:
        emit(ctx, "malformed_request", raw=request_line[:200])
        return
    method, target = parts[0].upper(), parts[1]
    headers = {}
    for _ in range(50):
        line = (await asyncio.wait_for(reader.readline(), IDLE_TIMEOUT)).decode("latin-1").strip()
        if not line:
            break
        k, _, v = line.partition(":")
        headers[k.strip().lower()] = v.strip()
    body = b""
    try:
        length = min(int(headers.get("content-length", 0)), MAX_BODY)
    except ValueError:
        length = 0
    if length:
        body = await asyncio.wait_for(reader.readexactly(length), IDLE_TIMEOUT)

    path = urlsplit(target).path
    tags = tag(target + " " + body.decode("latin-1"), HTTP_SIGNATURES)
    emit(ctx, "http_request", method=method, path=target[:300],
         user_agent=headers.get("user-agent", "")[:200], host=headers.get("host", "")[:100],
         tags=tags)

    if method == "POST" and body:
        form = parse_qs(body.decode("utf-8", "replace"))
        emit(ctx, "auth_attempt",
             username=form.get("username", [""])[0][:128],
             password=form.get("password", [""])[0][:128], attempt=1)
        writer.write(http_response("401 Unauthorized", b"<h3>Invalid credentials</h3>"))
    elif path in ("/", "/login", "/admin", "/index.html"):
        writer.write(http_response("200 OK", LOGIN_PAGE))
    else:
        writer.write(http_response("404 Not Found", b"<h1>Not Found</h1>"))
    await writer.drain()


# ---------------------------------------------------------------- plumbing --
active_per_ip = defaultdict(int)
SERVICES = {"ssh": ssh_handler, "telnet": telnet_handler, "http": http_handler}


def make_server_handler(name: str, handler, dport: int):
    async def wrapper(reader, writer):
        peer = writer.get_extra_info("peername") or ("?", 0)
        ctx = {"service": name, "session": uuid.uuid4().hex[:12],
               "ip": peer[0], "port": peer[1], "dport": dport}
        if active_per_ip[ctx["ip"]] >= MAX_PER_IP or sum(active_per_ip.values()) >= MAX_TOTAL:
            writer.close()
            return
        active_per_ip[ctx["ip"]] += 1
        started = time.monotonic()
        emit(ctx, "connection_open")
        try:
            await asyncio.wait_for(handler(reader, writer, ctx), SESSION_TIMEOUT)
        except (asyncio.TimeoutError, ConnectionError, asyncio.IncompleteReadError,
                asyncio.LimitOverrunError, ValueError):
            pass
        except Exception as exc:  # never let one bad client kill the service
            emit(ctx, "handler_error", error=repr(exc)[:200])
        finally:
            active_per_ip[ctx["ip"]] -= 1
            emit(ctx, "connection_close", duration_s=round(time.monotonic() - started, 2))
            writer.close()
    return wrapper


async def run(args):
    setup_logging(Path(args.log), console=not args.quiet)
    ports = {"ssh": args.ssh_port, "telnet": args.telnet_port, "http": args.http_port}
    servers = []
    for name, port in ports.items():
        if port:
            srv = await asyncio.start_server(
                make_server_handler(name, SERVICES[name], port),
                args.host, port, limit=MAX_LINE)
            servers.append(srv)
            print(f"[+] {name:6} listening on {args.host}:{port}", file=sys.stderr)
    print(f"[+] logging to {args.log} (Ctrl+C to stop)", file=sys.stderr)
    await asyncio.gather(*(s.serve_forever() for s in servers))


# ------------------------------------------------------------------ report --
def report(args):
    path = Path(args.log)
    if not path.exists():
        sys.exit(f"log file not found: {path}")
    ips, users, pwds, cmds, tags, paths = (Counter() for _ in range(6))
    sessions, total = set(), 0
    for line in path.read_text().splitlines():
        try:
            e = json.loads(line)
        except json.JSONDecodeError:
            continue
        total += 1
        sessions.add(e["session"])
        if e["event"] == "connection_open":
            ips[e["src_ip"]] += 1
        elif e["event"] == "auth_attempt":
            users[e.get("username", "")] += 1
            pwds[e.get("password", "")] += 1
        elif e["event"] == "command":
            cmds[e["command"]] += 1
        elif e["event"] == "http_request":
            paths[e["path"]] += 1
        for t in e.get("tags", []):
            tags[f'{t["tag"]} ({t["attack_id"]})'] += 1

    def section(title, counter, n=10):
        print(f"\n== {title} ==")
        for k, v in counter.most_common(n):
            print(f"{v:6}  {k or '<empty>'}")
    print(f"Events: {total}   Sessions: {len(sessions)}   Unique IPs: {len(ips)}")
    section("Top source IPs", ips)
    section("Top usernames", users)
    section("Top passwords", pwds)
    section("Top commands", cmds)
    section("Top HTTP paths", paths)
    section("ATT&CK-tagged activity", tags)


def main():
    p = argparse.ArgumentParser(description="PyHoneypot - low-interaction honeypot")
    sub = p.add_subparsers(dest="cmd", required=True)
    r = sub.add_parser("run", help="start the honeypot")
    r.add_argument("--host", default="127.0.0.1")
    r.add_argument("--ssh-port", type=int, default=2222, help="0 disables")
    r.add_argument("--telnet-port", type=int, default=2323, help="0 disables")
    r.add_argument("--http-port", type=int, default=8080, help="0 disables")
    r.add_argument("--log", default="logs/honeypot.jsonl")
    r.add_argument("--quiet", action="store_true", help="no console output")
    rp = sub.add_parser("report", help="summarise a log file")
    rp.add_argument("--log", default="logs/honeypot.jsonl")
    args = p.parse_args()
    if args.cmd == "run":
        try:
            asyncio.run(run(args))
        except KeyboardInterrupt:
            print("\n[!] stopped", file=sys.stderr)
    else:
        report(args)


if __name__ == "__main__":
    main()
