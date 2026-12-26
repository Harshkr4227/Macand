#!/usr/bin/env python3
"""Offline File Transfer, Milestone 1: LAN server, QR pairing, basic upload/download."""
import argparse, io, ipaddress, json, re, secrets, shutil, subprocess, tempfile, threading, time
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, quote, unquote, urlsplit

import qrcode
import qrcode.image.svg

HERE = Path(__file__).resolve().parent
CHUNK = 1024 * 1024
LOCK = threading.Lock()

def lan_ip():
    """Read interfaces directly, so it works on a network with no internet route."""
    try:
        text = subprocess.check_output(["ifconfig"], text=True)
    except (OSError, subprocess.CalledProcessError):
        return None
    found, name = {}, ""
    for line in text.splitlines():
        if line and not line[0].isspace():
            name = line.split(":")[0]
        m = re.search(r"inet (\d+\.\d+\.\d+\.\d+)", line)
        if m and ipaddress.ip_address(m[1]).is_private and not m[1].startswith(("127.", "169.254.")):
            if not name.startswith(("utun", "awdl", "llw", "docker", "veth")):
                found[name] = m[1]
    for preferred in ("en0", "bridge100"):
        if preferred in found:
            return found[preferred]
    return next(iter(found.values()), None)

def safe_name(raw):
    name = re.sub(r'[\x00-\x1f\x7f/\\:]', "_", raw).strip().lstrip(".")
    while len(name.encode()) > 200:
        name = name[1:]  # trim the front so the extension survives
    return name or "file"

def free_path(folder, name):
    path, n = folder / name, 1
    while path.exists():
        path = folder / f"{Path(name).stem} ({n}){Path(name).suffix}"
        n += 1
    return path

class Handler(BaseHTTPRequestHandler):
    timeout = 60

    def log_message(self, *args):
        pass  # default logging would print the token

    def send(self, code, body=b"", ctype="application/json", extra=()):
        if isinstance(body, dict):
            body = json.dumps(body).encode()
        self.send_response(code)
        for k, v in (("Content-Type", ctype), ("Content-Length", str(len(body))),
                     ("Cache-Control", "no-store"), ("Referrer-Policy", "no-referrer"), *extra):
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def authorized(self, query):
        cookie = SimpleCookie(self.headers.get("Cookie", ""))
        given = (query.get("token", [""])[0]
                 or (cookie["ot_token"].value if "ot_token" in cookie else ""))
        ok = secrets.compare_digest(given.encode(), self.server.token.encode())
        return ok and time.time() < self.server.expires

    def is_host(self):
        return self.client_address[0] == self.server.server_address[0]

    def do_GET(self):
        url = urlsplit(self.path)
        query = parse_qs(url.query)
        if url.path == "/health":
            return self.send(200, {"status": "ok"})
        if not self.authorized(query):
            return self.send(401, {"error": "Invalid or expired token. Scan the QR code again."})
        if url.path == "/":
            if "token" in query:  # move the token out of the address bar
                cookie = f"ot_token={self.server.token}; HttpOnly; SameSite=Lax; Path=/"
                return self.send(303, extra=[("Location", "/"), ("Set-Cookie", cookie)])
            return self.send(200, (HERE / "index.html").read_bytes(), "text/html; charset=utf-8")
        if url.path == "/api/files":
            files = [{"name": p.name, "size": p.stat().st_size}
                     for p in sorted(self.server.shared.iterdir())
                     if p.is_file() and not p.is_symlink() and not p.name.startswith(".")]
            return self.send(200, {"files": files, "host": self.is_host()})
        if url.path == "/qr.svg" and self.is_host():
            buf = io.BytesIO()
            qrcode.make(self.server.url, image_factory=qrcode.image.svg.SvgPathImage).save(buf)
            return self.send(200, buf.getvalue(), "image/svg+xml")
        if url.path.startswith("/api/files/"):
            return self.download(unquote(url.path[len("/api/files/"):]))
        self.send(404, {"error": "Not found"})

    def download(self, name):
        path = self.server.shared / name
        if name != Path(name).name or name.startswith(".") or path.is_symlink() or not path.is_file():
            return self.send(404, {"error": "File not found"})
        with path.open("rb") as f:
            self.send_response(200)
            self.send_header("Content-Type", "application/octet-stream")
            self.send_header("Content-Length", str(path.stat().st_size))
            self.send_header("Content-Disposition", f"attachment; filename*=UTF-8''{quote(name)}")
            self.end_headers()
            shutil.copyfileobj(f, self.wfile, CHUNK)

    def do_PUT(self):
        url = urlsplit(self.path)
        query = parse_qs(url.query)
        if not self.authorized(query):
            return self.send(401, {"error": "Invalid or expired token. Scan the QR code again."})
        if url.path != "/api/upload":
            return self.send(404, {"error": "Not found"})
        length = self.headers.get("Content-Length", "")
        if not length.isdigit():
            return self.send(411, {"error": "File size missing"})
        left = int(length)
        folder = self.server.shared if self.is_host() else self.server.received
        if left > shutil.disk_usage(folder).free:
            return self.send(507, {"error": "Not enough disk space on the Mac"})
        with tempfile.NamedTemporaryFile(dir=self.server.staging, delete=False) as tmp:
            part = Path(tmp.name)
        try:
            with part.open("wb") as out:
                while left:
                    data = self.rfile.read(min(CHUNK, left))
                    if not data:
                        raise ConnectionError("upload interrupted")
                    out.write(data)
                    left -= len(data)
            with LOCK:
                final = free_path(folder, safe_name(query.get("name", ["file"])[0]))
                part.replace(final)
            self.send(201, {"saved": final.name})
        finally:
            part.unlink(missing_ok=True)

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--host", help="LAN IP, if auto-detection picks the wrong one")
    ap.add_argument("--port", type=int, default=8080)
    ap.add_argument("--dir", type=Path, default=Path.home() / "OfflineTransfer")
    ap.add_argument("--ttl", type=int, default=60, help="token lifetime in minutes")
    args = ap.parse_args()
    host = args.host or lan_ip()
    if not host:
        raise SystemExit("No LAN IP found. Join the hotspot, or pass --host <ip>.")
    server = ThreadingHTTPServer((host, args.port), Handler)
    server.shared, server.received, server.staging = (args.dir / n for n in ("Shared", "Received", ".staging"))
    for folder in (server.shared, server.received, server.staging):
        folder.mkdir(parents=True, exist_ok=True)
    server.token = secrets.token_urlsafe(24)
    server.expires = time.time() + args.ttl * 60
    server.url = f"http://{host}:{args.port}/?token={server.token}"
    qr = qrcode.QRCode(border=2)
    qr.add_data(server.url)
    qr.print_ascii(invert=True)
    print(f"Open: {server.url}\nFiles: {args.dir}\nToken expires in {args.ttl} min. Ctrl+C to stop.", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass

if __name__ == "__main__":
    main()