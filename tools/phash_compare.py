#!/usr/bin/env python3
"""Opt-in pHash parity check: upstream's HeadlessBrowser against the Rust port.

    tools/phash_compare.py --upstream DEST --example PATH [--pages DIR]

DEST is the directory built by tools/reference/setup.sh; run this with its
venv-phash python. PATH is the built example (`cargo build --example phash`,
then target/debug/examples/phash). Pages are served on 127.0.0.1 only.

Selenium Manager may download chromedriver from Google's Chrome for Testing
site the first time upstream's side runs. This tool is never run by
`cargo test` or CI.

--pages DIR serves every file in DIR instead of the 19 built-in pages.

The built-in pages include eleven that are navigation errors in Chrome:
/e404-empty and /e500-empty (an error status with an empty body,
net::ERR_HTTP_RESPONSE_CODE_FAILURE), /e204 and /dl (a 204 and an
attachment, net::ERR_ABORTED), /nonhttp (a reply that is not HTTP,
net::ERR_INVALID_HTTP_RESPONSE on this non-default port) and /empty (the
connection closed without a response, net::ERR_EMPTY_RESPONSE), and five
HTTP-class errors: /loop (net::ERR_TOO_MANY_REDIRECTS), /unsafe-redirect
(a chrome:// Location, net::ERR_UNSAFE_REDIRECT), /bad-redirect
(net::ERR_INVALID_REDIRECT), /multi-location
(net::ERR_RESPONSE_HEADERS_MULTIPLE_LOCATION) and /multi-cl
(net::ERR_RESPONSE_HEADERS_MULTIPLE_CONTENT_LENGTH). Upstream renders all
eleven; the port renders all but /empty (deviation 23). /loop's error page
names the host, so it matches only when both sides load the same URL, as
here.
"""

import argparse
import subprocess
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

PX = ("data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAIAAAACCAYAAABytg0kAAAAFElEQVQI"
      "mWP8z8Dwn4GBgYEJRAAAOtoDBvgLw7YAAAAASUVORK5CYII=")
BUILTIN = {
    "/text": ("200 text/html", "<html><body><h1>Hello</h1><p>Plain text page.</p></body></html>"),
    "/images": ("200 text/html", "<html><body style='background:#eee'>"
                f"<img src='{PX}' width=300 height=300><img src='{PX}' width=100 height=500>"
                "</body></html>"),
    "/css": ("200 text/html", "<html><body style='margin:0'>"
             "<div style='float:left;width:50%;height:400px;background:#c33'></div>"
             "<div style='float:left;width:30%;height:700px;background:#36c'></div>"
             "<div style='clear:both;height:50px;background:#000'></div></body></html>"),
    "/meta": ("200 text/html", "<html><head><meta http-equiv='refresh' content='0;url=/text'>"
              "</head><body>meta</body></html>"),
    "/js": ("200 text/html", "<html><body><script>location.href='/css';</script>js</body></html>"),
    "/notfound": ("404 text/html", "<html><body><h1>Not here</h1></body></html>"),
}

# Replies Chrome turns into its own error page (status, headers, body).
HTTP_CLASS = {
    "/loop": (302, [("Location", "/loop"), ("Content-Length", "0")], b""),
    "/unsafe-redirect": (302, [("Location", "chrome://settings/"), ("Content-Length", "0")], b""),
    "/bad-redirect": (302, [("Location", "http://[bad"), ("Content-Length", "0")], b""),
    "/multi-location": (302, [("Location", "/a"), ("Location", "/b"),
                              ("Content-Length", "0")], b""),
    "/multi-cl": (200, [("Content-Type", "text/html"), ("Content-Length", "5"),
                        ("Content-Length", "6")], b"hello!"),
}


def handler_for(pages, dirmode):
    class H(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def do_GET(self):
            path = self.path
            if path in HTTP_CLASS:
                self.send_response(HTTP_CLASS[path][0])
                for k, v in HTTP_CLASS[path][1]:
                    self.send_header(k, v)
                self.end_headers()
                self.wfile.write(HTTP_CLASS[path][2])
                return
            if path == "/redirect":
                self.send_response(302)
                self.send_header("Location", "/images")
                self.send_header("Content-Length", "0")
                self.end_headers()
                return
            if path in ("/e404-empty", "/e500-empty", "/e204"):
                self.send_response(int(path[2:5]))
                if path != "/e204":
                    self.send_header("Content-Length", "0")
                self.end_headers()
                return
            if path == "/dl":
                data = b"not a page"
                self.send_response(200)
                self.send_header("Content-Type", "application/octet-stream")
                self.send_header("Content-Disposition", "attachment; filename=x.bin")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)
                return
            if path == "/empty":
                self.close_connection = True
                return
            if path == "/nonhttp":
                self.wfile.write(b"SSH-2.0-OpenSSH_9.6\r\nProtocol mismatch.\n")
                self.close_connection = True
                return
            if path == "/slow":
                time.sleep(3)
                path = "/text"
            status, body = pages.get(path, ("404 text/html", "<html><body>404</body></html>"))
            code, ctype = status.split(" ", 1)
            data = body if isinstance(body, bytes) else body.encode()
            self.send_response(int(code))
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

    return H


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--upstream", required=True)
    ap.add_argument("--example", required=True)
    ap.add_argument("--pages")
    args = ap.parse_args()
    print("Note: Selenium Manager may download chromedriver from Google's Chrome "
          "for Testing site on first use.", file=sys.stderr)

    sys.path.insert(0, str(Path(args.upstream) / "dnstwist"))
    import dnstwist as up
    from io import BytesIO

    if args.pages:
        pages = {"/" + p.name: ("200 text/html", p.read_bytes())
                 for p in sorted(Path(args.pages).iterdir()) if p.is_file()}
        paths = list(pages)
    else:
        pages = dict(BUILTIN)
        paths = ["/text", "/images", "/css", "/redirect", "/js", "/meta", "/slow", "/notfound",
                 "/e404-empty", "/e500-empty", "/e204", "/dl", "/nonhttp", "/empty",
                 "/loop", "/unsafe-redirect", "/bad-redirect", "/multi-location", "/multi-cl"]

    srv = ThreadingHTTPServer(("127.0.0.1", 0), handler_for(pages, bool(args.pages)))
    port = srv.server_address[1]
    threading.Thread(target=srv.serve_forever, daemon=True).start()

    print(f"{'page':<12} {'upstream':<17} {'rust':<17} score")
    same = 0
    for p in paths:
        url = f"http://127.0.0.1:{port}{p}"
        try:
            b = up.HeadlessBrowser()
            try:
                b.get(url)
                uh = up.pHash(BytesIO(b.screenshot()))
            finally:
                b.stop()
        except Exception as e:
            uh = None
            print(f"upstream failed on {p}: {e}", file=sys.stderr)
        r = subprocess.run([args.example, url], capture_output=True, text=True, timeout=120)
        rs = r.stdout.strip()
        if r.returncode != 0:
            print(f"rust failed on {p}: {r.stderr.strip()}", file=sys.stderr)
        score = "-"
        if uh is not None and rs:
            rh = up.pHash.__new__(up.pHash)
            rh.hash = bin(int(rs, 16))[2:].zfill(len(uh.hash))
            score = str(uh - rh)
            same += repr(uh) == rs
        print(f"{p:<12} {(repr(uh) if uh is not None else 'ERR'):<17} {rs or 'ERR':<17} {score}")
    print(f"identical: {same}/{len(paths)}")
    srv.shutdown()


if __name__ == "__main__":
    main()
