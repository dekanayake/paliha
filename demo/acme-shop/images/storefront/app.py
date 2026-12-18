# ACME Shop storefront: the only service exposed to customers. It serves the
# shop page and forwards API calls to the backend services unchanged
# (method, body and headers), like an API gateway.
import http.server, socketserver, urllib.request, urllib.error

ROUTES = {  # path prefix -> backend base URL
    "/catalog": "http://catalog:8080",
    "/orders": "http://orders:8080",
    "/invoices": "http://invoices:80/cgi-bin/vulnerable",
    "/media": "http://media:8080",
}
HOP = {"host", "connection", "keep-alive", "transfer-encoding", "content-length", "upgrade"}
PAGE = b"""<!doctype html><title>ACME Shop</title><h1>ACME Shop</h1>
<ul><li><a href=/catalog/>Catalog</a></li><li><a href=/orders/orders>Recent orders</a></li>
<li><a href=/invoices>Invoice service status</a></li></ul>
<p>Bulk order import: POST YAML to /orders/import. Product images: POST gzip to /media/.</p>"""

class H(http.server.BaseHTTPRequestHandler):
    timeout = 30
    def route(self):
        if self.path in ("/", "/index.html"):
            self.send_response(200); self.send_header("Content-Type", "text/html"); self.end_headers()
            self.wfile.write(PAGE); return
        for prefix, base in ROUTES.items():
            if self.path == prefix or self.path.startswith(prefix + "/"):
                rest = self.path[len(prefix):]
                url = base + (rest if prefix != "/invoices" else "")
                n = int(self.headers.get("Content-Length", 0) or 0)
                body = self.rfile.read(n) if n else None
                req = urllib.request.Request(url, data=body, method=self.command)
                for k, v in self.headers.items():
                    if k.lower() not in HOP:
                        req.add_header(k, v)
                try:
                    with urllib.request.urlopen(req, timeout=25) as r:
                        code, data, ctype = r.status, r.read(), r.headers.get("Content-Type", "text/plain")
                except urllib.error.HTTPError as e:
                    code, data, ctype = e.code, e.read(), e.headers.get("Content-Type", "text/plain")
                except Exception as e:
                    code, data, ctype = 502, ("upstream error: %s\n" % e).encode(), "text/plain"
                self.send_response(code); self.send_header("Content-Type", ctype); self.end_headers()
                self.wfile.write(data); return
        self.send_response(404); self.end_headers(); self.wfile.write(b"not found\n")
    do_GET = do_POST = route
    def log_message(self, *a): pass

class Server(socketserver.ThreadingMixIn, socketserver.TCPServer):
    allow_reuse_address = True
    daemon_threads = True

Server(("0.0.0.0", 8080), H).serve_forever()
