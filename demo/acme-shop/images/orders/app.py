# ACME Shop orders service: bulk order import from YAML, stored in Postgres.
import http.server, json, os, socketserver, time
import yaml, pg8000.native

SAFE = os.environ.get("SAFE_YAML") == "1"
parse = yaml.safe_load if SAFE else yaml.load   # v1 uses the unsafe default loader

def connect():
    for _ in range(60):
        try:
            return pg8000.native.Connection(user=os.environ["DB_USER"], password=os.environ["DB_PASSWORD"],
                                            host=os.environ.get("DB_HOST", "orders-db"), database="shop")
        except Exception as e:
            print("waiting for database:", e, flush=True); time.sleep(2)
    raise SystemExit("database unreachable")

db = connect()
db.run("CREATE TABLE IF NOT EXISTS orders (id serial PRIMARY KEY, customer text, item text, qty int, created timestamptz DEFAULT now())")

class H(http.server.BaseHTTPRequestHandler):
    timeout = 20
    def reply(self, code, obj):
        self.send_response(code); self.send_header("Content-Type", "application/json"); self.end_headers()
        self.wfile.write((json.dumps(obj, default=str) + "\n").encode())
    def do_GET(self):
        if self.path.startswith("/orders"):
            rows = db.run("SELECT id, customer, item, qty, created FROM orders ORDER BY id DESC LIMIT 20")
            return self.reply(200, [dict(zip(["id", "customer", "item", "qty", "created"], r)) for r in rows])
        self.reply(200, {"service": "orders", "safe_yaml": SAFE, "pyyaml": yaml.__version__})
    def do_POST(self):
        if not self.path.startswith("/import"):
            return self.reply(404, {"error": "not found"})
        data = self.rfile.read(int(self.headers.get("Content-Length", 0) or 0))
        try:
            doc = parse(data)
        except Exception as e:
            return self.reply(400, {"error": "bad YAML: %s" % e})
        if not isinstance(doc, list):
            return self.reply(400, {"error": "expected a list of orders, got %r" % (doc,)})
        n = 0
        for o in doc:
            if isinstance(o, dict):
                db.run("INSERT INTO orders (customer, item, qty) VALUES (:c, :i, :q)",
                       c=str(o.get("customer")), i=str(o.get("item")), q=int(o.get("qty", 1)))
                n += 1
        self.reply(200, {"imported": n})
    def log_message(self, *a): pass

class Server(socketserver.ThreadingMixIn, socketserver.TCPServer):
    allow_reuse_address = True
    daemon_threads = True

print("orders service, pyyaml", yaml.__version__, "safe_load" if SAFE else "yaml.load", flush=True)
Server(("0.0.0.0", 8080), H).serve_forever()
