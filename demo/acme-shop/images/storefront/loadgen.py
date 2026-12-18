# Customer traffic: browses, imports orders, checks invoices, uploads images.
# Runs against the storefront so every backend sees normal use (and the
# shield learns what normal looks like).
import gzip, os, random, time, urllib.request

BASE = os.environ.get("STOREFRONT", "http://storefront:8080")
ITEMS = ["widget", "gadget", "sprocket", "flange", "gizmo"]

def call(method, path, body=None, ctype=None):
    req = urllib.request.Request(BASE + path, data=body, method=method)
    if ctype:
        req.add_header("Content-Type", ctype)
    try:
        with urllib.request.urlopen(req, timeout=20) as r:
            return r.status
    except Exception as e:
        return getattr(e, "code", 0)

while True:
    order = "- customer: c%d\n  item: %s\n  qty: %d\n" % (random.randint(1, 500), random.choice(ITEMS), random.randint(1, 9))
    codes = [
        call("GET", "/"),
        call("GET", "/catalog/"),
        call("POST", "/orders/import", order.encode(), "application/yaml"),
        call("GET", "/orders/orders"),
        call("GET", "/invoices"),
        call("POST", "/media/", gzip.compress(b"product image bytes " * 20), "application/gzip"),
    ]
    print("traffic", codes, flush=True)
    time.sleep(float(os.environ.get("INTERVAL", "3")))
