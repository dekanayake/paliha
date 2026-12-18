# Service whose /process endpoint feeds request bytes into the vulnerable C function.
import http.server, socketserver, ctypes
lib = ctypes.CDLL("/app/vuln.so")
lib.vuln.restype = None
lib.vuln.argtypes = [ctypes.c_char_p, ctypes.c_uint]

class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200); self.end_headers(); self.wfile.write(b"ok\n")
    def do_POST(self):
        n = int(self.headers.get('Content-Length', 0) or 0)
        data = self.rfile.read(n)
        lib.vuln(data, len(data))      # oversized body -> OOB write -> process crashes
        self.send_response(200); self.end_headers()
        self.wfile.write(b"processed %d bytes\n" % len(data))
    def log_message(self, *a): pass

socketserver.TCPServer(("0.0.0.0", 8080), H).serve_forever()
