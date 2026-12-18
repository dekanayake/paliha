import http.server, socketserver, ctypes
lib = ctypes.CDLL("/app/zvuln.so")
lib.process.restype = ctypes.c_int
lib.process.argtypes = [ctypes.c_void_p, ctypes.c_uint]
class H(http.server.BaseHTTPRequestHandler):
    timeout = 10                                 # a stuck client cannot block the server
    def do_GET(self):
        self.send_response(200); self.end_headers(); self.wfile.write(b"ok\n")
    def do_POST(self):
        n = int(self.headers.get('Content-Length', 0) or 0)
        data = self.rfile.read(n)
        buf = ctypes.create_string_buffer(data, len(data))
        rc = lib.process(buf, len(data))        # malicious gzip -> crash; benign -> returns
        self.send_response(200); self.end_headers(); self.wfile.write(b"rc=%d\n" % rc)
    def log_message(self, *a): pass
class Server(socketserver.ThreadingMixIn, socketserver.TCPServer):
    allow_reuse_address = True                   # restart right after a crash
    daemon_threads = True
Server(("0.0.0.0", 8080), H).serve_forever()
