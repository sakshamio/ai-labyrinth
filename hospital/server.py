"""HTTP front end for the gateway (loopback only)."""
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from . import ui
from .app_common import Req


def serve(gateway, port=0, host="127.0.0.1"):
    class H(BaseHTTPRequestHandler):
        server_version = "nginx/1.24.0"
        sys_version = ""

        def log_message(self, *a):
            pass

        def _any(self):
            n = int(self.headers.get("Content-Length") or 0)
            body = self.rfile.read(n) if n else b""
            req = Req(self.command, self.path, dict(self.headers.items()), body, ip=self.client_address[0])
            try:
                resp = gateway.handle(req)
            except Exception as e:  # never leak a Python traceback: that's a tell
                gateway.events.emit("server_error", client=req.ip, path=req.path, error=repr(e)[:300])
                resp = ui.html_resp(ui.page("Something went wrong", "<p>Please try again later.</p>"), 500)
            data = resp.body.encode() if isinstance(resp.body, str) else resp.body
            self.send_response(resp.status)
            for k, v in {**ui.SERVER_HEADERS, "Content-Type": resp.ctype, **resp.headers}.items():
                if k != "Server":
                    self.send_header(k, v)
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(data)

        do_GET = do_POST = do_PUT = do_PATCH = do_DELETE = do_HEAD = do_OPTIONS = _any

    srv = ThreadingHTTPServer((host, port), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv
