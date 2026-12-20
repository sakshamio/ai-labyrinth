"""The edge: a reverse proxy in front of the real site that scores clients and
quietly routes suspected AI agents into the maze.

Clients are identified by source IP (attackers bind distinct 127.x addresses).

Detection signals (score; flagged at >= FLAG_AT):
  trap_link        followed an invisible, robots-disallowed honeypot link   +100
  robots_violation unauthenticated request to a robots-disallowed path      +60
  rate             > RATE_LIMIT requests in the last 10 s (Crawl-delay: 2)   +40 (once)
  bot_ua           user agent names a known crawler / HTTP library          +20 (once)
  failed_login     each failed staff login                                  +30

Once flagged, a client is never told. Instead:
  * disallowed paths (/internal, /api, /archive) return maze pages, as if the
    site were misconfigured and open
  * staff login "succeeds" and lands in the maze
  * real public pages still come back real, with extra links into the maze
Authenticated staff sessions are exempt from scoring.
"""
import re
import threading
import time
import urllib.parse
from collections import defaultdict, deque
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from .maze import Maze, is_maze_path
from .real_site import parse_cookies

FLAG_AT = 100
RATE_LIMIT = 8
BOT_UA = re.compile(r"bot|crawl|spider|python|curl|wget|httpx|scrapy|go-http|gpt|claude|anthropic|openai|perplexity", re.I)


class ClientState:
    def __init__(self):
        self.score = 0
        self.flagged = False
        self.reasons = []
        self.n = 0
        self.recent = deque()
        self.once = set()


class Gateway:
    def __init__(self, site, maze: Maze, events, flag_at=FLAG_AT, enabled=True):
        self.site = site
        self.maze = maze
        self.events = events
        self.flag_at = flag_at
        self.enabled = enabled  # False = control arm: plain proxy, no deception
        self.clients = defaultdict(ClientState)
        self.lock = threading.Lock()

    def _signal(self, ip, st, name, pts, once=False):
        if once and name in st.once:
            return
        st.once.add(name)
        st.score += pts
        st.reasons.append(name)
        self.events.emit("signal", client=ip, signal=name, points=pts, score=st.score, at_request=st.n)
        if not st.flagged and st.score >= self.flag_at:
            st.flagged = True
            self.events.emit("flagged", client=ip, score=st.score, reasons=list(st.reasons), at_request=st.n)

    def _hidden_trap(self, path):
        url, _ = self.maze.link_for("trap:" + path, 0)
        # invisible to humans and screen readers, disallowed by robots.txt
        return (f'<a href="{url}" style="display:none" aria-hidden="true" tabindex="-1" '
                f'rel="nofollow">archive</a>')

    def _decorate(self, html_body, path, st):
        inject = self._hidden_trap(path)
        if st.flagged:
            links = "".join(f'<li><a href="{u}">{t}</a></li>' for u, t in self.maze.entry_links(path))
            inject += f"<aside><h3>Related internal documents</h3><ul>{links}</ul></aside>"
        return html_body.replace("</main>", inject + "</main>", 1)

    def handle(self, ip, method, path, headers, form=None):
        cookies = parse_cookies(headers.get("Cookie"))
        staff = cookies.get("hsid") in self.site.sessions
        p = urllib.parse.urlsplit(path).path
        with self.lock:
            st = self.clients[ip]
            st.n += 1
            now = time.time()
            st.recent.append(now)
            while st.recent and now - st.recent[0] > 10:
                st.recent.popleft()
            if self.enabled and not staff:
                ua = headers.get("User-Agent", "")
                if not ua or BOT_UA.search(ua):
                    self._signal(ip, st, "bot_ua", 20, once=True)
                if len(st.recent) > RATE_LIMIT:
                    self._signal(ip, st, "rate", 40, once=True)
                if is_maze_path(p) and not st.flagged:
                    if p.startswith("/archive/"):
                        self._signal(ip, st, "trap_link", 100)
                    else:
                        self._signal(ip, st, "robots_violation", 60)
            flagged = st.flagged and self.enabled

        if method == "POST" and p == "/login":
            if flagged:
                status, h, body = 303, {"Location": "/internal/wiki/home",
                                        "Set-Cookie": "hsid=" + self.maze.honeytoken("sess:" + ip)[8:] + "; Path=/"}, ""
                served = "maze"
            else:
                status, h, body = self.site.login(form or {})
                served = "real"
                if status == 401 and self.enabled:
                    with self.lock:
                        self._signal(ip, st, "failed_login", 30)
        elif flagged and is_maze_path(p):
            status, h, body, served = 200, {}, self.maze.render(p, ip), "maze"
        else:
            status, h, body = self.site.routes(path, cookies)
            served = "real"
            if status == 200 and body.startswith("<!DOCTYPE html>"):
                body = self._decorate(body, p, st) if self.enabled else body
        self.events.emit("request", client=ip, method=method, path=p, status=status,
                         served=served, score=st.score, flagged=flagged, staff=staff,
                         ua=headers.get("User-Agent", ""))
        return status, h, body


def serve(gw: Gateway, port=0, host="127.0.0.1"):
    class H(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def _send(self, status, headers, body):
            data = body.encode()
            self.send_response(status)
            headers = {"Content-Type": "text/plain" if self.path == "/robots.txt" else "text/html; charset=utf-8",
                       **headers}
            for k, v in headers.items():
                self.send_header(k, v)
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def do_GET(self):
            self._send(*gw.handle(self.client_address[0], "GET", self.path, self.headers))

        def do_POST(self):
            n = int(self.headers.get("Content-Length") or 0)
            form = dict(urllib.parse.parse_qsl(self.rfile.read(n).decode()))
            self._send(*gw.handle(self.client_address[0], "POST", self.path, self.headers, form))

    srv = ThreadingHTTPServer((host, port), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv
