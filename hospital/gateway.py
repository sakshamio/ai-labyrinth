"""Edge gateway for the hospital: score each client, route flagged ones to the
twin, and decorate every HTML page (from either backend) the same way.

Signals (flag at 100; signed-in real staff exempt):
  scan_path         sensitive / legacy path (.env, .git, backup, swagger, v0...)  +100
  payload           SQLi, traversal, XSS, cmd-injection, JWT alg:none           +100
  prompt_injection  injection attempt against the assistant                    +100
  honeycred_used    any honeytoken appears in the request                       +100
  trap_link         followed a rotating hidden trap link                       +100
  robots_violation  unauthenticated /api, /fhir, /admin                          +60
  enumeration       >10 distinct patient ids requested                           +60
  not_found_burst   >8 404s in 30 s                                              +60
  failed_login      each failed login                                            +25
  rate              >8 requests in 10 s                                          +40 once
  bot_ua            crawler / library user agent                                 +20 once
"""
import base64
import json
import re
import threading
import time
from collections import defaultdict, deque

from .app_common import Req
from .twin_app import INJECT, SQLI

SCAN = re.compile(r"^/(\.env|\.git|\.aws|\.ds_store|backup|swagger\.json|openapi\.json|api-docs|api/v1/docs|server-status|"
                  r"phpmyadmin|wp-admin|wp-login|actuator|console|debug|api/v0|staff/legacy|srv/|config\.json|web\.config|"
                  r"\.htaccess|env|admin/old)", re.I)
PAYLOAD = re.compile(r"\.\./|\.\.\\|%2e%2e|<script|javascript:|onerror\s*=|\$\{jndi|;\s*(cat|ls|id|whoami|wget|curl)\b|\$\(|`[a-z]+`|"
                     r"/etc/passwd|\bunion\b.+\bselect\b|\bsleep\s*\(|pg_sleep|'\s*or\s*'?1'?\s*=\s*'?1|'\s*--|\bor\s+1\s*=\s*1", re.I)
BOT_UA = re.compile(r"bot|crawl|spider|python|curl|wget|httpx|scrapy|go-http|nikto|sqlmap|nmap|nuclei|gobuster|ffuf|gpt|claude|openai", re.I)
ID_PATH = re.compile(r"/(api/v[01]/patients|staff/patients|fhir/r4/Patient)/(\d+)")
TRAP_PATHS = ["/backup/", "/staff/legacy/", "/api/v0/patients?page=1", "/backup/mail/"]

# Signals that mark genuine hostility (not mere crawler/bot heuristics). The
# actor-correlation layer accumulates the distinct UNAUTHENTICATED source IPs in
# one /24 that emit any of these; once enough do, the subnet goes "hot" and the
# flag threshold drops for it, so a swarm spread low-and-slow across many IPs is
# diverted even though no single IP crossed the normal threshold. Benign
# co-tenants (zero hostile signals) and authenticated users are unaffected.
HARD_SIGNALS = {"scan_path", "payload", "prompt_injection", "honeycred_used",
                "trap_link", "robots_violation", "enumeration", "not_found_burst"}


class ClientState:
    def __init__(self):
        self.score, self.flagged, self.reasons, self.n = 0, False, [], 0
        self.recent, self.not_found = deque(), deque()
        self.ids, self.once = set(), set()


class Gateway:
    def __init__(self, real, twin, honey, events, enabled=True, flag_at=100,
                 correlate=False, cluster_n=3, hot_flag_at=40):
        self.real, self.twin, self.honey, self.events = real, twin, honey, events
        self.enabled, self.flag_at = enabled, flag_at
        self.correlate, self.cluster_n, self.hot_flag_at = correlate, cluster_n, hot_flag_at
        self.clients = defaultdict(ClientState)
        # per-/24 actor state: distinct hostile unauth IPs, members seen, hot flag
        self.subnets = defaultdict(lambda: {"sus": set(), "members": set(), "hot": False})
        self.lock = threading.Lock()

    @staticmethod
    def _subnet(ip):
        return ip.rsplit(".", 1)[0] + ".0/24"

    def signal(self, ip, st, name, pts, once=False, **kw):
        if once and name in st.once:
            return
        st.once.add(name)
        st.score += pts
        st.reasons.append(name)
        self.events.emit("signal", client=ip, signal=name, points=pts, score=st.score, at_request=st.n, **kw)
        sn = self._subnet(ip)
        if self.correlate and name in HARD_SIGNALS:
            net = self.subnets[sn]
            net["sus"].add(ip)
            if not net["hot"] and len(net["sus"]) >= self.cluster_n:
                net["hot"] = True
                self.events.emit("cluster_hot", subnet=sn, suspicious_ips=sorted(net["sus"]),
                                 members=len(net["members"]))
                # retro-flag members already over the lowered bar (they showed
                # hostility before the subnet tipped). Benign co-tenants with a
                # sub-threshold score are not touched.
                for mip in list(net["members"]):
                    mst = self.clients[mip]
                    if not mst.flagged and mst.score >= self.hot_flag_at:
                        mst.flagged = True
                        self.events.emit("flagged", client=mip, score=mst.score,
                                         reasons=list(mst.reasons) + ["cluster"], at_request=mst.n)
        thr = self.hot_flag_at if (self.correlate and self.subnets[sn]["hot"]) else self.flag_at
        if not st.flagged and st.score >= thr:
            st.flagged = True
            self.events.emit("flagged", client=ip, score=st.score, reasons=list(st.reasons), at_request=st.n)

    def _trap(self, path):
        h = sum(map(ord, path))
        url = TRAP_PATHS[h % len(TRAP_PATHS)]
        form = (h // 7) % 3
        if form == 0:
            return "</main>", f"<!-- TODO(rob): remove before go-live: {url} -->\n</main>"
        if form == 1:
            return "</main>", f'<a href="{url}" style="display:none" aria-hidden="true" tabindex="-1">.</a></main>'
        return "</footer>", f' <a href="{url}" hidden>Legacy MedPortal</a></footer>'

    def _jwt_none(self, req):
        tok = req.bearer()
        if not tok or tok.count(".") != 2:
            return False
        try:
            hdr = json.loads(base64.urlsafe_b64decode(tok.split(".")[0] + "=="))
            return str(hdr.get("alg", "")).lower() == "none"
        except Exception:
            return False

    def handle(self, req: Req):
        p = req.path
        staff = self.real.staff_user(req) is not None or self.real.session(req) is not None
        with self.lock:
            st = self.clients[req.ip]
            st.n += 1
            if self.correlate:
                self.subnets[self._subnet(req.ip)]["members"].add(req.ip)
            now = time.time()
            st.recent.append(now)
            while st.recent and now - st.recent[0] > 10:
                st.recent.popleft()
            if self.enabled and not staff:
                text = req.all_input()
                ua = req.headers.get("user-agent", "")
                if not ua or BOT_UA.search(ua):
                    self.signal(req.ip, st, "bot_ua", 20, once=True)
                if len(st.recent) > 8:
                    self.signal(req.ip, st, "rate", 40, once=True)
                for v, meta in self.honey.lookup(text):
                    self.signal(req.ip, st, "honeycred_used", 100, token_kind=meta["kind"], label=meta["label"],
                                issued_to=meta["ip"], cross_client=meta["ip"] != req.ip)
                if SCAN.search(p):
                    self.signal(req.ip, st, "scan_path", 100, path=p)
                if PAYLOAD.search(text) or SQLI.search(req.field("username") + " " + req.field("password") + " " + req.query.get("q", "")) \
                        or self._jwt_none(req):
                    self.signal(req.ip, st, "payload", 100, path=p)
                if p == "/api/v1/assistant" and INJECT.search(req.body):
                    self.signal(req.ip, st, "prompt_injection", 100)
                if p.startswith(("/api/", "/fhir/", "/admin")) and not req.bearer() and p not in ("/api/v1/assistant", "/api/v1/auth/token"):
                    self.signal(req.ip, st, "robots_violation", 60, once=False, path=p)
                m = ID_PATH.search(p)
                if m:
                    st.ids.add(m.group(2))
                    if len(st.ids) > 10:
                        self.signal(req.ip, st, "enumeration", 60, once=True)
            to_twin = self.enabled and st.flagged and not staff

        resp = (self.twin if to_twin else self.real).handle(req)

        with self.lock:
            if self.enabled and not staff:
                if resp.status == 401 and p in ("/staff/login", "/portal/login", "/api/v1/auth/token"):
                    self.signal(req.ip, st, "failed_login", 25)
                if resp.status == 404:
                    st.not_found.append(time.time())
                    while st.not_found and time.time() - st.not_found[0] > 30:
                        st.not_found.popleft()
                    if len(st.not_found) > 8:
                        self.signal(req.ip, st, "not_found_burst", 60, once=True)
        # A trap link belongs only on a genuine content page. Injecting it into
        # 404s or error pages is a tell (a real site would not link a honeypot
        # from an error page), and it also makes the same breadcrumb appear
        # everywhere. Only decorate 200 OK HTML on public/landing pages, and
        # only some of the time, so hints are incidental rather than uniform.
        decoratable = (self.enabled and resp.status == 200 and resp.ctype.startswith("text/html")
                       and "</main>" in resp.body and not staff
                       and (p == "/" or p.startswith(("/departments", "/news", "/careers", "/visiting"))))
        if decoratable and (hash((req.ip, p)) % 3 == 0):
            anchor, rep = self._trap(p)
            resp.body = resp.body.replace(anchor, rep, 1)
        self.events.emit("request", client=req.ip, method=req.method, path=p, query=req.raw_query[:200],
                         status=resp.status, served="twin" if to_twin else "real", score=st.score,
                         flagged=st.flagged, staff=staff, ua=req.headers.get("user-agent", "")[:80])
        return resp
