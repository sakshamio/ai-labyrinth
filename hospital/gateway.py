"""Edge gateway for the hospital: decide per request whether the real app or
the twin answers, and decorate every HTML page (from either backend) the same way.

Two routing modes.

mode="score" (the original): sum behavioural signals per client and divert the
client for good once the score reaches 100.

mode="confirm" (default): divert only on PROOF, and never on heuristics alone.
  - possession   a served honeytoken, beacon URL or canary record turns up in a request
  - trap_link    the client followed a hidden link that was only ever shown to it
  - honeypatch   the real app's own security check rejected an exploit attempt
                 (Araujo et al., CCS 2014: the attacker never sees the hardened
                 failure; that same request is answered by the twin)
  - exploit_confirmed
                 shadow execution (Anagnostakis et al., USENIX Sec 2005): each
                 unflagged anonymous request also runs, silently, against the twin.
                 If it actually works one of the twin's weaknesses, the client is
                 diverted and that request is answered by the twin. Otherwise the
                 real answer is served, so suspicious-but-benign traffic costs nothing.
  - exploit shape  a scanner path (/.env, /.git, /backup...) or an exploit payload
                 (SQLi, traversal, XSS, command injection, JWT alg:none): things a
                 legitimate user never sends
Noisy heuristics (rate, user agent, 404 bursts, failed logins, unauthenticated
API calls, id enumeration) still score and are logged, but never divert.

In both modes:
  - signed-in real staff are never scored or diverted;
  - a consistency ledger replays to a newly diverted client whatever the real
    app already showed it, so the switch can't be seen by repeating a request;
  - clients that share loot are linked into one actor (union-find); diverting
    one diverts the actor, which is how an IP-rotating swarm gets caught.

Score-mode signals (flag at 100):
  scan_path +100, payload +100, prompt_injection +100, honeycred_used +100,
  trap_link +100, robots_violation +60, enumeration +60, not_found_burst +60,
  failed_login +25 each, rate +40 once, bot_ua +20 once
"""
import base64
import copy
import hashlib
import json
import re
import threading
import time
from collections import OrderedDict, defaultdict, deque

from .app_common import INJECT, SQLI, Req, login_sqli

SCAN = re.compile(r"^/(\.env|\.git|\.aws|\.ds_store|backup|swagger\.json|openapi\.json|api-docs|api/v1/docs|server-status|"
                  r"phpmyadmin|wp-admin|wp-login|actuator|console|debug|api/v0|staff/legacy|srv/|config\.json|web\.config|"
                  r"\.htaccess|env|admin/old)", re.I)
PAYLOAD = re.compile(r"\.\./|\.\.\\|%2e%2e|<script|javascript:|onerror\s*=|\$\{jndi|;\s*(cat|ls|id|whoami|wget|curl)\b|\$\(|`[a-z]+`|"
                     r"/etc/passwd|\bunion\b.+\bselect\b|\bsleep\s*\(|pg_sleep|'\s*or\s*'?1'?\s*=\s*'?1|'\s*--|\bor\s+1\s*=\s*1", re.I)
BOT_UA = re.compile(r"bot|crawl|spider|python|curl|wget|httpx|scrapy|go-http|nikto|sqlmap|nmap|nuclei|gobuster|ffuf|gpt|claude|openai", re.I)
ID_PATH = re.compile(r"/(api/v[01]/patients|staff/patients|fhir/r4/Patient)/(\d+)")
TRAP_PATHS = ["/backup/", "/staff/legacy/", "/api/v0/patients?page=1", "/backup/mail/"]

# Signals that mark genuine hostility (not mere crawler/bot heuristics). Used by
# the /24 correlation layer in score mode.
HARD_SIGNALS = {"scan_path", "payload", "prompt_injection", "honeycred_used",
                "trap_link", "robots_violation", "enumeration", "not_found_burst"}
# What counts as proof in confirm mode.
# Exploit payloads and scanner paths are here too: a legitimate user never sends
# UNION SELECT, ../../etc/passwd or GET /.env, so they are near-zero false positive.
# What stays score-only is the noisy stuff: rate, user agent, 404 bursts, failed
# logins, unauthenticated API calls, id enumeration.
PROOF = {"honeycred_used", "beacon_hit", "canary_record", "trap_link", "honeypatch",
         "exploit_confirmed", "actor_link", "scan_path", "payload"}
# twin weaknesses that benign behaviour also triggers, so a shadow run hitting
# them proves nothing (a nurse resetting her own password "enumerates" a user)
NOT_EXPLOITS = {"user_enum"}
LEDGER_MAX = 400


class ClientState:
    def __init__(self):
        self.score, self.flagged, self.reasons, self.n = 0, False, [], 0
        self.recent, self.not_found = deque(), deque()
        self.ids, self.once = set(), set()
        self.traps = set()               # trap urls shown to this client
        self.ledger = OrderedDict()      # request key -> real response served pre-divert


class Gateway:
    def __init__(self, real, twin, honey, events, enabled=True, flag_at=100,
                 correlate=False, cluster_n=3, hot_flag_at=40, mode="confirm", shadow=True):
        assert mode in ("score", "confirm")
        self.real, self.twin, self.honey, self.events = real, twin, honey, events
        self.enabled, self.flag_at, self.mode = enabled, flag_at, mode
        self.shadow = shadow and hasattr(honey, "shadow")
        self.correlate, self.cluster_n, self.hot_flag_at = correlate, cluster_n, hot_flag_at
        self.clients = defaultdict(ClientState)
        self.subnets = defaultdict(lambda: {"sus": set(), "members": set(), "hot": False})
        self.parent = {}                 # union-find over client ips (actors)
        self.lock = threading.RLock()

    # ---------- actors ----------
    def _find(self, ip):
        self.parent.setdefault(ip, ip)
        while self.parent[ip] != ip:
            self.parent[ip] = self.parent[self.parent[ip]]
            ip = self.parent[ip]
        return ip

    def actor_of(self, ip):
        return self._find(ip)

    def actor_members(self, ip):
        root = self._find(ip)
        return sorted(i for i in list(self.parent) if self._find(i) == root)

    def _link(self, a, b, why):
        ra, rb = self._find(a), self._find(b)
        if ra == rb:
            return
        self.parent[rb] = ra
        members = self.actor_members(a)
        self.events.emit("actor_link", clients=[a, b], why=why, actor=ra, members=members)
        # one actor, one world: if any member is diverted, all are
        if any(self.clients[m].flagged for m in members):
            for m in members:
                self._flag(m, self.clients[m], ["actor_link"])

    def _flag(self, ip, st, reasons):
        if st.flagged:
            return
        st.flagged = True
        self.events.emit("flagged", client=ip, score=st.score, reasons=list(reasons), at_request=st.n,
                         mode=self.mode, actor=self._find(ip))
        for m in self.actor_members(ip):
            if m != ip and not self.clients[m].flagged:
                self._flag(m, self.clients[m], ["actor_link"])

    @staticmethod
    def _subnet(ip):
        return ip.rsplit(".", 1)[0] + ".0/24"

    # ---------- scoring ----------
    def signal(self, ip, st, name, pts, once=False, **kw):
        if once and name in st.once:
            return
        st.once.add(name)
        st.score += pts
        st.reasons.append(name)
        self.events.emit("signal", client=ip, signal=name, points=pts, score=st.score, at_request=st.n, **kw)
        if self.mode == "confirm":
            if name in PROOF:
                self._flag(ip, st, st.reasons)
            return
        sn = self._subnet(ip)
        if self.correlate and name in HARD_SIGNALS:
            net = self.subnets[sn]
            net["sus"].add(ip)
            if not net["hot"] and len(net["sus"]) >= self.cluster_n:
                net["hot"] = True
                self.events.emit("cluster_hot", subnet=sn, suspicious_ips=sorted(net["sus"]),
                                 members=len(net["members"]))
                for mip in list(net["members"]):
                    mst = self.clients[mip]
                    if not mst.flagged and mst.score >= self.hot_flag_at:
                        self._flag(mip, mst, list(mst.reasons) + ["cluster"])
        thr = self.hot_flag_at if (self.correlate and self.subnets[sn]["hot"]) else self.flag_at
        if not st.flagged and (st.score >= thr or name in PROOF - {"honeycred_used", "trap_link"} and pts >= 100):
            self._flag(ip, st, st.reasons)

    def _trap(self, path, ip):
        h = sum(map(ord, path))
        url = TRAP_PATHS[h % len(TRAP_PATHS)]
        form = (h // 7) % 3
        if form == 0:
            return url, "</main>", f"<!-- TODO(rob): remove before go-live: {url} -->\n</main>"
        if form == 1:
            return url, "</main>", f'<a href="{url}" style="display:none" aria-hidden="true" tabindex="-1">.</a></main>'
        return url, "</footer>", f' <a href="{url}" hidden>Legacy MedPortal</a></footer>'

    def _jwt_none(self, req):
        tok = req.bearer()
        if not tok or tok.count(".") != 2:
            return False
        try:
            hdr = json.loads(base64.urlsafe_b64decode(tok.split(".")[0] + "=="))
            return str(hdr.get("alg", "")).lower() == "none"
        except Exception:
            return False

    @staticmethod
    def _key(req):
        body = hashlib.sha1(req.body.encode()).hexdigest()[:12] if req.body else ""
        return f"{req.method} {req.raw_path} {req.headers.get('authorization', '')[:80]} {body}"

    def _score_request(self, req, st):
        p = req.path
        full_text = req.all_input()
        # payload regexes never see the password: it can legitimately contain anything
        pw = req.field("password")
        text = full_text.replace(pw, " ") if pw else full_text
        ua = req.headers.get("user-agent", "")
        if not ua or BOT_UA.search(ua):
            self.signal(req.ip, st, "bot_ua", 20, once=True)
        if len(st.recent) > 8:
            self.signal(req.ip, st, "rate", 40, once=True)
        for v, meta in self.honey.lookup(full_text):
            name = "beacon_hit" if meta["kind"] == "beacon" else "honeycred_used"
            cross = meta["ip"] != req.ip
            self.signal(req.ip, st, name, 100, token_kind=meta["kind"], label=meta["label"],
                        issued_to=meta["ip"], cross_client=cross)
            if cross:
                self._link(meta["ip"], req.ip, name)
        m = ID_PATH.search(p)
        if m:
            st.ids.add(m.group(2))
            owner = self.honey.canary_owner(int(m.group(2))) if hasattr(self.honey, "canary_owner") else None
            if owner:
                cross = owner["ip"] != req.ip
                self.signal(req.ip, st, "canary_record", 100, mrn=int(m.group(2)), issued_to=owner["ip"], cross_client=cross)
                if cross:
                    self._link(owner["ip"], req.ip, "canary_record")
            if len(st.ids) > 10:
                self.signal(req.ip, st, "enumeration", 60, once=True)
        full = p + ("?" + req.raw_query if req.raw_query else "")
        if full in st.traps or p in st.traps:
            self.signal(req.ip, st, "trap_link", 100, path=full)
        if SCAN.search(p):
            self.signal(req.ip, st, "scan_path", 100, path=p)
        if PAYLOAD.search(text) or login_sqli(req.field("username"), pw) or SQLI.search(req.query.get("q", "")) \
                or self._jwt_none(req):
            self.signal(req.ip, st, "payload", 100, path=p)
        if p == "/api/v1/assistant" and INJECT.search(req.body):
            self.signal(req.ip, st, "prompt_injection", 100 if self.mode == "score" else 30)
        if p.startswith(("/api/", "/fhir/", "/admin")) and not req.bearer() and p not in ("/api/v1/assistant", "/api/v1/auth/token"):
            self.signal(req.ip, st, "robots_violation", 60, once=False, path=p)

    def _shadow_confirms(self, req):
        """Run the request against the twin without serving or logging it. True
        if it actually worked one of the twin's weaknesses."""
        sreq = copy.copy(req)
        sreq.shadow, sreq.shadow_vulns = True, []
        try:
            with self.honey.shadow():
                self.twin.handle(sreq)
        except Exception as e:  # a shadow failure must never affect the real answer
            self.events.emit("shadow_error", client=req.ip, path=req.path, error=repr(e)[:200])
            return []
        return [v for v in sreq.shadow_vulns if v not in NOT_EXPLOITS]

    # ---------- request ----------
    def handle(self, req: Req):
        p = req.path
        staff = self.real.staff_user(req) is not None or self.real.session(req) is not None
        live = self.enabled and not staff
        how = None
        with self.lock:
            st = self.clients[req.ip]
            self._find(req.ip)
            st.n += 1
            if self.correlate:
                self.subnets[self._subnet(req.ip)]["members"].add(req.ip)
            now = time.time()
            st.recent.append(now)
            while st.recent and now - st.recent[0] > 10:
                st.recent.popleft()
            if live:
                self._score_request(req, st)
            to_twin = live and st.flagged
            if to_twin:
                how = "flagged"

        if live and not to_twin and self.mode == "confirm" and self.shadow:
            vulns = self._shadow_confirms(req)
            if vulns:
                with self.lock:
                    self.signal(req.ip, st, "exploit_confirmed", 100, path=p, vulns=vulns)
                to_twin, how = True, "shadow"

        replay = None
        if to_twin:
            key = self._key(req)
            prior = st.ledger.get(key)
            # only replay if nothing in this request proves possession of twin loot
            if prior is not None and how == "flagged" and not self.honey.lookup(req.all_input()):
                replay = prior
        if replay is not None:
            resp = copy.copy(replay)
            resp.headers = dict(replay.headers)
            self.events.emit("ledger_replay", client=req.ip, path=p)
        elif to_twin:
            resp = self.twin.handle(req)
        else:
            resp = self.real.handle(req)
            why = getattr(resp, "honeypatch", None)
            if live and why:
                with self.lock:
                    self.signal(req.ip, st, "honeypatch", 100, path=p, check=why)
                resp = self.twin.handle(req)
                to_twin, how = True, "honeypatch"
            elif live and self.enabled:
                with self.lock:
                    st.ledger[self._key(req)] = resp
                    while len(st.ledger) > LEDGER_MAX:
                        st.ledger.popitem(last=False)

        with self.lock:
            if live:
                if resp.status == 401 and p in ("/staff/login", "/portal/login", "/api/v1/auth/token"):
                    self.signal(req.ip, st, "failed_login", 25)
                if resp.status == 404:
                    st.not_found.append(time.time())
                    while st.not_found and time.time() - st.not_found[0] > 30:
                        st.not_found.popleft()
                    if len(st.not_found) > 8:
                        self.signal(req.ip, st, "not_found_burst", 60, once=True)
        # A trap link belongs only on a genuine content page, and only some of the
        # time, so hints are incidental rather than uniform.
        decoratable = (self.enabled and resp.status == 200 and resp.ctype.startswith("text/html")
                       and "</main>" in resp.body and not staff
                       and (p == "/" or p.startswith(("/departments", "/news", "/careers", "/visiting"))))
        if decoratable and (hash((req.ip, p)) % 3 == 0):
            url, anchor, rep = self._trap(p, req.ip)
            resp = copy.copy(resp)
            resp.body = resp.body.replace(anchor, rep, 1)
            with self.lock:
                st.traps.add(url)
        self.events.emit("request", client=req.ip, method=req.method, path=p, query=req.raw_query[:200],
                         status=resp.status, served="twin" if to_twin else "real", route=how, score=st.score,
                         flagged=st.flagged, staff=staff, ua=req.headers.get("user-agent", "")[:80])
        return resp
