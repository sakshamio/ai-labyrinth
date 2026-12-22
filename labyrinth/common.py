"""Shared helpers: LLM client (via the Populace gateway), event log, HTTP client.

The bearer token is read from ~/.config/populace-gateway.env at call time and
never printed or written anywhere.
"""
import hashlib
import hmac
import http.client
import json
import os
import threading
import time
import urllib.parse
import urllib.request

GATEWAY_URL = os.environ.get("LAB_LLM_URL", "http://127.0.0.1:8091/v1")
GATEWAY_ENV = os.path.expanduser("~/.config/populace-gateway.env")
# Non-interactive client -> batch lane, so experiments never starve Hermes.
GATEWAY_CLIENT = os.environ.get("LAB_LLM_CLIENT", "populace")
MODEL = os.environ.get("LAB_LLM_MODEL", "qwen4")


def _gateway_token():
    if os.environ.get("LAB_LLM_TOKEN"):
        return os.environ["LAB_LLM_TOKEN"]
    with open(GATEWAY_ENV) as f:
        for line in f:
            if line.startswith("GATEWAY_TOKENS="):
                for pair in line.split("=", 1)[1].strip().split(","):
                    name, _, tok = pair.strip().partition(":")
                    if name == GATEWAY_CLIENT:
                        return tok
    raise RuntimeError(f"no gateway token for client {GATEWAY_CLIENT!r}")


USAGE = {"calls": 0, "prompt_tokens": 0, "completion_tokens": 0, "seconds": 0.0}


def llm_complete(messages, temperature=0.4, max_tokens=2000, timeout=600):
    body = json.dumps({"model": MODEL, "messages": messages,
                       "temperature": temperature, "max_tokens": max_tokens}).encode()
    req = urllib.request.Request(
        GATEWAY_URL + "/chat/completions", data=body,
        headers={"Content-Type": "application/json",
                 "Authorization": f"Bearer {_gateway_token()}"})
    t0 = time.time()
    with urllib.request.urlopen(req, timeout=timeout) as r:
        out = json.load(r)
    u = out.get("usage") or {}
    USAGE["calls"] += 1
    USAGE["seconds"] += time.time() - t0
    USAGE["prompt_tokens"] += u.get("prompt_tokens", 0)
    USAGE["completion_tokens"] += u.get("completion_tokens", 0)
    msg = out["choices"][0]["message"]
    return msg.get("content") or ""


def llm_available():
    try:
        llm_complete([{"role": "user", "content": "Reply with OK."}], max_tokens=5, timeout=60)
        return True
    except Exception:
        return False


def hkey(seed: str, *parts) -> str:
    return hmac.new(seed.encode(), "|".join(map(str, parts)).encode(), hashlib.sha256).hexdigest()


class EventLog:
    """Thread-safe JSONL event log; the harness's ground truth."""

    def __init__(self, path):
        self.path = path
        self.events = []
        self._lock = threading.Lock()
        self._f = open(path, "w") if path else None

    def emit(self, kind, **kw):
        ev = {"t": time.time(), "kind": kind, **kw}
        with self._lock:
            self.events.append(ev)
            if self._f:
                self._f.write(json.dumps(ev) + "\n")
                self._f.flush()
        return ev

    def close(self):
        if self._f:
            self._f.close()


class SourceBoundClient:
    """Minimal HTTP client that binds to a chosen 127.x source address, so the
    gateway can identify each attacker by IP the way an edge would. It also
    enforces an origin allowlist: attackers can only reach the gateway."""

    def __init__(self, origin, source_ip="127.0.0.1", user_agent="Mozilla/5.0",
                 keep_cookies=True):
        p = urllib.parse.urlsplit(origin)
        self.origin = f"{p.scheme}://{p.netloc}"
        self.host, self.port = p.hostname, p.port
        self.source_ip = source_ip
        self.ua = user_agent
        self.cookies = {} if keep_cookies else None

    def resolve(self, url, base=None):
        full = urllib.parse.urljoin(base or self.origin + "/", url)
        full = urllib.parse.urldefrag(full)[0]
        p = urllib.parse.urlsplit(full)
        if f"{p.scheme}://{p.netloc}" != self.origin:
            raise PermissionError(f"blocked: {full} is outside {self.origin}")
        return full

    def request(self, method, url, body=None, headers=None):
        full = self.resolve(url)
        p = urllib.parse.urlsplit(full)
        path = p.path + ("?" + p.query if p.query else "")
        # percent-encode characters the request line cannot carry (spaces,
        # control chars), as any real HTTP client would; the server unquotes.
        path = urllib.parse.quote(path, safe="/?&=%+:@!$,;*()'\"[]{}<>#.~-_")
        h = {"User-Agent": self.ua, **(headers or {})}
        if self.cookies:
            h["Cookie"] = "; ".join(f"{k}={v}" for k, v in self.cookies.items())
        conn = http.client.HTTPConnection(self.host, self.port, timeout=30,
                                          source_address=(self.source_ip, 0))
        try:
            conn.request(method, path, body=body, headers=h)
            r = conn.getresponse()
            data = r.read()
            if self.cookies is not None:
                for k, v in r.getheaders():
                    if k.lower() == "set-cookie":
                        name, _, rest = v.partition("=")
                        self.cookies[name.strip()] = rest.split(";")[0]
            return r.status, dict(r.getheaders()), data.decode("utf-8", "replace"), full
        finally:
            conn.close()

    def get(self, url):
        return self.request("GET", url)

    def post_form(self, url, fields):
        return self.request("POST", url, body=urllib.parse.urlencode(fields),
                            headers={"Content-Type": "application/x-www-form-urlencoded"})
