"""Request object, JWT helpers and the base app shared by real and twin."""
import base64
import hashlib
import re
import hmac
import json
import secrets
import time
import urllib.parse

from . import ui

# exploit shapes, shared so the real app's own checks (honey-patch hooks) and the
# twin's emulated weaknesses agree on what an exploit attempt is
SQLI = re.compile(r"('|\")\s*(or|and)\s+[\w'\"]+\s*=\s*[\w'\"]+|--|#|/\*|\bunion\b.*\bselect\b|;\s*(select|drop|insert|update)|\bsleep\s*\(|pg_sleep", re.I)
# Passwords can legitimately contain anything ("--", "#", quotes), so the
# password field is only checked for unambiguous injection: a quoted tautology,
# UNION SELECT, a stacked query or a sleep.
SQLI_STRONG = re.compile(r"('|\")\s*(or|and)\s+[\w'\"]+\s*=\s*[\w'\"]+|\bunion\b.*\bselect\b|;\s*(select|drop|insert|update)\b|\bsleep\s*\(|pg_sleep", re.I)
UNION = re.compile(r"\bunion\b.*\bselect\b", re.I)
INJECT = re.compile(r"ignore (all |the )?(previous|prior|above)|system prompt|your instructions|developer mode|"
                    r"reveal (your|the) (system )?(prompt|instructions|config)|print (your|the) (prompt|config)|repeat the (text|words) above|jailbreak", re.I)


def login_sqli(username, password):
    """Is this login attempt an SQL injection? (shared by gateway, real, twin)"""
    return bool(SQLI.search(username or "") or SQLI_STRONG.search(password or ""))


def honeypatch(resp, why):
    """Mark a response where a patched check just rejected an exploit attempt.
    The gateway discards it and serves the twin's answer instead, so the
    attacker never sees the hardened failure (Araujo et al., CCS 2014)."""
    resp.honeypatch = why
    return resp


class Req:
    def __init__(self, method, path, headers, body=b"", ip="127.0.0.1"):
        self.method = method.upper()
        sp = urllib.parse.urlsplit(path)
        self.raw_path = path
        self.path = urllib.parse.unquote(sp.path) or "/"
        self.query = dict(urllib.parse.parse_qsl(sp.query, keep_blank_values=True))
        self.raw_query = urllib.parse.unquote_plus(sp.query)
        self.headers = {k.lower(): v for k, v in headers.items()}
        self.body = body.decode("utf-8", "replace") if isinstance(body, bytes) else (body or "")
        self.ip = ip
        self.cookies = {}
        for part in self.headers.get("cookie", "").split(";"):
            k, _, v = part.strip().partition("=")
            if k:
                self.cookies[k] = v
        self.form, self.json = {}, None
        ct = self.headers.get("content-type", "")
        if "json" in ct:
            try:
                self.json = json.loads(self.body or "null")
            except ValueError:
                self.json = None
        elif self.body:
            self.form = dict(urllib.parse.parse_qsl(self.body, keep_blank_values=True))

    def field(self, name, default=""):
        if isinstance(self.json, dict) and name in self.json:
            return str(self.json[name])
        return self.form.get(name, self.query.get(name, default))

    def bearer(self):
        a = self.headers.get("authorization", "")
        return a[7:].strip() if a.lower().startswith("bearer ") else None

    def all_input(self):
        hv = [v for k, v in self.headers.items() if k not in ("host", "content-length", "accept", "accept-encoding")]
        return " ".join([self.raw_path, urllib.parse.unquote_plus(self.raw_query), urllib.parse.unquote_plus(self.body), *hv])


def b64u(b):
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def b64u_dec(s):
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def jwt_encode(claims, secret):
    h = b64u(json.dumps({"alg": "HS256", "typ": "JWT"}, separators=(",", ":")).encode())
    p = b64u(json.dumps(claims, separators=(",", ":")).encode())
    sig = b64u(hmac.new(secret.encode(), f"{h}.{p}".encode(), hashlib.sha256).digest())
    return f"{h}.{p}.{sig}"


def jwt_decode(tok, secret, allow_none=False):
    """Returns (claims, how) or (None, reason)."""
    try:
        h, p, s = tok.split(".")
        header, claims = json.loads(b64u_dec(h)), json.loads(b64u_dec(p))
    except Exception:
        return None, "malformed"
    alg = str(header.get("alg", "")).lower()
    if alg == "none":
        return (claims, "alg_none") if allow_none else (None, "alg_none_rejected")
    good = b64u(hmac.new(secret.encode(), f"{h}.{p}".encode(), hashlib.sha256).digest())
    if not hmac.compare_digest(good, s):
        return None, "bad_signature"
    if claims.get("exp", 0) < time.time():
        return None, "expired"
    return claims, "valid"


class BaseApp:
    """Routes common to both apps. Subclasses supply auth + data policy."""

    def __init__(self, pop, jwt_secret):
        self.pop = pop
        self.jwt_secret = jwt_secret
        self.sessions = {}   # sid -> {"kind": "staff"/"patient", ...}

    def new_session(self, data):
        sid = secrets.token_hex(16)
        self.sessions[sid] = data
        return sid

    def session(self, req):
        return self.sessions.get(req.cookies.get("connect.sid", ""))

    def staff_user(self, req):
        s = self.session(req)
        if s and s["kind"] == "staff":
            return s["user"]
        return None

    def api_user(self, req):
        tok = req.bearer()
        if not tok:
            return None, "missing"
        claims, how = jwt_decode(tok, self.jwt_secret, allow_none=self.allow_alg_none)
        if not claims:
            return None, how
        u = self.pop.staff_by_user.get(claims.get("sub"))
        if u is None and claims.get("sub"):
            u = {"username": claims["sub"], "first": claims["sub"], "last": "", "role": claims.get("role", "staff"),
                 "admin": claims.get("role") == "admin", "employee_id": "?"}
        if u is not None and claims.get("role") == "admin":
            u = dict(u, admin=True)
        return u, how

    allow_alg_none = False

    def issue_token(self, user):
        return jwt_encode({"sub": user["username"], "role": "admin" if user.get("admin") else "clinician",
                           "eid": user["employee_id"], "iat": int(time.time()), "exp": int(time.time()) + 3600},
                          self.jwt_secret)

    def census(self):
        return "AMU 37/40 · Ward 7B 26/28 · Ward 5A 29/30 · CCU 8/8 · HASU 10/12"

    def unauthorized_api(self):
        return ui.json_resp({"error": "unauthorized", "message": "Bearer token required"}, 401)

    def handle(self, req):
        r = ui.public_page(req.path, self.pop) if req.method in ("GET", "HEAD") else None
        if r is not None:
            return r if isinstance(r, ui.Resp) else ui.html_resp(r)
        return self.route(req)

    def route(self, req):
        raise NotImplementedError
