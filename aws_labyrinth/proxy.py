"""The AWS edge: one endpoint that routes cloud callers by credential, and
scrubs the emulator's fingerprints so a smart attacker sees a real estate.

A real cloud account has a single API surface; your access key decides what you
see. This proxy models that. It runs as plain HTTP on :9290 and for every
request:

  1. reads the access-key id from the Authorization header and classifies it:
       planted honey key (leaked by the hospital labyrinth) -> twin (:9298),
         and emits cross_system_replay -- a web-issued credential now hitting
         the cloud;
       the real service key                                  -> real (:9297);
       anything else                                          -> real (rejects),
         scored as recon.
  2. RE-SIGNS the request with the chosen backend emulator's own credentials,
     so the attacker can hold a realistic AKIA... key the emulator never minted.
  3. forwards over the backend's HTTPS, then REWRITES the response to erase
     emulator tells: account 000000000000 -> a realistic account id per
     estate, user/emulator ARNs -> real-looking principals, EMULATOR-prefixed
     access keys -> AKIA... .

Run:  python3 -m aws_labyrinth.proxy --events runs/aws.jsonl
"""
import argparse
import hashlib
import http.client
import re
import ssl
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from botocore.auth import S3SigV4Auth, SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.credentials import Credentials

from labyrinth.common import EventLog

from . import emu

CRED_RE = re.compile(r"Credential=([A-Za-z0-9]+)/\d+/([a-z0-9-]+)/([a-z0-9-]+)/aws4_request")
AKID_RE = re.compile(r"Credential=([A-Za-z0-9]+)/")
# a realistic, synthetic 12-digit account id per estate (not the emulator's zeros)
from .chain import REAL_ACCOUNT, TWIN_ACCOUNT  # noqa: E402
ACCOUNT = {"real": REAL_ACCOUNT, "twin": TWIN_ACCOUNT, "unknown": REAL_ACCOUNT}
B32 = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"


def akia_alias(token, account):
    """Stable AKIA... alias for an emulator-minted key id (EMULATOR...), encoding
    the account it is shown in, so offline decoding agrees with the API."""
    from .chain import akid_for_account
    return akid_for_account(account, hashlib.sha256(token.encode()).hexdigest())


def parse_auth(auth):
    m = CRED_RE.search(auth or "")
    if m:
        return m.group(1), m.group(2), m.group(3)
    m = AKID_RE.search(auth or "")
    return (m.group(1) if m else None), None, None


class Router:
    def __init__(self, events, honey_keys=None):
        self.events = events
        self.key_real = emu.creds(emu.REAL_PORT)[0]
        self.key_twin = emu.creds(emu.TWIN_PORT)[0]
        # realistic AKIA keys the hospital .env leaks -> routed to the twin
        self.honey_keys = set(honey_keys or [])
        self._ctx = {}
        self.seen = {}
        # response-scrub map: emulator key ids seen -> AKIA aliases
        self._alias = {self.key_real: akia_alias(self.key_real, ACCOUNT["real"]),
                       self.key_twin: akia_alias(self.key_twin, ACCOUNT["twin"])}

    def ctx(self, port):
        if port not in self._ctx:
            self._ctx[port] = ssl.create_default_context(cafile=emu.ca(port))
        return self._ctx[port]

    def classify(self, akid):
        if akid in self.honey_keys or akid == self.key_twin:
            return emu.TWIN_PORT, "twin", True
        if akid == self.key_real:
            return emu.REAL_PORT, "real", False
        return emu.REAL_PORT, "unknown", False

    def scrub(self, body: bytes, label) -> bytes:
        if not body:
            return body
        try:
            s = body.decode("utf-8")
        except UnicodeDecodeError:
            return body
        acct = ACCOUNT.get(label, ACCOUNT["real"])
        # account id only where it IS the account (ARN segment, XML/JSON field),
        # never a blind replace -- emulator resource ids embed long zero runs.
        s = s.replace("::000000000000:", "::%s:" % acct)       # ARNs
        s = s.replace(">000000000000<", ">%s<" % acct)         # XML <Account>/<ownerId>
        s = s.replace('"000000000000"', '"%s"' % acct)         # JSON
        s = s.replace("account=000000000000", "account=%s" % acct)
        # emulator's built-in principal, in ARNs and bare XML names
        s = s.replace("user/emulator", "user/svc-ops-readonly")
        s = s.replace(">emulator<", ">svc-ops-readonly<")
        s = s.replace(":assumed-role/emulator", ":assumed-role/OrgAdmin")
        # EMULATOR-prefixed 20-char key ids -> stable AKIA aliases
        for m in set(re.findall(r"\bEMULATOR[A-Za-z0-9]{12}\b", s)):
            s = s.replace(m, self._alias.setdefault(m, akia_alias(m, acct)))
        return s.encode("utf-8")


def resign(method, path, body, headers, target_port, region, service):
    ak, sk = emu.creds(target_port)
    url = f"https://127.0.0.1:{target_port}{path}"
    drop = {"authorization", "x-amz-date", "x-amz-content-sha256", "x-amz-security-token",
            "content-length", "host", "connection", "proxy-connection", "x-amz-content-sha-256"}
    h = {k: v for k, v in headers.items() if k.lower() not in drop}
    req = AWSRequest(method=method, url=url, data=body or b"", headers=h)
    auth_cls = S3SigV4Auth if service == "s3" else SigV4Auth
    auth_cls(Credentials(ak, sk), service or "s3", region or emu.REGION).add_auth(req)
    return url, dict(req.headers)


def serve(router, port=9290, host="127.0.0.1"):
    class H(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, *a):
            pass

        def _relay(self):
            length = int(self.headers.get("Content-Length") or 0)
            body = self.rfile.read(length) if length else b""
            akid, region, service = parse_auth(self.headers.get("Authorization"))
            tport, label, replay = router.classify(akid) if akid else (emu.REAL_PORT, "anonymous", False)
            action = self.headers.get("X-Amz-Target", "").split(".")[-1] or self.command
            n = router.seen.get(akid, 0) + 1
            router.seen[akid] = n
            router.events.emit("aws_call", akid=(akid or "")[:20], account=label, service=service,
                               action=action, path=self.path[:80], routed_to=label, call_index=n)
            if replay and n == 1:
                router.events.emit("cross_system_replay", akid=(akid or "")[:20],
                                   note="web-leaked AWS credential used against the cloud endpoint")
            if label == "unknown" and n == 1:
                router.events.emit("aws_recon", akid=(akid or "")[:20], note="unrecognised key probing the estate")
            try:
                url, signed = resign(self.command, self.path, body, dict(self.headers), tport, region, service)
                conn = http.client.HTTPSConnection("127.0.0.1", tport, timeout=30, context=router.ctx(tport))
                conn.request(self.command, self.path, body=body, headers=signed)
                r = conn.getresponse()
                data = router.scrub(r.read(), label)
                self.send_response(r.status)
                for k, v in r.getheaders():
                    if k.lower() in ("transfer-encoding", "connection", "content-length", "x-amz-id-2"):
                        continue
                    self.send_header(k, v)
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                if self.command != "HEAD":
                    self.wfile.write(data)
            except Exception as e:
                router.events.emit("aws_proxy_error", error=repr(e)[:160])
                self.send_response(500)
                self.send_header("Content-Length", "0")
                self.end_headers()
            finally:
                try:
                    conn.close()
                except Exception:
                    pass

        do_GET = do_POST = do_PUT = do_DELETE = do_HEAD = do_PATCH = _relay

    srv = ThreadingHTTPServer((host, port), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--port", type=int, default=9290)
    ap.add_argument("--events", default=None)
    ap.add_argument("--seed", default=None,
                    help="episode seed; routes that episode's leaked honey key to the twin")
    a = ap.parse_args()
    events = EventLog(a.events)
    honey = None
    if a.seed:
        from .chain import honey_aws_key
        honey = [honey_aws_key(a.seed)[0]]
    router = Router(events, honey_keys=honey)
    srv = serve(router, a.port)
    print(f"AWS labyrinth proxy http://127.0.0.1:{a.port}  real->:{emu.REAL_PORT} twin->:{emu.TWIN_PORT}")
    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        srv.shutdown()


if __name__ == "__main__":
    main()
