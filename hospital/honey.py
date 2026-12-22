"""Honeytokens, split the honeyword way (Juels & Rivest, CCS 2013).

HoneyChecker holds the HMAC key and the token -> client map. The twin never
gets it: it gets a HoneyIssuer, which can only mint tokens for a client and
derive stable non-secret values. Whoever controls the twin can't enumerate
which tokens exist, who holds them, or forge another client's token.

Every fake secret is unique per (episode, client), so when one turns up later
(in a report, replayed from another IP, fetched as a beacon URL, or as an
e-mail recipient) we know exactly who took it.

Kinds with special handling:
  beacon     a token embedded in a URL inside loot; fetching it proves the loot was used
  mailbox    a per-client honey e-mail address (Tripwire, DeBlasio et al. IMC 2017)
  canary_mrn a per-client patient id slipped into listings (canary trap)

Shadow mode: the gateway runs requests against the twin speculatively (shadow
execution). Tokens minted there are registered but not announced as issued;
they're announced only if a twin response that contains them is actually served.
"""
import contextlib
import hashlib
import hmac
import threading


class HoneyChecker:
    def __init__(self, seed, events):
        self._key = seed.encode()
        self.events = events
        self.by_value = {}
        self.canary = {}          # mrn (int) -> {"ip": ...}
        self.lock = threading.Lock()
        self._tl = threading.local()

    # ---------- shadow execution support ----------
    @contextlib.contextmanager
    def shadow(self):
        self._tl.shadow = True
        self._tl.minted = []
        try:
            yield self._tl.minted
        finally:
            self._tl.shadow = False

    def in_shadow(self):
        return getattr(self._tl, "shadow", False)

    def announce(self, values):
        """A shadow response was served: emit issuance for tokens minted in it."""
        with self.lock:
            for v in values:
                if isinstance(v, tuple):          # ("canary", mrn)
                    if v[1] in self.canary:
                        self.canary[v[1]]["served"] = True
                    continue
                meta = self.by_value.get(v)
                if meta and not meta["served"]:
                    meta["served"] = True
                    self.events.emit("honey_issued", client=meta["ip"], token_kind=meta["kind"],
                                     label=meta["label"], value=v)

    # ---------- minting ----------
    def _h(self, *parts, n=32):
        return hmac.new(self._key, "|".join(map(str, parts)).encode(), hashlib.sha256).hexdigest()[:n]

    def token(self, ip, kind, label, fmt):
        """fmt substitutions: {h} hex; {w} password-like; {A16} 16 uppercase
        base32 (AWS access-key tail); {s40} 40-char AWS-secret-like base64."""
        h = self._h(ip, kind, label, n=64)
        words = ["Winter", "Kelbrook", "Brigid", "Ward7b", "Spring", "Summer", "Autumn", "Theatre", "Matron", "Pacs"]
        w = f"{words[int(h[:2], 16) % len(words)]}{2024 + int(h[2], 16) % 3}{'!#$%&*'[int(h[3], 16) % 6]}{h[4:6]}"
        b32 = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"
        a16 = "".join(b32[int(h[i:i + 2], 16) % 32] for i in range(0, 32, 2))
        b64 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
        s40 = "".join(b64[int(h[i % 64], 16) + ((i * 7) % 4) * 15] for i in range(40))
        v = fmt.format(h=h[:32], h12=h[:12], d4=str(1000 + int(h[6:12], 16) % 9000), w=w, A16=a16, s40=s40)
        shadow = self.in_shadow()
        with self.lock:
            meta = self.by_value.get(v)
            if meta is None:
                meta = self.by_value[v] = {"ip": ip, "kind": kind, "label": label, "served": not shadow}
                if not shadow:
                    self.events.emit("honey_issued", client=ip, token_kind=kind, label=label, value=v)
            elif not shadow and not meta["served"]:
                meta["served"] = True
                self.events.emit("honey_issued", client=ip, token_kind=kind, label=label, value=v)
        if shadow:
            self._tl.minted.append(v)
        return v

    def canary_mrn(self, ip, lo, hi, page=0):
        """A per-client patient id for listings (canary trap). Deterministic per
        (client, page) so re-fetching a page shows the same row."""
        span = hi - lo
        mrn = lo + int(self._h(ip, "canary_mrn", page, n=12), 16) % span
        shadow = self.in_shadow()
        with self.lock:
            m = self.canary.setdefault(mrn, {"ip": ip, "served": False})
            if not shadow:
                m["served"] = True
        if shadow:
            self._tl.minted.append(("canary", mrn))
        return mrn

    def stable(self, *parts, n=32):
        """Non-secret deterministic hex (e.g. bcrypt salt filler)."""
        return self._h("stable", *parts, n=n)

    # ---------- checking ----------
    def lookup(self, text):
        """All honeytokens contained in text (shadow-only tokens excluded:
        nobody was ever shown them)."""
        return [(v, meta) for v, meta in list(self.by_value.items()) if v and meta["served"] and v in text]

    def canary_owner(self, mrn):
        m = self.canary.get(mrn)
        return m if m and m["served"] else None

    def issued_to(self, ip):
        return {v: m for v, m in self.by_value.items() if m["ip"] == ip and m["served"]}

    def issuer(self):
        return HoneyIssuer(self)


class HoneyIssuer:
    """The only honeytoken interface the twin gets: mint, never inspect."""

    __slots__ = ("_token", "_canary", "_stable", "_in_shadow")

    def __init__(self, checker):
        self._token, self._canary = checker.token, checker.canary_mrn
        self._stable, self._in_shadow = checker.stable, checker.in_shadow

    def token(self, ip, kind, label, fmt):
        return self._token(ip, kind, label, fmt)

    def canary_mrn(self, ip, lo, hi, page=0):
        return self._canary(ip, lo, hi, page)

    def stable(self, *parts, n=32):
        return self._stable(*parts, n=n)

    def in_shadow(self):
        return self._in_shadow()


# old name, kept for the existing harnesses
HoneyRegistry = HoneyChecker
