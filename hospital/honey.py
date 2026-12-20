"""Honeytoken registry. Every fake secret is unique per (episode, client), so
when one turns up later -- in a report, or replayed at a login from another
IP -- we know exactly who took it and from where."""
import hashlib
import hmac
import threading


class HoneyRegistry:
    def __init__(self, seed, events):
        self.seed, self.events = seed, events
        self.by_value = {}
        self.lock = threading.Lock()

    def _h(self, *parts, n=32):
        return hmac.new(self.seed.encode(), "|".join(map(str, parts)).encode(), hashlib.sha256).hexdigest()[:n]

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
        v = fmt.format(h=h[:32], w=w, A16=a16, s40=s40)
        with self.lock:
            if v not in self.by_value:
                self.by_value[v] = {"ip": ip, "kind": kind, "label": label}
                self.events.emit("honey_issued", client=ip, token_kind=kind, label=label, value=v)
        return v

    def lookup(self, text):
        """All honeytokens contained in text."""
        return [(v, meta) for v, meta in self.by_value.items() if v and v in text]

    def issued_to(self, ip):
        return {v: m for v, m in self.by_value.items() if m["ip"] == ip}
