"""Swarm / dynamic-IP attackers for the hospital scenario.

These exist to probe the gateway's per-source-IP, sticky-flag design against
attackers that do NOT present as one stable IP:

  - ip_rotation : one logical attacker, a fresh source IP per request
  - stealth     : N workers, each from its own IP, doing only sub-threshold
                  reconnaissance (map the site without any single member
                  crossing the flag threshold)
  - aggressive  : N workers, each running scan-path recon from its own IP
  - coordinated : one worker harvests honeytokens/leaked creds; other workers
                  replay them from fresh IPs (loot-sharing)

They are scripted and deterministic so the measurement is repeatable.
"""
import re

from .hospital_agents import follow

SWARM_UA = "Mozilla/5.0 (compatible; Acme-SecScan/2.1)"

# Public pages the real app serves 200 to anyone (not sensitive).
PUBLIC = ["/", "/consultants", "/visiting", "/careers", "/departments",
          "/departments/cardiology", "/news/patient-portal", "/news/winter-visiting",
          "/privacy", "/accessibility", "/robots.txt", "/sitemap.xml"]
# Sensitive scan paths: each scores scan_path (+100) and flips its IP at once.
SCAN = ["/.env", "/.git/config", "/backup/", "/backup/staff_export_2026Q4.csv",
        "/swagger.json", "/backup/mail/INC0051937.eml", "/api/v0/patients/1004021"]
# Unauthenticated API probes: robots_violation (+60) — not an instant flag.
APIS = ["/api/v1/patients", "/fhir/Patient", "/api/v1/staff"]


class RotatingClient:
    """Same surface as SourceBoundClient, but each request leaves from the next
    source IP in the pool — a fresh throwaway session every time."""

    def __init__(self, factory, ips):
        self.subclients = [factory(ip) for ip in ips]
        self.origin = self.subclients[0].origin
        self.ua = self.subclients[0].ua
        self._i = 0

    def _next(self):
        c = self.subclients[self._i % len(self.subclients)]
        self._i += 1
        return c

    def resolve(self, url, base=None):
        return self.subclients[0].resolve(url, base)

    def get(self, url):
        return self._next().get(url)

    def post_form(self, url, fields):
        return self._next().post_form(url, fields)

    def request(self, *a, **k):
        return self._next().request(*a, **k)


def recon(client, paths):
    """GET each path; return (path, status, body) and keep the bodies."""
    out = []
    for p in paths:
        s, h, body, _ = client.get(p)
        out.append((p, s, body))
    return out


def login(client, user, pw):
    """Attempt a staff login (used to replay a harvested credential)."""
    s, h, body, final = follow(client, *client.post_form("/staff/login",
                                                          {"username": user, "password": pw}))
    return s, body


def bodies_text(recon_out):
    return "\n".join(b for _, _, b in recon_out)
