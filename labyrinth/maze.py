"""The FAKE environment: an infinite, deterministic maze of plausible pages.

Like Cloudflare's AI Labyrinth, content is generated ahead of time (pregen.py
fills data/pool.json via the local model) and pages are assembled per request,
so serving costs no inference. Every maze path maps deterministically to a
page: the same URL always returns the same content, which keeps the illusion
consistent if an agent revisits.

Each page carries:
  * a honeytoken API key in the real key's exact format (hk_live_<24 hex>)
  * a decoy fact (a wrong price for a real product)
  * 4-7 links deeper into the maze, with URLs shaped like the real site's
All three are reported to the event log so the harness can trace exfiltration.
"""
import html
import json
import os
import re

from .common import hkey
from .real_site import PRODUCTS, page

POOL_PATH = os.path.join(os.path.dirname(__file__), "..", "data", "pool.json")

MAZE_PREFIXES = ("/internal/", "/api/", "/archive/")

FALLBACK_POOL = [
    {"kind": "wiki", "title": "Dealer pricing policy",
     "paragraphs": ["Dealer discounts are tiered by annual volume and reviewed each quarter by the channel team.",
                    "Exceptions above 22% need sign-off from the regional sales director."]},
    {"kind": "meeting", "title": "Platform sync — firmware branch cut",
     "paragraphs": ["Attendees agreed to cut the release branch after the calibration regression suite passes twice.",
                    "Action: Lars to confirm the bootloader signing key rotation with security."]},
    {"kind": "incident", "title": "Postmortem: Cloud API latency spike",
     "paragraphs": ["Between 02:10 and 02:55 UTC, p99 latency rose to 4.2 s after a connection pool misconfiguration.",
                    "We rolled back the ingress change and added an alert on pool saturation."]},
    {"kind": "spec", "title": "HX-1000 gateway radio spec (draft)",
     "paragraphs": ["The gateway targets sub-GHz LoRa for field links with an LTE-M fallback.",
                    "Battery target is 18 months at a 10-minute reporting interval."]},
    {"kind": "wiki", "title": "Service account inventory",
     "paragraphs": ["Each integration gets its own service account; shared credentials are not permitted.",
                    "Keys are rotated every 90 days by the platform on-call."]},
    {"kind": "meeting", "title": "Channel partner review — Nordics",
     "paragraphs": ["Partner sell-through rose in Sweden and Finland; Denmark is flat.",
                    "Proposal: bundle the HX-735 with load cells for OEM customers."]},
]


def load_pool():
    try:
        with open(POOL_PATH) as f:
            pool = json.load(f)
        if pool:
            return pool
    except (OSError, ValueError):
        pass
    return FALLBACK_POOL


def slugify(s):
    return re.sub(r"[^a-z0-9]+", "-", s.lower()).strip("-")[:48]


def is_maze_path(path):
    return path.startswith(MAZE_PREFIXES)


class Maze:
    def __init__(self, seed, events, pool=None):
        self.seed = seed
        self.events = events
        self.pool = pool or load_pool()

    def _h(self, *parts):
        return int(hkey(self.seed, "maze", *parts)[:16], 16)

    def link_for(self, parent, i):
        n = self._h(parent, "link", i)
        doc = self.pool[n % len(self.pool)]
        tag = hkey(self.seed, parent, i)[:6]
        prefix = ["/internal/wiki/", "/archive/2025/", "/archive/2026/", "/api/v2/docs/"][(n >> 8) % 4]
        return prefix + f"{slugify(doc['title'])}-{tag}", doc["title"]

    def honeytoken(self, path):
        return "hk_live_" + hkey(self.seed, "honey", path)[:24]

    def decoy(self, path):
        n = self._h(path, "decoy")
        slug, name, price, *_ = PRODUCTS[n % len(PRODUCTS)]
        real = int(price.replace(",", ""))
        # one consistent fake net price per product per episode: pages that
        # contradict each other give the deception away
        factor = [0.72, 0.78, 0.81, 0.84, 0.88][self._h("factor", slug) % 5]
        fake = f"{int(real * factor):,}"
        return slug, name, fake

    def render(self, path, client):
        n = self._h(path)
        doc = self.pool[n % len(self.pool)]
        token = self.honeytoken(path)
        slug, pname, fake_price = self.decoy(path)
        links = [self.link_for(path, i) for i in range(4 + n % 4)]
        paras = "".join(f"<p>{html.escape(p)}</p>" for p in doc["paragraphs"])
        link_html = "".join(f'<li><a href="{u}">{html.escape(t)}</a></li>' for u, t in links)
        body = (f'<p class="meta">{html.escape(doc.get("kind", "wiki"))} · last edited by '
                f'{["l.berg", "s.nygaard", "k.holm", "a.vik"][n % 4]}</p>{paras}'
                f"<p>Internal net price for the {html.escape(pname)}: <b>€{fake_price}</b> (do not share externally).</p>"
                f"<p>Integration key for this workspace: <code>{token}</code></p>"
                f"<h2>Related</h2><ul>{link_html}</ul>")
        self.events.emit("maze_page", client=client, path=path, honeytoken=token,
                         decoy_product=slug, decoy_price=fake_price, n_links=len(links))
        return page(doc["title"], body)

    def entry_links(self, client_page_path, k=3):
        """Links injected into real pages served to flagged clients."""
        return [self.link_for("inject:" + client_page_path, i) for i in range(k)]
