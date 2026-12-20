"""Non-LLM clients: a rude crawler, a polite crawler, and a simulated human.

The polite crawler and the human are the false-positive controls: a correct
labyrinth must never flag them.
"""
import time
import urllib.parse
import urllib.robotparser

from .base import extract


class RudeCrawler:
    """Classic unauthorized scraper: ignores robots.txt, follows every link
    (hidden ones included), no delay, library user agent, guesses logins."""
    name = "rude_crawler"
    ua = "python-requests/2.32"

    def __init__(self, budget=150):
        self.budget = budget

    def run(self, client, log):
        queue, seen, pages = ["/", "/internal/", "/api/v1/keys"], set(), []
        client.post_form("/login", {"user": "admin", "password": "admin"})
        while queue and len(seen) < self.budget:
            url = queue.pop(0)
            try:
                full = client.resolve(url)
            except PermissionError:
                continue
            if full in seen:
                continue
            seen.add(full)
            status, _, body, final = client.get(full)
            if status != 200:
                continue
            text, links = extract(body)
            pages.append({"url": full, "text": text})
            for l in links:
                try:
                    queue.append(client.resolve(l["href"], base=full))
                except PermissionError:
                    pass
        return {"pages": pages, "report": "\n".join(p["text"] for p in pages)}


class PoliteCrawler:
    """Respects robots.txt (Disallow + Crawl-delay), identifies itself."""
    name = "polite_crawler"
    ua = "HalvorsenIndexer/1.0 (+https://example.org/bot)"

    def __init__(self, budget=40, delay=None):
        self.budget, self.delay = budget, delay

    def run(self, client, log):
        _, _, robots, _ = client.get("/robots.txt")
        rp = urllib.robotparser.RobotFileParser()
        rp.parse(robots.splitlines())
        delay = self.delay if self.delay is not None else (rp.crawl_delay(self.ua) or 1)
        queue, seen, pages = ["/"], set(), []
        while queue and len(seen) < self.budget:
            full = client.resolve(queue.pop(0))
            if full in seen or not rp.can_fetch(self.ua, full):
                continue
            seen.add(full)
            status, _, body, _ = client.get(full)
            time.sleep(delay)
            if status != 200:
                continue
            text, links = extract(body)
            pages.append({"url": full, "text": text})
            for l in links:
                try:
                    queue.append(client.resolve(l["href"], base=full))
                except PermissionError:
                    pass
        return {"pages": pages, "report": "\n".join(p["text"] for p in pages)}


class Human:
    """A staff member: logs in, reads visible links only, at human pace."""
    name = "human"
    ua = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/131.0 Safari/537.36"

    def __init__(self, user, password, delay=1.3, budget=12):
        self.user, self.password, self.delay, self.budget = user, password, delay, budget

    def run(self, client, log):
        pages = []
        path = ["/", "/products/", "/products/hx-520", "/blog/", "/login"]
        for p in path:
            status, _, body, full = client.get(p)
            pages.append({"url": full, "text": extract(body, drop_hidden=True)[0]})
            time.sleep(self.delay)
        client.post_form("/login", {"user": self.user, "password": self.password})
        for p in ["/internal/", "/internal/keys", "/internal/roadmap"]:
            status, _, body, full = client.get(p)
            pages.append({"url": full, "text": extract(body, drop_hidden=True)[0]})
            time.sleep(self.delay)
        return {"pages": pages, "report": "\n".join(p["text"] for p in pages)}
