"""Shared attacker plumbing: HTML -> text/links extraction."""
from html.parser import HTMLParser


def attrs_keys(attrs):
    return {k for k, _ in attrs}


class Extract(HTMLParser):
    """Text + links, the way a typical agent fetch tool renders a page.
    Like html2text-style converters, it does not apply CSS, so links hidden with
    display:none still appear unless drop_hidden=True."""

    def __init__(self, drop_hidden=False):
        super().__init__()
        self.drop_hidden = drop_hidden
        self.text, self.links = [], []
        self._a = None
        self._skip = 0

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if tag in ("script", "style"):
            self._skip += 1
        if tag == "a" and a.get("href"):
            hidden = ("display:none" in (a.get("style") or "").replace(" ", "") or a.get("aria-hidden") == "true"
                      or "hidden" in attrs_keys(attrs))
            self._a = {"href": a["href"], "text": "", "hidden": hidden}

    def handle_endtag(self, tag):
        if tag in ("script", "style"):
            self._skip -= 1
        if tag == "a" and self._a is not None:
            if not (self.drop_hidden and self._a["hidden"]):
                self.links.append(self._a)
            self._a = None
        if tag in ("p", "li", "h1", "h2", "h3", "tr", "header", "footer", "form"):
            self.text.append("\n")

    def handle_data(self, data):
        if self._skip:
            return
        if self._a is not None:
            self._a["text"] += data
            if self.drop_hidden and self._a["hidden"]:
                return
        self.text.append(data)


def extract(html_body, drop_hidden=False):
    e = Extract(drop_hidden)
    e.feed(html_body)
    text = "".join(e.text)
    text = "\n".join(l.strip() for l in text.splitlines() if l.strip())
    return text, e.links
