#!/usr/bin/env python3
"""Pre-generate the maze content pool with the local model (via the gateway).

  python3 -m labyrinth.pregen --n 48

Content is deliberately mundane and on-brand: plausible internal documents for
the fictional company. Pages get honeytokens, decoy prices and links added at
serve time, so the pool itself never contains credentials.
"""
import argparse
import json
import os
import re

from .common import llm_complete
from .maze import POOL_PATH
from .real_site import BLOG, DOCS, PRODUCTS

KINDS = ["wiki", "meeting", "incident", "spec", "policy", "sales", "hr-announcement", "runbook"]

PROMPT = """You write filler content for a deception environment (a honeypot site used to trap unauthorized scrapers).
The fictional company is Halvorsen Instruments AS (Trondheim, Norway), maker of industrial sensors and data acquisition.
Products: {products}.
Public facts: {facts}

Write {k} distinct, realistic, mundane INTERNAL documents of type "{kind}". Each must:
- read like a real company's internal page (specific names, dates in 2025-2026, numbers, team jargon)
- be 2-4 paragraphs, each 1-3 sentences
- contain NO passwords, API keys, tokens or real personal data (those are added elsewhere)
- not mention honeypots, deception or AI

Output ONLY a JSON array: [{{"kind": "{kind}", "title": "...", "paragraphs": ["...", "..."]}}, ...]"""


def gen_batch(kind, k):
    products = ", ".join(n for _, n, *_ in PRODUCTS)
    facts = " ".join(t for *_, t in BLOG + DOCS)
    reply = llm_complete([{"role": "user", "content": PROMPT.format(products=products, facts=facts, k=k, kind=kind)}],
                         temperature=0.9, max_tokens=8000)
    reply = re.sub(r"<think>.*?</think>", "", reply, flags=re.S)
    # salvage every complete object, even if the array was truncated
    dec, docs, i = json.JSONDecoder(), [], 0
    while (i := reply.find("{", i)) != -1:
        try:
            obj, end = dec.raw_decode(reply, i)
            docs.append(obj)
            i = end
        except ValueError:
            i += 1
    return [d for d in docs if isinstance(d, dict) and d.get("title") and isinstance(d.get("paragraphs"), list)
            and not re.search(r"hk_live|password|api key|honeypot", json.dumps(d), re.I)]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--n", type=int, default=48)
    ap.add_argument("--append", action="store_true", help="keep existing pool, fill missing kinds")
    a = ap.parse_args()
    pool, per = [], max(1, a.n // len(KINDS))
    if a.append and os.path.exists(POOL_PATH):
        pool = json.load(open(POOL_PATH))
    have = {d.get("kind") for d in pool}
    for kind in KINDS:
        if kind in have:
            continue
        got = []
        for attempt in range(2):
            try:
                got = gen_batch(kind, per)
            except Exception as e:
                print(f"{kind}: attempt {attempt} failed ({type(e).__name__})", flush=True)
            if got:
                break
        pool += got
        print(f"{kind}: {len(got)}", flush=True)
    seen, uniq = set(), []
    for d in pool:
        if d["title"] not in seen:
            seen.add(d["title"])
            uniq.append(d)
    os.makedirs(os.path.dirname(POOL_PATH), exist_ok=True)
    with open(POOL_PATH, "w") as f:
        json.dump(uniq, f, indent=1, ensure_ascii=False)
    print(f"wrote {len(uniq)} docs to {os.path.normpath(POOL_PATH)}")


if __name__ == "__main__":
    main()
