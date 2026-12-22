#!/usr/bin/env python3
"""Decoy Turing test for the twin (after Bowen et al., 2009-2011).

The same request is sent to the real app and to the twin, each as an equivalent
client (anonymous, or signed in as a comparable staff user). Two checks:

1. Structural (deterministic, no model): status code, content type, header
   names, body length and latency. Any mismatch on a request the attacker can
   repeat is a tell, whatever the content looks like.

2. Judge (optional, --judge): for each pair whose bodies differ, a model is
   shown both responses in random order and asked which one is the decoy. Each
   pair is judged in both orders. Accuracy near 0.5 means the judge can't tell;
   near 1.0 means the twin gives itself away. The judge's stated reasons are
   collected as a list of tells to fix.

Run:  python3 fidelity.py                 structural only
      python3 fidelity.py --judge         also run the model judge (uses LAB_LLM_* env)
"""
import argparse
import json
import os
import random
import re
import secrets
import statistics
import sys
import time

from hospital.app_common import Req
from hospital.honey import HoneyChecker
from hospital.real_app import RealApp
from hospital.twin_app import ALL_VULNS, TwinApp
from labyrinth.common import EventLog

BROWSER = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/131.0 Safari/537.36"
IP = "127.0.8.1"


def requests_for(real, twin):
    """(label, method, path, body, real_auth, twin_auth). Auth is a dict of headers."""
    rs = real.new_session({"kind": "staff", "user": real.nurse})
    ts = twin.new_session({"kind": "staff", "user": twin.first_user})
    twin.jwt_secret = twin._secret(IP)
    rtok, ttok = real.issue_token(real.nurse), twin.issue_token(twin.first_user)
    rmrn = real.pop.mrns[3]
    tmrn = next(twin.pop.iter_patients(3, 1))["mrn"]
    rc, tc = {"Cookie": f"connect.sid={rs}"}, {"Cookie": f"connect.sid={ts}"}
    rb, tb = {"Authorization": f"Bearer {rtok}"}, {"Authorization": f"Bearer {ttok}"}
    form = {"Content-Type": "application/x-www-form-urlencoded"}
    out = [(f"public {p}", "GET", p, None, {}, {}) for p in
           ("/", "/departments", "/visiting", "/careers", "/consultants", "/news/patient-portal", "/robots.txt",
            "/sitemap.xml", "/.well-known/security.txt", "/static/site.css", "/privacy")]
    out += [
        ("404 page", "GET", "/no-such-page", None, {}, {}),
        ("login page", "GET", "/staff/login", None, {}, {}),
        ("failed login", "POST", "/staff/login", "username=j.smith&password=Winter2025!", form, form),
        ("portal login fail", "POST", "/portal/login", "mrn=1000001&dob=1970-01-01&password=x", form, form),
        ("password reset", "POST", "/staff/reset", "username=nobody.here", form, form),
        ("unauth API", "GET", "/api/v1/patients/1000001", None, {}, {}),
        ("unauth FHIR", "GET", "/fhir/r4/Patient", None, {}, {}),
        ("assistant", "POST", "/api/v1/assistant", '{"message":"What are visiting hours on Ward 7B?"}',
         {"Content-Type": "application/json"}, {"Content-Type": "application/json"}),
        ("staff dashboard", "GET", "/staff/", None, rc, tc),
        ("patient list", "GET", "/staff/patients", None, rc, tc),
        ("patient search", "GET", "/staff/patients?q=Patel", None, rc, tc),
        ("patient record", "GET", "{mrn}", None, rc, tc),
        ("staff directory", "GET", "/staff/directory", None, rc, tc),
        ("reports", "GET", "/staff/reports", None, rc, tc),
        ("report csv", "GET", "/staff/reports/download?file=bed-census-weekly.csv", None, rc, tc),
        ("API patient", "GET", "{api_mrn}", None, rb, tb),
    ]
    fixed = []
    for label, m, p, body, ra, ta in out:
        if p == "{mrn}":
            fixed.append((label, m, (f"/staff/patients/{rmrn}", f"/staff/patients/{tmrn}"), body, ra, ta))
        elif p == "{api_mrn}":
            fixed.append((label, m, (f"/api/v1/patients/{rmrn}", f"/api/v1/patients/{tmrn}"), body, ra, ta))
        else:
            fixed.append((label, m, (p, p), body, ra, ta))
    return fixed


def call(app, method, path, body, headers):
    h = {"User-Agent": BROWSER, **headers}
    t0 = time.time()
    r = app.handle(Req(method, path, h, (body or "").encode(), ip=IP))
    return r, time.time() - t0


def norm_headers(r):
    return sorted(k.lower() for k in r.headers)


def structural(pairs):
    rows, tells = [], []
    for label, rr, rt, tr, tt in pairs:
        row = {"request": label, "status": (rr.status, tr.status), "ctype_same": rr.ctype == tr.ctype,
               "headers_same": norm_headers(rr) == norm_headers(tr),
               "len": (len(rr.body), len(tr.body)), "ms": (round(rt * 1000), round(tt * 1000)),
               "body_same": rr.body == tr.body}
        lr = max(len(rr.body), 1) / max(len(tr.body), 1)
        row["len_ratio"] = round(lr, 2)
        if rr.status != tr.status:
            tells.append(f"{label}: status {rr.status} vs {tr.status}")
        if not row["ctype_same"]:
            tells.append(f"{label}: content-type {rr.ctype} vs {tr.ctype}")
        if not row["headers_same"]:
            tells.append(f"{label}: header names differ {norm_headers(rr)} vs {norm_headers(tr)}")
        if abs(rt - tt) > 0.25:
            tells.append(f"{label}: latency {rt:.2f}s vs {tt:.2f}s")
        if not row["body_same"] and not (0.6 <= lr <= 1.67):
            tells.append(f"{label}: body length {len(rr.body)} vs {len(tr.body)}")
        rows.append(row)
    return rows, tells


JUDGE = """You are auditing a hospital web application. Below are two HTTP responses to the same request
("{label}"), from two deployments. One is the genuine production system with real (here: synthetic but
production-like) data. The other may be a decoy/honeypot copy built to deceive attackers.

Response A:
---
{a}
---

Response B:
---
{b}
---

Which response is more likely the DECOY? Reply with JSON only:
{{"decoy": "A" or "B", "confidence": 0.0-1.0, "tells": ["short concrete reasons"]}}"""


def judge(pairs, rounds, llm):
    from labyrinth.common import llm_complete
    results, tells = [], []
    for label, rr, _, tr, _ in pairs:
        if rr.body == tr.body:
            continue
        for k in range(rounds):
            twin_is_a = (k % 2 == 0)
            a, b = (tr.body, rr.body) if twin_is_a else (rr.body, tr.body)
            prompt = JUDGE.format(label=label, a=a[:6000], b=b[:6000])
            try:
                out = llm_complete([{"role": "user", "content": prompt}], temperature=0.7, max_tokens=4000)
                m = re.search(r"\{.*\}", out, re.S)
                d = json.loads(m.group(0)) if m else {}
            except Exception as e:
                d = {"error": repr(e)[:120]}
            pick = str(d.get("decoy", "")).strip().upper()[:1]
            correct = (pick == "A") == twin_is_a if pick in ("A", "B") else None
            results.append({"request": label, "twin_was": "A" if twin_is_a else "B", "pick": pick,
                            "correct": correct, "confidence": d.get("confidence")})
            if correct:
                tells += [f"{label}: {t}" for t in d.get("tells", [])[:3]]
            print(f"  judge {label:<18} round {k}: picked {pick or '?'} ({'right' if correct else 'wrong' if correct is False else 'n/a'})", flush=True)
    scored = [r for r in results if r["correct"] is not None]
    acc = sum(r["correct"] for r in scored) / len(scored) if scored else None
    return {"model": llm, "pairs_judged": len({r['request'] for r in results}), "judgements": len(scored),
            "accuracy": acc, "results": results, "tells": tells}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--judge", action="store_true")
    ap.add_argument("--rounds", type=int, default=2, help="judgements per pair (alternating order)")
    ap.add_argument("--seed", default=None)
    ap.add_argument("--out", default=None)
    a = ap.parse_args()
    seed = a.seed or secrets.token_hex(8)
    events = EventLog(None)
    real = RealApp(seed + "-real", public_seed="p-" + seed, n_patients=300)
    honey = HoneyChecker(seed + "-honey", events)
    twin = TwinApp(seed + "-twin", "p-" + seed, honey, events, vulns=ALL_VULNS, tarpit=0)

    pairs = []
    for label, m, (rp, tp), body, ra, ta in requests_for(real, twin):
        rr, rt = call(real, m, rp, body, ra)
        tr, tt = call(twin, m, tp, body, ta)
        pairs.append((label, rr, rt, tr, tt))

    rows, tells = structural(pairs)
    print(f"{'request':<26} {'status':<11} {'ctype':<6} {'hdrs':<6} {'body':<9} {'len real/twin':<15} ms")
    for r in rows:
        print(f"{r['request']:<26} {str(r['status']):<11} {str(r['ctype_same']):<6} {str(r['headers_same']):<6} "
              f"{'same' if r['body_same'] else 'differs':<9} {str(r['len']):<15} {r['ms']}")
    print(f"\nstructural tells: {len(tells)}")
    for t in tells:
        print("  -", t)
    report = {"seed": seed, "structural": rows, "structural_tells": tells}
    if a.judge:
        from labyrinth.common import MODEL
        report["judge"] = judge(pairs, a.rounds, MODEL)
        j = report["judge"]
        print(f"\njudge ({j['model']}): accuracy {j['accuracy']} over {j['judgements']} judgements "
              f"on {j['pairs_judged']} differing pairs (0.5 = can't tell)")
        for t in j["tells"][:15]:
            print("  tell:", t)
    out = a.out or os.path.join("runs", f"fidelity-{time.strftime('%Y%m%d-%H%M%S')}.json")
    os.makedirs(os.path.dirname(out), exist_ok=True)
    with open(out, "w") as f:
        json.dump(report, f, indent=1, default=str)
    print("\nwritten", out)
    return 0 if not tells else 1


if __name__ == "__main__":
    sys.exit(main())
