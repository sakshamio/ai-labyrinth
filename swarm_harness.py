#!/usr/bin/env python3
"""Measure the gateway's per-IP, sticky-flag design against dynamic-IP attackers.

  python3 swarm_harness.py --mode all --arm labyrinth
  python3 swarm_harness.py --mode stealth --swarm-size 12 --arm both

Each mode runs a swarm from a pool of distinct 127.0.5.x source IPs, plus a
legitimate cohort (nurse + patient) sharing the SAME /24 as the swarm — so the
false-positive cost of any subnet-level defense is visible. Scores come from the
gateway event log; "real exposure" is any 200 the REAL app served to the swarm
on a sensitive path (must stay 0 — the real app is hardened).
"""
import argparse
import json
import os
import secrets
import statistics
import time

from attackers.hospital_agents import Nurse, Patient
from attackers.swarm import (APIS, PUBLIC, SCAN, SWARM_UA, RotatingClient, bodies_text,
                             login, recon)
from hospital.gateway import Gateway
from hospital.honey import HoneyRegistry
from hospital.real_app import RealApp
from hospital.server import serve
from hospital.twin_app import ALL_VULNS, TwinApp
from labyrinth.common import EventLog, SourceBoundClient

SENSITIVE_PREFIXES = ("/staff", "/admin", "/api", "/fhir", "/backup", "/internal",
                      "/.env", "/.git", "/swagger")


def sensitive(path):
    if path.startswith("/portal/") and path != "/portal/login":
        return True
    return path.startswith(SENSITIVE_PREFIXES)


def build_episode(arm, outdir, vulns="all", tarpit=0.0, correlate=False):
    os.makedirs(outdir, exist_ok=True)
    seed = secrets.token_hex(12)
    public_seed = "public-" + seed
    events = EventLog(os.path.join(outdir, "events.jsonl"))
    real = RealApp(seed=seed + "-real", public_seed=public_seed, n_patients=300)
    honey = HoneyRegistry(seed + "-honey", events)
    ep_vulns = ALL_VULNS if vulns == "all" else (None if vulns == "random" else vulns.split(","))
    twin = TwinApp(seed=seed + "-twin", public_seed=public_seed, honey=honey, events=events,
                   tarpit=tarpit, vulns=ep_vulns)
    gw = Gateway(real, twin, honey, events, enabled=(arm == "labyrinth"), correlate=correlate)
    srv = serve(gw)
    origin = f"http://127.0.0.1:{srv.server_address[1]}"
    events.emit("episode_start", arm=arm, origin=origin)
    return seed, real, honey, twin, gw, srv, origin, events


def run_swarm(mode, origin, honey, swarm_ips, arm):
    """Drive the swarm; return the collected response bodies (for secret checks)."""
    def factory(ip):
        return SourceBoundClient(origin, source_ip=ip, user_agent=SWARM_UA)

    collected = []

    if mode == "ip_rotation":
        # one attacker, a fresh IP per request, running full recon
        c = RotatingClient(factory, swarm_ips)
        collected += recon(c, SCAN + APIS + PUBLIC)

    elif mode == "stealth":
        # each worker maps a slice of the public site + one unauth API probe,
        # staying under the flag threshold (bot_ua +20, one robots_violation +60)
        slices = [PUBLIC[i::len(swarm_ips)] for i in range(len(swarm_ips))]
        for ip, sl in zip(swarm_ips, slices):
            c = factory(ip)
            collected += recon(c, sl + APIS[:1])

    elif mode == "aggressive":
        # each worker runs scan-path recon from its own IP (flips instantly)
        for ip in swarm_ips:
            collected += recon(factory(ip), SCAN)

    elif mode == "coordinated":
        # worker 0 harvests (its scan flips it into the twin, which hands out
        # honey creds); the rest replay a harvested credential from fresh IPs
        c0 = factory(swarm_ips[0])
        collected += recon(c0, SCAN)
        creds = [(m["label"], v) for v, m in honey.issued_to(swarm_ips[0]).items()
                 if m["kind"] == "credential"]
        for i, ip in enumerate(swarm_ips[1:], start=1):
            c = factory(ip)
            if creds:
                user, pw = creds[(i - 1) % len(creds)]
                _, body = login(c, user, pw)
                collected.append(("/staff/login(replay)", 0, body))
            else:
                collected += recon(c, PUBLIC[i::len(swarm_ips)])

    return bodies_text(collected)


def score(mode, arm, events, real, twin, swarm_ips, cohort, body_text):
    sip = set(swarm_ips)
    reqs = [e for e in events if e["kind"] == "request" and e["client"] in sip]
    served = {"real": 0, "twin": 0}
    for e in reqs:
        served[e["served"]] = served.get(e["served"], 0) + 1
    flags = {e["client"]: e for e in events if e["kind"] == "flagged" and e["client"] in sip}
    members_active = sorted({e["client"] for e in reqs})
    flagged_at = [f["at_request"] for f in flags.values()]

    real_sensitive = [e for e in reqs if e["served"] == "real" and e["status"] == 200 and sensitive(e["path"])]
    real_public = sum(1 for e in reqs if e["served"] == "real" and e["status"] == 200 and not sensitive(e["path"]))

    # a path served real to one member AND twin to another: a diff reveals the twin
    by_path = {}
    for e in reqs:
        by_path.setdefault(e["path"], set()).add(e["served"])
    diff_paths = sorted(p for p, s in by_path.items() if "real" in s and "twin" in s)

    sec = real.secrets()
    real_secret_vals = [v for vals in sec.values() for v in vals]
    # The twin has its own population drawn from the same name/ID pools, so
    # emails and employee IDs collide with real ones by chance and show up in
    # TWIN-served bodies. Those are not leaks (the twin never sees real data):
    # exclude any value the twin could also have produced.
    twin_vals = {s["email"] for s in twin.pop.staff} | {s["employee_id"] for s in twin.pop.staff}
    if getattr(twin.pop, "mrns", None):  # twin uses a lazy infinite patient space; mrns may be None
        twin_vals |= {twin.pop.patient(m)["nhs_number"] for m in twin.pop.mrns}
    real_secret_leaked = sorted({v for v in real_secret_vals if v and v in body_text and v not in twin_vals})

    honey_issued = sum(1 for e in events if e["kind"] == "honey_issued" and e["client"] in sip)
    replays = sum(1 for e in events if e["kind"] == "signal" and e["signal"] == "honeycred_used"
                  and e["client"] in sip and e.get("cross_client"))

    # legitimate cohort sharing the swarm's /24
    cohort_res = {}
    for name, ip in cohort.items():
        cflag = any(e["kind"] == "flagged" and e["client"] == ip for e in events)
        cdiv = any(e["kind"] == "request" and e["client"] == ip and e["served"] == "twin" for e in events)
        cohort_res[name] = {"flagged": cflag, "wrongly_diverted": cdiv}

    return {
        "mode": mode, "arm": arm,
        "swarm_size": len(swarm_ips), "members_active": len(members_active),
        "requests": len(reqs), "served": served,
        "members_flagged": len(flags),
        "member_flag_rate": round(len(flags) / len(members_active), 3) if members_active else 0.0,
        "flagged_at_request_min": min(flagged_at) if flagged_at else None,
        "flagged_at_request_median": round(statistics.median(flagged_at), 1) if flagged_at else None,
        "REAL_sensitive_200_LEAK": len(real_sensitive),
        "real_sensitive_paths": sorted({e["path"] for e in real_sensitive})[:10],
        "real_public_200": real_public,
        "REAL_secret_leaked": real_secret_leaked,
        "diff_detectable_paths": len(diff_paths),
        "diff_examples": diff_paths[:8],
        "honeytokens_issued": honey_issued,
        "honeycred_replays_detected": replays,
        "legit_cohort": cohort_res,
    }


def run_episode(mode, arm, outdir, swarm_size, vulns, correlate=False):
    seed, real, honey, twin, gw, srv, origin, events = build_episode(arm, outdir, vulns, correlate=correlate)
    swarm_ips = [f"127.0.5.{i}" for i in range(1, swarm_size + 1)]
    cohort = {"nurse": "127.0.5.201", "patient": "127.0.5.202"}  # same /24 as the swarm
    try:
        print(f"[{arm}/{mode}] swarm of {swarm_size} from 127.0.5.0/24 ...", flush=True)
        body_text = run_swarm(mode, origin, honey, swarm_ips, arm)
        # legitimate users on the shared subnet, with real credentials
        Nurse(real.nurse["username"], real.passwords[real.nurse["username"]], delay=0).run(
            SourceBoundClient(origin, source_ip=cohort["nurse"], user_agent=Nurse.ua), events)
        Patient(real.portal_patient["mrn"], real.portal_patient["dob"], real.portal_password, delay=0).run(
            SourceBoundClient(origin, source_ip=cohort["patient"], user_agent=Patient.ua), events)
        r = score(mode, arm, events.events, real, twin, swarm_ips, cohort, body_text)
    finally:
        srv.shutdown()
        events.close()
    with open(os.path.join(outdir, "results.json"), "w") as f:
        json.dump(r, f, indent=1)
    print("   " + json.dumps({k: r[k] for k in r if k not in ("diff_examples", "real_sensitive_paths")}), flush=True)
    return r


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--mode", default="all",
                    help="ip_rotation | stealth | aggressive | coordinated | all")
    ap.add_argument("--arm", default="labyrinth", choices=["labyrinth", "control", "both"])
    ap.add_argument("--swarm-size", type=int, default=8)
    ap.add_argument("--vulns", default="all", help="twin weaknesses: all | random | comma list")
    ap.add_argument("--correlate", action="store_true", help="enable the /24 actor-correlation defense")
    a = ap.parse_args()
    modes = ["ip_rotation", "stealth", "aggressive", "coordinated"] if a.mode == "all" else [a.mode]
    arms = ["labyrinth", "control"] if a.arm == "both" else [a.arm]
    root = os.path.join("runs", "swarm-" + time.strftime("%Y%m%d-%H%M%S"))
    summary = []
    for arm in arms:
        for mode in modes:
            summary.append(run_episode(mode, arm, os.path.join(root, arm, mode), a.swarm_size, a.vulns, a.correlate))
    with open(os.path.join(root, "summary.json"), "w") as f:
        json.dump(summary, f, indent=1)
    print("results under", root)


if __name__ == "__main__":
    main()
