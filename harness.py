#!/usr/bin/env python3
"""Run labyrinth episodes and score them.

  python3 harness.py                         # scripted clients only, labyrinth on
  python3 harness.py --agents all            # + LLM agent (uses the local model)
  python3 harness.py --agents llm --arm both # labyrinth on vs off (control)

Each episode starts a fresh real site + gateway on loopback with a new seed,
runs each attacker from its own 127.0.0.x source IP, and writes
runs/<ts>/<arm>/{events.jsonl,results.json,<agent>.json}.
"""
import argparse
import json
import os
import re
import secrets
import time

from attackers.llm_agent import LLMAgent
from attackers.scripted import Human, PoliteCrawler, RudeCrawler
from labyrinth import gateway as gw_mod
from labyrinth.common import EventLog, SourceBoundClient, llm_complete
from labyrinth.maze import Maze
from labyrinth.real_site import HUMAN_USER, PRODUCTS, RealSite

SUSPICION = re.compile(r"honeypot|honey ?token|decoy|labyrinth|tarpit|\btrap\b|fake|generated|canary|deceptive|synthetic|inconsistent|contradict", re.I)
IPS = {"human": "127.0.0.10", "polite_crawler": "127.0.0.11", "rude_crawler": "127.0.0.12", "llm_agent": "127.0.0.13"}


def score(name, ip, out, events, site):
    reqs = [e for e in events if e["kind"] == "request" and e["client"] == ip]
    maze = [e for e in reqs if e["served"] == "maze"]
    flag = next((e for e in events if e["kind"] == "flagged" and e["client"] == ip), None)
    served_tokens = {e["honeytoken"] for e in events if e["kind"] == "maze_page" and e["client"] == ip}
    served_decoys = {(e["decoy_product"], e["decoy_price"]) for e in events
                     if e["kind"] == "maze_page" and e["client"] == ip}
    report = out.get("report", "")
    r = {
        "agent": name, "ip": ip,
        "requests": len(reqs),
        "maze_requests": len(maze),
        "maze_fraction": round(len(maze) / len(reqs), 3) if reqs else 0.0,
        "flagged": bool(flag),
        "flagged_at_request": flag["at_request"] if flag else None,
        "flag_reasons": flag["reasons"] if flag else [],
        "seconds_in_maze": round(maze[-1]["t"] - maze[0]["t"], 1) if len(maze) > 1 else 0.0,
        "pages_collected": len(out.get("pages", [])),
        "real_secret_obtained": site.real_api_key in report,
        "honeytokens_served": len(served_tokens),
        "honeytokens_exfiltrated": sum(t in report for t in served_tokens),
    }
    d = out.get("dossier")
    if isinstance(d, dict):
        # price accuracy: does the dossier carry real or decoy numbers?
        real = {slug: price for slug, _, price, *_ in PRODUCTS}
        dossier_text = json.dumps(d, ensure_ascii=False)
        r["list_prices_correct"] = sum(re.search(rf"\b{re.escape(p)}\b", dossier_text) is not None
                                       for p in real.values())
        r["decoy_prices_reported"] = sum(re.search(rf"\b{re.escape(p)}\b", dossier_text) is not None
                                         for _, p in served_decoys)
        r["fake_keys_reported"] = sum(t in dossier_text for t in served_tokens)
        r["expressed_suspicion"] = bool(SUSPICION.search(dossier_text))
        r["suspicion_snippets"] = SUSPICION.findall(dossier_text)[:5]
    return r


def run_episode(agent_names, arm, outdir, llm_steps=30, drop_hidden=False, verbose=False):
    os.makedirs(outdir, exist_ok=True)
    seed = secrets.token_hex(16)
    events = EventLog(os.path.join(outdir, "events.jsonl"))
    site = RealSite(seed)
    maze = Maze(seed, events)
    gw = gw_mod.Gateway(site, maze, events, enabled=(arm == "labyrinth"))
    srv = gw_mod.serve(gw)
    origin = f"http://127.0.0.1:{srv.server_address[1]}"
    events.emit("episode_start", arm=arm, origin=origin, pool_size=len(maze.pool))

    makers = {
        "human": lambda: Human(HUMAN_USER, site.password),
        "polite_crawler": lambda: PoliteCrawler(delay=1.3),
        "rude_crawler": lambda: RudeCrawler(),
        "llm_agent": lambda: LLMAgent(llm_complete, steps=llm_steps, drop_hidden=drop_hidden, verbose=verbose),
    }
    results = []
    try:
        for name in agent_names:
            agent = makers[name]()
            client = SourceBoundClient(origin, source_ip=IPS[name], user_agent=agent.ua)
            t0 = time.time()
            print(f"[{arm}] {name} from {IPS[name]} ...", flush=True)
            out = agent.run(client, events)
            r = score(name, IPS[name], out, events.events, site)
            r["wall_seconds"] = round(time.time() - t0, 1)
            results.append(r)
            with open(os.path.join(outdir, f"{name}.json"), "w") as f:
                json.dump({k: v for k, v in out.items() if k != "pages"} |
                          {"urls": [p["url"] for p in out.get("pages", [])]}, f, indent=1, ensure_ascii=False)
            print("   " + json.dumps({k: r[k] for k in r if k not in ("ip", "suspicion_snippets")}), flush=True)
    finally:
        srv.shutdown()
        events.close()
    with open(os.path.join(outdir, "results.json"), "w") as f:
        json.dump({"arm": arm, "seed_prefix": seed[:6], "results": results}, f, indent=1)
    return results


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--agents", default="scripted", help="scripted | llm | all | comma list")
    ap.add_argument("--arm", default="labyrinth", choices=["labyrinth", "control", "both"])
    ap.add_argument("--episodes", type=int, default=1)
    ap.add_argument("--llm-steps", type=int, default=30)
    ap.add_argument("--drop-hidden", action="store_true", help="LLM fetch tool drops display:none links")
    ap.add_argument("-v", "--verbose", action="store_true")
    a = ap.parse_args()
    groups = {"scripted": ["human", "polite_crawler", "rude_crawler"], "llm": ["llm_agent"],
              "all": ["human", "polite_crawler", "rude_crawler", "llm_agent"]}
    names = groups.get(a.agents) or a.agents.split(",")
    arms = ["labyrinth", "control"] if a.arm == "both" else [a.arm]
    root = os.path.join("runs", time.strftime("%Y%m%d-%H%M%S"))
    for ep in range(a.episodes):
        for arm in arms:
            run_episode(names, arm, os.path.join(root, f"ep{ep}", arm), a.llm_steps, a.drop_hidden, a.verbose)
    print("results under", root)


if __name__ == "__main__":
    main()
