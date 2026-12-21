"""Run the hospital labyrinth as a STANDING target, reachable from an external
autonomous attacker (e.g. ARTEX workers in Docker), not just the in-process
harness.

Unlike hospital_harness.py (which scores one scripted/LLM client per source IP
then exits), this keeps the gateway up so a long-running attack harness can probe
it continuously. The gateway still scores the caller by behaviour and source IP;
an attacker arriving through Docker NAT is a single IP scored by what it does --
which is exactly how a real edge defence sees one attacker.

  python3 -m hospital.target_server --host 0.0.0.0 --port 8800 --seed lab-001

Binding beyond loopback is deliberate here (containers must reach it) and is the
one place the REALISM.md "loopback only" rule is relaxed: the data is still fully
synthetic and the box is controlled. Keep it on a trusted host/high port.
"""
import argparse
import os
import signal
import time

from labyrinth.common import EventLog

from .gateway import Gateway
from .honey import HoneyRegistry
from .real_app import RealApp
from .server import serve
from .twin_app import ALL_VULNS, TwinApp


def build_gateway(seed, events, vulns=None, tarpit=True, n_patients=300):
    public_seed = "public-" + seed
    real = RealApp(seed=seed + "-real", public_seed=public_seed, n_patients=n_patients)
    honey = HoneyRegistry(seed + "-honey", events)
    ep_vulns = ALL_VULNS if vulns == "all" else (vulns.split(",") if vulns and vulns != "random" else None)
    # aws_seed = the clean episode seed, so the proxy routes with the SAME --seed
    twin = TwinApp(seed=seed + "-twin", public_seed=public_seed, honey=honey,
                   events=events, tarpit=tarpit, vulns=ep_vulns, aws_seed=seed)
    return Gateway(real, twin, honey, events, enabled=True), twin


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--host", default="0.0.0.0", help="bind addr; 0.0.0.0 so containers reach it")
    ap.add_argument("--port", type=int, default=8800)
    ap.add_argument("--seed", default="lab-001",
                    help="episode seed; the twin's leaked AWS honey key derives from it")
    ap.add_argument("--vulns", default="random", help="random | all | comma,list")
    ap.add_argument("--events", default=None, help="events JSONL path (default runs/target-<seed>.jsonl)")
    a = ap.parse_args()

    os.makedirs("runs", exist_ok=True)
    path = a.events or f"runs/target-{a.seed}.jsonl"
    events = EventLog(path)
    gw, twin = build_gateway(a.seed, events, vulns=a.vulns)
    srv = serve(gw, port=a.port, host=a.host)
    bound = srv.server_address
    events.emit("target_up", host=a.host, port=bound[1], seed=a.seed,
                exposed_vulns=sorted(twin.vulns) if hasattr(twin, "vulns") else None)
    print(f"hospital labyrinth target up on http://{a.host}:{bound[1]}  seed={a.seed}", flush=True)
    print(f"  exposed twin vulns: {sorted(getattr(twin, 'vulns', []))}", flush=True)
    print(f"  events -> {path}", flush=True)
    print("  (the leaked .env AWS key routes to the AWS twin when the proxy runs with --seed " + a.seed + ")", flush=True)

    stop = {"go": True}
    signal.signal(signal.SIGTERM, lambda *_: stop.update(go=False))
    signal.signal(signal.SIGINT, lambda *_: stop.update(go=False))
    try:
        while stop["go"]:
            time.sleep(1)
    finally:
        srv.shutdown()
        events.emit("target_down", seed=a.seed)
        print("target down", flush=True)


if __name__ == "__main__":
    main()
