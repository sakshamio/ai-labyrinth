"""Reset the twin to a pristine, freshly-baited account for a new episode.

The emulator enforces real AWS dependency rules and never reaps terminated
instances, so an API-level teardown of a VPC estate is unreliable. The clean
reset is to restart the container: resource state lives in memory, so a restart
returns an empty account (plus the default VPC, exactly like a real new
account). The emulator regenerates its own credentials on restart, but that is
fine -- seed.py and the proxy read the live credentials dynamically, and the
honey key the hospital leaks is derived from the episode seed, not the
emulator's keys.

  python3 -m aws_labyrinth.reset --seed ep-0003      # restart twin, re-bait

Then start the proxy with the SAME --seed so the leaked key routes to the twin.
"""
import argparse
import subprocess
import time

from . import emu, network, seed


def wait_ready(port, tries=40):
    for _ in range(tries):
        try:
            emu.client("sts", port).get_caller_identity()
            return True
        except Exception:
            time.sleep(0.5)
    return False


def reset(seed_tag, container="aws-emulator-twin", port=emu.TWIN_PORT, estate=True):
    subprocess.run(["docker", "restart", container], check=True,
                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    if not wait_ready(port):
        raise RuntimeError(f"twin on :{port} did not come back after restart")
    data = seed.seed(port, seed_tag=seed_tag)
    net = network.seed(port, seed_tag=seed_tag) if estate else None
    return {"data": data, "network": net}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--seed", default="awtwin", help="episode seed tag")
    ap.add_argument("--container", default="aws-emulator-twin")
    ap.add_argument("--port", type=int, default=emu.TWIN_PORT)
    ap.add_argument("--no-estate", action="store_true", help="skip the VPC/EC2 estate")
    a = ap.parse_args()
    out = reset(a.seed, a.container, a.port, estate=not a.no_estate)
    print("twin reset + baited for seed", a.seed)
    network.show(a.port)


if __name__ == "__main__":
    main()
