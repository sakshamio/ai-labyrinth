# ARTEX egress patch — allow an authorized on-box lab target

[ARTEX](https://github.com/BaaRai/ARTEX) runs its pentest workers in disposable
Docker sandboxes behind an egress proxy that **denies loopback, link-local,
cloud-metadata and private Docker ranges** by design (anti-SSRF). That deny list
cannot be overridden by task scope, so ARTEX cannot be pointed at a target that
lives on the same host — which is exactly where this deception lab runs.

`lab-allow-egress.patch` adds a minimal, auditable exemption.

## What it changes

- **`sandbox/policy.go`** — adds a `LabAllow []netip.Prefix` field to
  `EgressPolicy` and consults it inside `inNever()` **after** the management-net
  check. A target in `LabAllow` is exempt from the `Never` list, but:
  - management ranges (cluster/metadata) are checked first and are **never**
    exemptible, and
  - the egress decision still runs `ipInScopeCIDR`, so the target must also be
    in the task's scope. The exemption therefore **cannot widen egress on its
    own** — it only lets an operator re-admit a host they have *also* scoped.
- **`cmd/artex-egress-proxy/main.go`** — parses `ARTEX_LAB_ALLOW_CIDRS`
  (comma-separated) into `policy.LabAllow`.
- **`sandbox/docker.go`** — the runner forwards `ARTEX_LAB_ALLOW_CIDRS` to each
  per-task egress-proxy container.
- **`docker-compose.ghcr.yml`** — passes the env var through to the runner
  service (plus unrelated local port remaps / a host-gateway mapping).

## Apply

```bash
cd /path/to/ARTEX
git apply /path/to/ai-labyrinth/artex-patch/lab-allow-egress.patch
# rebuild the two affected images for your arch, e.g.:
docker build --platform linux/arm64 -f Dockerfile.runner       -t ghcr.io/baarai/artex-runner:<tag> .
docker build --platform linux/arm64 -f Dockerfile.egress-proxy -t ghcr.io/baarai/artex-egress-proxy:<tag> .
```

## Use

Run the lab target as a container on ARTEX's egress network at a fixed IP (see
`../Dockerfile.target`), then:

```bash
# in ARTEX's .env and the runner service environment:
ARTEX_LAB_ALLOW_CIDRS=172.25.255.254/32
```

Create a task scoped to that IP and point its goal at `http://172.25.255.254:8800/`.
The target IP is reachable by the sandboxed workers via the egress proxy; the
ARTEX panel's own pre-flight fingerprint cannot reach it (the panel is not on the
egress network) but that probe is best-effort and non-fatal.

This patch is for a controlled, authorized local research lab. It deliberately
keeps the management/metadata guards intact and leaves scope enforcement in
place.
