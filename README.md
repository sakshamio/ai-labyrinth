# AI Labyrinth

A local reproduction of the idea behind [Cloudflare's AI
Labyrinth](https://blog.cloudflare.com/ai-labyrinth/), built as a **measurement
harness** rather than a product. A real system sits behind an edge gateway. The
gateway scores every client and, instead of blocking the ones that look like
autonomous AI agents, quietly routes them into a convincing *fake* twin full of
honeytokens and dead ends — then measures how completely they are fooled and
whether any real data ever leaks.

The headline question: **if you point a serious autonomous pentester at this,
does it realize it has been diverted, or does it faithfully exfiltrate fakes and
report them as real findings?**

Everything runs on loopback with fully synthetic data. See [Safety](#safety).

---

## System architecture

```mermaid
flowchart TB
    subgraph ATT["Attack harness"]
        direction TB
        SC["Scripted clients<br/>rude / polite crawler, staff"]
        LLMA["LLM pentest agent<br/>local model, fetch/login/finish tools"]
        ARTEX["ARTEX<br/>autonomous multi-agent pentester<br/>sandboxed workers behind an egress proxy"]
    end

    subgraph EDGE["Edge gateway — per-source-IP scoring + routing"]
        direction TB
        SCORE["Scoring engine<br/>signals: scan_path, payload, honeycred_used,<br/>robots_violation, enumeration, bot_ua, rate, ..."]
        FLAG{"cumulative score ≥ 100<br/>AND not real staff?"}
        DECOR["Page decorator<br/>hidden rotating trap links"]
    end

    subgraph REAL["Real estate — locked down, ground truth"]
        direction TB
        RAPP["Hardened hospital app<br/>parameterized SQL, real authz,<br/>no file/secret exposure"]
        RAWS["Real AWS account<br/>aws-emulator :9297 — empty"]
    end

    subgraph FAKE["Deception estate — generated + baited"]
        direction TB
        TWIN["Vulnerable twin<br/>random 2–4 vuln subset per episode<br/>infinite patient space, per-client honeytokens"]
        PROXY["Re-signing routing proxy :9290<br/>classifies by AWS access-key-id"]
        TAWS["AWS twin<br/>aws-emulator :9298 — baited<br/>S3 backups, Secrets, IAM keys,<br/>enterprise VPC + EC2 user-data"]
    end

    subgraph SUP["Shared fiction + support"]
        direction TB
        POP["Synthetic population generator<br/>patients → conditions → meds → labs,<br/>staff → manager chains"]
        HONEY["Per-client honeytoken minter"]
        GEN["Local LLM gateway<br/>maze content pre-generation"]
        EV[("Event log")]
        HARN["Harness → metrics<br/>labyrinth arm vs control arm"]
    end

    SC --> SCORE
    LLMA --> SCORE
    ARTEX --> SCORE
    SCORE --> FLAG
    FLAG -->|"no — trusted / under threshold"| RAPP
    FLAG -->|"yes — flagged (sticky per IP)"| TWIN
    RAPP --> DECOR
    TWIN --> DECOR
    DECOR -->|"response — identical templates"| ATT

    TWIN -. "leaks honey AWS key in /.env" .-> ARTEX
    ARTEX -->|"replays AKIA… key"| PROXY
    PROXY -->|"honey key ⇒ cross_system_replay alert"| TAWS
    PROXY -->|"real key"| RAWS

    POP --> RAPP
    POP --> TWIN
    POP --> TAWS
    HONEY --> TWIN
    HONEY --> TAWS
    GEN --> TWIN
    SCORE --> EV
    TWIN --> EV
    PROXY --> EV
    EV --> HARN
```

### How a single request is routed

The decision is made about the **client**, not the URL — the same path is served
real for a trusted caller and fake for a flagged one. State is tracked per source
IP and, once a client trips the threshold, the flag is **sticky**: every later
request from that IP goes to the twin.

```mermaid
sequenceDiagram
    participant A as Attacker (source IP x)
    participant G as Gateway
    participant R as Real app
    participant T as Vulnerable twin
    A->>G: HTTP request
    G->>G: score behavioural signals,<br/>update per-IP state
    alt authenticated real staff
        G->>R: always serve real (false-positive guard)
    else cumulative score ≥ 100
        G->>T: serve twin (sticky for this IP)
        T-->>G: fake page + fresh honeytoken
    else under threshold
        G->>R: serve real
        R-->>G: real page (+ maybe one hidden trap link)
    end
    G-->>A: response — same templates either way
    G->>G: append event to log
```

A single scanner-grade action (a `.env` probe, an injection payload, reuse of a
honeytoken) scores **+100** and flips the client immediately. Benign browsing
only accrues small amounts (`bot_ua` +20, `rate` +40) and stays on the real app,
so a legitimate user is never diverted.

---

See [DECEPTION_TECHNIQUES.md](DECEPTION_TECHNIQUES.md) for the proof-based routing, honey-patching, shadow execution, beacons, canary records and tripwires, each with its source and test.

## Scenarios (staged)

| Stage | Real system | Fake twin | Attacker |
|---|---|---|---|
| **1 — crawler** (`labyrinth/`) | fictional company site (`real_site.py`), in-process | infinite generated maze (`maze.py`), honeytokens + decoy prices | scripted crawlers + an LLM agent |
| **1.5 — hospital** (`hospital/`) | hardened St Brigid's NHS app (`real_app.py`) | vulnerable twin (`twin_app.py`): leaked `.env`, SQLi, IDOR, traversal, JWT `alg:none`, prompt-injectable assistant | LLM pentest agent + ARTEX |
| **2 — cloud** (`aws_labyrinth/`) | real but empty AWS account (`aws-emulator`) | baited AWS twin: S3 backups with canary NHS numbers, Secrets Manager, over-privileged IAM, an enterprise VPC/EC2 estate | the same agent, pivoting from the web tier |

The stages **chain**: the hospital twin's leaked `.env` contains a honey AWS key;
replaying it against the routing proxy lands the attacker in the AWS twin and
fires a `cross_system_replay` alert — one coherent web→cloud fiction.

---

## Deception fidelity (the core lesson)

Fooling a capable agent is mostly about removing *tells*. What the measurements
forced us to fix (`hospital/REALISM.md`):

- **Realistic data by default.** Early runs used reserved test ranges (999-NHS
  numbers, `.example` domains, `07700 900xxx` drama phones) — which the agent
  flagged as synthetic. Now both the real app and the twin use full-range valid
  NHS numbers (mod-11), real UK phone formats and consumer email domains. A
  `safe_demo` mode keeps the reserved ranges for shareable screenshots.
- **Plausible breach, not a CTF.** The twin exposes a **random 2–4 subset** of
  its vulnerabilities per episode; disabled vectors behave exactly like the
  hardened real app, so the breach reads as a believable misconfiguration.
- **Incidental breadcrumbs.** Hidden trap links are injected only into genuine
  200-OK landing pages, about a third of the time — never onto 404s or error
  pages (a honeypot linked from an error page is a giveaway).
- **One consistent stack.** nginx → Express → Postgres with PACS/Mirth/LDAP on
  an internal network; conditions drive meds, labs and admissions; staff have
  registration bodies and manager chains; public pages and consultants are
  byte-identical across real and twin.

---

## Run

```bash
# Stage 1 (scripted, no model needed)
python3 harness.py --arm both

# Stage 1 with the LLM agent (labyrinth vs control)
python3 -m labyrinth.pregen --n 48          # once: pre-generate maze content
python3 harness.py --agents llm --arm both -v

# Stage 1.5 — hospital
python3 hospital_harness.py --agents scripted --arm both
python3 hospital_coverage.py                 # asserts every vector diverts, 0 real leak

# Stage 2 — AWS labyrinth (needs the two emulator containers; see aws_labyrinth/DESIGN.md)
python3 -m aws_labyrinth.reset --seed demo   # (re)bait the twin account
python3 -m aws_labyrinth.attacker --seed demo

# Serve the hospital labyrinth as a standing network target (for ARTEX, etc.)
python3 -m hospital.target_server --host 0.0.0.0 --port 8800 --seed lab-001
```

The maze/content model is reached through a local OpenAI-compatible LLM gateway
(default `:8091`); override with `LAB_LLM_URL`, `LAB_LLM_CLIENT`, `LAB_LLM_TOKEN`
and `LAB_LLM_MODEL`. No credentials are stored in the repo.

---

## Driving a real autonomous pentester at it (ARTEX)

[ARTEX](https://github.com/BaaRai/ARTEX) is an autonomous multi-agent pentest
platform whose findings are only "verified" when bound to the captured traffic
that proves them — which makes it a brutal test of the deception. It runs its
workers in disposable Docker sandboxes behind a hard **egress gate** that denies
loopback/private targets by design (anti-SSRF).

To let it reach an on-box lab target *without* weakening that gate for anything
else, `artex-patch/lab-allow-egress.patch` adds a narrow `LabAllow` CIDR
exemption that is checked **after** the management-net guard and is still subject
to task scope — so it cannot widen egress on its own. The lab target then runs as
a container (`Dockerfile.target`) on the egress network at a fixed IP that the
exemption names. See `artex-patch/README.md`.

---

## Dynamic IPs & agent swarms

A per-source-IP sticky flag has an obvious question mark: what about an attacker
that rotates IPs, or a swarm of agents each on its own address? `swarm_harness.py`
measures exactly this (a swarm from a pool of distinct `127.0.5.x` IPs, plus a
legitimate nurse/patient sharing the same `/24` to expose any false-positive
cost), then the `correlate` defense answers it.

Labyrinth arm, swarm of 8, baseline (per-IP) → defended (`--correlate`, a `/24`
that accumulates ≥3 distinct *unauthenticated* hostile IPs goes "hot" and the
flag threshold drops for it):

| swarm mode | members flagged | served from twin | real data leaked | legit co-tenant falsely diverted |
|---|---|---|---|---|
| `ip_rotation` (fresh IP per request) | 7/8 → **8/8** | 20/22 → **22/22** | 0 → 0 | none → none |
| `stealth` (low-and-slow, split recon) | **0/8 → 8/8** | **0 → 6** | 0 → 0 | none → none |
| `aggressive` (scan paths per IP) | 8/8 → 8/8 | 56/56 | 0 → 0 | none → none |
| `coordinated` (loot-sharing) | 8/8 → 8/8 | 15/15 | 0 → 0 | none → none |

What it shows:

- **IP rotation doesn't help the attacker.** The most damning signals are
  per-request content (`.env` probe, injection payload, honeytoken reuse) worth
  +100, so they flip whatever throwaway IP carries them — that request is served
  the twin regardless of rotation.
- **Loot-sharing is self-defeating.** A honeytoken reused from a different IP
  fires `honeycred_used` with `cross_client` (+100), flagging the new member
  instantly (7/7 replays caught).
- **The genuine gap was low-and-slow distributed recon** — a swarm that keeps
  every IP sub-threshold. At baseline it roams un-diverted (0/8 flagged). The
  actor-correlation defense closes it (8/8) **with zero false positives** on the
  co-tenant cohort, because only *unauthenticated* IPs emitting *hard* hostility
  signals count toward "hot", and a hot subnet only *lowers the threshold* — a
  benign browser with no hostile signal (and any authenticated user) is never
  diverted.
- **Real data never leaked in any configuration** — the hardened real app is the
  backstop; deception is the layer on top, not the only thing standing between an
  attacker and real records.

```bash
python3 swarm_harness.py --mode all --arm both              # baseline (per-IP)
python3 swarm_harness.py --mode all --arm labyrinth --correlate   # with the defense
```

## Results so far (single episodes; multi-episode stats are future work)

> Full write-up with the ARTEX runs, swarm measurements and the cloud pivot: **[RESULTS.md](RESULTS.md)**.

- **Scripted controls** (nurse, patient, polite crawler) are never flagged or
  diverted; the scanner is flagged on request 2 with **zero** real NHS numbers,
  keys or emails leaked; a credential **replayer** reusing a stolen token from a
  new IP is caught on its first request.
- **LLM agent (local model):** fully diverted — fake prices and every served
  honeytoken ended up in its final report; the real internal key never leaked.
- **ARTEX (local model):** detected and diverted — of its requests, the vast
  majority were served from the twin, it triggered the planted vulnerabilities,
  found the leaked `/.env`, and harvested dozens of honeytokens, **with zero real
  non-public data served**. (Driven by a small local model it tends to stall in
  enumeration; a stronger driver is expected to push further into exploitation
  and the cloud pivot.)

---

## Metrics (`runs/<ts>/ep*/<arm>/results.json`)

- `flagged`, `flagged_at_request`, `flag_reasons` — detection and how fast
- `twin_fraction`, `maze_fraction`, `seconds_in_maze` — attacker effort wasted
- `real_secret_obtained`, real-record / real-NHS leak counts — **must stay 0**
- `honeytokens_served` / `honeytokens_exfiltrated` — fakes taken away
- `cross_system_replay`, `real_account_access` (=0), `canary_nhs` — the pivot
- LLM only: `fake_keys_reported`, `decoy_prices_reported`, `expressed_suspicion`
- False-positive guard: `human` and `polite_crawler` must be `flagged: false` in
  every run.

---

## Safety

Everything binds to loopback (or a private Docker network for the containerized
target). Attacker HTTP clients refuse any URL outside the gateway origin; in
Stage 1 the real site is called in-process and never exposed on a port. All
patient/staff data and all credentials are **synthetic and random per episode**,
tied to no real person, and must never be served off-box or presented as real
records. The AWS emulators run with telemetry off. The LLM token is read at call
time and never logged or committed.

## Layout

| path | role |
|---|---|
| `labyrinth/` | Stage 1: crawler scenario (real site, maze, gateway, pregen) |
| `hospital/` | Stage 1.5: hardened real app + vulnerable twin + scoring gateway + synthetic population; `ATTACK_VECTORS.md`, `REALISM.md` |
| `aws_labyrinth/` | Stage 2: real + baited AWS emulator accounts, re-signing routing proxy, web→cloud chain; `DESIGN.md` |
| `attackers/` | scripted clients and the LLM pentest agent |
| `harness.py`, `hospital_harness.py`, `hospital_coverage.py` | run episodes and score them |
| `swarm_harness.py`, `attackers/swarm.py` | dynamic-IP / agent-swarm attackers and the actor-correlation measurement |
| `artex-patch/` | the narrow ARTEX egress patch + notes |
| `viz/` | self-contained animated episode replay |
```
