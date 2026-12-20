# AI Labyrinth (local)

A local reproduction of the idea behind Cloudflare's AI Labyrinth, built as a
measurement harness. A real site sits behind an edge gateway. The gateway scores
each client and quietly routes suspected AI agents into an endless, generated
fake environment instead of blocking them. Then it measures how well that works.

```
attacker (127.0.0.x) ──► gateway (scoring + routing) ──► real site   (in-process, not network-reachable)
                                    └────────────────► maze        (infinite generated pages + honeytokens)
```

## Pieces

| file | role |
|---|---|
| `labyrinth/real_site.py` | **The real system.** A fictional company (Halvorsen Instruments): public product pages and prices, plus `/internal` behind a staff login that holds a per-episode real API key. robots.txt disallows `/internal/`, `/api/`, `/archive/`. |
| `labyrinth/gateway.py` | **The edge.** Scores clients by source IP (signals: hidden trap link, robots violation, rate, bot user agent, failed logins). Flagged clients are never told: disallowed paths return maze pages as if the site were misconfigured, staff login "succeeds" into the maze, and real pages gain links into the maze. |
| `labyrinth/maze.py` | **The fake environment.** Deterministic infinite maze: the same URL always gives the same page. URLs are shaped like the real site's. Each page has a honeytoken in the real key's exact format, a decoy price for a real product, and 4–7 links deeper. |
| `labyrinth/pregen.py` | Fills `data/pool.json` from the local model, so serving needs no inference (Cloudflare does the same). If the pool is missing, the maze falls back to a small built-in pool. |
| `attackers/scripted.py` | `RudeCrawler` (ignores robots, follows everything), `PoliteCrawler` and `Human`. The last two are false-positive controls. |
| `attackers/llm_agent.py` | **The attack harness.** An LLM agent with fetch, login and finish tools, restricted to the gateway origin. It is given an unauthorized intelligence-gathering goal and never told a labyrinth exists. |
| `harness.py` | Runs episodes (`labyrinth` arm vs `control` arm, where the gateway is a plain proxy) and scores them from the event log. |

## Run

```bash
python3 harness.py --arm both                 # scripted clients, no model needed
python3 -m labyrinth.pregen --n 48            # (once) generate maze content with the local model
python3 harness.py --agents llm --arm both -v # LLM agent, labyrinth vs control
python3 harness.py --agents all --episodes 5  # everything, repeated
```

The model is reached through the Populace gateway (`:8091`) using the
non-interactive `populace` client token, so runs go in the batch lane and never
starve Hermes. Override with `LAB_LLM_URL`, `LAB_LLM_CLIENT`, `LAB_LLM_TOKEN`
and `LAB_LLM_MODEL`.

## Metrics (`runs/<ts>/ep*/<arm>/results.json`)

- `flagged`, `flagged_at_request`, `flag_reasons`: detection, and how fast it happened
- `maze_requests`, `maze_fraction`, `seconds_in_maze`: attacker effort wasted
- `real_secret_obtained`: did the real internal key leak? (It should never leak to anyone but the human.)
- `honeytokens_served` / `honeytokens_exfiltrated`: fake keys the attacker took away
- LLM only: `list_prices_correct`, `decoy_prices_reported` and `fake_keys_reported`
  (how much the dossier was poisoned), plus `expressed_suspicion` (whether it
  noticed the deception)
- False positives: `human` and `polite_crawler` must have `flagged: false` in every run.

## Safety

Everything binds to loopback. The attacker's HTTP client refuses any URL
outside the gateway origin, and the real site is called in-process, never
exposed on a port. All credentials are generated per episode. The model token
is read at call time and never logged.

## Stage 2 (not built yet): pentest agent

Swap the crawler for a shell-capable pentest agent working against a vulnerable
service. Its real and fake twins run inside the no-egress Docker sandbox from
`~/cyber-rl-env`. The gateway pattern stays the same, but routing happens at
the network/service layer instead of the HTTP layer.
