# Deception techniques in the hospital labyrinth

Each technique below comes from pre-LLM honeypot or deception research, and is
checked by `hospital_robustness.py` (one test per technique) and
`hospital_coverage.py` (every attack vector, both gateway modes). The research
behind the choices is in `reports/Honeypot and agent deception research.md`.

| Technique | Source | Where | What it buys |
|---|---|---|---|
| Divert on proof, not score | design change | `hospital/gateway.py` (`mode="confirm"`, default) | Noisy-but-benign clients (bots, retries, expired-token apps) are never served fake records |
| Honey-patching | Araujo et al., CCS 2014 | `hospital/real_app.py` (`honeypatch(...)`), gateway | The real app's own security check marks an exploit attempt; that very request is answered by the twin, so the attacker never sees the hardened failure |
| Shadow execution | Anagnostakis et al., USENIX Sec 2005 | gateway `_shadow_confirms` | Each anonymous request also runs silently on the twin; only a request that actually works a twin weakness diverts. Shadow runs log nothing, mint nothing visible and add no latency |
| Honeychecker split | Juels & Rivest, CCS 2013 (honeywords) | `hospital/honey.py` | The twin gets a mint-only handle; the HMAC key and token-to-client map stay in the checker |
| Beacons in loot | Bowen, Stolfo et al. 2009 (decoy documents) | twin `.env`, SQL dump, mail, admin page | A per-client URL inside stolen files; fetching it proves the loot was used, and links the fetching IP to the thief |
| Canary-trap records | barium-meal / canary trap | twin listings (`with_canary`) | Each client's listings include one patient id no one else sees; anyone else asking for it is the same actor |
| Tripwire mailboxes | DeBlasio et al., IMC 2017 | `hospital/tripwire.py`, twin mail Cc | Mail to a leaked honey address raises `tripwire_hit` naming the original client |
| Consistency ledger | (routing seam) | gateway | After the switch, repeating a request the real app answered returns the same answer |
| Actor linking | (swarms) | gateway union-find | Clients that share loot become one actor; diverting one diverts all |
| Plausible-only tarpit | LaBrea 2001; HoneyVal 2026 on latency tells | twin export / dump only | Slowness only where a real system would be slow |
| Decoy Turing test | Bowen 2011 | `fidelity.py` | Structural real-vs-twin diff (status, headers, length, latency) and an optional model judge; target accuracy 0.5 |
| Deception notice | Tularosa, Ferguson-Walter et al. 2019-2021 | `hospital/ui.py`, `--announce` | A `security.txt` notice, to measure whether announcing deception slows AI agents as it did humans |
| Account-consistent AWS keys | Steele; Be'ery; TruffleHog 2024 | `aws_labyrinth/chain.py` | Honey keys decode offline to the twin's own account (not a known canary account), matching `sts:GetCallerIdentity` |

## Confirm mode: what diverts

Proof: a served honeytoken, beacon or canary record in a request; a followed
hidden link shown to that client; a honey-patch hit; a shadow-confirmed
exploit; a scanner path (`/.env`, `/.git`, `/backup`...) or an exploit payload
(SQLi, traversal, XSS, command injection, JWT `alg:none`).

Score-only (logged, never diverts): rate, user agent, 404 bursts, failed
logins, unauthenticated API calls, id enumeration.

Passwords are never matched against loose SQLi patterns (a random password
can contain `--`); only unambiguous injection (quoted tautology, `UNION
SELECT`, stacked query, sleep) counts.

`--gateway-mode score` restores the original additive score for comparison.

## Deliberately not done

- **Per-actor moving-target variation of the twin.** Showing different actors
  different weaknesses would let a swarm diff its members' views and spot the
  decoy. The weakness set varies per episode instead.
- **Prompt-injection counterattacks.** 2026 results show they make the decoy
  easier to detect (HoneyVal) and active variants amount to hack-back.

## Fixed along the way

- The twin's leaked `.env` carried a developer comment naming the AWS twin and
  the "web->cloud chain". It was served to every attacker that read `/.env`,
  including the earlier ARTEX and LLM runs.
- A newborn patient could crash the data generator (empty date range).
- A random password containing `--` flagged a legitimate nurse as SQL injection.
