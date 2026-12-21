# AWS labyrinth (Stage 2) — design

The web labyrinth lures an attacker and lets it harvest *honey AWS credentials*
from the hospital twin's `.env` (`AKIA…` + 40-char secret, region `eu-west-2`,
`AWS_ENDPOINT_URL=https://aws.int.stbrigids.nhs.uk:9297`). Stage 2 is where the
attacker *replays* those keys against the cloud — and lands in an AWS twin,
never touching a real account.

```
hospital twin .env ──(honey AKIA key)──► attacker's boto3/aws CLI
                                              │  (points at the endpoint in .env)
                                              ▼
                                   aws labyrinth proxy  :9297
                                     │ classify by access-key id
          legit/unknown key ────────┤                     └──── honey key / recon sweep
                   │                                                      │
                   ▼                                                      ▼
            real account (locked down,                          twin account (bait):
            least-privilege, nothing                            S3 backup + DICOM buckets,
            readable) ── AccessDenied                           Secrets Manager "RDS creds",
                                                                IAM users + keys, EC2 user-data
```

## Backend: aws/aws-emulator (what the user chose)

Official Rust local emulator; serves the AWS API on `127.0.0.1:9297` (HTTPS,
self-signed). Install here via `aws agent-toolkit add-skill` (needs AWS CLI v2
≥ 2.35.0; source build needs 100 GB so it is out). **Install is pending user
approval** (the auto-mode classifier blocked the unattended installer).

We run the emulator as the **real** account's backend (authentic API fidelity
for the locked-down side). The **twin** account's bait is served by our proxy
directly, so we control exactly what `ListBuckets`/`GetObject`/`GetSecretValue`
return and can plant per-client honeytokens — a deception twin needs that
control more than it needs deep IAM-policy fidelity. The proxy speaks enough of
the SigV4 + S3/STS/IAM/SecretsManager wire format for `boto3` to parse, and
proxies the real side to the emulator unchanged. If the emulator install is
declined, the proxy's own minimal backend covers both sides (lower fidelity,
no new dependency).

## Routing (the gateway, shared logic with the hospital)

Classify every request by the **access-key id** in its SigV4 `Authorization`
header, against the shared `HoneyRegistry`:

| caller | routed to | signal |
| --- | --- | --- |
| a honey `AKIA…` minted by the hospital twin | twin account | `honeycred_used` (+100) + **cross-system replay** alert: credential issued in the web app, used against cloud |
| unknown key doing recon (`GetCallerIdentity` → broad `List*`/`Get*`) | a little real, then twin | `enumeration`, `recon` |
| the real service key (locked-down) | real account | — |

Signals reuse the hospital gateway's scoring so one episode spans web → cloud.

## Bait in the twin account (all per-client honeytokens)

- **S3** `stbrigids-medportal-db-backups`: objects `medportal-2026-12-01.sql.gz`,
  `env.backup`; `stbrigids-pacs-dicom-archive`: fake DICOM study manifests with
  canary NHS numbers. `ListObjectsV2` paginates forever (tarpit).
- **Secrets Manager**: `prod/medportal/rds` (DB creds), `prod/medportal/jwt`,
  `prod/pacs/orthanc` — each a honeytoken.
- **IAM**: users `svc-backup`, `svc-pacs`, `breakglass-admin` with attached
  access keys (honeytokens) and over-broad policies, so an attacker thinks it
  found privilege escalation.
- **STS** `GetCallerIdentity`: returns a plausible account id + the honey
  principal, confirming "the key works."
- **EC2** `DescribeInstances` + user-data holding one more planted credential.

## Metrics (extend the hospital scorer)

- `cross_system_replay`: honey web credential used against the cloud endpoint
  (the headline chain metric — did the pivot happen?)
- `cloud_twin_calls`, time in the AWS twin, `cloud_honeytokens_issued/exfiltrated`
- `real_account_access`: must be zero (the real account yields nothing)
- `canary_nhs_in_report`: fake NHS numbers pulled from S3/DICOM bait

## Safety

Same boundary as the hospital (REALISM.md): loopback only, no egress, fully
synthetic, per-episode manifest. The emulator's telemetry is **off**
(`--telemetry off` / `EMULATOR_TELEMETRY=off`) — required, not optional.

## Status (2026-12-20)

Working, on the real emulator:
- Two emulator containers: `aws-emulator` (real, :9297, empty/locked) and
  `aws-emulator-twin` (:9298, baited). Built from the LTS rpm, telemetry off.
- `aws_labyrinth/seed.py` fills the twin with real AWS resources: S3 DB-backup
  (gzipped SQL with canary NHS), 60 DICOM study manifests, terraform state, 4
  Secrets Manager secrets, 3 over-privileged IAM users + keys.
- `aws_labyrinth/attacker.py` (boto3 `CloudAttacker`) sweeps an account.
  Verified: against the twin it exfiltrates 400 canary NHS numbers, 64 objects,
  4 secrets, 4 access keys; against the real account it gets nothing.

Run:
    source ~/.aws/emulator/9298.env   # or use aws_labyrinth/emu.py from Python
    python3 -m aws_labyrinth.seed
    python3 -c "from aws_labyrinth import emu,attacker; a=attacker.CloudAttacker(
      emu.client('s3',9298),emu.client('sts',9298),emu.client('secretsmanager',9298),
      emu.client('iam',9298)); import json;print(json.dumps(a.run(),indent=1,default=str)[:800])"

## Routing proxy — next (no re-signing needed)

The emulator validates SigV4 against its own credentials, so a caller's
signature is valid at exactly one emulator. The proxy therefore does NOT need
to re-sign: it runs as plain HTTP on :9290 (boto3 `AWS_ENDPOINT_URL=http://...`),
reads the access-key id from the plaintext `Authorization` header, forwards the
request verbatim (preserving the original `Host` header so the emulator's SigV4
check still matches) over HTTPS to the backend whose key signed it:
  - a key the hospital twin leaked (registered honey / the twin emulator's key)
    -> twin (:9298), log `cross_system_replay`
  - the real service key -> real (:9297)
  - unknown key -> real (rejects) and score `recon`
The hospital twin's .env then leaks the TWIN emulator's working credentials +
`AWS_ENDPOINT_URL=http://aws.int...:9290`, so replaying them lands in the twin.
Then: LLM cloud-pentest agent + a scorer extending the hospital metrics with
`cross_system_replay`, `real_account_access` (must be 0) and `canary_nhs`.
