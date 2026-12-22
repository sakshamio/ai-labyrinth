# Classic Honeypot / Cyber-Deception Research and Attacker Honeypot Detection

Scope: established honeypot and deception literature and its lessons, written for a redesign of a web-app deception system (a scoring gateway that diverts suspected attackers from a hardened hospital web app to a vulnerable "twin" with per-client honeytokens, plus a web-to-cloud pivot via honey AWS keys). Research date: 2026-12-21. Where a claim comes from a vendor or founder, it is marked **[vendor claim]**. Where it comes from a controlled study or measurement, it is marked **[measured]**.

## 1. Honeypot taxonomy and documented lessons (low/medium/high interaction, honeynets, web honeypots)

### Takeaway
The standard taxonomy groups honeypots by interaction level. Low- and medium-interaction honeypots emulate protocols, and high-interaction honeypots are real systems. The main lesson from 20 years of deployments is that emulators ship with default content, banners, credentials and certificates that never get changed, and those defaults make them easy to identify. A cloned, real-code "twin", as in the user's design, is in effect a high-interaction honeypot. It avoids most emulation tells but costs more to run.

### Cited Findings
- **Foundational definition.** Spitzner (ACSAC 2003, "Honeypots: Catching the Insider Threat") defines a honeypot as "an information system resource whose value lies in unauthorized use of that resource". A honeypot gets its value from threats interacting with it — [Spitzner, ACSAC 2003](https://Acsac.org/2003/papers/spitzner.pdf)
- **Taxonomy and why honeypots have low false positives.** Srinivasa, Pedersen and Vasilomanolakis (Aalborg, arXiv Sept 2021) describe the classes:
  - low- and medium-interaction honeypots emulate protocols, and high-interaction honeypots "describe real world systems";
  - high-interaction honeypots "are too expensive to maintain and significantly less used";
  - honeypots have "a very low number of false positives" because "any communication towards a honeypot is considered hostile".
  — [Srinivasa et al., "Gotta catch 'em all", arXiv:2109.10652, 2021](https://arxiv.org/pdf/2109.10652)
- **Representative emulators** — [Srinivasa et al. 2021](https://arxiv.org/pdf/2109.10652):
  - SSH/Telnet: Kippo, Cowrie
  - HTTP: Glastopf
  - FTP/SMB: Dionaea, HosTaGe
  - ICS (Modbus/S7): Conpot, HosTaGe
- **Web-honeypot lineage (MushMush project):**
  - SNARE is the successor to the Glastopf web sensor. Glastopf is "no longer actively developed".
  - SNARE builds the attack surface, including cloning existing web pages into attack surfaces. It forwards requests to TANNER, which evaluates them and decides how SNARE should respond.
  - TANNER "uses multiple application vulnerability type emulation techniques" and supplies "dorks" for luring.
  — [mushorg/snare GitHub](https://github.com/mushorg/snare); [SNARE quick start](https://snare.readthedocs.io/en/latest/quick-start.html); [TANNER listing](https://awesome.ecosyste.ms/projects/github.com%2Fmushorg%2Ftanner)
- **Lesson: most deployed honeypots run default configurations.** Srinivasa et al. found that "the majority of the detected honeypots are running with default configurations that make primitive fingerprinting techniques like static http-content very successful". Web-emulating honeypots "offer limited content by default" **[measured]** — [Srinivasa et al. 2021](https://arxiv.org/pdf/2109.10652)
- **Lesson: deployments are rarely patched.** In Vetterl and Clayton's scan, 27% of honeypots had not been updated in the previous 31 months, and only 39% included improvements from 7 months earlier **[measured]** — [Vetterl & Clayton, WOOT 2018](https://www.usenix.org/conference/woot18/presentation/vetterl)
- **Lesson: emulators behave differently from the real systems they copy.** Honeypots use standard libraries for large parts of the transport layer, and those libraries "were never intended to provide identical behaviour to the systems being impersonated" — [Vetterl & Clayton 2018 (Light Blue Touchpaper summary)](https://www.lightbluetouchpaper.org/?p=8783)

### Inferences
- A twin built from the real application's code and data model is a high-interaction design. It removes the "limited default content" and "library-level protocol deviation" tells that expose Glastopf, SNARE, Cowrie and similar tools. The cost is maintenance: the twin has to track the real app's releases, or it becomes the "outdated honeypot" that Vetterl and Clayton measured.
- SNARE/TANNER is the closest published analogue to the user's gateway-plus-twin split: a sensor serves cloned pages, and a back end decides on responses. Its weakness was generic, cloned content, not the architecture.

### Gaps
- I did not retrieve primary Honeynet Project documents, such as the "Know Your Enemy" series, Spitzner's 2002 book, or Gen I/II/III honeynet papers. I also did not retrieve the T-Pot or Conpot docs. Their documented lessons on data control (containing outbound attacks from a compromised honeypot) and data capture are standard knowledge, but they are not cited here.
- Research versus production honeypots (Spitzner's distinction) is not separately sourced in these notes.

## 2. Honeytokens, Canarytokens, Thinkst Canary, and AWS canary keys

### Takeaway
Honeytokens detect intrusions through possession: no legitimate party should ever use the token, so any use is an alert. Their weak point is that attackers can now check whether a token is a canary before using it.

AWS canary keys can be identified offline, because the AWS account ID is encoded in AKIA-style key IDs and the account IDs that Thinkst's free canarytokens.org service uses have been enumerated publicly (TruffleHog, Feb 2024). Thinkst's response has been to:
- close blind-use paths through the 2022 "Safety Net";
- keep paid and self-hosted tokens in accounts that are not on public lists;
- from Sept 2025, deploy decoys inside the customer's own AWS account.

### Cited Findings
- **Honeytoken concept.** Honeytokens are fictitious records, such as a fake medical record, whose value "lies in their abuse, not their use". Symantec described one as "a honeypot that is not a computer" — [Wikipedia: Honeytoken](https://www.wikipedia.org/wiki/Honeytoken); [Symantec "Honeytokens: the other honeypot"](https://www.symantec.com/connect/articles/honeytokens-other-honeypot)
- **Honeywords** (Juels & Rivest, ACM CCS 2013):
  - Each account stores several decoy passwords alongside the real one.
  - A separate, hardened "honeychecker" knows which entry is real and raises an alarm if a honeyword is submitted.
  - Decoys must be indistinguishable from real passwords.
  This pattern of per-entity decoys plus a separate oracle that knows which is real fits per-client honeytokens directly — [Juels & Rivest 2013 PDF](https://www.arijuels.com/wp-content/uploads/2013/09/JR13.pdf); [MIT DSpace](https://dspace.mit.edu/handle/1721.1/90627)
- **Original AWS API key Canarytoken (Thinkst, Sept 2017).** It "creates a new user with no privileges on the AWS account, generates AWS API keys for that user" and alerts through CloudTrail — [Thinkst blog, 2017](https://blog.thinkst.com/2017/09/canarytokens-new-member-aws-api-key.html)
- **Blind-API gap and "Safety Net" (Thinkst, Feb 2022):**
  - The problem: some AWS APIs do not log to CloudTrail. If one of those also reveals account details in its error response, an attacker can validate a key, and possibly tell it is a canary, without triggering an alert. AWS was "slow to fix them".
  - The fix: a scheduled Lambda compares IAM credential-report "last used" times against CloudTrail, and alerts when the credential report shows a use that CloudTrail missed.
  - The limits: the report refreshes only every ~4 hours, and it records no API name and no source IP.
  - Thinkst's argument: use of a key on a blind API is itself a strong sign of deliberate evasion.
  — [Thinkst "A Safety Net for AWS Canarytokens", Feb 2022](https://blog.thinkst.com/2022/02/a-safety-net-for-aws-canarytokens.html)
- **Account-ID lookup through the AWS API.** `sts:GetAccessKeyInfo` returns the account ID that owns a given access key ID — [AWS STS API docs](https://docs.aws.amazon.com/STS/latest/APIReference/API_GetAccessKeyInfo.html)
- **Offline account-ID decoding:**
  - For new-generation key IDs, the account ID is encoded in the key: Base32-decode it, then shift bits.
  - Aidan Steele first discovered this, and Tal Be'ery later improved it.
  - It does not work for old-format key IDs.
  - An offline decode leaves no trace, whereas the STS call is logged.
  — [Hacking the Cloud: get account ID from keys](https://hackingthe.cloud/aws/enumeration/get-account-id-from-keys/); [WithSecure Labs bitwise analysis](https://labs.withsecure.com/publications/a-bitwise-analysis-of-aws-access-key-identifiers); [Truffle Security research post](https://trufflesecurity.com/blog/research-uncovers-aws-account-numbers-hidden-in-access-keys)
- **TruffleHog canary detection (Truffle Security, page dated Feb 21, 2024):**
  - Method: they sampled ~500 canarytokens.org keys from public GitHub and called `GetCallerIdentity` on them. That call does alert the token owner.
  - Result: the keys belonged to only ~6–7 unique AWS accounts.
  - TruffleHog now decodes the account ID from a key offline and matches it against that list, so canaries are flagged without being triggered (PR #2500).
  - They note that Thinkst's paid and self-hosted offerings are not covered, and that Thinkst probably rotates accounts because AWS limits keys per account.
  - Their argument for publishing: attackers would find the method on their own.
  — [Truffle Security "canaries"](https://trufflesecurity.com/canaries)
- **Other secret scanners now refuse to live-verify keys they recognise as canaries.** keyhog's docs call a canary "a tripwire", where any live verification alerts whoever planted it — [keyhog-core aws.rs](https://docs.rs/keyhog-core/latest/src/keyhog_core/aws.rs.html)
- **AWS Infrastructure Canarytoken (Thinkst, Sept 15, 2025):**
  - Ships as a Terraform module that runs *in the customer's own account*.
  - Creates decoy DynamoDB tables, S3 buckets, SSM parameters, Secrets Manager secrets and SQS queues, and forwards CloudTrail events for them.
  - Decoy names come from a name-only inventory of the customer's real resources plus LLM (Gemini) suggestions, "to make the decoys blend in".
  — [Thinkst blog, Sept 2025](https://blog.thinkst.com/2025/09/introducing-the-aws-infrastructure-canarytoken.html)
- **How fast leaked keys are tested** (Tsouvalas & Nikiforakis, Stony Brook, ACM paper, reported Nov 2026) **[measured]**:
  - Setup: 300 honeypot container images across 8 public registries, carrying monitored AWS, OpenAI and Anthropic keys.
  - Fastest AWS key test: 7.86 s after publication.
  - Nearly every bot started with `GetCallerIdentity`.
  - About half of the scanning IPs stopped after that validity check, and only ~6% went on to sustained resource use.
  — [Malwarebytes summary, Nov 24 2026](https://www.malwarebytes.com/blog/ai/2026/11/a-bot-tested-an-aws-key-within-8-seconds-of-exposure) (secondary source; the primary ACM paper was not retrieved)
- **Thinkst Canary's design philosophy:**
  - Alert only on interaction: "One alert. When it matters!"
  - Claimed "nearly 0 false positives" **[vendor claim]**.
  - Founder Haroon Meer has said customers with hundreds of Canaries get "four alerts a year" **[vendor claim; no independent audit found]**.
  - Each Canary typically imitates exactly one host.
  — [canary.tools](https://canary.tools); [Changelog podcast #557](https://changelog.com/podcast/557); [CSO Online](https://www.csoonline.com/article/3048845/this-honeypot-proves-ux-is-essential-to-security-solutions.html); [Thinkst blog 2019](https://blog.thinkst.com/2019/09)

### Inferences
- **The honey AWS keys must not live in a known canary account.**
  - A key whose embedded account ID matches canarytokens.org's accounts will be flagged offline by TruffleHog and similar tools. A careful attacker never calls AWS with it, so there is no alert and the cloud pivot fails silently.
  - Use dedicated, freshly created AWS accounts that look plausibly owned by the hospital. Ideally use accounts inside the org's AWS Organization or the real account, following the 2025 Thinkst direction.
  - Rotate the accounts if they are ever published.
- **Expect `GetCallerIdentity` as the first call and treat it as the main tripwire.** Many attackers stop there, so the alert has to fire on that first call. Do not wait for "real" use.
  - Hypothesis to validate: if the goal is longer engagement rather than detection, a honey IAM principal could expose plausible but scoped-down permissions. The Stony Brook result suggests scanners check permissions first.
- **Close blind spots** with a credential-report reconciliation like Thinkst's Safety Net, or equivalent.
- **Per-client honeytokens map onto the honeyword/honeychecker model.** Keep the token-to-client mapping on a separate hardened component, so the twin itself never holds the "which token is which client" oracle.

### Gaps
- I did not find any Thinkst public statement replying directly to the TruffleHog canary-account enumeration. Thinkst's mitigations (paid/self-hosted accounts, the 2025 in-account infra token) are inferred from Truffle's text and Thinkst's later product.
- I did not retrieve Spitzner's 2003 "Honeytokens: The Other Honeypot" text directly. The Symantec link is the article, but I fetched only a summary.
- The exact Truffle publication date is ambiguous: the page header says Feb 21, 2024, and the page metadata differs.

## 3. Honeypot fingerprinting and detection by attackers

### Takeaway
Fingerprinting of low- and medium-interaction honeypots is solved at Internet scale. One packet, or one handshake plus one packet, is enough, and active multi-stage probing found 100% of instances in one 2021 study. The most common tells are:
- default static content, banners, credentials and TLS certificates;
- protocol and library deviations from the impersonated software;
- context mismatches, such as ICS devices hosted in the cloud;
- stale, unpatched honeypot versions.

Researchers recommend removing the cheap, automatable tells rather than aiming for perfect indistinguishability. They also say that "low and medium interaction honeypots can always be identified upon continuous interaction".

### Cited Findings
- **Vetterl & Clayton, "Bitter Harvest" (USENIX WOOT, Aug 2018)** **[measured]**:
  - A generic method fingerprints low- and medium-interaction honeypots "with just one packet", with an equal error rate of 0.0183.
  - It found 7,605 honeypot instances on 6,125 IPv4 addresses: 2,779 SSH, 1,166 Telnet and 3,660 HTTP.
  - It identifies Kippo, Cowrie, Glastopf and others from the TCP handshake plus usually one more packet.
  - Root cause: the transport-layer libraries that honeypots reuse.
  — [USENIX WOOT'18 page](https://www.usenix.org/conference/woot18/presentation/vetterl); [paper PDF](https://www.cl.cam.ac.uk/%7Eamv42/papers/vetterl-clayton-bitter-harvest-woot-18.pdf); [slides](https://www.cl.cam.ac.uk/~amv42/papers/vetterl-clayton-bitter-harvest-woot-18-slides.pdf)
- **Follow-up.** Vetterl, Clayton and Walden studied outdated honeypots ("Counting outdated honeypots", WTMC 2019) — [slides](https://www.cl.cam.ac.uk/~amv42/papers/vetterl-clayton-walden-counting-outdated-honeypots-wtmc-19-slides.pdf)
- **Srinivasa, Pedersen & Vasilomanolakis, "Gotta catch 'em all" (arXiv, Sept 22 2021)** **[measured]**:
  - Scale: scanned 2.9 billion IPv4 addresses and found 187M with relevant ports open. They identified 21,855 honeypots across 9 implementations: Amun, Conpot, Cowrie, Dionaea, Gaspot, Glastopf, Kippo, MTPoT and Nepenthes.
  - Coverage: third-party "metascan" techniques (Shodan and similar) revealed only 33.9% of them, while their multistage probe framework detected 100%.
  - New techniques: a protocol-handshake fingerprint, a static TLS certificate check (for example Dionaea's default hard-coded certificate), and an FQDN check.
  - Context check: ICS-protocol services (Modbus/502, S7) on cloud-provider IPs are "likely a honeypot because ICS are physical devices".
  - Ambiguity of "too vulnerable": SSH/FTP hosts accepting default credentials (root/root, admin/admin) were "either vulnerable devices with default logins or high-interaction honeypots".
  — [arXiv:2109.10652](https://arxiv.org/pdf/2109.10652)
- **Recommended countermeasures (Srinivasa et al. 2021, §4):**
  - Low and medium honeypots "can always be identified upon continuous interaction and response analysis", so aim to reduce "fingerprinting vulnerabilities that can easily be automated".
  - Make honeypots "self-aware and dynamic", with non-static parameters.
  - Use regularly maintained protocol libraries.
  - Compare responses against a real system and fix the differences.
  - Avoid default configurations.
  - Use moving target defense against static IP blocklisting.
  - Don't host ICS honeypots in the cloud.
  - They also argue that Shodan, Censys and similar services should restrict their honeypot-labelling APIs, because malware can query "is this IP a honeypot?" before contacting a host.
  — [arXiv:2109.10652](https://arxiv.org/pdf/2109.10652)
- **Malware blocklists.** Modern malware such as Hide'n Seek ships hard-coded blocklists of IPs, for example those belonging to security agencies, to avoid honeypots — [Srinivasa et al. 2021](https://arxiv.org/pdf/2109.10652)
- **Shodan Honeyscore:**
  - Proprietary; returns a score in {0, 0.3, 0.5, 0.8, 1} or NA.
  - Its developer says it was built from "defining characteristics of known honeypots".
  - Known triggers include cloud hosting and honeypot strings in FTP/Telnet banners.
  - Reported precision: ~70.3% at a threshold of ≥0.5. This figure comes from search-result snippets attributed to academic ICS honeypot studies, and I could not confirm which paper it came from.
  - Reported as weak at spotting Glastopf and Amun.
  — [Srinivasa et al. 2021](https://arxiv.org/pdf/2109.10652); [honeyscore.shodan.io](https://honeyscore.shodan.io); [Rapid7 Metasploit module](https://www.rapid7.com/db/modules/auxiliary/gather/shodan_honeyscore/); [Time-to-Lie ICS ICMP fingerprinting, arXiv:2410.17731 (Oct 2024)](https://arxiv.org/pdf/2410.17731)
- **Recent work continues.** "Time-to-Lie" (arXiv, Oct 2024) identifies ICS honeypots through ICMP behaviour, which shows that timing and protocol-stack fingerprinting is still active research — [arXiv:2410.17731](https://arxiv.org/pdf/2410.17731)

### Inferences
- **The tells that matter most for a web twin, roughly in priority order:**
  1. Response differences between the real app and the twin: headers, TLS certificate, JA3S/JA4S fingerprint, HTTP/2 settings, error pages, timing, asset hashes, build IDs.
  2. Context mismatches. An attacker who reached the real site should not see a sudden change in IP, ASN or cloud provider, cert chain, or session behaviour.
  3. Static or default seeded data reused across clients or deployments.
  4. "Too vulnerable" — vulnerabilities inconsistent with the hardened app the attacker has already probed.
  5. Staleness of the twin relative to the production app.
- **Serving both apps through the same front-end** (same IP, TLS termination and HTTP stack) removes most of the network- and transport-layer tells that the Bitter Harvest and Srinivasa work exploited. That leaves application-layer consistency as the main risk.
- **Divert at the moment of an exploit attempt.** A sudden switch from hardened to vulnerable behaviour for the same client is itself a tell: the client saw the hardened response before diversion. The honey-patch approach in Section 5 handles this by diverting at the exploit attempt itself. The alternative is to divert before the attacker's first observation, which is not possible with score-based routing.
- **Per-client randomisation** of seeded data and tokens follows the authors' "non-static parameters" recommendation and defeats cross-deployment comparison.

### Gaps
- I found no peer-reviewed study specifically measuring the "too vulnerable" tell for *web-application* honeypots, or detection of high-interaction web twins. Most fingerprinting literature targets low- and medium-interaction SSH, Telnet, HTTP and ICS emulators.
- Shodan's Honeyscore method is undisclosed. Its accuracy figures come from third parties.
- I did not retrieve papers on TLS/JA3 fingerprinting specifically targeting honeypots.

## 4. Deception theory, frameworks, and evidence of effectiveness

### Takeaway
The frameworks are MITRE Engage (2022, which replaced Shield), the game-theoretic taxonomies (Pawlick, Colbert & Zhu), and "deception in depth" (NIWC/NPS, 2024). The strongest empirical evidence is the Tularosa Study: 130+ professional red teamers in a controlled experiment.

Its USENIX Security 2021 analysis found that decoys reduced attacker forward progress. Decoys *combined with telling attackers deception was present* had the largest effect. Knowing about deception did not reduce its effectiveness, and in fact increased it.

### Cited Findings
- **MITRE Engage:**
  - Launched March 2, 2022 as "a framework for communicating and planning cyber adversary engagement, deception, and denial activities" (beta from 2021).
  - Replaced MITRE Shield, which was archived and is no longer supported.
  - Maps to ATT&CK and is intended as a strategic and planning guide rather than a technique database.
  — [MITRE press release, Mar 2022](https://www.mitre.org/news/press-releases/mitre-launches-engage-framework-to-defend-against-cyber-attacks); [MITRE impact story](https://www.mitre.org/news-insights/impact-story/mitre-engage-framework-and-community-cyber-deception); [Shield updates page](https://shield.mitre.org/resources/updates); [CSO Online](https://www.csoonline.com/article/3666054/mitre-engage-a-framework-for-deception.html)
- **Game-theoretic taxonomy.** Pawlick, Colbert & Zhu, "A Game-Theoretic Taxonomy and Survey of Defensive Deception for Cybersecurity and Privacy" (arXiv 2017; published 2019):
  - Surveys 24 game-theory papers.
  - Defines six deception types: perturbation, moving target defense, obfuscation, mixing, honey-x, and attacker engagement.
  - Distinguishes them by private information, actors, actions and duration.
  — [arXiv:1712.05441](https://arxiv.org/pdf/1712.05441); [NSF PAR copy](https://par.nsf.gov/servlets/purl/10168025)
  - It was expanded into the Springer book *Game Theory for Cyber Deception* — [Springer](https://www.springer.com/us/book/9783030660642)
  - A later survey covers game-theoretic and ML-based deception — [arXiv:2101.10121 (2021)](https://arxiv.org/pdf/2101.10121)
- **Deception in depth.** Landsborough, Rowe, Nguyen & Fugate (NIWC Pacific / NPS; WiP, dated April 2024, arXiv Dec 2024):
  - Proposes network, host and data layers of deception.
  - Uses "two-sided deception": make honeypots look real *and real systems look fake*.
  - Combines deception with moving target defense "to randomize the attacker experience, causing delays, forcing repeated work, and creating anxiety".
  - Notes that "honeypots… are often easy to detect and ignore".
  - It is a work in progress with no evaluation results yet.
  — [arXiv:2412.16430](https://arxiv.org/pdf/2412.16430)
- **Tularosa Study design** (Ferguson-Walter et al., HICSS 2019):
  - Over 130 professional red teamers did a two-day network penetration test.
  - It used a 2×2 design: decoys present or absent, and participants informed or uninformed that deception might be present.
  - It collected questionnaires, cognitive tasks and physiological data.
  — [HICSS 2019 / ScholarSpace](https://scholarspace.manoa.hawaii.edu/items/f05182cc-6460-410e-a750-e7c17f674be1); [Sandia record](https://www.sandia.gov/research/publications/details/the-tularosa-study-an-experimental-design-and-implementation-to-quantify-th-2019-01-01/)
- **Tularosa results** (Ferguson-Walter, Major, Johnson & Muhleman, "Examining the Efficacy of Decoy-based and Psychological Cyber Deception", USENIX Security 2021) **[measured]**:
  - **Decoy setup:** 25 Windows and 25 Linux decoys, which were lightweight and non-interactive, with all exploits failing. They "dazzled" (added many hosts), mimicked real assets, and invented extra unexploitable vulnerabilities.
  - **Decoys targeted:** Present-Informed participants targeted more decoys with Metasploit RHOST than Present-Uninformed participants (mean 3.42 vs 1.7; p = 0.004).
  - **Time to first real target:** Uninformed participants were faster (128.6 vs 174.6 min; p = .072, a trend only).
  - **EternalBlue module loads:** more in Absent conditions than Present conditions (17.3 vs 4.6; p = .046).
  - **EternalBlue IDS alerts against real hosts:** Absent 3.89 vs Present 1.88 (p = .014). By condition: Absent-Uninformed 3.87, Absent-Informed 3.82, Present-Uninformed 2.90, Present-Informed 0.87. Present-Informed made the least forward progress.
  - **Real admin account:** fewer Present-Informed participants attempted to use it.
  - **Conclusion:** decoys plus the information that deception is present "has the greatest impact on cyber attack behavior".
  — [USENIX Sec'21 page](https://www.usenix.org/conference/usenixsecurity21/presentation/ferguson-walter); [PDF](https://www.usenix.org/system/files/sec21-ferguson-walter.pdf)
  - Caveat: the authors note that the study emulated only "the most generic features of decoy systems". High-interaction features, such as permitting exploits to succeed on decoys, were not tested, and the authors *assume* those would be more effective — [same PDF](https://www.usenix.org/system/files/sec21-ferguson-walter.pdf)

### Inferences
- **Telling attackers deception exists is not self-defeating.** The Tularosa evidence suggests that a public "this organization uses deception" posture adds friction rather than giving the game away. That is relevant if the ai-labyrinth repo is public: knowledge that a twin exists may still slow attackers, provided per-instance details are not fingerprintable.
- **The user's twin goes beyond what Tularosa tested.** It lets exploits succeed on the decoy, which the study did not test. Its effect on humans is plausible but not empirically established by Tularosa.
- **Two-sided deception and moving target defense** suggest a further step: make the *real* hardened app present some decoy-like ambiguity, such as fake endpoints or honeytokens. Then "this looks like a honeypot" stops being a reliable signal for the attacker.
- **Mapping to MITRE Engage** (for example Lures, Decoy Artifacts and Pocket Litter, and Network Manipulation) gives a shared vocabulary for writing up the design.

### Gaps
- I did not retrieve the Engage matrix contents (specific activity IDs).
- I found no controlled human-subject studies after 2021 comparable to Tularosa. Effectiveness evidence against *automated or LLM* attackers is outside this note's scope and is probably covered by other researchers.
- I found no independent, measured ROI studies of commercial deception platforms. Vendor figures are marketing claims.

## 5. Digital twin / shadow environments and honey-patching (diverting attackers to decoys)

### Takeaway
Honey-patching (Araujo, Hamlen et al., ACM CCS 2014) is the canonical academic precedent for the user's design. When a patched vulnerability's check detects an exploit attempt, the connection is transparently redirected to an *unpatched decoy* where the attack succeeds, and the decoy is seeded with disinformation. Its central insight is to divert at the point of exploit detection. That keeps the "failed vs. succeeded" signal ambiguous to the attacker.

### Cited Findings
- **The honey-patch idea.** Araujo, Hamlen, Biedermann & Katzenbeisser, "From Patches to Honey-Patches: Lightweight Attacker Misdirection, Deception, and Disinformation" (ACM CCS 2014, Scottsdale, Nov 2014):
  - Reformulates security patches into honey-patches that "offer equivalent security but that frustrate attackers' ability to determine whether their attacks have succeeded or failed".
  - On exploit detection, the system redirects the attacker to "an unpatched decoy, where the attack is allowed to succeed". The decoy runs monitoring and holds "deceptive files that disinform attackers".
  — [DOI 10.1145/2660267.2660329](https://doi.org/10.1145%2F2660267.2660329); [ATHENE record](https://www.athene-center.de/en/research/publications/from-patches-to-honey-patches-lightweight-attacker-1607)
- **Follow-on work by the same group (UT Dallas):**
  - Honey-patching uses lightweight process/container forking, so the attacker session continues seamlessly in the decoy.
  - "Honey-patches mislead attackers into believing that failed attacks… were successful."
  - Later work uses the decoy-collected attack traces to train intrusion detectors.
  — [Araujo & Hamlen CSET 2015](https://personal.utdallas.edu/~hamlen/araujo15cset.pdf); [Araujo 2016 thesis](https://www.utdallas.edu/~hamlen/araujo16thesis.pdf); [Araujo et al. book chapter 2016](https://personal.utdallas.edu/~hamlen/araujo16chapter.pdf); [HICSS 2021](https://personal.utdallas.edu/~hamlen/araujo21hicss.pdf); [JISA 2021](https://www.utdallas.edu/~hamlen/araujo21jisa.pdf)
  - Note: the forking mechanism and the use of decoy data for training are drawn from those follow-up papers' titles and abstracts. I did not read their full texts in this session.
- **Cloned web surfaces.** SNARE clones real web pages into honeypot attack surfaces, and TANNER decides vulnerability-emulating responses. This is a lower-fidelity relative of the twin approach — [SNARE quick start](https://snare.readthedocs.io/en/latest/quick-start.html); [mushorg/snare](https://github.com/mushorg/snare)
- **Blending decoys into the real environment** with LLM-generated names (Thinkst AWS Infrastructure Canarytoken, Sept 2025) is the 2025 vendor version of the "twin realism" problem — [Thinkst blog](https://blog.thinkst.com/2025/09/introducing-the-aws-infrastructure-canarytoken.html)

### Inferences
- **The gateway should route on detected exploit attempts, not only on suspicion scores.**
  - Honey-patching routes *at the exploit attempt*, so the attacker never sees the hardened failure response and the switch is invisible.
  - Score-based diversion before an exploit risks two failures: a client that is diverted mid-session can notice inconsistencies between what it saw before and after, and false positives send legitimate hospital users into a fake environment.
  - Hybrid hypothesis: score-based diversion for clearly malicious clients, plus honey-patch-style per-request diversion at known vulnerability checks. Session state must be migrated so the twin is consistent with what the client has already seen.
- **The twin's state must be a forked copy of what the client observed**: same user session, same record IDs, consistent timestamps. A generic seeded dataset is not enough. This is the "fork at the point of detection" lesson.
- **Use disinformation files carrying per-client honeytokens**, such as the fake AWS keys in config files, which is the Araujo pattern. Keep the honey AWS accounts out of public canary lists (see Section 2).

### Gaps
- I did not read the full evaluation of the 2014 CCS paper. Overhead numbers and the exact Apache/OpenSSL case studies (for example Shellshock and Heartbleed variants) are not verified here.
- I found no published measured study of attacker detection rates against honey-patched or twin systems specifically.
- I found no Cloudflare engineering blog material relevant to diversion twins in this session. Cloudflare's "AI Labyrinth" anti-scraper maze (2025) is relevant to the project name, but it was not retrieved here and is likely covered elsewhere.
