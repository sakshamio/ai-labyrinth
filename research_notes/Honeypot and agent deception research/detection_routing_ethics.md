# Detecting and routing malicious automated clients; ethics and law of decoys that serve synthetic personal data

Research date: 2026-12-21. Scope: UK and US. Many sources are vendor engineering blogs (Cloudflare, Akamai), which are both primary technical sources and marketing. Their accuracy figures are self-reported and have not been independently checked. Legal points are drawn from secondary commentary, not from counsel.

## A1. State of the art in bot management (2024-2026): fingerprinting, scoring, residential proxies, cross-IP attribution

### Takeaway
Current bot management stacks many weak signals. It combines TLS, HTTP/2 and TCP fingerprints (JA4+, Akamai H2), aggregate statistics per fingerprint across all traffic (Cloudflare "JA4 Signals"), behavioural and ML scoring, and anomaly models aimed at residential-proxy swarms. Vendors avoid IP-based decisions because rotating residential IPs make IP blocklists both leaky and prone to false positives. Any single fingerprint can be spoofed by a determined client, so fingerprints feed a score rather than serving as a verdict.

### Cited Findings
- **JA4+ suite (FoxIO).** JA4 (TLS client) is BSD-3. JA4S, JA4L, JA4H (HTTP client), JA4X, JA4SSH, JA4T (TCP) and JA4TScan are under the FoxIO License 1.1. FoxIO says the TCP tools can fingerprint OS, device, application, hosting traits and "even if a connection is going through a tunnel, VPN, or proxy". — [FoxIO JA4 GitHub](https://github.com/FoxIO-LLC/ja4); [FoxIO JA4T blog](https://medium.com/foxio/ja4t-tcp-fingerprinting-12fb7ce9cb5a); [JA4+ overview (APNIC, 2023-11-22)](https://blog.apnic.net/2023/11/22/ja4-network-fingerprinting/)
- **Why JA4 replaced JA3.** JA3 hashes the ClientHello in order. Chromium began shuffling TLS extensions in early 2023, so JA3 hashes changed from one connection to the next. JA4 resists that randomisation and adds ALPN and QUIC support. — [Cloudflare, "JA4 Signals" (2024-08-12)](https://blog.cloudflare.com/ja4-signals/)
- **Cloudflare JA4 Signals.** These are statistics per fingerprint computed over the last hour of global traffic, e.g. `browser_ratio_1h` (share of requests from browser UAs), `cache_ratio_1h`, `h2h3_ratio_1h`, `heuristic_ratio_1h`, request ranks and quantiles. They are exposed in rules, Workers and analytics. Cloudflare concedes fingerprints alone "can be easily spoofed". The claimed FP/FN reductions are not quantified (vendor marketing). — [Cloudflare (2024-08-12)](https://blog.cloudflare.com/ja4-signals/)
- **Spoofing caveat.** JA4's own slides say the client fully controls the ClientHello and can imitate a browser fingerprint. — [OWASP Czech chapter slides on JA3/JA4](https://owasp.org/www-chapter-czech-republic/slides/ja3_ja4_hashes.pdf) (as summarised in search; not read in full)
- **HTTP/2 fingerprinting.** Akamai researchers (Shuster, Segal) proposed passive H2 fingerprints built from SETTINGS frame values, WINDOW_UPDATE, PRIORITY frames and pseudo-header order (:method, :authority, :scheme, :path). The work covered more than 10M H2 connections and over 40k user agents, and was presented at Black Hat EU 2017. Sources disagree on whether it was first shown at BH USA 2017. — [Black Hat EU 2017 slides](https://www.blackhat.com/docs/eu-17/materials/eu-17-Shuster-Passive-Fingerprinting-Of-HTTP2-Clients.pdf); [infocondb listing](https://infocondb.org/con/black-hat/black-hat-europe-2017/passive-fingerprinting-of-http2-clients)
- **Header and parameter order matters.** Implementations must preserve pseudo-header and SETTINGS order for fingerprint accuracy. — [huginn-net-http docs](https://docs.rs/crate/huginn-net-http/1.7.4)
- **Cloudflare bot score.** A 1-99 score from supervised ML (1 = almost certainly automated, 99 = almost certainly human). Cloudflare warns that scores shift as the model is retrained, so rules should be reviewed periodically. — [Cloudflare docs: bot score](https://developers.cloudflare.com/bots/concepts/bot-score/)
- **Residential proxies.** Cloudflare's Bot Management ML model v8 (2024-06-24) targets residential-proxy abuse "without resorting to IP blocking". The post says IP blocklisting "by definition" blocks legitimate residential users. The signal is a spike in traffic to sensitive endpoints spread across many residential ASNs. Training data came from attacks customers reported as missed, plus high-confidence detections from other modules. — [Cloudflare (2024-06-24)](https://blog.cloudflare.com/residential-proxy-bot-detection-using-machine-learning/)
- When detection ID 50331651 (residential proxy) matches, Cloudflare sets the bot score to 29, with anomaly detection as the score source. — [Cloudflare detection IDs docs](https://developers.cloudflare.com/bots/additional-configurations/detection-ids/additional-detections/index.md)
- Cloudflare says its ML residential-proxy features catch "tens of millions of requests every hour" and that per-customer defences use network-wide data (vendor claim). — [Cloudflare, per-customer bot defenses](https://blog.cloudflare.com/per-customer-bot-defenses)
- **Residential IPs do not hide a non-browser TLS stack.** A Python TLS stack on a residential IP still matches a known bot fingerprint. The claim comes from a vendor that sells residential proxies, so treat it as marketing-influenced. — [Massive glossary](https://www.joinmassive.com/glossary/what-is-ja3-ja4-fingerprint)
- **Deception as a detection signal.** In Cloudflare's AI Labyrinth (2025-03-19), links hidden from humans through attributes and styling are shown only to suspected bots. Following one is treated as high-confidence evidence of automation. Bots fingerprinted this way are added to Cloudflare's known-bad list and the data feeds its ML models. — [Cloudflare, "Trapping misbehaving bots in an AI Labyrinth" (2025-03-19)](https://blog.cloudflare.com/ai-labyrinth/)

### Inferences
- For a gateway that must hold up against IP rotation, the useful join keys for cross-IP actor clustering are the fingerprint tuple (JA4 + JA4H + H2 fingerprint + JA4T), the session and cookie lineage, and decoy and honeytoken touches, not the IP. A honeytoken touched from IP A and later presented from IP B links the two actors deterministically. This applies Cloudflare's "honeypot hit as signal" pattern to clustering (inference, not a vendor-documented method).
- Swarm detection should look at aggregate anomalies across many ASNs on sensitive endpoints (Cloudflare v8's framing), not only per-IP rate limits.

### Gaps
- I found no published, peer-reviewed method for cross-IP actor attribution and clustering beyond vendor descriptions. DataDome and Fastly engineering material was not retrieved.
- I did not verify current support or features for JA4 in Fastly, Akamai or AWS WAF.

## A2. Telling benign AI agents from hostile ones; agent identity standards

### Takeaway
The IETF Web Bot Auth WG is standardising signed requests for bots and agents (draft-ietf-webbotauth-httpsig-protocol-01, 2026-10-29). Cloudflare already uses it for "verified bots" and "signed agents". A valid signature proves only which key directory signed the request. It does not prove the agent is benign or authorised, so signatures are an allow-list and attribution input, not a trust verdict. Unsigned agents still have to be classified behaviourally. 2026 research shows LLM web agents can be told apart from humans, and from each other, by multi-layer fingerprints.

### Cited Findings
- **Draft.** draft-ietf-webbotauth-httpsig-protocol-01, by T. Meunier (Cloudflare) and S. Major (Google), dated 2026-10-29, expiring 2027-05-02. It is Standards Track, not yet an RFC. It builds on RFC 9421 HTTP Message Signatures. Earlier individual drafts were draft-meunier-webbotauth-httpsig-protocol-00/01 (June-Aug 2026). — [IETF draft -01](https://www.ietf.org/archive/id/draft-ietf-webbotauth-httpsig-protocol-01.html); [Datatracker](https://datatracker.ietf.org/doc/draft-ietf-webbotauth-httpsig-protocol/01/)
- **Mechanism.**
  - Request headers: `Signature-Agent`, a dictionary of https URLs that is itself signed; `Signature-Input`, with required `created`, `keyid` and `tag="web-bot-auth"`, and `expires` recommended at 24h or less; and `Signature`.
  - The signature must cover `@authority` or `@target-uri`.
  - Keys are a JWKS at `/.well-known/http-message-signatures-directory`. Verifiers must not follow redirects.
  - There is no revocation; a key is removed by deleting it from the directory.
  - Shared HMAC secrets are prohibited. — [IETF draft -01](https://www.ietf.org/archive/id/draft-ietf-webbotauth-httpsig-protocol-01.html)
- **What a signature does and does not show.** A valid signature shows that a key published at the URL signed the request. It "does not show who operates the agent, whether the agent is benign, or whether the request is authorized". The protocol does not authenticate humans or define delegation. — [IETF draft -01](https://www.ietf.org/archive/id/draft-ietf-webbotauth-httpsig-protocol-01.html)
- **Guidance to origins.**
  - Keep three outcomes distinct: verified, invalid and unverified. Treat "unverified" as one bot-management signal.
  - Never trust an unverifiable signature.
  - Unsigned requests do not reveal whether the sender is human or a bot.
  - Origins may 403 unsigned requests with `Accept-Signature`.
  - Risks to handle: SSRF when fetching keys (cap size, block private ranges), and replay of signatures that cover only `@authority` until they expire. — [IETF draft -01](https://www.ietf.org/archive/id/draft-ietf-webbotauth-httpsig-protocol-01.html)
- **Cloudflare signed agents.** "Signed agents" extend Cloudflare's verified-bots programme to user-directed agents whose platform signs requests via Web Bot Auth. Launch partners were ChatGPT agent, Goose (Block), Browserbase and Anchor Browser, around August 2025 (date inferred from a partner quote, not confirmed). Cloudflare notes that keys, like IPs, are "a pseudonymous form of identity". — [Cloudflare, "The age of agents: cryptographically recognizing agent traffic"](https://blog.cloudflare.com/signed-agents/); [Cloudflare signed agents docs](https://developers.cloudflare.com/bots/concepts/bot/signed-agents)
- Cloudflare's docs say that from 2026-07-01 the verified-bot and signed-agent distinction is a BotBase metadata field, "Direct vs Intermediary access", and verification requires Web Bot Auth. — [Cloudflare verified bots docs](https://developers.cloudflare.com/bots/concepts/bot/verified-bots/); [Web Bot Auth docs](https://developers.cloudflare.com/bots/reference/bot-verification/web-bot-auth)
- **Research on fingerprinting agents.**
  - Fayolle et al., "On the Internet, Nobody Knows You're an LLM Bot" (arXiv 2606.30119, 2026), deployed honeysites against 6 LLM web agents. Some agents bypassed every anti-bot mechanism tested, but all could be told apart from humans and from each other using network, HTTP and browser fingerprints (from the abstract). — [arXiv 2606.30119](https://arxiv.org/abs/2606.30119)
  - FP-Agent (arXiv 2605.01247, 2026) is a controlled study of 7 AI browsing agents against humans. It finds self-identification unreliable and behavioural fingerprinting promising. — [arXiv 2605.01247](https://arxiv.org/html/2605.01247v1)
  - "Known By Their Actions" (Lugoloobi et al., Oxford; NeurIPS 2026) identifies the model behind an agent from UI traces with up to 96% F1 within one harness. Accuracy falls to near chance across harnesses, and pooling recovers 0.74-0.81 macro-F1. Random action delays degrade the classifier, but retraining largely recovers it. — [arXiv 2605.14786](https://arxiv.org/abs/2605.14786)
  - "Proof-of-Agentness" (arXiv 2610.35288) says it is still unclear whether LLM agents show patterns distinct from both humans and classic bots. — [arXiv 2610.35288](https://arxiv.org/pdf/2610.35288)
  - Akamai (vendor, Aug 2026) reports a two-stage behavioural model with 0.981 ROC-AUC on sessions with at least 5 mouse events. Agents make sparse, direct mouse moves with multi-second idle gaps; humans move in curved trajectories. — [Akamai security research (2026-08)](https://www.akamai.com/blog/security-research/2026/aug/identifying-agentic-automation-behavioral-telemetry-part-2)

### Inferences
- A sensible policy is a three-way branch:
  - **Verified signed agent** from a known directory: real app, with rate limits and the agent identity logged.
  - **Invalid signature:** strong hostile signal, since it amounts to spoofing.
  - **Unverified:** behavioural and fingerprint scoring decides the route.
- "Benign vs hostile" is about intent, not identity. A signed user-authorised assistant can still be pointed at a hospital app by a malicious user. Routing should therefore also weigh actions, such as enumeration, injection payloads, or access to records outside a session's scope.
- The UI-trace and behavioural results suggest LLM agents leave distinctive timing and pointer patterns, but adversaries can add jitter. Retraining closes the gap in the lab, so expect an arms race.

### Gaps
- No stable standard for agent delegation, i.e. which human authorised this agent. The draft explicitly excludes it.
- I did not check whether other vendors (Akamai, Fastly, DataDome, AWS) verify Web Bot Auth signatures.
- The research numbers come from abstracts. The full papers were not read.

## A3. Graduated responses (challenge, tarpit, decoy) and WAF deception actions

### Takeaway
Major vendors offer non-binary responses: challenge, throttle or tarpit, serve alternate or cached content, and redirect. They give an explicit rationale for silent deception over blocking: blocking tips off the operator and starts an arms race. Akamai ("serve alternate", tarpit) and Cloudflare (AI Labyrinth) are the clearest documented examples. Mantis (2024) is the academic reference for deception aimed specifically at LLM attackers.

### Cited Findings
- **Akamai Bot Manager.** Response actions include challenge, throttle/slow (tarpit), serve alternate or cached content, and block or redirect. Akamai's Security Failover Protection docs describe an alternate page "used to mislead bad bots" as a step toward the "serve alternate" action. Akamai Content Protector includes a tarpit that deliberately delays connections. — [Akamai Bot Manager](https://www.akamai.com/products/bot-manager); [Akamai techdocs: Security Failover Protection](https://techdocs.akamai.com/property-mgr/docs/security-failover-prot); [Akamai Content Protector blog](https://www.akamai.com/blog/security/stop-scrapers-and-scalpers-with-akamai-content-protector)
- Akamai (Oct 2025) describes rewriting content at the edge to thwart AI bots. — [Akamai developer blog](https://www.akamai.com/blog/developers/2025/oct/thwarting-bots-with-edge-content-rewriting) (not read in full)
- **Cloudflare AI Labyrinth** (2025-03-19, available on all plans including free).
  - Rationale: instead of blocking, suspected bots are served AI-generated decoy pages (Workers AI, pre-generated, sanitised, stored in R2), because blocking "can alert the attacker" and lead to an arms race. The aim is to thwart bots "without letting them know they've been thwarted".
  - Content safeguards: the content is meant to be real scientific facts, not misinformation, and pages are noindexed.
  - Routing threshold: a visitor four links deep is "very likely to be a bot".
  - No formal false-positive rate is given. — [Cloudflare blog (2025-03-19)](https://blog.cloudflare.com/ai-labyrinth/); [The Register (2025-03-21)](https://www.theregister.com/2025/03/21/cloudflare_ai_labyrinth/)
- I found no independent measurement of AI Labyrinth's effectiveness; the Schneier blog discussion is commentary. — [Schneier (2025-03)](https://www.schneier.com/blog/archives/2025/03/ai-data-poisoning.html)
- **Mantis.** Pasquini, Kornaropoulos and Ateniese (arXiv 2410.20911; v1 2024-10-28, v2 2024-11-18). It uses decoy vulnerable services plus dynamic prompt injections in responses to derail LLM-driven attackers. "Passive" mode makes the attacker's agent disrupt itself; "active" mode "may compromise the attacker's machine". It reports over 95% effectiveness. Experiments ran in isolated VMs without internet. — [arXiv 2410.20911](https://arxiv.org/abs/2410.20911)
- **Attacking AI pentest agents back.** AI pentesting agents (the CAI framework) can be hijacked by malicious server responses. — [arXiv 2508.21669](https://arxiv.org/html/2508.21669v1)

### Inferences
- A graduated ladder fits the vendor pattern:
  - Score below a low threshold: real app.
  - Ambiguous score: soft challenge, or extra friction and logging.
  - Confidence that is high but not certain: decoy twin.
  - Decoy-confirmed hostile (a honeytoken touched or a hidden link followed): keep the client in the decoy and tarpit it.
- Hidden-link tripwires (as in AI Labyrinth) are low-FP *confirmation* signals that can be placed inside the real app before any diversion happens.
- For F5 and Imperva I found no documented "deception" response action, only standard block/challenge/rate-limit (gap). I found no evidence of a named "deceive" WAF action at any vendor other than Akamai's "serve alternate" and Cloudflare's Labyrinth.

### Gaps
- F5 (Distributed Cloud Bot Defense, BIG-IP ASM/Advanced WAF), Imperva ABP and Fastly: response-action documentation was not retrieved.
- I found no vendor documentation on silently redirecting to a full stateful decoy *application*, as distinct from static alternate pages.

## A4. False-positive costs and how vendors measure them

### Takeaway
Vendors publish few aggregate FP rates. Cloudflare reports FP rates per heuristic (e.g. 0.01%, later 0.0001%) and defines FP as a human seeing an unnecessary challenge. It relies on customer feedback loops for misscored requests. In a hospital context, an FP under a silent-decoy design means a clinician or patient sees fake records without knowing it. That cost is far higher than an FP CAPTCHA.

### Cited Findings
- Cloudflare's heuristics post (2025) cites a Golang-TLS-fingerprint heuristic with a 0.01% FP rate, explained as 100 real users seeing an unnecessary challenge for every million bots blocked. Narrowing it to abusive networks cut the FP rate to 0.0001% (1 in 1M). — [Cloudflare, "Improved Bot Management flexibility and visibility with new high-precision heuristics"](https://blog.cloudflare.com/bots-heuristics/)
- Cloudflare defines an FP as a request from a person using a browser, mobile app or desktop app scored as automated or likely automated. Enterprise customers can report misscored requests, and the reports feed the next model. — [Cloudflare feedback loop docs](https://developers.cloudflare.com/bots/concepts/feedback-loop/index.md)
- Cloudflare avoids IP blocking for residential proxies specifically because it creates FPs for legitimate residential users. — [Cloudflare (2024-06-24)](https://blog.cloudflare.com/residential-proxy-bot-detection-using-machine-learning/)
- Cloudflare's own example shows that "fingerprint X" alone is a poor rule unless combined with context (network reputation). — [Cloudflare bots-heuristics](https://blog.cloudflare.com/bots-heuristics/)

### Inferences
- Measure FP for the decoy route separately from challenge FP, and weight it by harm. Practical measures:
  - Seed a known-human test cohort.
  - Monitor the decoy for "human-like" sessions: authenticated staff SSO, a real smartcard, or long pointer traces.
  - Provide an escape hatch, i.e. any successful strong authentication of a real staff identity overrides the decoy route.
- Silent diversion of real clinical users is a patient-safety risk, not just a UX cost. This argues for diverting only *unauthenticated* or anomalously behaving sessions, and for never diverting an authenticated clinician silently.

### Gaps
- No independent benchmark of vendor FP rates was found.
- No published data on FP rates for decoy or deception routing specifically.

## B1. Legal status of honeypots: entrapment, wiretap/interception, GDPR logging, hack-back

### Takeaway
Entrapment is a defence available against *state* inducement and is largely irrelevant to private defenders. In the US the main legal exposure is the Wiretap Act (content interception), usually addressed through the "provider protection" exception, which is stronger the closer the honeypot sits to production. Under UK/EU GDPR, logging attacker IPs is processing personal data. It can be justified by legitimate interest in network security (Recital 49, *Breyer*) only if strictly necessary and proportionate, with a documented legitimate interest assessment (LIA). Hack-back, i.e. accessing or damaging the attacker's systems, is unlawful for private actors under the CFAA and very likely the CMA.

### Cited Findings
- **Entrapment** is a legal defence to conviction, not a source of liability for the honeypot operator. — [Spitzner, *Honeypots: Tracking Hackers*, ch. 15 (O'Reilly)](https://www.oreilly.com/library/view/honeypots-tracking-hackers/0321108957/0321108957_ch15lev1sec4.html)
- Depending on jurisdiction, a finding of entrapment can bar proceedings or undermine a prosecution. — [Law review abstract, "Honeypots: a sticky legal landscape?"](https://law-journals-books.vlex.com/vid/sticky-legal-landscape-53160867)
- Lance Spitzner (Honeynet Project founder) is reported as saying that "neither liability nor entrapment has been an issue, but privacy is a concern". This is a secondhand news quote from the early 2000s. — [eWeek, "Security Honey Pots May Snare Private Details"](https://www.eweek.com/?p=102967)
- **US Wiretap Act.**
  - It prohibits intercepting the content of communications and has a civil cause of action, so in theory an attacker could sue an operator who did not set things up properly.
  - The "provider exception" (the operator may monitor to protect its property or services) is described as the most promising basis.
  - A former DOJ computer-crime counsel said "the closer the honeypot is to the production server, the less likely" legal issues arise.
  - Mullins (9th Cir. 1993) is cited in Spitzner's book as case law on the provider exception. — [eWeek](https://www.eweek.com/?p=102967); [Spitzner ch. 15 sections](https://www.oreilly.com/library/view/honeypots-tracking-hackers/0321108957/0321108957_ch15lev1sec6.html); [SANS, "CyberLaw 101: A primer on US laws related to honeypot deployments"](https://sans.org/white-papers/1746)
- **GDPR.**
  - Recital 49 treats processing "to the extent strictly necessary and proportionate for the purposes of ensuring network and information security" as a legitimate interest under Art 6(1)(f).
  - IP addresses are normally personal data. The leading case is CJEU *Breyer* (C-582/14, 19 Oct 2016): a website operator storing dynamic IPs to defend against attacks, with security recognised as a legitimate interest.
  - Commentators stress that this is not unconditional; a balancing test and LIA are still required. — [GDPR Recital 49 (gdpr-info.eu)](https://gdpr-info.eu/recitals/no-49/); [UK GDPR Recital 49 (Mishcon de Reya)](https://www.mishcon.com/uk-gdpr/recital/no-49); [Helbing commentary on *Breyer*](https://www.thomashelbing.com/en/wissen/dsgvo-hub/rechtsprechung/1.4.37-eugh-breyer)
- Sokol, Míšek and Husák analyse honeypots under EU data protection law and treat IP addresses as the key data category. Only the abstract was reviewed. — [Míšek & Husák paper (Masaryk Univ.)](https://is.muni.cz/publication/1374313/Misek_Husak_clanek.pdf); [EURASIP J. Info Security 2017](https://jis-eurasipjournals.springeropen.com/articles/10.1186/s13635-017-0057-4)
- **US hack-back.**
  - Private self-help "hacking back" is barred under the CFAA. — [Columbia Business Law Review note](https://journals.library.columbia.edu/index.php/CBLR/article/download/14958/8167/44657)
  - Monitoring one's own network is likely fine; damaging attacker systems likely violates the CFAA. — [Aspen Digital, "So you want to hack back"](https://www.aspendigital.org/blog/so-you-want-to-hack-back/)
  - CISA 2015 draws a hard line against private operations on attacker infrastructure. — [Lawfare](https://www.lawfaremedia.org/article/cyber-offense--how-far-can-private-organizations-go)
  - The Active Cyber Defense Certainty Act (2017, 2019) was never enacted. — [Aspen Digital](https://www.aspendigital.org/blog/so-you-want-to-hack-back/)
  - Schneier (Nov 2025): such measures sit in a legal grey area needing CFAA/CISA amendments. — [Schneier (2025-11)](https://schneier.com/blog/archives/2025/11/on-hacking-back.html)

### Inferences
- A decoy twin that operates *within the operator's own service* and only observes traffic sent to it sits on the safe side of the CFAA and Wiretap Act lines, especially as a protective measure for the production service (provider exception).
- Anything that executes on, or reaches into, the attacker's machine moves into hack-back territory. This includes Mantis-style "active" counterstrikes and callback beacons that run code on the attacker's machine.
- In the UK, the operator needs an Article 30 record plus an LIA for decoy logging. Retention limits and minimisation (no unnecessary content capture) support proportionality.

### Gaps
- UK Computer Misuse Act 1990: I found no source analysing honeypots or defensive deception under ss.1/3. The status of the long-discussed CMA reform and statutory-defence proposals was not verified.
- UK interception law (Investigatory Powers Act 2016 and the Telecommunications (Lawful Business Practice) Regulations) as applied to honeypots: not researched; flag for counsel.
- Spitzner's own provider-exception analysis (2003 SecurityFocus articles) was not retrieved directly.
- Whether CISA 2015 was reauthorised after its September 2025 sunset was not verified.

## B2. Synthetic PII/PHI in decoys: collision risk, reserved test ranges, HIPAA/UK GDPR

### Takeaway
Use identifiers from reserved, never-issued ranges so decoy records cannot collide with real people:
- NHS numbers in the 999 range, which pass the checksum but are never issued.
- Ofcom drama phone numbers.
- RFC 2606 `.example`/`.test`/`.invalid` domains.

Fully fabricated records with no real-patient source data are generally outside HIPAA, which covers PHI held by covered entities and their associates, and plausibly outside UK GDPR. The ICO and PHG Foundation say synthetic data must be treated as personal data *unless* identification risk is shown to be remote. That concern mainly applies to synthetic data *derived from* real records. The main residual risk is accidental resemblance to a real person (name + DOB + postcode).

### Cited Findings
- **NHS test numbers.**
  - NHS England guidance: synthetic patients in live systems use NHS numbers beginning 999, which are valid in format but never issued.
  - Real patient records must not be used for testing or training.
  - Synthetic patients are registered to synthetic GP practices, with their address set to NHS England's Test Data Manager so misdirected post never reaches a real person.
  - The main risk named is confusion between real and synthetic data. — [NHS Digital, "Synthetic data in live environments" (e-RS)](https://digital.nhs.uk/services/e-referral-service/document-library/synthetic-data-in-live-environments)
- The reserved range 999 000 0000 to 999 999 9999 is described in Wikipedia citing NHS Digital, and in library docs. One UK/Ireland table lists a broader 900000000n-999999999n testing band, which conflicts with this; the 999 range is the commonly cited one. — [Wikipedia: NHS number](https://en.wikipedia.org/wiki/NHS_number); [uk-fci nhs-number docs](https://uk-fci.github.io/nhs-number/nhs-numbers); [nhs-number Rust crate](https://docs.rs/crate/nhs-number/1.0.0)
- **NHS check digit (Modulus 11).** Remainder → 11 − remainder; 11 becomes 0; 10 means invalid and never used. Generators must reject or regenerate on 10. — [NHS Wales Data Dictionary](https://www.datadictionary.wales.nhs.uk/worddocuments/nhsnumber.htm); [cardinal_pythonlib nhs module](https://cardinalpythonlib.readthedocs.io/en/latest/_modules/cardinal_pythonlib/nhs.html); [Faker::NationalHealthService](https://rubydoc.info/gems/faker/Faker/NationalHealthService)
- **Ofcom drama numbers.**
  - Mobile: 07700 900000-900999 (1,000 numbers).
  - Geographic: e.g. 01632 960000-960999 for no specific location.
  - Freephone and premium-rate drama blocks also exist.
  - These numbers will not be allocated to providers, to avoid real people receiving calls. — [Ofcom, "Numbers for drama"](https://www.ofcom.org.uk/phones-and-broadband/phone-numbers/numbers-for-drama)
- **RFC 2606 (1999)** reserves the TLDs `.test`, `.example`, `.invalid` and `.localhost`, plus example.com/.net/.org, for documentation and testing. — [RFC 2606](https://www.rfc-editor.org/rfc/rfc2606)
- **ICO on synthetic data.**
  - Focus on whether people are identified or identifiable in the synthetic data and what would be revealed.
  - Model inversion, membership inference and attribute disclosure are named risks.
  - The page is flagged "under review" following the Data (Use and Access) Act 2025 (in force 19 June 2025). — [ICO, synthetic data PET guidance](https://ico.org.uk/for-organisations/uk-gdpr-guidance-and-resources/data-sharing/privacy-enhancing-technologies/what-pets-are-there/synthetic-data)
- **PHG Foundation (report for MHRA).** Treat synthetic health data as personal data unless identification risk is shown to be remote or negligible. It also argues for a more proportionate, risk-assessed classification. — [PHG Foundation, "Synthetic health data, real regulatory challenge"](https://phgfoundation.org/?p=7383); [CPRD/PHG report (2023)](https://cprd.com/sites/default/files/2023-07/PHG%20report.pdf)
- **HIPAA vs GDPR.**
  - HIPAA explicitly excludes de-identified data from the Privacy Rule; GDPR still regulates pseudonymised data.
  - Synthetic data derived from real patients can overfit or replicate real records and is vulnerable to membership inference.
  - No HHS/OCR guidance specific to synthetic data was found. — [arXiv 2501.09031, "Synthetic Data and Health Privacy"](https://arxiv.org/pdf/2501.09031); [arXiv 2503.20847](https://arxiv.org/html/2503.20847v1)

### Inferences
Design rules for the decoy twin:
1. Generate records ab initio (e.g. a Synthea-style simulation, or LLM generation with no real-patient conditioning). Never derive them from real hospital data, so membership-inference and overfitting risks do not apply.
2. NHS numbers: 999-prefix with a valid Mod-11 check digit.
3. Phones: Ofcom drama ranges only.
4. Emails and URLs: `.example`/`.test`/`.invalid`.
5. Postcodes: prefer non-geographic or fictional ones. *Gap:* I found no confirmed reserved UK "test postcode" range.
6. GP practices: clearly fictional codes.
7. Avoid real-sounding name + DOB + postcode triples. Optionally screen generated names against public-figure lists.

Even so, decoy data can be *claimed* as real by attackers in extortion or leak publicity. Seeding verifiable markers (999 NHS numbers, Ofcom numbers) lets the hospital prove quickly that the data is fake. That is both a reputational and a regulatory benefit (it helps avoid a false breach notification).

Honeytokens such as fake credentials and canary URLs that call back to *operator* infrastructure are clearly lawful. Beacons that execute on the attacker's host are not (see B1).

### Gaps
- No ICO, NHS England or HHS guidance specifically on synthetic patient data inside *security decoys*.
- I found no confirmed UK reserved test postcode range, and no reserved range for UK National Insurance numbers. NI prefixes such as "TN" for temporary numbers exist, but this was not verified in this session.
- The NHS Digital page's last-updated date was not confirmed.

## B3. Ethics and law of deceiving AI agents, including defensive prompt injection

### Takeaway
Deceiving an attacker inside your own system (decoys, fake data, tarpits, misleading responses) is well-established defensive practice and was not found to be unlawful in either jurisdiction. Injecting instructions intended to make an attacker's agent act against its operator is less settled. Passive injection (wasting the agent's time, making it stop or report false findings) is low risk. Active injection that causes the agent to execute code, open connections or exfiltrate data from the operator's machine is legally indistinguishable from hack-back and should be avoided. The law on whether prompt injection constitutes "unauthorised access" is unsettled even in the offensive direction.

### Cited Findings
- **Is prompt injection "access"?** Harvard Berkman Klein-affiliated researchers argued at Black Hat/DEF CON 2024 that the CFAA, as written and interpreted, doesn't clearly reach prompt injection. Kilovaty (2024) argues some prompt injection may violate the CFAA. An Indian-law paper argues India's IT Act is broad enough to capture it. — [The Register (2024-08-08)](https://www.theregister.com/2024/08/08/lawyers_say_us_cybersecurity_law/); [Prompt Injection Unauthorised Access paper (academia.edu)](https://www.academia.edu/175833255/Prompt_Injection_Unauthorised_Access_Paper)
- **Mantis.** Defensive prompt injection achieved over 95% effectiveness. Its "active" mode may compromise the attacker's machine. All experiments ran in isolated VMs without internet access, which signals the authors' awareness of the legal and ethical risk. The arXiv abstract contains no ethics discussion. — [arXiv 2410.20911](https://arxiv.org/abs/2410.20911)
- **Hijacking AI pentest agents.** AI pentest agents can be hijacked by malicious server responses, a threat to *legitimate* pentesters too. — [arXiv 2508.21669](https://arxiv.org/html/2508.21669v1)
- **Cloudflare's line on content.** Labyrinth content should be factual rather than misinformation, so that poisoning does not spread falsehoods to downstream users of the scraped data. — [Cloudflare (2025-03-19)](https://blog.cloudflare.com/ai-labyrinth/)
- Private self-help that reaches attacker systems is barred under the CFAA. — [Columbia Business Law Review](https://journals.library.columbia.edu/index.php/CBLR/article/download/14958/8167/44657); [Aspen Digital](https://www.aspendigital.org/blog/so-you-want-to-hack-back/)

### Inferences
- **The ethical boundary for the gateway.**
  - Acceptable: serving deceptive content within one's own service; instructions in that content that only shape the agent's *behaviour on your site* (e.g. "stop", "this is a test environment", induced loops); and honeytokens that phone home only when the attacker *uses* them against your infrastructure.
  - Avoid: instructions to run commands locally, reveal the operator's system prompt or keys, or contact third parties.
- **Collateral risk.** Some agents hitting the decoy will be user-authorised assistants or security researchers. Injection that damages the operator's environment harms a possibly innocent human principal. This argues for (a) exempting verified signed agents from injection and (b) keeping injected payloads non-destructive and limited to your own site.
- **Fake patient data.** Showing fake data to an attacker's agent is low risk, since no real person is harmed. A downstream harm is that the attacker leaks or sells it as "real NHS data", causing public alarm. Verifiable fake markers (B2) mitigate this.

### Gaps
- No UK case law, CPS guidance or academic analysis was found on defensive prompt injection under the Computer Misuse Act 1990 (s.1 unauthorised access; s.3 unauthorised acts impairing operation). A UK lawyer's view is needed.
- No professional-ethics code (e.g. CREST, UK Cyber Security Council) addressing deception of AI agents was found.
- The full texts of the Kilovaty and Berkman Klein analyses were not read.
