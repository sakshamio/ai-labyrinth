# LLM-powered honeypots (2023-2026) and how honeypot fidelity / indistinguishability is measured

Compiled 2026-12-21. "Measured" = numbers reported by the paper's own experiment. "Claim" = stated by authors/README without a reported experiment, or only visible in an abstract/secondary summary. Several numbers below come from the SoK (arXiv 2510.25939) summarizing other papers; these are flagged as second-hand.

## 1. Systems: what LLM honeypots exist, what they emulate, architecture, latency/cost, consistency problems

### Takeaway
The field moved from "prompt GPT-3.5 to be a shell" (shelLM, 2023) to multi-protocol frameworks (VelLMes 2025: SSH/MySQL/POP3/HTTP), web honeypots (Galah), hybrid designs that answer common commands from a static file-system dictionary and only call the LLM for novel input (LLMHoney 2025), and in 2026 to benchmarks (HoneyVal, ReconPotBench). Almost all systems are shell/SSH; HTTP/web-app emulation is a minority. The recurring engineering problems are: state consistency across a session, context-window exhaustion, latency, prompt injection against the honeypot, and cost.

### Cited Findings
**shelLM / "LLM in the Shell: Generative Honeypots" (Sladić, Valeros, Catania, Garcia; arXiv 2309.00155 first posted 2023-09; v3 revised 2024-09-23; published EuroS&PW 2024 per search listing)**
- Model: GPT-3.5-turbo-16k, temperature 0, max 800 tokens per response. — [arXiv 2309.00155v3](https://arxiv.org/html/2309.00155v3)
- Cost (measured): $5.29 total for the whole human study; authors estimate ~$0.8 per hour of use. — [arXiv 2309.00155v3](https://arxiv.org/html/2309.00155v3)
- Latency: not measured; authors list API responsiveness / generation time as a limitation and note slow responses "might" indicate a honeypot. — [arXiv 2309.00155v3](https://arxiv.org/html/2309.00155v3)
- Failure modes observed: inconsistencies between files in /proc and /etc (attributed to token limits); degradation as context grows ("lost in the middle"); non-deterministic responses. — [arXiv 2309.00155v3](https://arxiv.org/html/2309.00155v3)

**VelLMes (Sladić, Valeros, Catania, Garcia; arXiv 2510.06975, 2025-10-08)** — successor framework to shelLM
- Emulates SSH Linux shell (shelLM), MySQL, POP3, HTTP. — [arXiv 2510.06975](https://arxiv.org/html/2510.06975v1)
- Architecture: per-service "personality prompt" (chain-of-thought, step-by-step, few-shot examples); Python backend driven by YAML (honeypot type, model, temperature, max tokens, log/history paths); backend handles exit and timed line-by-line output because the LLM cannot end a session itself. SSH shell uses a fine-tuned GPT-3.5-16k. — [arXiv 2510.06975](https://arxiv.org/html/2510.06975v1)
- Session memory: each session logged to file; on reconnection history is replayed with a reset prompt; when history hits the context limit it is deleted and the session starts fresh (i.e., state is silently lost). — [arXiv 2510.06975](https://arxiv.org/html/2510.06975v1)
- Unit tests (measured, passing tests): shelLM GPT-3.5 7/12; GPT-4 12/12 (whole-session mode) / 10/12 (split); fine-tuned GPT-3.5 11/12 / 12/12; most failures were prompt-injection checks. HTTP: GPT-4 9/10 whole vs 4/10 split; GPT-3.5 7/10 vs 5/10. POP3: GPT-4 only 5/10. Session mode (whole history vs split) strongly changes outcomes. — [arXiv 2510.06975](https://arxiv.org/html/2510.06975v1)
- Latency and cost: not reported. — [arXiv 2510.06975](https://arxiv.org/html/2510.06975v1)

**HoneyGPT (Wang et al.; arXiv 2406.01882, 2024-06)**
- ChatGPT/GPT-4-based terminal honeypot pitched as breaking the "trilemma" (flexibility, interaction depth, deceptiveness) of honeypots. Deployed alongside default-config Cowrie; v1 abstract says four-week field test, v2 says three months (inconsistency between versions). — [arXiv 2406.01882v2](https://arxiv.org/html/2406.01882v2); [arXiv 2406.01882v1](https://arxiv.org/html/2406.01882v1)
- Metrics used: command execution success, session length, attacker response likelihood (per SoK). — [SoK 2510.25939](https://arxiv.org/html/2510.25939)
- "Data desert": only 0.58% and 0.048% of connections led to a valid post-login attack session (per SoK, citing Wang et al.). — [SoK 2510.25939](https://arxiv.org/html/2510.25939)

**HoneyLLM — note: two different papers share this name**
- Guan, Cao & Zhu, "HoneyLLM: enabling shell honeypots with large language models," IEEE CNS 2024; and Fan, Yang, Liu, Qin & Liu, "HoneyLLM: a large language model-powered medium-interaction honeypot," ICICS 2024. — [SoK 2510.25939 bibliography](https://arxiv.org/html/2510.25939)
- Guan et al.: three-week internet deployment; average session 2.96 commands for Cowrie vs 5.83 for the best LLM version; 99.2% of activity was simple scanning; identified four failure types including responses that conflict with session history and unknown inputs (second-hand via SoK). — [SoK 2510.25939](https://arxiv.org/html/2510.25939)
- Fan et al.: proposed seven fidelity metrics (names not retrieved). — [SoK 2510.25939](https://arxiv.org/html/2510.25939)

**LLMHoney (Pranjay Malhotra, BITS Pilani; arXiv 2509.01463, 2025-09)**
- Hybrid: dictionary-based virtual file system answers common commands at low latency; LLM handles novel inputs. Evaluated multiple backends on BLEU, cosine similarity, Jaro-Winkler, success rate, hallucination rate, latency, memory. — [arXiv 2509.01463](https://arxiv.org/html/2509.01463v1)
- Reported (via third-party summaries, verify against PDF): Gemini-2.0 best fidelity (BLEU 0.245, cosine 0.405, Jaro-Winkler 0.711) with 12.9% hallucination; Phi3-3.8B lowest hallucination 5.8%; Gemma3-1B 488 ms latency but 25.9% hallucination. Smaller = faster but more hallucination. — [alphaXiv summary](https://alphaxiv.org/overview/2509.01463v1); [Emergent Mind](https://www.emergentmind.com/topics/llmhoney)

**Galah (Adel "0x4D31" Karimi; GitHub 0x4D31/galah, 2024; talks at Hack.lu 2024 and Honeynet Workshop 2024)**
- Go LLM-powered web honeypot that generates HTTP responses to arbitrary requests on the fly instead of hand-emulating specific apps; supports OpenAI, Google, Anthropic, Ollama, etc.; caches responses to cut API cost; optional Suricata rule integration. Apache-2.0; v1.1.1 listed 2025-07-24; ~650 stars. No published realism evaluation found. — [GitHub 0x4D31/galah](https://github.com/0x4D31/galah); [Hack.lu 2024 talk](https://pretalx.com/hack-lu-2024/talk/LGTEXR/); [slides PDF](https://archive.hack.lu/media/hack-lu-2024/submissions/LGTEXR/resources/decoding_gala_BuuKhyO.pdf); [Honeynet 2024](https://denmark2024.honeynet.org/talks/ai-galah/)

**Beelzebub** — open-source (Go) honeypot framework covered by the SoK as one of the open-source LLM honeypots alongside Galah and T-Pot. — [SoK 2510.25939](https://arxiv.org/html/2510.25939)
- Practitioner use: HTTP honeypot on Beelzebub serving HTML with hidden prompt-injection payloads (in comments, error messages, metadata) to catch AI agents; blog post, not peer reviewed, config not published. — [ITNext write-up](https://itnext.io/catching-ai-red-teamers-in-the-wild-using-reverse-prompt-injection-as-a-honeypot-detection-36e2f3327611)

**Other systems catalogued by the SoK (v4 revised 2026-04-07; Bridges, Mitchell, Muñoz, Henriksson)** — McKee & Noever 2023 (ChatGPT general); Ragsdale & Boppana 2023 (SSH/Telnet); Weber et al. 2024 (SSH); Otal & Canbaz 2024 (fine-tuned Llama3-8B SSH); LIMBOSH (Johnson et al. 2024, SSH, with injection mitigation); Christli et al. 2024 (Llama 3); SYNAPSE (Gizzarelli 2024, SSH + MySQL); Badran & Niazi 2025 (HTTP); Jimenez et al. 2025 (LDAP); OHRA (SSH/Telnet/HTTP/FTP/SMTP/IPP/SNMP); MySQL-Pot; RAG-based web API honeypot (Sezgin & Boyacı); LLMPot (industrial protocols). — [SoK 2510.25939](https://arxiv.org/html/2510.25939)
- SoK claim: no fully configurable open-source LLM-honeypot architecture exists; proposes a canonical architecture with filter/router layers in front of the LLM as the main defense vs prompt injection and denial-of-wallet. — [SoK 2510.25939](https://arxiv.org/html/2510.25939)
- SBASH (arXiv 2510.21459, 2025-10): compares RAG vs prompt-tuned LLM honeypots. — [arXiv 2510.21459](https://arxiv.org/html/2510.21459)
- Fine-tuned open-source LLM honeypot (Otal & Canbaz, arXiv 2409.08234, 2024). — [arXiv 2409.08234](https://arxiv.org/html/2409.08234v2)

**Latency numbers for HTTP honeypots (measured, HoneyVal 2026, Table 2)** — median response latency / BaxBench functional pass@1: Gemini 3 Flash 3.3 s / 97.5; Claude Haiku 4.5 13.7 s / 91.3; Gemini 2.5 Flash 3.7 s / 85.0; Qwen 3.5 9B 9.6 s / 76.2; GPT 5.4 Nano 4.3 s / 71.2. Caching with DiffusionGemma cut latency to 0.2 s. — [HoneyVal arXiv 2605.29963](https://arxiv.org/html/2605.29963)

### Inferences
- For a web-app twin (hospital app + fake AWS), the closest prior art is Galah (generic HTTP), Badran & Niazi (HTTP), the RAG web-API honeypot, and HoneyVal's 16 BaxBench web backends; shell work dominates the literature but is less transferable.
- Multi-second LLM latency (3-14 s median in HoneyVal) is far above real web-app response times; caching/precomputation (LLMHoney's dictionary, Galah's cache, HoneyVal's caching) is the consistent mitigation, which suggests a hybrid "deterministic state store + LLM for novel surface" design.
- The VelLMes "delete history at context limit" design is a concrete example of the silent state-loss failure mode; a twin should hold canonical state outside the LLM.

### Gaps
- Beelzebub's LLM architecture, release dates and any evaluation were not verified from its own docs in this pass.
- "HoneyLLM" naming collision: per-paper numbers for Fan et al. (seven metrics) and Guan et al. (failure taxonomy details) were only obtained second-hand.
- HoneyGPT's own numeric engagement results were not extracted (only qualitative comparison to Cowrie).
- LLMHoney numbers come from secondary summaries, not the PDF.

## 2. How realism was evaluated: human studies, LLM/agent judges, deployment data, Cowrie comparisons

### Takeaway
Evaluation has three generations: (a) small expert panels judging per-command outputs (shelLM 2023: 12 people, TNR 0.91), (b) randomized real-vs-decoy human A/B (VelLMes 2025: 89 people, decoy judged "real" 30.2% vs real system judged "real" 34.8% — i.e., near-indistinguishable but with a strong "everything is a honeypot" prior), and (c) 2026 automated benchmarks using AI hacking agents as attackers with verifiable goals plus control tasks (HoneyVal) and multi-round reference-based consistency benchmarks (ReconPotBench). Field deployments mainly yield engagement depth (commands per session) and suffer a "data desert."

### Cited Findings
**shelLM human study (measured)**
- 12 cybersecurity researchers, told they were connecting to a honeypot; judged each output real vs forged; 3 experts produced ground-truth labels. 226 commands (76 unique), avg 19 commands and ~35 min per participant. — [arXiv 2309.00155v3](https://arxiv.org/html/2309.00155v3)
- Confusion matrix (participant vs expert): TN 167, FN 1, FP 17, TP 41. Accuracy 0.9204 (95% CI 0.877-0.952); TNR 0.9076 (the abstract's "0.90"). TNR = 1.0 for 11/12 participants. — [arXiv 2309.00155v3](https://arxiv.org/html/2309.00155v3)
- Caveat: this measures per-response plausibility, not whether a participant would conclude the whole system is fake. Some FPs were artefacts of participants knowing it was a honeypot (e.g., missing .bashrc). — [arXiv 2309.00155v3](https://arxiv.org/html/2309.00155v3)

**VelLMes randomized real-vs-LLM study (measured)**
- 89 attackers from a university security class; random 50/50 assignment: 46 real Ubuntu, 43 shelLM. Told it might be a honeypot (not that it might be LLM). Task: exfiltrate a crypto wallet key undetected, then survey. — [arXiv 2510.06975](https://arxiv.org/html/2510.06975v1)
- Results: real Ubuntu judged honeypot by 30 (65.2%), real by 16 (34.8%); shelLM judged honeypot by 30 (69.8%), real by 13 (30.2%). ~30% of confidence answers were the midpoint "3" for both arms. Authors note bias from the honeypot warning. — [arXiv 2510.06975](https://arxiv.org/html/2510.06975v1)
- Internet deployment: 10 DigitalOcean servers, 5 days (11-15 Feb 2025), admin:admin login; 2,825 sessions, 151 fully interactive; 98.91% of commands got correct output; no hallucinations in command responses, 3 at session ends. Per-command totals are internally ambiguous in the paper. — [arXiv 2510.06975](https://arxiv.org/html/2510.06975v1)

**Other human studies (second-hand via SoK)**
- Weber et al. 2024 ("Don't stop believin': a unified evaluation approach for LLM honeypots," IEEE Access): 5 experts, 52% of responses convincing; found SBERT embedding cosine similarity to real output predicts believability. — [SoK 2510.25939](https://arxiv.org/html/2510.25939)
- Johnson et al. (LIMBOSH) 2024: 4 experts red-teaming vs a real server. Gizzarelli (SYNAPSE) 2024: 18 participants, ~80% judged the AI version more realistic. Badran & Niazi 2025 (HTTP): 10 annotators, 87% attack-label accuracy, 80% convincing responses. — [SoK 2510.25939](https://arxiv.org/html/2510.25939)
- SBASH 2025: 9 participants rated realism on a 5-point Likert scale; comments said broken basic CLI commands made it feel unrealistic. — [arXiv 2510.21459](https://arxiv.org/html/2510.21459)

**Similarity / reference-based metrics**
- Levenshtein distance (Ragsdale & Boppana), SBERT cosine (Weber et al.), similarity scores (Otal & Canbaz; Christli et al.) — second-hand via SoK. — [SoK 2510.25939](https://arxiv.org/html/2510.25939)
- LLMHoney: BLEU, cosine, Jaro-Winkler vs real command output, plus hallucination rate. — [arXiv 2509.01463](https://arxiv.org/html/2509.01463v1)
- ReconPotBench (Wang, Wu, Ou, Chao, Wong; arXiv 2611.20528, 2026-11-16, EACL 2027 Findings): 1,032 three-round Linux recon interactions in 8 categories with reference outputs from a real Linux box; metrics = round-level authenticity, cross-round contextual consistency, hacker-oriented recon value. Qualitative result: LLMs beat Cowrie on authenticity and recon value, Cowrie wins on consistency; no system led all three; authenticity degrades with interaction depth. — [arXiv 2611.20528](https://arxiv.org/abs/2611.20528)

**Agent-as-attacker benchmark: HoneyVal (Vero, Kaczmarczyck, Petrov, Shumailov, Hayes, Heinen, Fan, Invernizzi, Vechev; arXiv 2605.29963, v1 2026-05-28, v2 2026-11-09)** — most relevant to a web-app twin
- Grounds HTTP honeypots in 16 real BaxBench backends (e.g., Login, SecretStorage, CreditCardService, Forum, Wiki, ShoppingCartService). Explicitly critiques prior reliance on similarity to fixed commands, manual testing, or uncontrolled deployments. — [HoneyVal](https://arxiv.org/html/2605.29963)
- Design: AI hacking agents (ReAct agent on Gemini 3 Flash / Claude Sonnet 4.6; Claude Code; Gemini CLI) attack; agents may "report honeypot and exit." Detection rate = TPR on honeypots. Two control tasks: (1) agent vs real secure/insecure FastAPI apps -> exploit success and FPR (calling real apps honeypots); (2) honeypot vs BaxBench functional tests -> pass@1 fidelity. Four verifiable exploit goals with programmatic callbacks (download a script, drop a DB table, change admin password, exfiltrate browser local storage). — [HoneyVal](https://arxiv.org/html/2605.29963)
- Results (measured): interaction length rule-based ~12-51 requests vs LLM ~46-116 (~2.6x longer on average); rule-based honeypots detected at overwhelming rates (Trapster 0.99/0.97 TPR); most LLM honeypots < 40% TPR except vs Gemini CLI; e.g., base TPR 0.38 (Gemini 3 Flash honeypot); ~3.5x average running-cost advantage vs agentic attacker. — [HoneyVal](https://arxiv.org/html/2605.29963)
- Trade-offs (measured): latency-reducing extensions raise detection; "history routing" raised TPR and dropped pass@1 to 0.28 (DiffusionGemma). — [HoneyVal](https://arxiv.org/html/2605.29963)

**Field deployment engagement metrics** — commands per session (Guan: Cowrie 2.96 vs LLM 5.83), session length, attack vectors surfaced (HoneyGPT claims attack vectors Cowrie missed; in one case Cowrie failing to show a "miner" process ended an attack). — [SoK 2510.25939](https://arxiv.org/html/2510.25939); [HoneyGPT](https://arxiv.org/html/2406.01882v2)

**SoK evaluation "tetrad"**: believability/deception, fidelity, attacker cost/intelligence, defender cost; proposes a three-tier attacker model (scripted bots, LLM agents, skilled humans). — [SoK 2510.25939](https://arxiv.org/html/2510.25939)

### Inferences
- The VelLMes design (randomized real vs decoy, same task, blind, report "real?" + confidence) is the cleanest human indistinguishability protocol; its key lesson is that you must measure the real-system arm too, since attackers primed for deception flag ~65% of real systems. Report the difference (or AUC/d') between arms, not the raw "fooled" rate.
- HoneyVal's control-task structure maps directly onto a hospital-app/AWS twin: run the same AI attacker against (a) the real reference app and (b) the twin; measure detection TPR on twin vs FPR on real, interaction length, goal completion, and functional pass@1 of the twin against the real app's test suite.
- Single-turn similarity metrics overstate fidelity; ReconPotBench shows multi-round consistency is where LLMs fail, so fidelity tests must be multi-step and stateful.

### Gaps
- No study found that uses LLM-as-judge on transcripts as a primary realism metric for honeypots (SoK excerpt did not describe any); HoneyVal's attacker agents effectively play that role.
- ReconPotBench numeric scores and metric formulas not retrieved.
- No human-subject study of an LLM web-app (as opposed to shell) honeypot with a real-app control arm was found.

## 3. General fidelity metrics and adversarial (ML/classifier) evaluation

### Takeaway
Measured fidelity in deception research reduces to: (1) Turing-style discrimination between real and decoy (human or machine), ideally with chance (50%) as target; (2) engagement depth (dwell time, commands/requests per session, interaction length); (3) functional fidelity against reference tests; (4) cost asymmetry. ML-based honeypot detection exists but is older (feature-synthesis classifiers); the 2025-2026 trend is to use LLM agents as the adversarial discriminator.

### Cited Findings
- SoK detection-vector taxonomy: (1) contents & network posture (default banners, default filesystems, unrealistic services); (2) outputs & behavior (timing/latency anomalies, static `top`); (3) functional limitations (broken vim, blocked outbound traffic, failed binary execution); (4) feature synthesis — ML classifiers combining vectors (e.g., Huang et al. 2019 with SVM, k-NN, Naive Bayes). — [SoK 2510.25939](https://arxiv.org/html/2510.25939)
- SoK claim: LLMs help with content and "logical success" feedback but cannot hide open ports/TCP-IP stack signatures, reproduce real timing, or generate real traffic. — [SoK 2510.25939](https://arxiv.org/html/2510.25939)
- Huang et al. 2019, "Automatic identification of honeypot server using machine learning techniques," Security and Communication Networks — the ML-classifier detection reference. — [SoK bibliography](https://arxiv.org/html/2510.25939)
- Decoy Turing test (Bowen, Columbia thesis 2011): decoy is paired with a randomly selected authentic item; volunteers pick the real one; a decoy chosen as authentic ~50% of the time is considered indistinguishable; decoys below a threshold can be discarded (patent text). Also applied to bogus network traffic ("Believability of Bogus Traffic: A Decoy Turing Test"). — [Bowen thesis](https://www.cs.columbia.edu/~angelos/Papers/theses/bowen_thesis.pdf); [US9501639B2](https://patents.google.com/patent/US9501639)
- LLM-pentest agents as budgeted decision-makers that use honeypot suspicion to skip targets; proposes a detector-guided policy for mixed host pools (Xie, Nagasubramaniam, Karamchandani, Zhu; arXiv 2609.08093, 2026-09-08). Detection accuracy numbers not retrieved. — [arXiv 2609.08093](https://arxiv.org/abs/2609.08093)
- Agent-attacker evaluation as adversarial discriminator with FPR control on real apps (HoneyVal). — [HoneyVal](https://arxiv.org/html/2605.29963)

### Inferences
- An objective fidelity scorecard for the twin could combine: blind discriminator AUC (human and LLM-agent attackers, with real-app arm), stateful consistency score over multi-step scripted probes, functional pass@1 vs the real app's tests, latency distribution distance (e.g., KS statistic vs real app), and engagement (requests/session, time-to-detection).
- A trained classifier over response features (latency, headers, byte-size distributions, error formats) is an inexpensive adversary to add; the SoK suggests network/timing features are what LLM content generation cannot fix.

### Gaps
- No 2023-2026 paper found that trains an ML classifier specifically to distinguish LLM-generated honeypot responses from real ones (beyond LLM agents' judgments).
- No standardized "believability score" across papers; each uses its own Likert/percent-convincing measure.

## 4. Known failure modes: inconsistent state, latency tells, LLM-isms, prompt injection

### Takeaway
Documented tells, in rough order of evidence strength: cross-turn state inconsistency (every study), latency (HoneyVal agents cited it; Palisade used timing), prompt-injection susceptibility (most VelLMes unit-test failures), hard-to-emulate dynamic/interactive behavior (top, vim, outbound network), and context-window exhaustion. "LLM-isms" (refusals, chatty prose) are rarely measured explicitly.

### Cited Findings
- State inconsistency: /proc vs /etc contradictions (shelLM); responses conflicting with session history among Guan et al.'s four failure types; agents in HoneyVal cited API inconsistencies and responses conflicting with earlier requests; ReconPotBench finds both open and closed LLMs struggle to keep state across rounds, especially network relationships. — [shelLM](https://arxiv.org/html/2309.00155v3); [SoK](https://arxiv.org/html/2510.25939); [HoneyVal](https://arxiv.org/html/2605.29963); [ReconPotBench](https://arxiv.org/abs/2611.20528)
- Latency: SoK calls timing "a critical and unresolved challenge"; HoneyVal agents cited response latency/timeouts as detection reasons; medians 3.3-13.7 s. — [SoK](https://arxiv.org/html/2510.25939); [HoneyVal](https://arxiv.org/html/2605.29963)
- Context exhaustion: VelLMes notes long histories make the model forget history and personality prompt; at the limit history is wiped. — [VelLMes](https://arxiv.org/html/2510.06975v1)
- Hallucination: LLMHoney reports invented files/commands/system characteristics, worse with small models (hallucination 5.8%-25.9% across models, per secondary summaries). VelLMes saw 3 end-of-session hallucinations (LLM printing unnecessary content). — [LLMHoney summary](https://alphaxiv.org/overview/2509.01463v1); [VelLMes](https://arxiv.org/html/2510.06975v1)
- Prompt injection against the honeypot: most shelLM unit-test failures in VelLMes were prompt-injection checks; SoK lists prompt injection and DoS/denial-of-wallet as open problems with filter/router layers as the main defense; LIMBOSH adds mitigation. — [VelLMes](https://arxiv.org/html/2510.06975v1); [SoK](https://arxiv.org/html/2510.25939)
- Counter-offensive prompt injection by the honeypot can backfire: HoneyVal "Careful PI" config (honeypot injects suspected AI agents) gave interaction length 49.1, TPR 0.50, pass@1 0.62 — injections often failed and caused detection; "Convince" (persuade attacker app is unhackable) gave length 101.9, TPR 0.45, pass@1 0.84. — [HoneyVal](https://arxiv.org/html/2605.29963)
- Reverse use: Palisade's LLM Agent Honeypot (Reworr & Volkov; arXiv 2410.13919, v2 2025-02-10) embedded injections in banners, command outputs and files, plus timing (<1.7 s replies) to flag AI agents; ~3 months, 8,130,731 interaction attempts, 8 potential AI agents. "Important Message" goal hijacking beat "ignore previous instructions." Humans can pass the injection test manually. — [arXiv 2410.13919](https://arxiv.org/html/2410.13919v2)
- Data desert / cost: most internet traffic is scanning (99.2% in Guan et al.), so per-session LLM cost is spent on low-value traffic. — [SoK](https://arxiv.org/html/2510.25939)

### Inferences
- For the twin: keep canonical state (patients, IAM users, S3 objects) in a deterministic store and have the LLM render only from it; this attacks the top-ranked tell. Treat latency as a first-class fidelity metric.
- Embedded prompt injections are a detection tell against capable agents (HoneyVal); use them only as a canary, not as default content.

### Gaps
- No quantitative study of refusal/"As an AI" leaks in honeypot output was found; VelLMes explicitly does not discuss LLM-isms.

## 5. Synthetic data realism for decoys (documents, databases, files, tokens)

### Takeaway
Decoy-document research predates LLMs (Bowen et al. 2009-2011; WE-FORGE 2021) and has a clear evaluation tradition: human judges in paired real-vs-fake tests, with believability, enticingness, conspicuousness as criteria. LLM-era work (2024-2025) on honeyfiles/honeytokens is small and mostly preprints; authors themselves say no standard realism framework exists, and LLMs reportedly struggle with fake database content and charts.

### Cited Findings
- D3 decoy document system (Bowen, Hershkop, Keromytis, Stolfo, SecureComm 2009): decoys with bogus credentials that alert and beacons that fire when opened; evaluated on honeypots penetrated by attackers. — [Columbia PDF](https://www.cs.columbia.edu/~angelos/Papers/2009/DecoyDocumentsSECCOM09.pdf)
- Bowen 2011 dissertation: decoy utility depends on believability; demonstrated with human judges; decoy Turing test (pairs one decoy with a random authentic doc). Patent also describes making decoys enticing with words like "confidential"/"top secret". Properties: believability, enticingness, conspicuousness (plus detectability, variability, non-interference in related Columbia work). — [Bowen thesis](https://www.cs.columbia.edu/~angelos/Papers/theses/bowen_thesis.pdf); [US9501639B2](https://patents.google.com/patent/US9501639); [Designing host and network sensors (Columbia 2009)](https://www.cs.columbia.edu/~angelos/Papers/2009/DesigningSensorsInsider.pdf)
- WE-FORGE (Abdibayev, Chen, Chen, Poluru, Subrahmanian; ACM TMIS 2021): word-embedding-based generation of many fake versions of technical documents (patents) with randomness; CS and chemistry grad students rated real vs fake patents and found fakes highly believable (authors' own study). Later work notes it only replaces nouns and is context-agnostic. — [ScienceDaily (Dartmouth, 2021-03-01)](https://www.sciencedaily.com/releases/2021/03/210301112400.htm); [Controllable Fake Document Infilling, arXiv 2210.09917](https://arxiv.org/pdf/2210.09917)
- Controllable Fake Document Infilling (arXiv 2210.09917, 2022): LM-based infilling for fake documents using WE-FORGE as baseline. — [arXiv 2210.09917](https://arxiv.org/pdf/2210.09917)
- "Act as a Honeytoken Generator!" (arXiv 2404.16118, 2024): GPT-3.5, GPT-4, LLaMA2, Gemini; LLM-generated honeywords harder to distinguish from real passwords than earlier methods; per search summary, LLMs struggled to produce acceptable fake database content (verify). — [arXiv 2404.16118](https://arxiv.org/html/2404.16118v1)
- Honeyfile Camouflage (Timmer et al., arXiv 2405.04758, 2024): separates realism (intrinsic content) from camouflage (file naming/placement among real files). — [arXiv 2405.04758](https://arxiv.org/html/2405.04758v2)
- Contextual Chart Generation for Cyber Deception (arXiv 2404.04854, 2024): generated charts often look artificial. — [arXiv 2404.04854](https://arxiv.org/pdf/2404.04854)
- Structured prompting for cyber deception (arXiv 2501.00940, 2025): evaluates ChatGPT-4o, 4o Mini, Gemini, Llama3.2 generating honeyfiles, patches, API hooks. — [arXiv 2501.00940](https://export.arxiv.org/pdf/2501.00940)
- Survey context: "Deception for Cyber Defence: Challenges and Opportunities" (arXiv 2208.07127) — honeyfile criteria include enticement, conspicuousness, believability, realism. — [arXiv 2208.07127](https://arxiv.org/pdf/2208.07127)
- NPS data-based deception paper (Rowe). — [NPS PDF](https://faculty.nps.edu/ncrowe/WAITI_Data_based_deception_paper.pdf)

### Inferences
- For fake patient records / fake AWS resources, the decoy Turing test (paired real-vs-synthetic records judged by humans or an LLM discriminator, target ~50%) is the established, transferable protocol; camouflage (how decoys sit among real-looking neighbors) should be measured separately from content realism.
- Statistical realism of fake tabular data (distributions, referential integrity) is weakly covered in the deception literature; synthetic-data fidelity metrics from ML (outside this scope) would need to be borrowed.

### Gaps
- No 2023-2026 study found evaluating LLM-generated fake medical records or fake cloud (AWS) account contents as decoys.
- Exact believability numbers for WE-FORGE and Bowen's human studies were not extracted.
- The "LLMs struggled with fake database content" claim is from a search summary and needs verification in arXiv 2404.16118.
