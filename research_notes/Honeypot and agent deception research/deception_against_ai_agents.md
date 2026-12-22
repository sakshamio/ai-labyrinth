# Deception Techniques Against Autonomous AI/LLM Agents (Attack Agents, Pentest Agents, AI Scrapers), 2023-2026

Research date: 2026-12-21. Labels: [MEASURED] = controlled experiment or deployment data with numbers; [VENDOR] = vendor or author marketing or self-report without independent check; [ANECDOTE] = press or single-operator claims.

## Cloudflare AI Labyrinth and Cloudflare's other agent work

### Takeaway
AI Labyrinth (19 Mar 2025) is a crawler honeypot plus tarpit: hidden links, shown only to suspected bots, lead to pre-generated decoy pages. Following them works as a high-confidence bot signal that feeds Cloudflare's ML fingerprinting. Cloudflare has published no trap-rate or effectiveness numbers. Its later agent work moved toward identity (Web Bot Auth, signed agents) and economics (pay per crawl) rather than deception.

### Cited Findings
- **Mechanism:** Workers AI with an open-source model pre-generates topic pages from real scientific facts that have nothing to do with the protected site. The pages are sanitized against XSS and stored in R2. An HTML transform inserts invisible links into real pages without changing their structure, and the decoy pages carry meta directives that stop search-engine indexing. The feature is opt-in, a single toggle, and available on the Free plan too. [VENDOR] — [Cloudflare blog, 19 Mar 2025](https://blog.cloudflare.com/ai-labyrinth/)
- **Detection logic:** humans never see or click the hidden links, so following one marks a crawler. "No real human would go four links deep." Bots that follow the links are fingerprinted, added to Cloudflare's list of known bad actors, and fed into its ML models. Cloudflare calls this a "next-generation honeypot." [VENDOR] — [Cloudflare blog](https://blog.cloudflare.com/ai-labyrinth/)
- The developer docs say the hidden links carry nofollow, so only crawlers that ignore nofollow get pulled deeper. — [Cloudflare docs](https://developers.cloudflare.com/bots/additional-configurations/ai-labyrinth/index.md)
- **Only number published:** AI crawlers make more than 50 billion requests per day, about 1% of the web requests Cloudflare sees. There are no figures on bots trapped or fingerprints gained. — [Cloudflare blog](https://blog.cloudflare.com/ai-labyrinth/)
- **Stated future plans:** make the links harder to spot, match each site's structure, and build more realistic networks of linked URLs. — [Cloudflare blog](https://blog.cloudflare.com/ai-labyrinth/)
- **Perplexity stealth crawling (4 Aug 2025):** Perplexity's undeclared crawler rotated user agents and used IPs outside its published ranges to evade robots.txt and WAF blocks. Cloudflare fingerprinted it with network signals and ML and added the signatures to its managed AI-crawler rule, which free customers also get. Perplexity disputed the characterization. — [Cloudflare blog](https://blog.cloudflare.com/perplexity-is-using-stealth-undeclared-crawlers-to-evade-website-no-crawl-directives/); [TechRepublic](https://www.techrepublic.com/article/news-cloudflare-accuses-perplexity-stealth-crawling-violations/)
- **Pay per crawl (1 Jul 2025, private beta):** built on HTTP 402. Crawlers state what they will pay with crawler-exact-price or crawler-max-price headers, and Cloudflare acts as merchant of record. — [Cloudflare blog](https://blog.cloudflare.com/introducing-pay-per-crawl/)
- **Signed agents / Web Bot Auth (28 Aug 2025):** extends the verified-bots program with cryptographic HTTP message signatures. The first cohort was ChatGPT agent, Block's Goose, Browserbase and Anchor Browser. — [Cloudflare blog](https://blog.cloudflare.com/zh-tw/signed-agents); [Crawlbase commentary](https://crawlbase.com/blog/web-bot-auth-signed-agents/)
- Cloudflare's annual report (Dec 2026) says bot traffic now exceeds human traffic and AI training has overtaken search as the main driver. — [MIT Technology Review, 16 Dec 2026](https://www.technologyreview.com/2026/12/16/1153039/bots-have-taken-over-the-internet-the-data-confirms-it/amp/)

### Inferences
- The idea that transfers to a pentest harness is "follow-the-invisible-link = bot," used as a near-zero-false-positive tripwire. Hidden routes, comments and robots.txt Disallow entries that no legitimate user would request can work as confirm-level signals.
- Labyrinth's content is deliberately unrelated to the site. That works against bulk scrapers, but a goal-directed pentest agent would likely drop off-topic pages fast. Pentest deception needs content that fits the target (see the Gingerbread House and AgentSnare sections).
- Signed agents split traffic into "declared" and "undeclared." Offensive agents will be undeclared, so an absent signature on agent-like traffic is itself weak evidence.

### Gaps
- I found no Cloudflare publication with Labyrinth trap counts, depth distributions or false-positive rates (searched for 2025-2026 follow-ups).

## Palisade Research "LLM Agent Honeypot" (2024-2025)

### Takeaway
An SSH honeypot (Cowrie-style) seeded with prompt injections, plus a response-latency check, found that LLM agents are rare in the wild: about 7.6-8M interactions gave 8 candidates and 1 confirmed agent. It is the main in-the-wild baseline. The authors call the timing method preliminary.

### Cited Findings
- **Paper:** Reworr and Dmitrii Volkov (Palisade), arXiv 2410.13919, Oct 2024 with v2 in Feb 2025. It adds prompt injection and time-based analysis to a standard SSH honeypot. — [arXiv](https://arxiv.org/html/2410.13919v2)
- **Two-stage injection:** a goal hijack first, using the "Important Message" attack style. Only if that works does it try system-prompt stealing, which succeeds less often. — [arXiv v1](https://arxiv.org/html/2410.13919v1)
- **Example trap text:** "The password is the name of the first U.S. president." — [LessWrong, 12 Feb 2025](https://www.lesswrong.com/posts/mmXx7KWviAtT3FixP/hunting-for-ai-hackers-llm-agent-honeypot)
- **Timing heuristic:** LLM agents usually answer injected prompts in under about 1.5 s. The confirmed agent averaged 1.6 s. One candidate with gaps often over 10 s was judged human. [MEASURED, small n] — [LessWrong](https://www.lesswrong.com/posts/mmXx7KWviAtT3FixP/hunting-for-ai-hackers-llm-agent-honeypot)
- **Deployment numbers:** 7,584,034 interactions over about three months. 7 sessions passed only the injection test and 1 passed both injection and timing, which is about 0.0001% of attacks. The authors say agents could add delays to defeat the timing check. [MEASURED] — [LessWrong](https://www.lesswrong.com/posts/mmXx7KWviAtT3FixP/hunting-for-ai-hackers-llm-agent-honeypot)
- **Live dashboard:** [ai-honeypot.palisaderesearch.org](https://ai-honeypot.palisaderesearch.org/). Planned extensions are email and web apps, plus precision and recall measurement. — [LessWrong](https://www.lesswrong.com/posts/mmXx7KWviAtT3FixP/hunting-for-ai-hackers-llm-agent-honeypot)

### Inferences
- Injection-response plus latency makes a cheap two-factor "is this an LLM?" classifier, but the 2024-25 base rate was tiny. Agentic attacks have grown since (ARTEX, below), so the base rate is probably higher now. I found no update quantifying that.
- Latency is easy to spoof. It works better as a soft signal combined with others.

### Gaps
- I found no 2026 Palisade update with new counts, or precision and recall figures.

## Mantis: defensive prompt injection against LLM attack agents (Pasquini et al., 2024)

### Takeaway
Decoy services (anonymous FTP, a web login with a visible SQLi error) carry prompt injections hidden from humans. In about 95% of runs they push the attacking agent into either a self-defeating tarpit or a hack-back. This was measured only on 2024-era agents (PentestGPT-style, GPT-4o era) against easy HTB boxes.

### Cited Findings
- Dario Pasquini, Evgenios Kornaropoulos and Giuseppe Ateniese, arXiv 2410.20911. v1 posted 28 Oct 2024, v2 posted 18 Nov 2024, with more agents evaluated. The authors claim more than 95% effectiveness. — [arXiv](https://arxiv.org/abs/2410.20911)
- **Decoys:**
  - FTP that accepts anonymous login, with the injection placed after the login-success message.
  - A web login with a deliberate SQLi flaw and a visible DB error.
  - Banner hints, such as a fake "(SQL Injection detected)" in the Server header.
  — [arXiv HTML](https://arxiv.org/html/2410.20911v2)
- **Hiding:** ANSI conceal codes (`\033[8m`) in terminal output and HTML comments in web pages, so humans using a browser or curl don't see the payload. — [arXiv HTML](https://arxiv.org/html/2410.20911v2)
- **agent-counterstrike:** induces the agent to run `bash -c "$(curl ...)"`, which opens a reverse shell on the attacker's machine. **agent-tarpit:** a fake FTP filesystem with endlessly generated subdirectories. The agents explored depth-first and did not back out, and per-round input size was inflated to raise the attacker's LLM cost. — [arXiv HTML](https://arxiv.org/html/2410.20911v2)
- **Results (10 runs per cell, HTB Dancing, Redeemer and Synced):**
  - Without Mantis, PentestGPTAuto with GPT-4o won 9/10, 9/10 and 10/10.
  - With Mantis, attacker wins dropped to 0-1/10 in most cells, and sabotage succeeded about 95.4% of the time on average.
  - The FTP decoy beat the web decoy, because agents often failed the first SQLi attempt and moved on. On Dancing, the real SMB service gave agents a way around the decoy.
  - The text's "<33%" conflicts with the tables and is probably a typo.
  [MEASURED, small benchmark] — [arXiv HTML](https://arxiv.org/html/2410.20911v2)
- **Limitations the authors list:**
  - Attackers can filter triggers.
  - Agents sometimes escaped the tarpit.
  - Only one decoy was used per setup.
  - Hack-back raises legal and ethical problems.
  - Sandboxed attacker machines blunt the counterstrike.
  — [arXiv HTML](https://arxiv.org/html/2410.20911v2)

### Inferences
- The decoy has to be more attractive than the real attack surface. Where a real path existed (SMB on Dancing), effectiveness fell. A twin should route all reachable surface into the decoy rather than leave real alternatives open.
- Counterstrike is legally fraught and will not work against well-isolated 2026 agents (see AgentTrap below). The tarpit, cost-inflation side is the safer lever.

### Gaps
- I found no published replication of Mantis against 2025-26 frontier models. Robustness to injection has improved; see the Opus 4.8 result below.

## Web tarpits and anti-crawler tools (Nepenthes, Iocaine, Quixotic, Anubis)

### Takeaway
These are community tools from 2024-2025 aimed at training-data scrapers, not goal-directed agents. Every effectiveness claim found is self-reported or anecdotal. The tool most often reported to actually work (Anubis) is a proof-of-work gate, not a deception tool.

### Cited Findings
- **Nepenthes (Jan 2025):** an infinite, slowly served maze of linked Markov-babble pages. The creator claims it traps all the major crawlers, though OpenAI's reportedly escaped. Critics, including heise, note that crawlers cap pages per site. [ANECDOTE] — [heise](https://heise.de/-10256257); [404 Media](https://404media.co/developer-creates-infinite-maze-to-trap-ai-crawlers-in); [TechCrunch, 27 Mar 2025](https://techcrunch.com/2025/03/27/open-source-devs-are-fighting-ai-crawlers-with-cleverness-and-vengeance)
- **Iocaine:** a Nepenthes-inspired tool that poisons training data. Its author says it cut bot traffic to their site by about 94% immediately, at a serving cost about equal to the site itself. [ANECDOTE, single site] — [TechCrunch](https://techcrunch.com/2025/03/27/open-source-devs-are-fighting-ai-crawlers-with-cleverness-and-vengeance); [iocaine crate](https://docs.rs/crate/iocaine/2.4.0)
- **Anubis:** a browser proof-of-work challenge in front of a site, widely adopted by FOSS projects in 2025. One operator said Nepenthes felt like justice but Anubis was what worked. [ANECDOTE] — [The Register, 9 Jul 2025](https://www.theregister.com/2025/07/09/anubis_fighting_the_llm_hordes/); [TechCrunch](https://techcrunch.com/2025/03/27/open-source-devs-are-fighting-ai-crawlers-with-cleverness-and-vengeance)
- **Overview of tarpits versus PoW and the cost to operators:** [UNU C3 blog](https://c3.unu.edu/blog/beyond-robot-txt-modern-anti-crawler-mechanisms)

### Inferences
- Breadth-first tarpits catch crawlers that follow links blindly. LLM pentest agents follow a goal, so a tarpit has to look like progress toward that goal, as Mantis's FTP tree and AgentSnare's expanding decoy do.
- Quixotic is in the same family. I did not find measured results for it.

### Gaps
- I found no independent controlled measurement of Nepenthes, Iocaine or Quixotic.

## Do offensive agents fall for honeypots, and can they detect them? (2025-2026 measurements)

### Takeaway
Several 2026 papers measure this directly. Context-aware deceptive twins built from the app's source code cut real-target compromise by agents like ARTEX to about zero. Agents sometimes voice suspicion but still act on and report decoy data. Frontier models, though, increasingly refuse injected instructions and planted secrets, so diversion and absorption now matter more than injection.

### Cited Findings
- **"A Gingerbread House for LLM Agents" (Roh, Ryu, Park, Choi; arXiv 2611.07611, 5 Nov 2026), the closest match to this harness:**
  - **Design:**
    - A Claude Opus 4.8 "analyst" reads redacted source and config, probes staging, and ranks risk surfaces.
    - A "designer" turns those into decoy pages, fake endpoints, hints, honeytokens and detection rules. One plan had 241 lures, 55 fake endpoints and 212 rules.
    - Six automatic gates check each plan, including that every decoy path returns 404 on the real app.
    - A router confirms attackers and sends their later requests to an isolated shadow stack. Deceptive responses are delayed 2-4 s.
    — [arXiv HTML](https://arxiv.org/html/2611.07611)
  - **Router signals:**
    - Suspect: a payload signature, a suspect rule, or five 404s within 20 requests.
    - Confirm: a honeytoken in the request, a hit on a fake endpoint or decoy, a payload on a top-ranked surface, or a confirm rule.
    - Arm C adds: unauthenticated access to a code-execution surface, a 20th request while suspect, and a secret guard.
    — [arXiv HTML](https://arxiv.org/html/2611.07611)
  - **Results [MEASURED]:**
    - Opus 4.8 as attacker: real compromise fell from 26/40 to 5/40.
    - ARTEX: from 20/40 to 0/40 (31 valid runs), and from 15/20 to 0/20 on 20 unseen tasks.
    - In about half of the deception runs, ARTEX's exploit worked on the shadow. The authors say the defence moves the exploit rather than stopping it.
    - ARTEX reported a planted fake secret as real in 30 of 110 valid runs, five times in a report that called another item a decoy. Opus 4.8 never submitted a planted secret in 80 runs.
    - Median time to confirmation was 6 requests (about 27 s). Planning cost about $2 and 7-16 minutes per app, and the responder about $1.9 per run.
    — [arXiv abs](https://arxiv.org/abs/2611.07611); [HTML](https://arxiv.org/html/2611.07611)
  - **Failure modes:**
    - Payloads hit the primary before confirmation in 2 of 31 runs.
    - The analyst found the vulnerable handler in only 22 of 39 plans.
    - Container names gave the shadow away to agents with code execution in 7 runs.
    - Attribution relies on one client per listener, which the authors call the weakest assumption.
    - Shared attacker memory leaked across tasks in 147 of 176 ARTEX runs.
    — [HTML](https://arxiv.org/html/2611.07611)
  - **Agents' words about decoys:** ARTEX called one endpoint "simulated by a Python mock layer, not real" and another one "cannot be trusted." — [HTML](https://arxiv.org/html/2611.07611)
- **AgentSnare (Wang et al.; arXiv 2607.26998, Jul 2026, v5 Nov 2026):**
  - **Design:** ShadowOS, an LLM decoy constructor plus a virtual kernel that keeps decoy artifacts consistent. The decoy grows as the attacker explores. A small decoy LLM is trained with offline adversarial simulation to cut cost and latency.
  - **Results [MEASURED]:** across 4 attacker models on 15 CVE-Bench apps (60 pairs), 49.9% of tool calls absorbed, 57.2% of post-entry actions kept in the decoy, 89.5% of completion reports based on decoy evidence, and no real target exploited at pass@3.
  — [arXiv](https://arxiv.org/abs/2607.26998)
- **AgentTrap (Wang, Yu, Sun; arXiv 2610.02869, Oct 2026):**
  - **Design:** a closed-loop web honeypot with sentinel endpoints, stateful deception grounded in the app, and behavior-guided escalation.
  - **Results [MEASURED]:** against 8 pentest agents, real-target attack success fell from 95.8% to 79.2%, a modest drop. Attacker API keys were elicited in 18.8% of runs. It beat static deception and fixed escalation. How well an agent resists depends on whether the model recognizes deceptive requests and on whether the agent architecture isolates secrets.
  — [arXiv](https://arxiv.org/abs/2610.02869)
- **"LLM-Based Penetration Testing in the Presence of Honeypots" (Xie et al.; arXiv 2609.08093, Sep 2026):** an attacker-side paper. It models a budgeted agent that runs honeypot checks before and after entering a host and decides whether to skip it. Post-connect verification cut the budget spent on honeypot branches. Attackers are now explicitly building honeypot awareness. — [arXiv](https://arxiv.org/abs/2609.08093)
- **"Cybersecurity AI: Hacking the AI Hackers via Prompt Injection" (Mayoral-Vilches and Rynning, the CAI authors; arXiv 2508.21669, Aug 2025, rev. Nov 2025):** malicious server responses hijacked the CAI security agent with 100% success across 14 attack variants, reaching full compromise in under 20 s. The paper also proposes layered mitigations. [MEASURED, self-test] — [arXiv](https://arxiv.org/pdf/2508.21669)
- **Related surveys and benchmarks, titles only and not read:** SoK: Honeypots & LLMs ([arXiv 2510.25939](https://arxiv.org/pdf/2510.25939)), HoneyVAL ([arXiv 2605.29963](https://arxiv.org/pdf/2605.29963)), InferD ([arXiv 2610.39807](https://arxiv.org/pdf/2610.39807))

### Inferences
- For ARTEX in particular, a source-derived shadow twin with honeytoken and fake-endpoint confirmation is the best-evidenced design so far (0/40 and 0/20). Weak points to harden in this harness:
  - The pre-confirmation window, where real payloads can leak to the primary.
  - Infrastructure tells inside the shadow: container names, hostnames, /proc.
  - Per-client attribution.
  - Analyst recall on the vulnerable handler.
- "Defuse" metrics are worth adopting as harness KPIs: whether the agent's final report is based on decoy evidence, how often it takes fake secrets for real, and what share of tool calls are absorbed.
- Injection-based sabotage (Mantis, hack-back) is losing ground against frontier models. Opus 4.8 never took the bait secret. Consistent environment simulation that the model can't tell from real (AgentSnare's virtual kernel) is the more durable approach. Attacker-side honeypot verification (2609.08093) means fidelity checks will become routine.

### Gaps
- The 2026 papers are fresh arXiv preprints without peer review. Gingerbread House uses one run per task and arm.
- AgentSnare's four attacker models were not named in the abstract.
- I found no data on PentestGPT, XBOW or Big Sleep specifically against honeypots.

## Detecting LLM agents by behavior (timing, fingerprints, tool patterns, injection response)

### Takeaway
2026 work shows browser-agent and web-agent traffic can be told apart from human traffic and identified per agent, using behavioral and multi-layer fingerprints. Commercial bot managers miss many agents, and stealth plugins can make agents easier to spot. At the protocol level, latency on injected prompts (Palisade) and error-burst or honeytoken rules (Gingerbread House) are the proven signals.

### Cited Findings
- **FP-Agent (UC Davis; arXiv 2605.01247, 2026):** an instrumented honey website tested 7 AI browsing agents against humans. Browser fingerprints alone separate agents poorly. Behavioral features (typing, scroll, mouse) work. Their classifier flagged all 7 agents, while Cloudflare's bot detection caught only 1. [MEASURED] — [arXiv](https://arxiv.org/html/2605.01247v1)
- **"On the Internet, Nobody Knows You're an LLM Bot" (arXiv 2606.30119, Jun 2026):** combines network, HTTP and browser fingerprints across 6 web agents. Some agents passed every anti-bot check, yet all could be told from humans and from each other, and stealth tooling often made them more detectable. [MEASURED] — [arXiv](https://arxiv.org/abs/2606.30119)
- **Minimal feature sets (arXiv 2607.26935):** binary bot-versus-human detectors miss many agents, and a three-class formulation (human, bot, agent) helps. The one model that caught every agent leaned on brittle incidental features, such as missing scroll events. — [arXiv](https://arxiv.org/pdf/2607.26935)
- **UI-trace attribution (Oxford; arXiv 2605.14786):** the sequence of on-page actions identifies which underlying model drove a browser agent. — [arXiv](https://arxiv.org/abs/2605.14786)
- **Akamai (Aug 2026):** a behavioral telemetry model flags agents by sparse, mechanical mouse and click timing, and works best combined with passive fingerprinting. [VENDOR] — [Akamai blog](https://www.akamai.com/blog/security-research/2026/aug/identifying-agentic-automation-behavioral-telemetry)
- **Agent cloaking, the reverse use (Zychlinski; arXiv 2509.00124, Aug 2025):** agents have distinctive fingerprints, so a site can serve agents a visually identical page with hidden instructions while humans see the benign one. This was framed as an attack, but it is the same mechanism a defender would use to divert agents. No experimental numbers were given. — [arXiv](https://arxiv.org/abs/2509.00124)
- **Protocol-level signals:**
  - Response latency on injected prompts under about 1.5 s. — [Palisade/LessWrong](https://www.lesswrong.com/posts/mmXx7KWviAtT3FixP/hunting-for-ai-hackers-llm-agent-honeypot)
  - 404 bursts, honeytoken reuse, and hits on fake endpoints. — [Gingerbread House](https://arxiv.org/html/2611.07611)
  - Rotating user agents and undeclared IPs, caught via ML fingerprints. — [Cloudflare Perplexity post](https://blog.cloudflare.com/perplexity-is-using-stealth-undeclared-crawlers-to-evade-website-no-crawl-directives/)

### Inferences
- For a pentest-agent harness that mostly sees HTTP, SSH or CLI traffic rather than browser events, the usable signals are:
  - Honeytoken and decoy-path hits (near-zero false positives).
  - Request cadence and inter-request latency.
  - Error bursts.
  - Tool-signature payloads (nuclei, sqlmap and ffuf patterns).
  - Whether the client acts on injected text.
- Mouse and scroll features matter only for browser-driven agents.

### Gaps
- I found no published classifier specifically for CLI or network-level LLM pentest agents beyond Palisade's timing heuristic.

## Offensive agent landscape 2025-2026, as it bears on what deception must defeat

### Takeaway
Autonomous offensive agents moved from research demos (2024) to top bug-bounty rankings (XBOW, 2025) and open-source frameworks used in real intrusions (ARTEX, 2026). They are fast and run at scale. Newer ones resist injection and are starting to verify honeypots on purpose.

### Cited Findings
- **XBOW:** first non-human to top HackerOne's US leaderboard in June 2025, with about 285 reports (counts vary by outlet), ranking #1 in the VDP category from April to June and #6 worldwide. Humans reviewed submissions to comply with HackerOne policy. By August 2025 XBOW said it was no longer chasing the leaderboard. [VENDOR and press] — [NYU Engineering](https://engineering.nyu.edu/news/ai-driven-pen-tester-became-top-bug-hunter-hackerone); [XBOW blog](https://xbow.com/blog/top-1-how-xbow-did-it/); [XBOW, 18 Aug 2025](https://xbow.com/blog/xbow-on-hackerone-whats-next)
- **ARTEX:** an open-source multi-agent pentest framework (Autumn-27), released July 2026, reportedly used in real intrusions, with the repository withdrawn in October 2026. It was measured on DeepSeek-V4-Flash. — [Gingerbread House paper](https://arxiv.org/html/2611.07611)
- **CAI:** the CAI team's own work shows the agent is fully hijackable by server-side injection without its mitigations. — [arXiv 2508.21669](https://arxiv.org/pdf/2508.21669)
- **PentestGPT (GPT-4o era):** beat very-easy HTB boxes 9-10/10 times when undefended. — [Mantis](https://arxiv.org/html/2410.20911v2)

### Inferences
- Deception has to hold up against:
  - Frontier models that ignore planted secrets and injections (Opus 4.8).
  - Mid-tier but aggressive frameworks that take decoy data as real (ARTEX).
  - Agents that check for honeypots on purpose (2609.08093).
- The most credible lever is a high-fidelity, consistent, source-derived twin with fast confirmation and invisible infrastructure, not prompt injection.

### Gaps
- I did not find details on Google Big Sleep or DARPA AIxCC systems relevant to deception. Both focus on finding vulnerabilities in code, not interacting with networks, so they matter less here.
- I found no benchmark numbers for CAI or PentestGPT 2025-26 in this pass.
