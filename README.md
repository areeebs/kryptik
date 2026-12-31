<div align="center">

<img src="docs/assets/brand/banner.png" alt="KRYPTIK, free open threat intelligence" width="100%"/>

<br/>

<img src="https://img.shields.io/badge/JavaScript-no%20framework-F7DF1E?style=for-the-badge&logo=javascript&logoColor=black" alt="Vanilla JavaScript"/>
<img src="https://img.shields.io/badge/Python-standard%20library%20only-3776AB?style=for-the-badge&logo=python&logoColor=white" alt="Python standard library"/>
<img src="https://img.shields.io/badge/GitHub%20Actions-pipeline-2088FF?style=for-the-badge&logo=githubactions&logoColor=white" alt="GitHub Actions"/>
<img src="https://img.shields.io/badge/GitHub%20Pages-hosting-222222?style=for-the-badge&logo=github&logoColor=white" alt="GitHub Pages"/>
<img src="https://img.shields.io/badge/MITRE-ATT%26CK-B22222?style=for-the-badge" alt="MITRE ATT&CK"/>

<br/><br/>

<a href="https://ko-fi.com/J4A02D8VW7"><img src="https://ko-fi.com/img/githubbutton_sm.svg" alt="Support KRYPTIK on Ko-fi"/></a>

<img src="https://img.shields.io/badge/License-MIT-green?style=flat-square" alt="MIT"/>
<img src="https://img.shields.io/badge/Server-none-ff2e3f?style=flat-square" alt="No server"/>
<img src="https://img.shields.io/badge/Cost-free%20for%20everyone-ff2e3f?style=flat-square" alt="Free"/>
<img src="https://img.shields.io/badge/Tracking-none-ff2e3f?style=flat-square" alt="No tracking"/>

### Free, open threat intelligence that shows how it works.

**[Open the live dashboard](https://areeebs.github.io/kryptik/)**

[Overview](#-overview) •
[Live threat map](#-live-threat-map) •
[Tour](#-tour) •
[How it works](#-how-it-works) •
[Data sources](#-data-sources) •
[Scoring rules](#-scoring-rules) •
[Detection rules](#-detection-rules) •
[Breaches](#-breached-companies) •
[OSINT toolkit](#-osint-toolkit) •
[Extension](#-browser-extension) •
[Security and privacy](#-security-and-privacy) •
[Testing](#-testing) •
[Use it](#-use-it) •
[Limits](#-honest-limits)

</div>

---

## 🛰️ Overview

**KRYPTIK is a free threat intelligence site that shows its working.** Most paid platforms hand you a score and ask you to trust it. KRYPTIK shows where every number comes from, how every score is worked out and what it cannot tell you.

It is a **static website**: no server, no database, no account to make and nothing to install. A scheduled job on GitHub collects public data, scores it and publishes plain files, and your browser does the rest. News is checked every 5 minutes and everything else every hour.

### What is inside

| Area | What you can do |
|---|---|
| **Outages** | Live status of the services most of us depend on (OpenAI, Anthropic, Azure, Google Cloud, AWS, Cloudflare, GitHub and more), read from each provider's own feed, with the real incident timeline. |
| **See it live** | A world map of reported incidents from the last 90 days: AI agent attacks, ransomware claims, supplier breaches, DDoS, fraud and regulator filings. Every report links to its source. |
| **Know the threat** | Read one stream from 60 security sources, or switch to reported incidents by country, with date and status filters and a plain explanation behind every story. Browse 176 threat actors with their tools, techniques and CVEs. Check the 1,883 flaws CISA says are exploited, each with a priority score, a fix plan, its CVSS score, the software packages it affects and a dated timeline. Open 1,000+ reported breaches, newest first, and see ransomware totals. |
| **Detect** | Search 16,800+ free detection rules. Use starter hunts for KQL and YARA-L. Import your own rules and see which attacker techniques they miss, ranked for your industry, country and systems. Look up about 6,000 scored indicators that fade with age. |
| **Investigate** | Go dark for 35 OSINT tools that run in your browser: find a person or company, check an IP, a domain, an email, a link, a file or a software package, decode a payload, or see what a website used to look like. |
| **Make it yours** | Recheck your own domains each time you open the site, build your own boards, and read it in 11 languages, including Arabic with right to left layout. A free browser extension checks anything you right click. |
| **Trust it** | A data health page shows when every feed last worked, a separate check runs every 30 minutes and flags stale data, and each page names its sources. |

<div align="center">

| 🕳️ Exploited vulnerabilities | 🎯 Threat actors | 🧪 Scored indicators | 🛡️ Detection rules | 🏢 Breaches | 📰 News sources | 🗺️ Map feeds | 🔎 OSINT tools |
|:---:|:---:|:---:|:---:|:---:|:---:|:---:|:---:|
| **1,883** | **176** | **6,000** | **16,823** | **1,047** | **60** | **106** | **35** |

<sub>Figures from 1 January 2027. They change with every update.</sub>

</div>

### What it promises

| Promise | In practice |
|---|---|
| **Free for everyone** | No paywall, no limits and no sign up needed. MIT licence. It runs on free GitHub services. |
| **Checkable** | Every score lists its inputs. This README and the "Sources and method" page give the exact rules. |
| **Honest** | A clean result never says "safe". A breach is called confirmed only when the report says so. A missing fact shows as "not stated", never a guess. |
| **Private** | What you type stays in your browser unless a tool says it will send it somewhere. No analytics and no tracking cookies. |
| **No black boxes** | There is no AI in the product. Every rule is plain code that you can read. |

---

## 🗺️ Live threat map

**[Open the map](https://areeebs.github.io/kryptik/map.html).** A flat world map built from public reports. Click a country for its reports, or a layer to see only one kind of attack.

| Part | What it shows |
|---|---|
| **Map** | Reports by country for the last 30, 60 or 90 days. Layers: all reports, AI agent attacks, ransomware, supplier breaches, DDoS, fraud and phishing, regulator filings. Filters for who reported it, how sure the report is, and region. |
| **AI agent attacks** | Reports where attackers used AI agents or AI attack tools, with the story and a link. Marketing and defence products are filtered out. |
| **Cyber war** | Lines from the attacker's home country (from MITRE ATT&CK) to the target. Attacks with no known origin are drawn from an icon instead of guessing. |
| **Early warning** | A threat level from KRYPTIK's own written rule, the exploited flaws most likely to be used next (FIRST EPSS), and a to-do list. It does not predict who will be hit, because that was tested and is not reliable. |

<div align="center">
<img src="docs/assets/screenshots/live-map.jpg" alt="KRYPTIK live threat map" width="95%"/>
<br/><sub><b>Map:</b> reported incidents by country, with attack lines and layers for AI agent attacks, ransomware, supplier breaches, DDoS and regulator filings.</sub>
</div>

<br/>

<table>
<tr>
<td width="50%" valign="top">
<img src="docs/assets/screenshots/cyber-war.jpg" alt="Cyber war view"/>
<p align="center"><b>Cyber war</b><br/><sub>Lines from a group's home country to its target. Open one for the report behind it.</sub></p>
</td>
<td width="50%" valign="top">
<img src="docs/assets/screenshots/ai-agent-attacks.jpg" alt="AI agent attacks"/>
<p align="center"><b>AI agent attacks</b><br/><sub>Reports of attackers using AI tools, each with who says so and a link.</sub></p>
</td>
</tr>
<tr>
<td width="50%" valign="top">
<img src="docs/assets/screenshots/report-popup.jpg" alt="A report with its source"/>
<p align="center"><b>Every report</b><br/><sub>Who published it, how sure it is, what it names, and where to check it.</sub></p>
</td>
<td width="50%" valign="top">
<img src="docs/assets/screenshots/early-warning.jpg" alt="Early warning"/>
<p align="center"><b>Early warning</b><br/><sub>A threat level from a written rule, and the exploited flaws most likely to be used next.</sub></p>
</td>
</tr>
</table>

**Where the reports come from.** 106 news and advisory feeds (60 on the main feed plus 46 more for the map, many of them Australian and regional), California Attorney General breach notices, SEC 8-K Item 1.05 filings, CISA, FIRST EPSS, NVD, Cloudflare Radar (DDoS by target country) and Ransomware.live (claim counts only). The first build reads back 90 days of feed pages.

**How it stays honest.**
- A report with no source link is dropped.
- The label comes from who published it: *Published by an agency*, *Filed with a regulator*, *Confirmed by the victim, as reported*, *Claim, not confirmed* or *Reported by a security firm or the press*. A criminal's claim is never shown as fact.
- No victim names from Ransomware.live. Only counts, credited on the page.
- A report with no country is kept and shown as "Country not stated", not guessed.
- Everything a feed says is escaped before it reaches the page, and the page has no inline scripts.

---

## 🖥️ Tour

<div align="center">
<img src="docs/assets/screenshots/overview.jpg" alt="KRYPTIK overview" width="95%"/>
<br/><sub><b>Overview:</b> a written briefing built from the day's numbers, a radar of the newest stories and exploited vulnerabilities, trends and who attackers target.</sub>
</div>

<br/>

<table>
<tr>
<td width="50%" valign="top">
<img src="docs/assets/screenshots/breaches.jpg" alt="Breached companies"/>
<p align="center"><b>🏢 Breached companies</b><br/><sub>Filter by country, industry, group, method, data exposed and size. Open one for the timeline, how it happened and what others should check.</sub></p>
</td>
<td width="50%" valign="top">
<img src="docs/assets/screenshots/my-coverage.jpg" alt="My coverage"/>
<p align="center"><b>🧭 My coverage</b><br/><sub>Import your rules, say who you are and what you run, and see which gaps to fix first.</sub></p>
</td>
</tr>
<tr>
<td width="50%" valign="top">
<img src="docs/assets/screenshots/detection-rules.jpg" alt="Detection rules"/>
<p align="center"><b>🛡️ Detection rules</b><br/><sub>16,800+ open rules in one searchable library. Click a rule to read the KQL, SPL, Suricata or Sigma text, then copy it.</sub></p>
</td>
<td width="50%" valign="top">
<img src="docs/assets/screenshots/osint-toolkit.jpg" alt="OSINT toolkit"/>
<p align="center"><b>🔎 OSINT toolkit</b><br/><sub>Press "Go dark" for 35 free tools. Check an address against Tor, VPN and cloud lists, look up a domain, find a person or company, decode a payload and more.</sub></p>
</td>
</tr>
</table>

<details>
<summary><b>📸 More screenshots: every page</b></summary>

<br/>

**Threat feed:** one stream from 60 sources as blocks. Filter by date (today, yesterday, 2 days ago, 7 days), country, industry and topic, and click a block for the story and where it came from. A second tab lists reported incidents with an honest status for each.
<img src="docs/assets/screenshots/threat-feed.jpg" alt="Threat feed"/>

**Threat actors**
<img src="docs/assets/screenshots/threat-actors.jpg" alt="Threat actors"/>

**An actor profile:** attribution, industries, CVEs, tools and techniques
<img src="docs/assets/screenshots/actor-profile.jpg" alt="Actor profile"/>

**Vulnerabilities:** ranked by a priority score
<img src="docs/assets/screenshots/vulnerabilities.jpg" alt="Vulnerabilities"/>

**Exploit timeline:** what happened to one exploited flaw, in date order, with the gaps in days
<img src="docs/assets/screenshots/exploit-timeline.jpg" alt="Exploit timeline"/>

**Indicators:** scored and aged
<img src="docs/assets/screenshots/indicators.jpg" alt="Indicators"/>

**ATT&CK matrix**
<img src="docs/assets/screenshots/attack-matrix.jpg" alt="ATT&CK matrix"/>

**Outages:** live status of 39 services, read from each provider's own feed
<img src="docs/assets/screenshots/outages.jpg" alt="Outages"/>

**Forecast and risk:** an early warning, not a prediction. Verified CISA and FIRST numbers, a forecast of exploited vulnerabilities with its error shown, and which groups to watch first
<img src="docs/assets/screenshots/forecast-risk.jpg" alt="Forecast and risk"/>

**Ransomware activity:** totals from Ransomware.live, with the credit shown
<img src="docs/assets/screenshots/ransomware-activity.jpg" alt="Ransomware activity"/>

**Data health:** when every feed and news source last worked
<img src="docs/assets/screenshots/data-health.jpg" alt="Data health"/>

**Hunt library:** starter hunts in KQL and YARA-L, with community rules by technique
<img src="docs/assets/screenshots/hunt-library.jpg" alt="Hunt library"/>

**Integrations:** feeds and exports for your own tools
<img src="docs/assets/screenshots/integrations.jpg" alt="Integrations"/>

**My feed:** build your own boards, including a SOC wall for a big screen
<img src="docs/assets/screenshots/my-feed.jpg" alt="My feed"/>

**Payload checker:** peels encodings and flags known malicious patterns
<img src="docs/assets/screenshots/payload-checker.jpg" alt="Payload checker"/>

**OSINT start page:** pick a question, and it points to the right tools
<img src="docs/assets/screenshots/osint-start.jpg" alt="OSINT start page"/>

**Find a person:** one form, with real found or not found answers where a site allows it
<img src="docs/assets/screenshots/person-search.jpg" alt="Find a person"/>

**IP location:** the city an address is registered to, on a map
<img src="docs/assets/screenshots/ip-location.jpg" alt="IP location"/>

**Package check:** known problems in a software package version
<img src="docs/assets/screenshots/package-check.jpg" alt="Package check"/>

**Breach explorer:** the newest breaches first, with search, data type and order
<img src="docs/assets/screenshots/breach-explorer.jpg" alt="Breach explorer"/>

**Website history:** the first copy the Internet Archive ever saved, then later years
<img src="docs/assets/screenshots/website-history.jpg" alt="Website history"/>

**On a phone**

<table>
<tr>
<td width="50%" align="center"><img src="docs/assets/screenshots/mobile-overview.jpg" alt="Overview on a phone" width="260"/></td>
<td width="50%" align="center"><img src="docs/assets/screenshots/mobile-breaches.jpg" alt="Breaches on a phone" width="260"/></td>
</tr>
</table>

<sub>Screenshots were retaken on 27 December 2026.</sub>

</details>

---

## 🏗️ How it works

KRYPTIK has three parts: a **pipeline** that runs on GitHub, **static files** that GitHub Pages serves, and a **browser app** that reads those files and makes a few live requests of its own. Nothing in the middle needs a server.

<div align="center">
<img src="docs/assets/diagrams/architecture.png" alt="How KRYPTIK works: sources, pipeline, published files, your browser" width="100%"/>
</div>

| Layer | What it does |
|---|---|
| **Pipeline** | Python 3 with only the standard library. It fetches, parses, scores and writes JSON, exports and RSS. The full build is `pipeline/build.py`. If one source is down, the rest still ship and the last good copy is reused. |
| **Hosting** | GitHub Pages serves `docs/`. A separate `live` branch carries the five minute news and alerts files. A `data` branch keeps a small indicator history so indicators can age properly between builds. Generated files are never committed to `main`. |
| **Browser app** | Plain HTML, CSS and JavaScript, no framework and no build step. Fonts are self hosted. Every value from a feed goes through `esc()` and every link through `safeUrl()`. |
| **Timer** | An outside scheduler calls GitHub's workflow API on time, because GitHub's own free scheduler can run hours late. If the timer stops, GitHub's own schedule is still a backup, so updates continue, only less often. |

### How often things update

| Data | Refresh | Notes |
|---|---|---|
| News stories | checked every 5 minutes. The page asks for the newest every 30 seconds | 60 sources |
| New CISA KEV entries, Patch Tuesday | every 5 minutes | shown as a toast |
| Indicators, exploited vulnerabilities, actors, headline numbers | checked every hour | many sources publish only once a day, so a check often finds nothing new |
| Detection rules | checked every hour | taken from the newest version of each repository |
| Breaches | every hour, plus live when you open the page and every 3 minutes while it stays open | brand new ones are marked "not yet analysed" until the next build |
| Threat pressure and forecast | recalculated in your browser from the latest data | |

### The pipeline modules

| Module | Job |
|---|---|
| `threatmap.py`, `feeds_extra.py` | The live threat map: classifies reports, backfills 90 days, merges history, adds filings, EPSS, Radar and ransom counts |
| `build.py` | Indicator feeds, scoring, CISA KEV and EPSS, MITRE ATT&CK, exports, STIX, summary |
| `news.py`, `live_news.py` | 60 news sources, actor, country and industry tagging, the five minute refresh |
| `live_alerts.py` | New CISA KEV entries and Microsoft Patch Tuesday, every five minutes |
| `rulelib.py`, `community.py`, `sigma.py` | The detection rule library and the technique index |
| `breaches.py` | Breach analysis: group, method, confirmation, response, country, industry |
| `netintel.py` | Tor exit and guard lists and the public ranges of VPN and cloud providers |
| `usernames.py` | The weekly check of the username site list |
| `hunts.py`, `enrich.py` | The starter hunts and actor profile enrichment |
| `digest.py`, `patchtuesday.py` | Optional email digests and RSS |

---

## 📚 Data sources

Everything KRYPTIK shows comes from public sources. Each one keeps its own licence and terms, and each page says where its data came from. [NOTICE.md](NOTICE.md) lists each credit and condition.

### Indicator feeds (10)

| Feed | What it lists | Trust weight | Licence |
|---|---|:---:|---|
| abuse.ch Feodo Tracker | Botnet C2 IPs | 0.95 | CC0 |
| Spamhaus DROP | Hijacked and criminal netblocks | 0.90 | Free for use, see Spamhaus terms |
| IPsum (stamparm) | Aggregated malicious IPs | 0.70 | Unlicense |
| Botvrij.eu domains | Malicious domains from analysed incidents | 0.60 | Free for use, see botvrij.eu |
| Botvrij.eu file hashes | SHA-256 hashes of malware samples | 0.60 | Free for use, see botvrij.eu |
| Emerging Threats compromised IPs | Compromised hosts | 0.55 | See Proofpoint ET terms |
| CINS Army list | Poorly rated attack sources | 0.45 | Free for use, see CINS terms |
| Binary Defense banlist | Attackers seen by Artillery honeypots | 0.45 | Free for use, see Binary Defense terms |
| GreenSnow blocklist | Brute force and scanning sources | 0.40 | Free for use, see GreenSnow terms |
| blocklist.de | Reported attack sources (corroboration only) | 0.35 | Free for use, see blocklist.de terms |

### News and advisories (60)

| Group | Sources |
|---|---|
| **News** (18) | The Hacker News, BleepingComputer, Krebs on Security, Dark Reading, SecurityWeek, Hacker News, The Record, Help Net Security, Cybersecurity Dive, Infosecurity Magazine, CSO Online, Security Affairs, GBHackers, HackRead, Schneier on Security, Graham Cluley, The Register Security, WIRED Security |
| **Threat intel** (31) | Google Threat Intelligence, Microsoft Threat Intelligence, Microsoft Defender, Microsoft Sentinel, Unit 42, Cisco Talos, SentinelOne Labs, Securelist, Check Point Research, WeLiveSecurity, The DFIR Report, Red Canary, SANS ISC, CrowdStrike, Rapid7, Huntress, Proofpoint, Malwarebytes Labs, Google Project Zero, Wiz Research, Qualys, Arctic Wolf, Fortinet Threat Research, ReversingLabs, GitHub Security, JFrog Security Research, Socket, Snyk, Cloudflare Security, Tenable, Palo Alto Networks Blog |
| **Australia** (3) | iTnews, Australian Cyber Security Magazine, The Mandarin |
| **Advisories** (8) | CISA advisories, Zero Day Initiative advisories, UK NCSC, CERT-EU advisories, CISA ICS advisories, CERT/CC vulnerability notes, Canadian Cyber Centre, JPCERT/CC |

Headlines and short excerpts only. Every story opens at its publisher.

### Everything else

| Data | Source |
|---|---|
| Exploited vulnerabilities | CISA Known Exploited Vulnerabilities catalogue |
| Exploit probability | FIRST EPSS |
| Threat actors, techniques, tools | MITRE ATT&CK |
| Patch Tuesday | Microsoft Security Response Center |
| Breaches | Have I Been Pwned (CC BY 4.0) |
| Detection rules | SigmaHQ, Azure Sentinel, Splunk security content, Emerging Threats Open |
| CVSS scores, weakness types | NVD (US NIST) |
| Affected packages | GitHub Advisory Database (CC BY 4.0) and OSV.dev |
| Ransomware totals | Ransomware.live (free API key, counts only, credited on the page) |
| Live map reports | 46 extra news feeds, California Attorney General breach list, SEC EDGAR 8-K Item 1.05 filings |
| DDoS by country | Cloudflare Radar (CC BY-NC 4.0, non commercial) |
| Username sites | WhatsMyName (CC BY-SA 4.0), checked weekly for dead sites |
| Tor relays | Tor Project |
| Cloud ranges | AWS, Google Cloud, Cloudflare, Oracle, DigitalOcean, Fastly, Apple iCloud Private Relay |
| VPN servers | NordVPN, Mullvad, Proton, Surfshark and Private Internet Access lists, collected by the MIT licensed `mthcht/awesome-lists` project |

### Services the OSINT tools call (only when you press a button)

dns.google (DNS over HTTPS), RIPEstat, crt.sh and Certspotter (certificates), RDAP, Shodan InternetDB, NVD, FIRST EPSS, XposedOrNot, Have I Been Pwned (the breach list and the password range check), the Internet Archive (website history) and GitHub raw files. IP location asks ipwho.is. Package check asks OSV.dev. The person, username and email tools also ask a few sites that allow it from a browser: Gravatar, GitHub, GitLab, Hacker News, Keybase, Mastodon, Bluesky, Lichess and Wikipedia. Everything else in those tools is a search link that opens on the other site, and KRYPTIK never sees what happens there.

---

## 🧠 Scoring rules

None of these rules is hidden, and each score on the site shows the inputs that produced it.

### 1. Indicator confidence

Each source gets the trust weight in the table above. When several feeds list the same indicator, the evidence is combined as independent signals (a "noisy OR"): `1 minus the product of (1 minus each weight)`. Agreement raises confidence, but never beyond 100. An indicator is kept only if it comes from a strong source or from two or more feeds.

**Fading.** Bad IP addresses, links and domains do not stay bad, so the score fades once no feed lists an indicator any more. The clock restarts whenever a feed lists it again, so an address that is still being reported never fades.

| Indicator | Half life | Removed after |
|---|---|---|
| IP address | 14 days | 45 days |
| Network range | 90 days | 180 days |
| URL | 7 days | 14 days |
| Domain | 30 days | 90 days |
| File hash | 60 days | 180 days |

For example, an IP address last listed at a score of 80 is worth about 40 after 14 days and 20 after 28 days, and it is removed after 45.

**Bands:** 90 and above is critical, 75 and above is high, 55 and above is medium, anything lower is low.

### 2. Vulnerability priority

Every vulnerability CISA confirms as exploited gets a priority from 0 to 100:

```
priority = 60 × EPSS percentile  +  25 if used in ransomware  +  15 if added in the last 30 days
```

EPSS is the FIRST exploit probability score. The page also shows the CISA due date and a fix plan, and says that the vendor advisory always wins.

### 3. Threat pressure today

One number from 0 to 100: the average of three signals.

| Signal | Formula |
|---|---|
| **Exploitation tempo** | 50 × (KEV additions in 30 days ÷ average month over the last 12), capped at 100 |
| **Ransomware link** | 400 × (additions in the last 90 days tied to ransomware ÷ all additions in the last 90 days), capped at 100 |
| **News heat** | 50 × (stories in 24 hours ÷ daily average), capped at 100 |

The label is Calm below 25, Low below 45, Elevated below 65, High below 80 and Severe above that. It describes the world, not your own network.

### 4. Forecast of exploited vulnerabilities

The forecast is built from the monthly count of CISA additions, using two models: a Holt Winters model (level, trend and a 12 month season, with settings chosen by lowest error) and a simpler trend model. The page then **tests both on the last 6 months** it did not see, next to a plain 12 month average, and shows the errors side by side. It uses the average of both models only when that did better. The likely range is about 80 percent and widens 12 percent for each month ahead. The test needs 36 months of history. Six held out months is a small test, so treat the comparison as a guide and not a proof.

### 5. Adversary risk score (0 to 10)

Each group is scored on three visible factors, computed in your browser:

| Factor | Max | How |
|---|:---:|---|
| **Recent activity** | 3.5 | up to 2.5 from stories in 14 days (4 stories is the top), plus up to 1 for how recently MITRE updated the profile |
| **Capability** | 3.5 | up to 2 for the number of known techniques, up to 1.5 for known tools, both on a log scale |
| **Exploitation** | 3.0 | up to 2 for exploited CVEs tied to the group (6 is the top), plus 1 if any is used in ransomware |

The adversary map sorts groups into four boxes: *Watch first* (active and capable), *Active now*, *Capable but quiet* and *Background*.

### 6. News tagging

Each story is tagged with the actors, countries and industries it mentions, using the actor names and aliases from ATT&CK and word lists. Tags drive the radar, the "where it is hitting" panel and the actor pages. They are matched from the text, so they can be wrong, and the page says so. A topic filter (vulnerabilities, malware, ransomware, phishing and fraud, data breaches, state backed attacks, supply chain) is read the same way.

### 7. My coverage

Import rules from Microsoft Sentinel, Defender, Google SecOps or Sigma. They are read in your browser and never uploaded. KRYPTIK maps each rule to ATT&CK and shows the techniques your rules do not cover. When you add your industry, country, the systems you run and your vendors, each gap is ranked by:

- how many actors use the technique, and how many of them target your industry or name your country in their reports
- how many known exploited flaws use it, in your vendors' products, and how many of those are used in ransomware
- whether a starter hunt is ready

It also lists the actors that fit you, with how much of their playbook your rules catch, and points out weak spots in your rules: switched off rules, rules with no ATT&CK tag, techniques watched by only one rule and your weakest stage.

---

## 🛡️ Detection rules

One searchable library of **open** rules, checked every hour against the newest version of each repository.

| Language | Source | Licence | Rules |
|---|---|---|---:|
| Suricata | Emerging Threats Open (Critical, or naming a CVE) | BSD | 8,308 |
| Sigma | SigmaHQ | Detection Rule License 1.1 | 3,782 |
| Microsoft Sentinel (KQL) | Azure Sentinel repository | MIT | 2,559 |
| Splunk (SPL) | Splunk security content | Apache 2.0 | 2,162 |

- **Search anything:** a CVE, a malware or tool name, a threat actor, an ATT&CK technique or plain words, with filters that show live counts.
- **Read the real rule in the page.** The text is fetched from the original repository when you click, so KRYPTIK never republishes the rule files. Every row links to the original, and the authors are credited.
- **Honest tags.** Malware and actor tags are matched from the rule text. Common Windows commands are never tagged as malware.

---

## 🏢 Breached companies

More than a thousand publicly reported breaches, taken from the **Have I Been Pwned** catalogue (CC BY 4.0). Spam lists, fabricated breaches and retired entries are left out. Open any breach to see:

| Section | Where it comes from |
|---|---|
| **What happened** | The report text, with links to the original coverage |
| **Timeline** | The breach date, the date it was added, and any story in the news KRYPTIK collects |
| **Who** | Groups named in the report: known ATT&CK groups first, then groups the sentence itself calls a group |
| **How it happened** | Methods read from the report, each with the sentence it came from |
| **What was exposed** | The data types and the number of accounts |
| **What the company did** | Whether the report says it confirmed the breach, plus response sentences |
| **What others should check** | General guidance for each method, labelled as not being about that company |

A breach is called **confirmed** only when the report says the company confirmed or disclosed it. If the report says "claimed" or "alleged", it is shown as claimed. Otherwise it is just reported. Country and industry are **estimates** and are labelled that way. If a report does not say something, the page shows "not stated".

Breaches added to Have I Been Pwned since the last build are fetched live when you open the page, and again every 3 minutes while it stays open. They are marked "new, not yet analysed" until the next build.

---

## 🔎 OSINT toolkit

Press **Go dark** to switch the whole platform into a hacker style toolkit with 35 free tools in eight groups. It opens on a start page of plain questions, and each one points to the right tools. Everything runs in your browser. Tools that call a public service say so before you press the button, and every tool that waits shows a moving bar and a seconds counter.

| Group | Tools |
|---|---|
| **IP and network** | IP location, ASN and network, blocklist check, Tor, VPN and cloud check, reverse DNS, CIDR calculator |
| **Domains** | exposure report, subdomains, certificates, registration, DNS lookup, DNS health, dangling DNS, email security |
| **People and email** | find a person, email checker, email header analyser, username search |
| **Files and text** | IOC extractor, decoder, payload checker, URL analyser, file and text hash, defang and refang, secret finder, photo metadata |
| **Breaches** | breach explorer, password check (k-anonymity) |
| **Brand and watch** | find a company, look alike domains, daily watch |
| **Research** | CVE lookup, package check, website history |
| **Search helpers** | search dork builder, with about 70 ready-made searches in 13 groups |

**Notes on the people and company tools**

- **Username search** gives real answers on twelve sites that let a browser ask, and lists only the accounts that exist. It then links to the biggest sites and hundreds more, grouped by topic. The topic lists come from the WhatsMyName project, and a weekly check removes dead addresses.
- **Find a person** is one form for a name or a phone number, with a country and a city to narrow it down. For a username or an email address, use Username search or Email checker. It builds local searches on LinkedIn, Facebook, Instagram, X and more, adds sites popular in the chosen country and lets you filter by platform type. A phone number only tells you its country. KRYPTIK cannot find a number from a name or an email, because no free public source allows that.
- **Find a company** works from a name or a website: search links on LinkedIn, Facebook, Wikipedia and company registers, quick checks on its website and a handle check.
- **Email checker** looks for a public Gravatar profile and for GitHub users who list the address.
- **Breach explorer** opens on the newest breaches, with a trending view, a biggest first view and a Show more button. Ten cards across the top (new this month, 100 million or more, passwords, phone numbers, home addresses, payment data, health data, government IDs, dates of birth, IP addresses) open a plain explanation and the largest matching breaches when clicked.
- **Package check** lists the known security problems for a software package version (npm, PyPI, Go, Maven and more) from OSV.dev, with the fixed versions.
- **Website history** shows the first copy the Internet Archive ever saved, then copies from later years.
- **IP location** turns an IP address or website into a city, a time zone and the network owner, and opens it on a map. A place name opens straight on a map. The result is a guess from registration data, often a provider's data centre, never a street address.
- **Daily watch** rechecks your domains when you open the site, at most every 6 hours. If you turn on notifications, your browser shows a pop up when a check finds something, as long as KRYPTIK is open in a tab. The list lives only in your browser, so it cannot send email or alerts when the site is closed.

The **payload checker** peels Base64, PowerShell `-enc`, URL, hex and character code layers, then checks the result against 38 rules mapped to ATT&CK. It never runs anything, and a clean result never says "safe".

---

## 🧩 Browser extension

**Quick Check** is a free Manifest V3 extension for Chrome and other Chromium browsers (Edge, Brave, Opera, Vivaldi) and for Firefox. The Firefox version is on [Mozilla Add-ons](https://addons.mozilla.org/addon/kryptik-quick-check/). In the other browsers you can load the `extension/` folder as an unpacked extension, and Firefox 140 or newer can load it as a temporary add-on.

Right click a link or some selected text and choose **Check with KRYPTIK**, or open the popup and paste an IP address, domain, URL, email, CVE or file hash. It answers in a few seconds from free public sources.

<div align="center">
<img src="docs/assets/diagrams/extension.png" alt="How the Quick Check extension works" width="100%"/>
</div>

**How a check works**

1. **Parse.** It works out what you gave it and understands defanged forms such as `hxxp://a[.]com`.
2. **Look at the link itself.** Punycode, raw IP addresses, `@` tricks, shorteners, cheap endings, long links and phishing words.
3. **Ask free public services** about the value only: DNS and blocklists (dns.google), open ports and known CVEs (Shodan InternetDB), owner and place (ipwho.is), domain age (RDAP), certificates (Certspotter), CVE severity (NVD) and exploit probability (FIRST EPSS).
4. **Compare with KRYPTIK's own data** (cached for 6 hours): the indicator feeds, Tor and cloud ranges, and the CISA list.
5. **Score the signals.** Critical is worth 5 points, high 3, medium 2 and low 1. Risk is the points times 12, capped at 100: Low below 25, Medium up to 59, High from 60. It never says "safe".
6. **Hand you the next step:** a ready hunt query for Defender, Sentinel, Google SecOps, Splunk, CrowdStrike, QRadar, Cortex, Elastic or FortiSIEM.

**What it will not do.** It never opens or visits the link, because a real sandbox needs servers. It has no content scripts and cannot read the pages you browse. Its only permissions are the right click menu, short term storage and reading the clipboard when you press Paste, plus named websites. The popup links to free online sandboxes for anyone who wants a detonation.

Get it from [the extension page](https://areeebs.github.io/kryptik/extension.html).

---

## 🔐 Security and privacy

| Area | What is in place |
|---|---|
| **Output escaping** | Every value from a feed goes through `esc()` and every link through `safeUrl()` before it reaches the page |
| **Content Security Policy** | Scripts only from the site itself (and Google sign in). No inline scripts and no plugins |
| **Fuzz testing** | A test copy of the site is served with a mock that adds `<img onerror>` and `<b id=PWN>` to every string the site fetches. Every page, drawer, tool and detail view is then checked for injected elements. The result is zero |
| **Supply chain** | GitHub Actions are pinned to commit hashes and kept current. Dependabot, secret scanning with push protection and private vulnerability reporting are on. The site loads no third party scripts |
| **Secrets** | The repository holds none. The Ransomware.live, NVD, Cloudflare and abuse.ch keys are GitHub Actions secrets. The outside timer's token is limited to the Actions of this one repository and lives only in the timer service |
| **Privacy** | No analytics and no tracking cookies. Settings stay in your browser. Tools that send a value to a public service say so first. See the [privacy page](https://areeebs.github.io/kryptik/privacy.html) |
| **No AI attack surface** | There is no AI, language model or prompt anywhere in the product, so there is nothing to prompt inject. Text from feeds and reports is treated as untrusted data everywhere |

See [SECURITY.md](SECURITY.md) to report a problem.

---

## ✅ Testing

| Check | Result |
|---|---|
| Python tests (scoring, parsers, rule library, breaches, usernames, exports, threat map) | 68 passing |
| Payload checker rules | 38 rules, all covered by tests |
| Browser extension test corpus | 146 of 146 malicious samples flagged, 0 false alarms on 35 harmless ones |
| Pattern speed test (ReDoS) | slowest rule about 10 ms |
| Rule library check | every one of the 16,811 rules was matched to its source file. Six Sentinel files have no query field, so they show the whole file |
| XSS fuzz | 0 injected elements across every page and tool |
| Browsers | The automated tests run in Chrome. The site has been opened by hand in Safari, including a real Google sign in on 26 December 2026, but not tested there in depth. The extension was tested in Chrome only, and it passes the Firefox lint check. Edge, Brave, Opera and Vivaldi are expected to work but have not been tried |

```bash
python3 -m unittest discover -s tests
node tests/payload.test.js
```

---

## 🚀 Use it

- **Website:** open <https://areeebs.github.io/kryptik/> and press **Enter KRYPTIK**. Press `/` to search anything.
- **Install as an app:** in Chrome, Edge or Brave use the install icon in the address bar, or the profile menu.
- **Threat feed filters:** six main news sources sit on top and the other 50 or so are in a **More sources** drop down, grouped by type. An **Any topic** filter narrows the stream.
- **Your own boards:** open **My feed** to build pages from widgets, or choose the SOC wall and press TV mode for a big screen.
- **Languages:** 11, including Arabic with right to left layout. The menus, page headings, buttons, filters, tool names, country and industry names and the main page descriptions are translated. News stories, rule text and CVE descriptions stay in their original language, because they are other people's writing. Long help notes inside some tools, and the newest lines, are still English. Your browser's own Translate can handle those.

### Run it yourself

```bash
python3 pipeline/build.py            # pulls everything and writes docs/data and docs/exports
python3 -m http.server -d docs 8000  # open http://localhost:8000
python3 -m unittest discover -s tests
node scripts/screenshots.mjs         # retakes the README screenshots (needs Node 22 and Chrome)
```

The pipeline needs only Python 3 and `git`.

### Deploy your own copy

1. Fork the repository and set **Pages** to **GitHub Actions**.
2. Run the **Refresh feeds and deploy** workflow once.
3. For reliable timing, add a free outside timer (for example cron-job.org) that sends a `POST` to `https://api.github.com/repos/<you>/<repo>/actions/workflows/refresh.yml/dispatches` every hour and to `live-news.yml/dispatches` every 5 minutes, with the body `{"ref":"main"}`. Use a fine grained token limited to that one repository with **Actions: read and write**, and renew it before it expires.

### Repository layout

```
docs/            the website (served by Pages): index.html, js/, css/, data/ (built in CI)
pipeline/        the Python build: feeds, scoring, news, rules, breaches, threat map
extension/       the Quick Check browser extension
tests/           Python and Node tests
scripts/         screenshot and banner generators
.github/         workflows (refresh, live news) and Dependabot
```

**Tech stack:** plain HTML, CSS and JavaScript (no build step), Python 3 standard library, GitHub Actions and an outside timer, GitHub Pages, JSON files and `localStorage`, hand written SVG charts and self hosted Barlow fonts.

---

## ⚠️ Honest limits

- A listed indicator is a lead, not proof of compromise.
- The threat map shows what is reported, not everything that happens. Many attacks are never made public, and many feeds cover only some countries, so a quiet country may just be a quiet news cycle. Counts are of reports, not of attacks.
- Report labels, countries, industries and the AI agent flag are read from headlines and summaries by fixed rules. They can be wrong, and every report links to its source so you can check.
- Attack lines on the map use a group's home country from MITRE's wording. A group's home is not always where an attack came from.
- Starter hunts have not been run against a live tenant. Table and field names differ between environments.
- Actor industries and origin come from MITRE's wording and are not independently verified.
- Ransomware.live totals count victims the groups have listed, which are claims and not always confirmed. KRYPTIK shows only totals, never victim names, and the totals appear only while the project's API key is set.
- Breach group, method and confirmation are read from the report text. A report that is vague gives vague results. Country and industry are estimates.
- Patch steps combine the CISA required action with general hardening. The vendor advisory always wins.
- The exploit timeline uses only dates KRYPTIK holds: CISA, the latest Microsoft Patch Tuesday and about two weeks of collected news. It cannot show when attacks first started, so a missing step means the date is unknown, not that it didn't happen.
- KRYPTIK does not label zero days, because no public feed states it reliably.
- News is checked every 5 minutes and everything else every hour. Many sources publish only once a day, so "checked hourly" does not mean "changed hourly".
- Not tested on real phones, tablets or TVs. Google sign in was tried by hand in Safari on 26 December 2026 and worked. Opera and Vivaldi have not been tested, and Safari only lightly.
- A username, person or company search can only give a real found or not found answer on sites that let a browser ask. Everything else opens as a search on the other site, and a missing account shows as not found there.
- Website history uses the closest saved copy the Internet Archive holds to each date. A site that was rarely saved shows few rows, and no copy does not mean the site never existed.
- Daily watch works only while KRYPTIK is open in the same browser. Its notifications are browser pop ups. It sends no email, and nothing happens when the site is closed.
- The interface is translated into 10 languages besides English. Some of the newest lines are still English in those languages until their translations are added.

---

## ☕ Support

KRYPTIK is free and stays free. If it saves you time, you can support it on Ko-fi. It is never needed to use anything here.

<a href="https://ko-fi.com/J4A02D8VW7"><img src="https://ko-fi.com/img/githubbutton_sm.svg" alt="Support KRYPTIK on Ko-fi"/></a>

---

## 📜 License and credits

MIT, so you can use, change and share it. The KRYPTIK name and logo are not part of that licence: please do not present a copy as the original.

MITRE ATT&CK is a registered trademark of The MITRE Corporation. Rules belong to their authors: SigmaHQ (Detection Rule License 1.1), Microsoft Azure Sentinel (MIT), Splunk security content (Apache 2.0) and Emerging Threats Open (BSD). Breach summaries are from Have I Been Pwned by Troy Hunt (CC BY 4.0). Username site lists come from WhatsMyName (CC BY-SA 4.0). Indicator feeds keep their own licences and terms, and [NOTICE.md](NOTICE.md) lists each credit and condition. Fonts: Barlow and Barlow Condensed (SIL Open Font License). Thanks to every team that publishes its work openly.
