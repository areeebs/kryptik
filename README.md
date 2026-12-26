<div align="center">

<img src="docs/assets/brand/banner.png" alt="KRYPTIK, free open threat intelligence" width="100%"/>

<br/>

<img src="https://img.shields.io/badge/JavaScript-no%20framework-F7DF1E?style=for-the-badge&logo=javascript&logoColor=black" alt="Vanilla JavaScript"/>
<img src="https://img.shields.io/badge/Python-standard%20library%20only-3776AB?style=for-the-badge&logo=python&logoColor=white" alt="Python standard library"/>
<img src="https://img.shields.io/badge/GitHub%20Actions-pipeline-2088FF?style=for-the-badge&logo=githubactions&logoColor=white" alt="GitHub Actions"/>
<img src="https://img.shields.io/badge/GitHub%20Pages-hosting-222222?style=for-the-badge&logo=github&logoColor=white" alt="GitHub Pages"/>
<img src="https://img.shields.io/badge/MITRE-ATT%26CK-B22222?style=for-the-badge" alt="MITRE ATT&CK"/>

<img src="https://img.shields.io/badge/License-MIT-green?style=flat-square" alt="MIT"/>
<img src="https://img.shields.io/badge/Server-none-ff2e3f?style=flat-square" alt="No server"/>
<img src="https://img.shields.io/badge/Cost-free%20for%20everyone-ff2e3f?style=flat-square" alt="Free"/>
<img src="https://img.shields.io/badge/Tracking-none-ff2e3f?style=flat-square" alt="No tracking"/>

### Free, open threat intelligence that shows how it works.

**[Open the live dashboard](https://areeebs.github.io/kryptik/)**

[Overview](#-overview) •
[Dashboard tour](#-dashboard-tour) •
[Architecture](#-system-architecture) •
[Data pipeline](#-data-pipeline) •
[Data sources](#-data-sources) •
[How often it updates](#-how-often-everything-updates) •
[Scoring and prediction rules](#-scoring-and-prediction-rules) •
[Detection rule library](#-detection-rule-library) •
[Breaches](#-breached-companies) •
[OSINT toolkit](#-osint-toolkit) •
[Extension](#-browser-extension-quick-check) •
[Security](#-security) •
[Quality](#-quality-and-testing) •
[How to use it](#-how-to-use-it)

</div>

---

## 🛰️ Overview

Good threat intelligence is often paid for, or it is a long list of feeds with no explanation. **KRYPTIK** puts the useful parts in one free place. It also shows where each number comes from, how each score is worked out and what it cannot tell you.

It is a **static website**. There is no server, no database, nothing to pay for and nothing to install. A scheduled job on GitHub collects public data, scores it and publishes it as plain files. Your browser does the rest.

- 📰 **news** from 57 security vendors, researchers and governments, checked every few minutes
- 🎯 **threat actors**: 176 MITRE ATT&CK groups with reports, tools, techniques, CVEs and news mentions
- 🕳️ **exploited vulnerabilities**: every flaw on the CISA Known Exploited Vulnerabilities list, with the chance it will be exploited, a priority score and a fix plan
- 🧪 **indicators**: about 6,000 scored IP addresses, networks, domains and file hashes from 10 public feeds. Each one fades with age
- 🏢 **breached companies**: more than 1,000 reported breaches, with who did it, how, what was taken and what the company did
- 🛡️ **detection rules**: a searchable library of more than 16,800 free rules (Sigma, Microsoft Sentinel, Splunk, Suricata)
- 🔎 **OSINT toolkit**: 33 free tools that run in your browser, including find a person, find a company, website history and a breach explorer that opens on the newest breaches
- 🧭 **My coverage**: import your own detection rules, tell it your industry, country and systems, and it ranks what to fix first
- 👁️ **Watchlist and daily watch**: name an actor, vendor or CVE and KRYPTIK tells you when it shows up in the news, and recheck your own domains each time you open the site
- 📈 **Forecast and threat pressure**: a forecast of exploited vulnerabilities with its backtest shown, and a daily pressure gauge
- 🩺 **Data health**: a page that shows when every feed and news source last worked
- 🌍 **11 languages**, including Arabic with right to left layout
- 🧩 **a free browser extension** that checks an IP address, link or file hash when you right click it

<div align="center">

| 🕳️ Exploited vulnerabilities | 🎯 Threat actors | 🧪 Scored indicators | 🛡️ Detection rules | 🏢 Breaches | 📰 News sources |
|:---:|:---:|:---:|:---:|:---:|:---:|
| **1,867** | **176** | **6,000** | **16,811** | **1,044** | **57** |

<sub>Figures from 26 December 2026. They change with every update. Screenshots below were retaken on 26 December 2026.</sub>

</div>

### 🎯 Project goals

| Goal | How KRYPTIK delivers it |
|---|---|
| **Free for everyone** | No paywall, no limits, no sign up needed. MIT licence. It runs entirely on free GitHub services |
| **Easy to check** | Every score shows what went into it. The "Sources and method" page and this README list the exact rules |
| **Honest** | A clean result never says "safe". A breach is only called confirmed when the report says so. A missing fact is shown as "not stated", never guessed |
| **Private** | What you type stays in your browser unless a tool says it will send it somewhere. No analytics and no tracking cookies |
| **Up to date** | News and alerts are checked every 5 minutes and everything else every hour. New breaches are fetched when you open the page and again every 3 minutes while it stays open |
| **No black boxes** | There is no AI in the product. Every rule is plain code that you can read |

---

## 🖥️ Dashboard tour

<div align="center">
<img src="docs/assets/screenshots/overview.jpg" alt="KRYPTIK overview" width="95%"/>
<br/><sub><b>Overview:</b> a written briefing built from the day's numbers, a radar of the newest stories and exploited vulnerabilities, trends and who attackers target.</sub>
</div>

<br/>

<table>
<tr>
<td width="50%" valign="top">
<img src="docs/assets/screenshots/breaches.jpg" alt="Breached companies"/>
<p align="center"><b>🏢 Breached companies</b><br/><sub>Filter by country, industry, group, method, data exposed and size. Open one for the timeline, how it happened and what other organisations should check.</sub></p>
</td>
<td width="50%" valign="top">
<img src="docs/assets/screenshots/detection-rules.jpg" alt="Detection rules"/>
<p align="center"><b>🛡️ Detection rules</b><br/><sub>16,800+ open rules in one searchable library. Click a rule to read the KQL, SPL, Suricata or Sigma text, then copy it.</sub></p>
</td>
</tr>
<tr>
<td width="50%" valign="top">
<img src="docs/assets/screenshots/forecast-risk.jpg" alt="Forecast and risk"/>
<p align="center"><b>📈 Forecast and risk</b><br/><sub>A threat pressure gauge, where attacks are hitting, a forecast of exploited vulnerabilities and a map of which groups to watch first.</sub></p>
</td>
<td width="50%" valign="top">
<img src="docs/assets/screenshots/osint-toolkit.jpg" alt="OSINT toolkit"/>
<p align="center"><b>🔎 OSINT toolkit</b><br/><sub>Press "Go dark" for 33 free tools. Check an address against Tor, VPN and cloud lists, look up a domain, find a person or company, decode a payload and more.</sub></p>
</td>
</tr>
</table>

<details>
<summary><b>📸 More screenshots: every page</b></summary>

<br/>

**Threat feed:** one stream from 57 sources
<img src="docs/assets/screenshots/threat-feed.jpg" alt="Threat feed"/>

**Threat actors**
<img src="docs/assets/screenshots/threat-actors.jpg" alt="Threat actors"/>

**An actor profile:** attribution, industries, CVEs, tools and techniques
<img src="docs/assets/screenshots/actor-profile.jpg" alt="Actor profile"/>

**Vulnerabilities:** ranked by a priority score
<img src="docs/assets/screenshots/vulnerabilities.jpg" alt="Vulnerabilities"/>

**Indicators:** scored and aged
<img src="docs/assets/screenshots/indicators.jpg" alt="Indicators"/>

**ATT&CK matrix**
<img src="docs/assets/screenshots/attack-matrix.jpg" alt="ATT&CK matrix"/>

**Hunt library:** starter hunts in KQL and YARA-L, with community rules by technique
<img src="docs/assets/screenshots/hunt-library.jpg" alt="Hunt library"/>

**My coverage:** import your own rules, see the gaps, and get them ranked for your industry, country and systems
<img src="docs/assets/screenshots/my-coverage.jpg" alt="My coverage"/>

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

</details>

---

## 🏗️ System architecture

KRYPTIK has three parts: a **pipeline** that runs on GitHub, **static files** that GitHub Pages serves, and a **browser app** that reads those files and keeps a few live connections of its own. Nothing in the middle needs a server.

<div align="center">
<img src="docs/assets/diagrams/architecture.png" alt="How KRYPTIK works: sources, pipeline, published files, your browser" width="100%"/>
</div>

<details>
<summary><b>Text version of the same diagram</b></summary>

```mermaid
flowchart LR
    subgraph SRC["🌐 Public sources"]
        direction TB
        S1["News and advisories<br/>57 feeds"]
        S2["CISA KEV and FIRST EPSS"]
        S3["MITRE ATT and CK"]
        S4["Indicator feeds<br/>10 lists"]
        S5["Rule repositories<br/>Sigma, Sentinel, Splunk, Suricata"]
        S6["Have I Been Pwned"]
    end

    subgraph GH["⚙️ GitHub Actions"]
        direction TB
        B["Refresh feeds and deploy<br/>full build, every hour"]
        L["Live news<br/>news and alerts, every 5 minutes"]
    end

    T(["⏱️ Outside timer<br/>cron-job.org"])

    subgraph PAGES["📦 GitHub Pages and branches"]
        direction TB
        D[("docs/data<br/>JSON files")]
        LV[("live branch<br/>news.json, alerts.json")]
        H[("data branch<br/>indicator history")]
    end

    subgraph BR["🖥️ Your browser"]
        direction TB
        APP["KRYPTIK app<br/>plain JavaScript"]
        TOOLS["OSINT toolkit<br/>runs locally"]
        LS[("localStorage<br/>your settings only")]
    end

    T -->|"starts the workflows on time"| GH
    SRC --> B
    S1 --> L
    S2 --> L
    B --> D
    B <--> H
    L --> LV
    D --> APP
    LV -->|"polled every 30 seconds"| APP
    S6 -.->|"fetched when you open Breaches"| APP
    APP <--> LS
    APP --- TOOLS
```

</details>

<details>
<summary><b>🧭 Inside the browser app</b></summary>

<br/>

```mermaid
flowchart TD
    IDX["index.html<br/>content security policy, scripts"] --> R["Router<br/>hash routes like #/breaches"]
    R --> V1["Overview, Feed, Actors"]
    R --> V2["Vulnerabilities, Indicators, Matrix"]
    R --> V3["Forecast and risk"]
    R --> V4["Detection rules, Hunts, Coverage"]
    R --> V5["Breaches"]
    R --> V6["My feed, Integrations"]
    R --> V7["OSINT toolkit<br/>Go dark mode"]
    V1 & V2 & V3 & V4 & V5 & V6 --> D[("Data loaded once<br/>summary, kev, actors, news, iocs")]
    V4 -.->|"on demand"| RJ[("rules.json")]
    V5 -.->|"on demand"| BJ[("breaches.json")]
    LIVE["Live engine<br/>news 30 s, alerts 30 s, direct feeds 60 s"] --> V1
    ESC["Every value goes through esc()<br/>every link through safeUrl()"] --- R
```

Every view is a plain function that fills the page. A view can only touch its own screen: the router clears the previous view's event handlers before drawing the next one, so one page can never inherit the last page's behaviour.

</details>

| Layer | What it does |
|---|---|
| **Pipeline** | Python 3 with only the standard library. Fetches, parses, scores and writes JSON, exports and RSS |
| **Hosting** | GitHub Pages serves `docs/`. A separate `live` branch carries the five minute news and alerts files |
| **Browser app** | Plain HTML, CSS and JavaScript, no framework and no build step. Fonts are self hosted |
| **Timer** | An outside scheduler calls GitHub's workflow API on time, because GitHub's own free scheduler can run hours late |

---

## 🔄 Data pipeline

The full build is one script, `pipeline/build.py`, which calls a small module for each job. Each source is optional: if one is down, the rest still ship, and the last good copy is reused.

```mermaid
flowchart LR
    F["① Fetch<br/>public feeds, with a size cap<br/>and retries"] --> P["② Parse<br/>one parser per source<br/>IPs, CIDRs, URLs, domains, hashes"]
    P --> M["③ Merge<br/>same indicator from many feeds<br/>becomes one record"]
    M --> SC["④ Score<br/>noisy OR confidence<br/>decay and expiry"]
    SC --> EN["⑤ Enrich<br/>EPSS, ATT and CK, actors<br/>news tagging, breaches, rules"]
    EN --> EX["⑥ Export<br/>JSON for the site<br/>CSV, STIX, Sentinel, SecOps, RSS"]
    EX --> DEP(["🚀 Deploy to Pages"])
```

| Module | Job |
|---|---|
| `build.py` | Indicator feeds, scoring, CISA KEV and EPSS, MITRE ATT&CK, exports, STIX, summary |
| `news.py` and `live_news.py` | 57 news sources, actor, country and industry tagging, the fast five minute refresh |
| `live_alerts.py` | New CISA KEV entries and Microsoft Patch Tuesday, every five minutes |
| `rulelib.py`, `community.py`, `sigma.py` | The detection rule library and the technique index |
| `breaches.py` | Breach analysis: group, method, confirmation, response, country, industry |
| `netintel.py` | Tor exit and guard lists and the public ranges of VPN and cloud providers |
| `hunts.py`, `enrich.py` | The starter hunts and actor profile enrichment |
| `digest.py`, `patchtuesday.py` | Optional email digests and RSS |

**Where the data lives:** generated files are never committed to `main`. They are built in CI and published straight to Pages. Only a small indicator history file is kept, on a separate `data` branch, so indicators can age properly between builds.

---

## 📚 Data sources

Everything KRYPTIK shows comes from public sources. Each one keeps its own licence and terms, and each page says where its data came from.

### Indicator feeds (10)

| Id | Feed | What it lists | Trust weight | Licence |
|---|---|---|:---:|---|
| `feodo` | abuse.ch Feodo Tracker | Botnet C2 IPs | 0.95 | CC0 |
| `spamhaus_drop` | Spamhaus DROP | Hijacked and criminal netblocks | 0.9 | Free for use, see Spamhaus terms |
| `ipsum` | IPsum (stamparm) | Aggregated malicious IPs, level = number of blocklists | 0.7 | Unlicense |
| `et_compromised` | Emerging Threats compromised IPs | Compromised hosts | 0.55 | See Proofpoint ET terms |
| `cins` | CINS Army list | Poorly rated attack sources | 0.45 | Free for use, see CINS terms |
| `binarydefense` | Binary Defense banlist | Attackers seen by Artillery honeypots | 0.45 | Free for use, see Binary Defense terms |
| `greensnow` | GreenSnow blocklist | Brute force and scanning sources | 0.4 | Free for use, see GreenSnow terms |
| `botvrij_domain` | Botvrij.eu domains | Malicious domains from analysed incidents | 0.6 | Free for use, see botvrij.eu |
| `botvrij_sha256` | Botvrij.eu file hashes | SHA-256 hashes of malware samples | 0.6 | Free for use, see botvrij.eu |
| `blocklist_de` | blocklist.de | Reported attack sources (corroboration only) | 0.35 | Free for use, see blocklist.de terms |

### News and advisories (57)

| Group | Sources |
|---|---|
| **News** (18) | The Hacker News, BleepingComputer, Krebs on Security, Dark Reading, SecurityWeek, Hacker News, The Record, Help Net Security, Cybersecurity Dive, Infosecurity Magazine, CSO Online, Security Affairs, GBHackers, HackRead, Schneier on Security, Graham Cluley, The Register Security, WIRED Security |
| **Threat intel** (31) | Google Threat Intelligence, Microsoft Threat Intelligence, Microsoft Defender, Microsoft Sentinel, Unit 42, Cisco Talos, SentinelOne Labs, Securelist, Check Point Research, WeLiveSecurity, The DFIR Report, Red Canary, SANS ISC, CrowdStrike, Rapid7, Huntress, Proofpoint, Malwarebytes Labs, Google Project Zero, Wiz Research, Qualys, Arctic Wolf, Fortinet Threat Research, ReversingLabs, GitHub Security, JFrog Security Research, Socket, Snyk, Cloudflare Security, Tenable, Palo Alto Networks Blog |
| **Advisories** (8) | CISA advisories, Zero Day Initiative advisories, UK NCSC, CERT-EU advisories, CISA ICS advisories, CERT/CC vulnerability notes, Canadian Cyber Centre, JPCERT/CC |

Headlines and short excerpts only. Every story opens at its publisher.

### Vulnerabilities, actors and breaches

| Data | Source |
|---|---|
| Exploited vulnerabilities | CISA Known Exploited Vulnerabilities catalogue |
| Exploit probability | FIRST EPSS |
| Threat actors, techniques, tools | MITRE ATT&CK |
| Patch Tuesday | Microsoft Security Response Center |
| Breaches | Have I Been Pwned (CC BY 4.0) |
| Detection rules | SigmaHQ, Azure Sentinel, Splunk security content, Emerging Threats Open |

### Network lists

Tor exit and guard relays (Tor Project), and the published address ranges of AWS, Google Cloud, Cloudflare, Oracle, DigitalOcean, Fastly and Apple iCloud Private Relay. VPN server lists for NordVPN, Mullvad, Proton, Surfshark and Private Internet Access, collected from the providers' own directories by the MIT licensed `mthcht/awesome-lists` project.

### Services the OSINT tools call (only when you press a button)

dns.google (DNS over HTTPS), RIPEstat, crt.sh and Certspotter (certificates), RDAP, Shodan InternetDB, NVD, FIRST EPSS, XposedOrNot, Have I Been Pwned (the breach list and the password range check), the Internet Archive (website history) and GitHub raw files. The person, username and email tools also ask a few sites that allow it from a browser: Gravatar, GitHub, GitLab, Hacker News, Keybase, Mastodon, Bluesky, Lichess and Wikipedia. Everything else in those tools is a search link that opens on the other site, and KRYPTIK never sees what happens there.

### What "half life" and "expires after" mean

Bad IP addresses, links and domains do not stay bad. Servers get cleaned, rented out again or taken down. So KRYPTIK lets the **evidence fade** instead of keeping an old listing at full strength.

- **Half life** is how fast the score fades once no feed lists an indicator any more. An IP address has a half life of 14 days. If it was last listed at a score of 80, it is worth about 40 after 14 days, 20 after 28 days and 10 after 42 days. A link has a half life of 7 days, because phishing pages are taken down within days.
- **Expires after** is the day it is deleted from KRYPTIK. An IP address is removed 45 days after it was last listed, and a link after 14.
- **The clock restarts** whenever a feed lists the indicator again. An address that is still being reported never fades.

So for a phishing link: the score halves every 7 days after the last listing and the link is gone after 14. For an IP address: the score halves every 14 days and the address is gone after 45.

---

## ⏱️ How often everything updates

```mermaid
sequenceDiagram
    autonumber
    participant T as Outside timer
    participant GH as GitHub Actions
    participant PG as GitHub Pages
    participant B as Your browser

    T->>GH: every 5 minutes: run "Live news"
    GH->>GH: pull 57 news feeds, CISA KEV, Patch Tuesday
    GH->>PG: publish live/news.json and alerts.json
    T->>GH: every hour: run "Refresh feeds and deploy"
    GH->>GH: full build (indicators, actors, rules, breaches)
    GH->>PG: deploy the whole site
    B->>PG: every 30 seconds: ask for the newest news and alerts
    PG-->>B: changed? show a toast
    B->>B: opening Breaches also asks Have I Been Pwned directly, and again every 3 minutes
```

| Data | Refresh | Notes |
|---|---|---|
| News stories | every 5 minutes, checked in the page every 30 seconds | 57 sources |
| New CISA KEV entries, Patch Tuesday | every 5 minutes | appears as a toast |
| Indicators, exploited vulnerabilities, actors, headline numbers | checked every hour | many sources publish only once a day, so a check often finds nothing new |
| Detection rules (16,811) | checked every hour | taken from the newest version of each repository |
| Breaches | every hour, plus live when you open the page and every 3 minutes while it stays open | brand new ones are marked "not yet analysed" until the next build |
| Threat pressure and forecast | recalculated in your browser from the latest data | |

If the outside timer stops, GitHub's own schedule is still in place as a backup, so updates continue, only less often.

---

## 🧠 Scoring and prediction rules

KRYPTIK is built on a small set of plain rules. None of them is hidden, and each score on the site shows the inputs that produced it.

### 1. Indicator confidence

Each source gets a trust weight. When several feeds list the same indicator, the evidence is combined as **independent** signals (a noisy OR), so agreement raises confidence but never beyond 100.

```mermaid
flowchart LR
    A["Feed A weight 0.95<br/>Feodo Tracker"] --> N
    B["Feed B weight 0.70<br/>IPsum"] --> N
    C["Feed C weight 0.35<br/>blocklist.de"] --> N
    N["Noisy OR<br/>1 minus product of (1 minus p)"] --> D["Decay<br/>0.5 to the power of age over half life"]
    D --> G{"Strong source, or<br/>two or more feeds?"}
    G -->|no| X["Dropped"]
    G -->|yes| E{"Older than<br/>its expiry?"}
    E -->|yes| X
    E -->|no| OUT["Score 0 to 100<br/>and a band"]
```

| Source | Weight | | Indicator | Half life | Expires after |
|---|---|---|---|---|---|
| Feodo Tracker | 0.95 | | IP address | 14 days | 45 days |
| Spamhaus DROP | 0.90 | | Network range | 90 days | 180 days |
| (URL feeds: none at the moment) | | | URL | 7 days | 14 days |
| IPsum | 0.70 | | Domain | 30 days | 90 days |
| Botvrij domains and hashes | 0.60 | | File hash | 60 days | 180 days |
| Emerging Threats compromised IPs | 0.55 | | | | |
| CINS, Binary Defense | 0.45 | | | | |
| GreenSnow | 0.40 | | | | |
| blocklist.de | 0.35 | | | | |

**Bands:** 90 and above is critical, 75 and above is high, 55 and above is medium, anything lower is low. An indicator that drops out of every feed keeps its history and fades by the half life until it expires.

### 2. Vulnerability priority

Every vulnerability CISA confirms as exploited gets a priority from 0 to 100:

```
priority = 60 × EPSS percentile  +  25 if used in ransomware  +  15 if added in the last 30 days
```

EPSS is the FIRST exploit probability score. The page also shows the CISA due date and a fix plan, and says that the vendor advisory always wins.

### 3. Threat pressure today

One number, 0 to 100, that says how hot things are right now. It is the average of three signals:

| Signal | Formula |
|---|---|
| **Exploitation tempo** | 50 × (KEV additions in 30 days ÷ average month over the last 12), capped at 100 |
| **Ransomware link** | 400 × (additions in the last 90 days tied to ransomware ÷ additions in the last 90 days), capped at 100 |
| **News heat** | 50 × (stories in 24 hours ÷ daily average), capped at 100 |

The label is Calm below 25, Low below 45, Elevated below 65, High below 80 and Severe above that. It describes the world, not your own network.

### 4. Forecast of exploited vulnerabilities

```mermaid
flowchart TD
    H[("Monthly KEV counts<br/>from the catalogue history")] --> FIT["Holt Winters additive model<br/>level, trend and a 12 month season<br/>settings chosen by lowest error"]
    H --> TH["Simpler trend model<br/>smoothing plus half the long run slope"]
    FIT --> F["Forecast for the next months<br/>the average of both models if that<br/>did better in the backtest"]
    TH --> F
    F --> RNG["Likely range<br/>about 80 percent, widening 12 percent<br/>for each month ahead"]
    H --> BT["Backtest<br/>hold out the last 6 months,<br/>needs 36 months of history"]
    BT --> CMP["Compare the average error of each model,<br/>and of both together, with a plain<br/>12 month average"]
    RNG --> UI["Chart and a plain sentence:<br/>about N expected, likely range A to B"]
    CMP --> UI
```

The page shows the backtest result next to the forecast, so you can see whether the model beat a plain average on months it had not seen. It lists the error of Holt Winters, the simpler model and the combined forecast side by side, and uses the combined one only when it did better. Six held out months is a small test, so treat the comparison as a guide and not a proof.

### 5. Adversary risk score (0 to 10)

Each group is scored on three visible factors, computed in your browser:

| Factor | Max | How |
|---|:---:|---|
| **Recent activity** | 3.5 | up to 2.5 from stories in 14 days (4 stories is the top), plus up to 1 for how recently MITRE updated the profile |
| **Capability** | 3.5 | up to 2 for the number of known techniques, up to 1.5 for known tools, both on a log scale |
| **Exploitation** | 3.0 | up to 2 for exploited CVEs tied to the group (6 is the top), plus 1 if any is used in ransomware |

The **adversary map** then sorts groups into four boxes: *Watch first* (active and capable), *Active now*, *Capable but quiet* and *Background*.

### 6. News tagging

Each story is tagged with the actors, countries and industries it mentions, using the actor names and aliases from ATT&CK and word lists. Tags drive the radar, the "where it is hitting" panel and the actor pages. They are matched from the text, so they can be wrong, and the page says so.

---

## 🛡️ Detection rule library

One searchable library of **open** rules, checked every hour against the newest version of each repository.

| Language | Source | Licence | Rules |
|---|---|---|---:|
| Suricata | Emerging Threats Open (Critical, or naming a CVE) | BSD | 8,308 |
| Sigma | SigmaHQ | Detection Rule License 1.1 | 3,782 |
| Microsoft Sentinel (KQL) | Azure Sentinel repository | MIT | 2,559 |
| Splunk (SPL) | Splunk security content | Apache 2.0 | 2,162 |

```mermaid
flowchart LR
    R1["SigmaHQ"] & R2["Azure Sentinel"] & R3["Splunk security content"] & R4["Emerging Threats Open"] --> PARSE["Parse each rule file<br/>title, level, tags, CVEs, ATT and CK"]
    PARSE --> MATCH["Match malware, tools and actors<br/>from ATT and CK names<br/>and the rule's own tags"]
    MATCH --> JSON[("rules.json<br/>about 1 MB compressed")]
    JSON --> UI["Search and filters<br/>language, level, platform, category,<br/>tactic, technique, CVE, malware, actor"]
    UI --> VIEW["Click a rule to read it<br/>KQL, SPL, Suricata or Sigma"]
```

- **Search anything:** a CVE, a malware or tool name, a threat actor, an ATT&CK technique or plain words.
- **Filters with live counts,** like a community rule site.
- **Read the real rule in the page.** The text is fetched from the original repository when you click, so KRYPTIK never republishes the rule files. Every row links to the original, and the authors are credited.
- **Honest tags.** Malware and actor tags are matched from the rule text. Common Windows commands are never tagged as malware.

---

## 🏢 Breached companies

More than a thousand publicly reported breaches, taken from the **Have I Been Pwned** catalogue (CC BY 4.0). Open any breach to see:

| Section | Where it comes from |
|---|---|
| **What happened** | The report text, with links to the original coverage |
| **Timeline** | The breach date, the date it was added, and any story in the news KRYPTIK collects |
| **Who** | Groups named in the report: known ATT&CK groups first, then groups the sentence itself calls a group |
| **How it happened** | Methods read from the report, each with the sentence it came from |
| **What was exposed** | The data types and the number of accounts |
| **What the company did** | Whether the report says it confirmed the breach, plus response sentences |
| **What others should check** | General guidance for each method, labelled as not being about that company |

```mermaid
flowchart TD
    HB[("Have I Been Pwned<br/>breach catalogue")] --> CL["Clean the text, keep report links"]
    CL --> S1{"Report says the company<br/>confirmed or disclosed it?"}
    S1 -->|yes| C1["Confirmed by the company"]
    S1 -->|"no, but says claimed or alleged"| C2["Claimed, not confirmed in the report"]
    S1 -->|neither| C3["Reported"]
    CL --> ACT["Find named groups"]
    CL --> MET["Find methods<br/>extortion, exploit, cloud or CRM access,<br/>phishing, supplier, stolen passwords, stealer,<br/>scraping, misconfiguration, insider"]
    CL --> GEO["Estimate country and industry<br/>from the address and the wording"]
    ACT & MET & GEO & C1 & C2 & C3 --> OUT[("breaches.json")]
    OUT --> UI["Filter by status, year, country, industry,<br/>group, method, data and size"]
```

Country and industry are **estimates** and are labelled that way. If a report does not say something, the page shows "not stated". Breaches added to Have I Been Pwned since the last build are fetched live when you open the page, and again every 3 minutes while it stays open. They are marked "new, not yet analysed" until the next build. Spam lists, fabricated breaches and retired entries are left out.

---

## 🔎 OSINT toolkit

The toolkit opens on a start page of plain questions (Find a person, Check a website or company, Check an IP address, Check a link, file or text, Check a leak or password, Look up a weakness, Watch your own brand) and each one points to the right tools. **Username search** gives real found or not found answers on eight sites that let a browser ask, then links for the biggest sites and hundreds more, grouped by topic. The topic lists come from the WhatsMyName project, and a weekly check removes dead addresses. **Find a person** is one form for whatever you know (a name, a username, an email, a phone number, a country and a city). A phone number only tells you the country it belongs to. KRYPTIK cannot find a number from a name or an email, because no free public source allows that. It gives real answers where a site allows it, builds local searches on LinkedIn, Facebook, Instagram, X and more, adds sites popular in the chosen country, and lets you filter the results by platform type. **Find a company** works from a name or a website: search links on LinkedIn, Facebook, Wikipedia and company registers, quick checks on its website, and a handle check. Every tool that waits shows a moving bar and a seconds counter. **Breach explorer** opens on the newest breaches, with trending and biggest views and a Show more button. **Email checker** looks for a public Gravatar profile and GitHub users who list the address. **Website history** shows the first copy the Internet Archive ever saved and copies from later years. **Daily watch** rechecks your domains when you open the site, at most every 6 hours. It lives only in your browser, so it cannot send email or alerts when the site is closed.

Press **Go dark** to switch the whole platform into a hacker style toolkit with 33 free tools in eight groups. Everything runs in your browser. Tools that call a public service say so before you press the button.

| Group | Tools |
|---|---|
| **IP and network** | ASN and network, blocklist check, Tor / VPN / cloud check, reverse DNS, CIDR calculator |
| **Domains** | exposure report, subdomains, certificates, registration, DNS lookup, DNS health, dangling DNS, email security |
| **People and email** | find a person, email checker, email header analyser, username search |
| **Files and text** | IOC extractor, decoder, payload checker, URL analyser, file hash, defang and refang, secret finder, photo metadata |
| **Breaches** | breach explorer, password check (k-anonymity) |
| **Brand and watch** | find a company, look alike domains, daily watch |
| **Research** | CVE lookup, website history |
| **Search helpers** | search dork builder |

The **payload checker** peels Base64, PowerShell `-enc`, URL, hex and character code layers, then checks the result against 38 rules mapped to ATT&CK. It never runs anything, and a clean result never says "safe".

---

## 🧩 Browser extension: Quick Check

A free **Manifest V3** extension for Chrome and other Chromium browsers (Edge, Brave, Opera, Vivaldi) and for Firefox. The Firefox version has been submitted to Mozilla and is waiting for review. In the other browsers you can load the `extension/` folder as an unpacked extension. Right click a link or some selected text and choose **Check with KRYPTIK**, or open the popup and paste an IP address, domain, URL, email, CVE or file hash. It answers in a few seconds from free public sources.

<div align="center">
<img src="docs/assets/diagrams/extension.png" alt="How the Quick Check extension works" width="100%"/>
</div>

**How a check works, step by step**

1. **Parse.** It works out what you gave it and understands defanged forms such as `hxxp://a[.]com`.
2. **Look at the link itself.** Punycode, raw IP addresses, `@` tricks, shorteners, cheap endings, long links and phishing words.
3. **Ask free public services** about the value only: DNS and blocklists (dns.google), open ports and known CVEs (Shodan InternetDB), owner and place (ipwho.is), domain age (RDAP), certificates (Certspotter), CVE severity (NVD) and exploit probability (FIRST EPSS).
4. **Compare with KRYPTIK's own data** (cached for 6 hours): Feodo, IPsum, Spamhaus, Tor and cloud ranges, and the CISA list.
5. **Score the signals.** Critical is worth 5 points, high 3, medium 2 and low 1. Risk is the points times 12, capped at 100: Low below 25, Medium up to 59, High from 60. It never says "safe".
6. **Hand you the next step:** a ready hunt query for Defender, Sentinel, Google SecOps, Splunk, CrowdStrike, QRadar, Cortex, Elastic or FortiSIEM.

**What it will not do.** It never opens or visits the link, because a real sandbox needs servers. It has no content scripts and cannot read the pages you browse. Its only permissions are the right click menu, short term storage and reading the clipboard when you press Paste, plus nine named websites. The popup links to free online sandboxes for anyone who wants a detonation.

Get it from [the extension page](https://areeebs.github.io/kryptik/extension.html).

---

## 🔐 Security

| Area | What is in place |
|---|---|
| **Output escaping** | Every value from a feed goes through `esc()` and every link through `safeUrl()` before it reaches the page |
| **Content Security Policy** | Scripts only from the site itself (and Google sign in if you switch it on). No inline scripts, no frames, no plugins |
| **Fuzz testing** | A test copy of the site is served with a mock that adds `<img onerror>` and `<b id=PWN>` to every string the site fetches. Every page, drawer, tool and detail view is then checked for injected elements. The result is zero |
| **Supply chain** | GitHub Actions are pinned to commit hashes and kept current. Dependabot, secret scanning with push protection and private vulnerability reporting are on. The site loads no third party scripts |
| **Secrets** | The repository holds none. The outside timer's token is limited to the Actions of this one repository and lives only in the timer service |
| **Privacy** | No analytics. Settings stay in your browser. Tools that send a value to a public service say so first |
| **No AI attack surface** | There is no AI, language model or prompt anywhere in the product, so there is nothing to prompt inject. Text from feeds and reports is treated as untrusted data everywhere |

See [SECURITY.md](SECURITY.md) to report a problem.

---

## ✅ Quality and testing

| Check | Result |
|---|---|
| Python tests (scoring, parsers, rule library, breaches, exports) | 52 passing |
| Payload checker rules | 38 rules, all covered by tests |
| Browser extension test corpus | 146 of 146 malicious samples flagged, 0 false alarms on 35 harmless ones |
| Pattern speed test (ReDoS) | slowest rule about 10 ms |
| Rule library check | every one of the 16,811 rules was matched to its source file. Six Sentinel files have no query field, so they show the whole file |
| XSS fuzz | 0 injected elements across every page and tool |
| Browsers | The automated tests run in Chrome. The site has been opened by hand in Safari but not tested there in depth. The extension was tested in Chrome only, and it passes the Firefox lint check. Edge, Brave, Opera and Vivaldi are expected to work but have not been tried |

Run the tests yourself:

```bash
python3 -m unittest discover -s tests
node tests/payload.test.js
```

---

## 🧰 Tech stack

| Layer | Choice | Why |
|---|---|---|
| Front end | Plain HTML, CSS and JavaScript | No build step, nothing to break, easy to read |
| Pipeline | Python 3 standard library | No dependencies to patch |
| Automation | GitHub Actions and an outside timer | Free for public projects |
| Hosting | GitHub Pages | Free, fast, no server |
| Data | JSON files, `localStorage` | Nothing to run or secure |
| Charts and maps | Hand written SVG | Small, accessible, no libraries |
| Fonts | Barlow and Barlow Condensed (self hosted) | No third party requests |

---

## 🚀 How to use it

- **Website:** open <https://areeebs.github.io/kryptik/> and press **Enter KRYPTIK**. Press `/` to search anything.
- **Install as an app:** in Chrome, Edge or Brave use the install icon in the address bar, or the profile menu.
- **Browser extension:** get **Quick Check** from [the extension page](https://areeebs.github.io/kryptik/extension.html). Right click an IP address or link to check it.
- **Threat feed filters:** six main news sources sit on top, the other 50 or so are in a **More sources** drop down, and an **Any topic** filter narrows the stream to vulnerabilities, malware, ransomware, phishing and fraud, data breaches, state backed attacks or supply chain. Topics are read from each headline and excerpt, so they can be wrong.
- **Your watchlist:** on **Threat feed**, add the names you care about (an actor, a vendor, a product, a CVE). KRYPTIK shows the stories that mention them and tells you when a new story or exploited vulnerability does. The list stays in your browser.
- **Data health:** the **Data health** link at the bottom of the menu shows when each feed and news source last worked.
- **Your own boards:** open **My feed** to build pages from widgets, or choose the SOC wall and press TV mode for a big screen. It fits any screen size.
- **Your own rules:** **My coverage** lets you import rules from Sentinel, Defender, Google SecOps or Sigma. They are read in your browser and never uploaded. Tell it your industry, country, the systems you run and the vendors you use, and it ranks the gaps for you, shows the actors that fit you and how much of their playbook your rules catch, and points out weak spots in the rules themselves.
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

---

## 📁 Repository layout

```
docs/            the website (served by Pages): index.html, js/, css/, data/ (built in CI)
pipeline/        the Python build: feeds, scoring, news, rules, breaches
extension/       the Quick Check browser extension
tests/           Python and Node tests
scripts/         screenshot and banner generators
.github/         workflows (refresh, live news) and Dependabot
```

---

## ⚠️ Honest limits

- A listed indicator is a lead, not proof of compromise.
- Starter hunts have not been run against a live tenant. Table and field names differ between environments.
- Actor industries and origin come from MITRE's wording and are not independently verified.
- Breach group, method and confirmation are read from the report text. A report that is vague gives vague results. Country and industry are estimates.
- Patch steps combine the CISA required action with general hardening. The vendor advisory always wins.
- KRYPTIK does not label zero days, because no public feed states it reliably.
- News is checked every 5 minutes and everything else every hour. Many sources publish only once a day, so "checked hourly" does not mean "changed hourly".
- Not tested on real phones, tablets or TVs, or with a real Google sign in. Safari, Opera and Vivaldi have not been tested in depth.
- A username, person or company search can only give a real found or not found answer on sites that let a browser ask. Everything else opens as a search on the other site, and a missing account shows as not found there.
- Website history uses the closest saved copy the Internet Archive holds to each date. A site that was rarely saved shows few rows, and no copy does not mean the site never existed.
- Daily watch works only while you use the site in the same browser. It sends no email or alerts.
- The interface is translated into 10 languages besides English. Some of the newest lines are still English in those languages until their translations are added.

---

## 📜 License and credits

MIT, so you can use, change and share it. The KRYPTIK name and logo are not part of that licence: please do not present a copy as the original.

MITRE ATT&CK is a registered trademark of The MITRE Corporation. Rules belong to their authors: SigmaHQ (Detection Rule License 1.1), Microsoft Azure Sentinel (MIT), Splunk security content (Apache 2.0) and Emerging Threats Open (BSD). Breach summaries are from Have I Been Pwned by Troy Hunt (CC BY 4.0). Indicator feeds keep their own licences and terms, and [NOTICE.md](NOTICE.md) lists each credit and condition. Fonts: Barlow and Barlow Condensed (SIL Open Font License). Thanks to every team that publishes its work openly.
