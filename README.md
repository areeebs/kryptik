# KRYPTIK

Live, open threat intelligence in one place: news and vendor research, exploited vulnerabilities with patch plans, threat actor reports, scored indicators, the ATT&CK matrix, and a hunt library in KQL, YARA-L, Sigma and Sentinel rules.

**Open it:** https://areeebs.github.io/kryptik/

Nothing to install and nothing to configure. A scheduled job pulls fresh data every three hours and redeploys the site, so everyone who opens it sees the current picture.

## What is inside

| Page | What you get |
| --- | --- |
| Overview | A written briefing from the day's numbers, a live radar of the newest stories and exploited vulnerabilities, trends, and who attackers target |
| Threat feed | About 20 sources in one stream: The Hacker News, BleepingComputer, Krebs, Dark Reading, Google Threat Intelligence, Microsoft Threat Intelligence, Defender, Sentinel, Unit 42, Talos, SentinelOne, Securelist, Check Point, ESET, The DFIR Report, SANS, CISA advisories and more. Headlines and short excerpts that link to the publisher |
| Threat actors | 170+ MITRE ATT&CK intrusion sets, each with a report: attribution, targeted industries, CVEs, campaigns, tools, techniques by tactic, news mentions, and downloadable hunt packs |
| Vulnerabilities | Every CISA Known Exploited Vulnerability with FIRST EPSS, a priority score, a fix plan, the hunts that find exploitation, related actors and news |
| Indicators | About 6,000 scored and aged IPs, netblocks and phishing URLs. Export to Sentinel watchlists and Google SecOps reference lists |
| ATT&CK matrix | Every technique shaded by actor use, with per actor highlighting |
| Hunt library | 39 starter hunts in KQL and YARA-L plus 3,300 Sigma rules and 2,200 Sentinel analytic rules indexed by technique, with Sigma conversion to Splunk and Elastic |

## Sign in

The page opens with a sign in screen. Anyone can choose **Enter KRYPTIK** and use everything. **Continue with Google** is built in and switches on when you add a Google OAuth client ID to `docs/config.js` (a client ID is public, not a secret). Sign in only personalises the page in the browser. All data is public, so there is nothing private behind it.

## Data sources

abuse.ch Feodo Tracker, Spamhaus DROP, OpenPhish, IPsum, Emerging Threats, blocklist.de, CISA KEV, FIRST EPSS, MITRE ATT&CK, SigmaHQ and Azure Sentinel rules, and the news feeds listed on the site's Sources page. Every source keeps its own licence and terms.

## How it is scored

Indicator sources are weighted and combined as independent evidence. Indicators that drop out of every feed decay (half life 14 days for IPs, 7 for URLs, 90 for netblocks) and expire. Vulnerability priority is 60% EPSS percentile, plus 25 for ransomware use, plus 15 if added in the last 30 days. The Sources and method page has the detail.

## Honest limits

* Starter hunts have not been run against a live tenant. Table and field names differ per environment.
* Actor industries and origin are read from MITRE's wording, not independently verified.
* A listed indicator is a lead, not proof of compromise.
* Patch steps combine the CISA required action with generic hardening. The vendor advisory always wins.
* KRYPTIK does not label zero days because no public feed states it reliably.

## Use it

- **Website:** open <https://areeebs.github.io/kryptik/>. Nothing to install. News is checked about every minute, new exploited vulnerabilities and Patch Tuesday about every five minutes, and the full data is rebuilt every hour. GitHub's free timers can run late.
- **Install as an app:** in Chrome, Edge or Brave use the install icon in the address bar, or the profile menu in KRYPTIK.
- **Browser extension (Quick Check):** download it from <https://areeebs.github.io/kryptik/extension.html> and follow the steps there. It works in Chrome, Edge, Brave, Opera, Vivaldi and Firefox, with no terminal.

## License

MIT, so you can use, change and share it. The KRYPTIK name and logo are not part of that license: please do not present a copy as the original.

## Run it yourself

```bash
python3 pipeline/build.py            # pulls everything and writes docs/data and docs/exports
python3 -m http.server -d docs 8000  # open http://localhost:8000
python3 -m unittest discover -s tests
```

The pipeline uses only the Python standard library (plus `git` to fetch the Sentinel rules). The site is plain HTML, CSS and JavaScript with no build step. Fonts are self hosted, so the page makes no third party requests unless Google sign in is switched on.

## Deploy your own copy

Fork the repo, set Pages to GitHub Actions, and run the "Refresh feeds and deploy" workflow. It then runs every three hours. Refreshed data is not committed to `main`. Only a small indicator history file is kept, on a separate `data` branch.

## Credits

MITRE ATT&CK is a registered trademark of The MITRE Corporation. Sigma rules are by SigmaHQ (Detection Rule License 1.1). Sentinel rules are by Microsoft (MIT). Fonts: Barlow and Barlow Condensed (SIL Open Font License). Thanks to every team that publishes its data openly.

MIT licensed.
