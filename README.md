# Intel to Hunt

An open threat intelligence platform that turns public feeds into things an analyst can act on.

**Live site:** https://areeebs.github.io/intel-to-hunt/

It pulls free public intelligence every three hours, scores and ages every indicator, links threat actors to the ATT&CK techniques they use, and gives you starter hunts for each technique as Microsoft Sentinel KQL and Google SecOps YARA-L.

## What is in it

| Page | What you get |
| --- | --- |
| Overview | A plain language briefing built from the live numbers, feed health and trend charts |
| Indicators | About 6,000 scored IPs, netblocks and phishing URLs with filters, defanged display and export |
| Threat actors | 170+ ATT&CK intrusion sets with techniques by tactic and a downloadable hunt pack per actor |
| ATT&CK matrix | Every enterprise technique shaded by how many actors use it, or highlight one actor |
| Exploited vulns | CISA Known Exploited Vulnerabilities with FIRST EPSS and a transparent priority score |
| Hunt library | 39 KQL templates, most with a matching YARA-L rule, each with notes on false positives |

Indicators can be pulled straight into your tools. The site publishes Sentinel watchlist CSVs and Google SecOps reference lists at `/exports/` and refreshes them on every run.

## Data sources

abuse.ch Feodo Tracker, Spamhaus DROP, OpenPhish community feed, IPsum, Emerging Threats compromised IPs, blocklist.de, CISA KEV, FIRST EPSS and MITRE ATT&CK. Each feed keeps its own licence and terms. Check them before you redistribute anything.

## How scoring works

Each source has a weight for how reliable its listings are. Sources are combined as independent evidence (`1 - product(1 - weight)`). When an indicator drops out of every feed its score decays with a half life of 14 days for IPs, 7 for URLs and 90 for netblocks, then expires. First and last seen dates are kept between runs so aging builds up over time. The Methodology page on the site has the full detail.

## Honest limits

* The KQL and YARA-L are starter hunts. They have not been run against a live tenant, and table and field names differ between environments. Test them before you alert on them.
* A listed indicator is something to investigate, not proof of compromise.
* ATT&CK data lists documented techniques for an actor, not everything it can do.
* Aging starts on the first run, so the "aging" count is zero until a few runs have passed.

## Run it yourself

```bash
python3 pipeline/build.py            # pulls feeds, writes docs/data and docs/exports
python3 -m http.server -d docs 8000  # open http://localhost:8000
python3 -m unittest discover -s tests
```

The pipeline uses only the Python standard library. The site is plain HTML, CSS and JavaScript with no build step and no third party requests.

## Deploy your own copy

Fork the repo, then in Settings, Pages, set the source to GitHub Actions and run the "Refresh feeds and deploy" workflow. It runs every three hours after that. Refreshed data is not committed to the main branch. Only the small indicator history file is kept, on a separate `data` branch that is overwritten on each run.

## Adding a hunt template

Templates live in `pipeline/hunts.py`. Add one with the `add(...)` helper, give it the ATT&CK technique ID, a KQL query and, if the telemetry maps cleanly, a YARA-L rule. The tests check that every rule is well formed.

## Credits

MITRE ATT&CK is a registered trademark of The MITRE Corporation and is used under its terms of use. Thanks to the abuse.ch, Spamhaus, OpenPhish, stamparm, Proofpoint, blocklist.de, CISA and FIRST teams for publishing their data.

Licensed under the MIT License.
