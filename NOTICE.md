# Third party notices

KRYPTIK collects public data and links to the original sources. This file lists the notices that some of those sources ask us to keep. Each source keeps its own licence.

## Emerging Threats Open (Suricata rules)

The Suricata rule text served from `suricata.json` comes from the Emerging Threats Open ruleset, sid range 2000000 to 2799999, which is covered by the BSD licence below. Rules in the GPLv2 ranges (sid 1 to 3464 and 100000000 to 100000908) are not included.

```
Copyright (c) 2003-2026, Emerging Threats
All rights reserved.

Redistribution and use in source and binary forms, with or without modification, are permitted provided that the
following conditions are met:

* Redistributions of source code must retain the above copyright notice, this list of conditions and the following
  disclaimer.
* Redistributions in binary form must reproduce the above copyright notice, this list of conditions and the following
  disclaimer in the documentation and/or other materials provided with the distribution.
* Neither the name of the nor the names of its contributors may be used to endorse or promote products derived from
  this software without specific prior written permission.

THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS AS IS AND ANY EXPRESS OR IMPLIED WARRANTIES,
INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE
DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT OWNER OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL,
SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR
SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY,
WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE
OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
```

## Spamhaus DROP

Indicators from the Spamhaus Don't Route Or Peer (DROP) list are used under the free DROP terms. Credit: The Spamhaus Project, https://www.spamhaus.org. The list is fetched no more than once an hour, as the Spamhaus fair use note asks. Copyright of the list data remains with The Spamhaus Project SLU.

## Binary Defense banlist

Used for public, free use only. Binary Defense does not allow its feed to be resold or used in a paid product, and KRYPTIK is neither.

## Have I Been Pwned

Breach summaries are from Have I Been Pwned by Troy Hunt, https://haveibeenpwned.com, licensed under Creative Commons Attribution 4.0 (CC BY 4.0). Changes: the text is cleaned of markup, and group, method, confirmation and response fields are read from it.

## Detection rules

Rule files stay in their own repositories and are linked, not copied: SigmaHQ (Detection Rule License 1.1, credit to each rule's author), Microsoft Azure Sentinel (MIT), Splunk security content (Apache 2.0).

## MITRE ATT&CK

MITRE ATT&CK is a registered trademark of The MITRE Corporation. ATT&CK data is used under the MITRE ATT&CK Terms of Use.

## Other feeds

abuse.ch Feodo Tracker (CC0), IPsum by stamparm (Unlicense), CINS Army list (free to use), GreenSnow, blocklist.de (used as is), Botvrij.eu, Emerging Threats compromised IPs, FIRST EPSS, CISA Known Exploited Vulnerabilities. VPN server lists are from the MIT licensed `mthcht/awesome-lists` project.

## Ransomware.live

Ransomware activity totals (victims listed per month, most active groups, sectors and countries, and the count per group) come from Ransomware.live, https://www.ransomware.live/. KRYPTIK is free and non-commercial, which their terms allow with attribution. It uses their free personal API key, keeps only totals, never stores or republishes victim names or other raw data, and fetches at most once an hour. The credit is shown on every page that uses it.

## NVD, GitHub Advisory Database and OSV.dev

The CVSS scores and weakness types shown for exploited vulnerabilities come from the National Vulnerability Database (https://nvd.nist.gov/), run by the US NIST. The affected packages and fixed versions come from the GitHub Advisory Database (https://github.com/advisories), licensed CC BY 4.0, and are fetched once an hour with a GitHub token. The Package check tool asks OSV.dev (https://osv.dev/) from the visitor's browser. Each OSV record keeps the licence of its original source and links back to it.

## Username profile links

The site list comes from WhatsMyName (https://github.com/WebBreacher/WhatsMyName) by Micah Hoffman and contributors, licensed CC BY-SA 4.0. KRYPTIK checks each site once a week with a username known to exist there and drops dead addresses. The list is shared under the same licence.
