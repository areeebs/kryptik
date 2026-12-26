# KRYPTIK Quick Check: notes

A Manifest V3 browser extension. Paste an IP, domain or URL, or right click a link or selected text, and get a short verdict from free public sources. No server, no keys, no AI, no tracking.

Load it unpacked: Chrome or Edge, open `chrome://extensions` (or `edge://extensions`), turn on Developer mode, Load unpacked, pick this `extension/` folder. Firefox: `about:debugging`, This Firefox, Load Temporary Add-on, pick `manifest.json`.

## What comparable extensions do (research, Dec 2026)

- **VirusTotal browser extension.** Right click menu item "Scan selected link". It sends the link to VirusTotal, which then downloads and detonates the target on its servers. That server side fetching is the part we cannot copy: it needs infrastructure.
- **Netcraft extension.** Toolbar risk rating, but it asks for access to all websites, tab data and navigation. Users notice that. We avoid it.
- **Chrome and Firefox guidance.** `contextMenus` needs only the one permission. `activeTab` is granted by a toolbar click or a menu click and shows no install warning, but we do not even need it, because we never read the page. Chrome's own security guidance says to request the minimum.
- **What we copied:** a toolbar popup for pasted values, one right click item on `link` and `selection`, and nothing that reads pages.
- **What we skipped on purpose:** automatic checking of every page you visit (needs `tabs` or all site access and would send your browsing to third parties), and any content script.

## Permissions (minimal)

| Permission | Why |
| --- | --- |
| `contextMenus` | The "Check with KRYPTIK" item on links and selected text |
| `storage` | Hands a right clicked value to the popup (then deleted) and caches KRYPTIK's threat feed file for 6 hours |
| `clipboardRead` | Only when you press the Paste button in the popup. Chrome shows this as "read data you copy and paste" at install |
| host: `dns.google`, `internetdb.shodan.io`, `ipwho.is`, `rdap.org`, `api.certspotter.com`, `api.xposedornot.com`, `services.nvd.nist.gov`, `api.first.org` | The lookups. Declared so the browser lets the popup read the replies |
| host: `areeebs.github.io/kryptik/data/*` | Tor and cloud ranges from `netintel.json` |

No `tabs`, no `activeTab`, no `<all_urls>`, no content scripts, no remote code. Extension pages use a strict CSP (`script-src 'self'`) and all page text is written with `textContent`.

Ports: they come from Shodan InternetDB scan data, not a live scan, and a browser cannot port scan without contacting the target (which this extension never does). The card says "Shodan scan data". For an address with more than 30 ports it adds that this is common on VPN, proxy and honeypot servers. The Shodan tags (for example `vpn`) are shown in Details.

## What it can check

One box, auto detected: IPv4 and IPv6, domain, URL, email address, CVE ID, file hash. Plus two more tabs:
- **Bulk:** paste any text (a log, email, report). It finds every IP, domain, URL, email, CVE and hash (defanged forms too), skips private addresses, and checks up to 30 with three at a time. Click a row to open it in Check. Copy table gives tab separated text.
- **Decode:** runs locally, sends nothing. Peels up to 8 layers of Base64 (standard and URL safe), hex, percent encoding, HTML entities, `\x` and `\u` escapes, binary, `fromCharCode`, gzip and zlib inside Base64, PowerShell `-EncodedCommand` (UTF-16), and JWT (signature not checked). Manual ROT13, reverse, defang and refang. It decodes encodings only. Real encryption (AES, RSA, ransomware) and hashes cannot be reversed without the key, and the tab says so; for unreadable binary it reports size and entropy and whether it looks encrypted or compressed.
- **CVE ID:** NVD (severity, vector, weakness, dates), FIRST EPSS (exploit probability), and CISA's exploited list from KRYPTIK's `kev.json`.
- **Email:** the sender domain gets the full domain check, plus mail servers, SPF and DMARC. Missing records are low weight facts about spoofing, not proof of anything.
- **File hash:** no verdict. Links to VirusTotal, MalwareBazaar and Hybrid Analysis; the hash goes there only on click.

- **In KRYPTIK intel card:** from KRYPTIK's own data files (cached 6 hours): for a CVE, the threat actors that use it and their top ATT&CK techniques; for an IP, domain or URL, matching KRYPTIK indicators (score, sources, last seen) and news mentions.
- **Find it in your logs:** one click copies a hunt query for the checked IP, domain or hash in Defender XDR, Sentinel, Google SecOps, Splunk, CrowdStrike, QRadar, Cortex XDR, Elastic or FortiSIEM (copied from the KRYPTIK lookup page; the value is validated so it cannot break out of the query).
- **Email tab:** paste raw headers. Shows SPF, DKIM and DMARC results, the route with delays, Reply-To and display name tricks, and a button that checks the sender IPs in Bulk. Local only.

- **Sentences and URLs:** paste any text. If it holds one indicator, that is checked; if several, a picker (or Check all in Bulk). A URL is shown and looked up by its domain only; the full link is kept locally for the phishing feed match and the link heuristics, and only the host is ever sent out.
- **VPN, proxy and relay detection (second version):** confirmed from NordVPN, Mullvad, Proton VPN, Surfshark and Private Internet Access server lists (from the providers' own directories, collected by mthcht/awesome-lists, MIT licence; PIA straight from PIA), Tor exit and entry relays, and Apple iCloud Private Relay. The result names the exact service. IPv4 only. Opera VPN (SurfEasy), ExpressVPN, CyberGhost and most others publish no server list, so they are only caught by the owner name hint. The earlier description follows.
- **VPN, proxy and relay detection:** confirmed from published lists (Tor exit list, Apple's iCloud Private Relay egress ranges) and shown as likely from Shodan's `vpn` or `proxy` tag or a VPN brand in the network owner name. Cloud ranges (AWS, Google Cloud, DigitalOcean, Oracle, Cloudflare, Fastly) show as the usage type. Opera VPN, NordVPN and most commercial VPNs publish no IP list I could reach, so they are only caught through the tag or owner name hints. A free community VPN list (X4BNet) exists but has no licence, so it is not bundled.
- **Certificates (public logs):** issuer, validity, days left and earliest certificate from Certificate Transparency logs through Certspotter. This is what was issued for the name, not the certificate the site serves right now.

- **Payload tab:** paste a script, command line, web request or encoded blob. It decodes up to 4 layers (Base64, PowerShell UTF-16, URL, hex, charcode), looks for 38 known attack patterns (encoded PowerShell, download cradles, AMSI bypass, reverse shells, web shells, Log4Shell, SQL injection, ransomware prep and more) with their ATT&CK technique IDs, and lists the URLs, IPs and domains it found with a Check button each. It never runs anything and sends nothing. It says "signs found" or "No known signs", never "safe". The logic is the site's `docs/js/payload.js`; `extension/lib/payload.js` is a copy that `package.sh` refreshes, and `tests/payload-sync.test.js` fails if they drift. Note for store review and antivirus: the pattern list contains attack tool names as plain text (for example mimikatz, AmsiUtils); that is detection logic, not malware, but it is worth scanning the final zip with Defender before submitting.

### How the Payload checker was tested (24 Dec 2026)
Nothing is ever executed. The tests feed inert text to the detector: 146 malicious looking samples and 35 harmless ones (`tests/payload-corpus.test.js`). The samples follow public detection test material: Atomic Red Team and Red Canary's PowerShell, regsvr32 and obfuscation tests, Invoke-Obfuscation and DOSfuscation style strings (string concatenation, backticks, carets, format operator, `$PSHome[4]`, `$env:ComSpec[4,15,25]`, char arrays, reversed strings), LOLBAS style commands, Sigma rule test cases, and OWASP style web attacks. Every address is a reserved example domain or documentation IP.
- First pass: 80 of 112 caught (71%), 2 false alarms. After adding rules and decoding steps for the gaps (short `-ec`, `pwsh`, obfuscation pattern rule, gzip/deflate stagers, WMIC XSL, msiexec, installutil and msbuild, base64 to shell, more reverse shells, deserialization, template injection, SSRF, Spring and Struts, ASPX shells, cron and SSH persistence) and fixing two false alarms (a plain English "union select" sentence and a normal `<script src>` tag): 112 of 112, 0 false alarms. That is partly tuned to those samples, so a second batch of 34 attacks and 20 harmless items written afterwards is the fairer number: 31 of 34 (91%) before further changes, 1 false alarm (the recon command `systeminfo`, which stays a low "minor signs" hit by design). The 3 misses were then fixed. Treat the checker as a helper for known patterns, not a scanner: new or heavily custom obfuscation will get through.
- Speed: a first version of the SQL injection rule could hang on hostile input (a "comment storm"). That was caught by `tests/payload-redos.test.js`, fixed, and the test now runs 36 hostile inputs of 50 KB each; the slowest takes about 10 ms.
- The checker only decodes and pattern matches. It says "signs found" or "No known signs", never "safe".

## How a check works

1. Parse the input (IPv4, IPv6, domain, http or https URL, defanged forms such as `hxxp://a[.]com`).
2. URL heuristics, the same rules as the KRYPTIK URL analyzer: punycode, raw IP, `@` tricks, shorteners, cheap endings, deep subdomains, long links, http, phishing words.
3. Domain: A record via dns.google, registration details via RDAP (age, registrar, expiry, nameservers, status).
4. Threat feeds from KRYPTIK's own `lookup.json`: Feodo, Emerging Threats compromised IPs, IPsum, Spamhaus DROP, blocklist.de. A listed phishing URL makes the verdict "Likely malicious".
5. IP (given, or the first A record): open ports, CVEs and tags from Shodan InternetDB, owner and place from ipwho.is, five DNS blocklists asked through dns.google, Tor and AWS, Google Cloud, Cloudflare ranges from `netintel.json`.
6. Score signals (critical 5, high 3, medium 2, low 1). Risk percent is points times 12, capped at 100: under 25% is Low risk, 25 to 59% Medium, 60% and up High. This is KRYPTIK's own score from the signals above. It is not AbuseIPDB's confidence score, which needs an API key and a report database we do not have. The popup shows the percent, the number of warnings, blocklist hits and feed matches. Shodan CVE counts are not scored at all: Shodan infers them from software versions it saw, without testing, so the popup only states the count as listed by Shodan and links to the list.

Honesty rules built into the UI: a Low risk result is never worded as "safe". If a source does not answer, the popup says which one and calls the verdict incomplete. Blocklist and port data for a domain describe the server it points to, not the page. DNSBL replies in 127.255.255.x are refusals, not listings, and are not counted. The verdict is a heuristic, not a reputation database.

## What is NOT included: remote isolation or detonation

A real sandbox (loading the page in a remote isolated browser, watching what it does, screenshots, file detonation) needs servers. This extension has none and never opens the target. It does not claim otherwise. Instead the popup links to urlscan.io and VirusTotal, which run that sort of scan themselves. Those links open only when you click.

## Price

The extension is free and no payment is planned. There is no usage limit, counter, account or licence check.

## Privacy: what each request sends where

No analytics, no accounts, no cookies (`credentials: omit`), no third party scripts or fonts. Requests start only when you press Check or use the menu, and go directly from your browser. The checked site is never contacted. Every service also sees your own IP address, as any web request does.

| Service | Receives | When |
| --- | --- | --- |
| dns.google (Google Public DNS) | The domain, plus the IP written backwards with each blocklist zone name | Domain, URL and IP checks |
| internetdb.shodan.io | The IP address | IP checks, or the IP a domain points to |
| ipwho.is | The IP address | Same |
| services.nvd.nist.gov, api.first.org | The CVE ID | CVE checks |
| rdap.org, then the registry it redirects to | The registrable domain | Domain and URL checks |
| areeebs.github.io | Requests for `netintel.json` and `lookup.json` (threat feeds, cached 6 hours), nothing about your input | Every check |
| urlscan.io, virustotal.com, abuseipdb.com | The host (or URL for VirusTotal) | Only if you click those links |
| KRYPTIK lookup page | The checked value in the link | Only if you click the link |

Stored locally: only, for a moment, the value you right clicked. The full URL path and query are not sent to the lookup services, only the host (VirusTotal gets the full URL if you click its link).

## Testing: what was and was not done

Done:
- `node extension/tests/intel.test.js`: queries, KRYPTIK context matching and the header analyzer. All pass. Real Chrome: CVE-2020-0688 showed Kimsuky, MuddyWater and Dragonfly with techniques; a blocklisted IP showed its KRYPTIK indicator rows; query cards for IP, domain and hash; the Email tab on sample headers and its sender IP check.
- `node extension/tests/extras.test.js`: 8 tests for the decoder (nested, PowerShell UTF-16, gzip, JWT, binary, hex, hash and encrypted blob messages), defang and refang, IOC extraction, CVE, email and hash checks. All pass.
- Real Chrome with typed input: the Decode tab (nested Base64 and URL, gzip, hex, JWT, PowerShell, ROT13, defang and refang, an encrypted looking blob, an MD5 hash, ordinary words left alone, empty input message), the Bulk tab (mixed text with a phishing URL, IPs, email, CVE and hash; empty and no match messages). An earlier build wrongly Base64 decoded ordinary words with spaces; that is fixed and has a test.
- Real Chrome: CVE-2021-44228 (10 critical, exploited), an email address, a hash, a Bulk paste with a URL, IPs, domain, email and CVE, and a PowerShell Base64 decode all worked in the popup.
- `node extension/tests/check.test.js`: 9 logic tests with mocked network replies (parsing, CIDR, URL heuristics, scoring, blocklist refusal codes, failure reporting, and a check that no request goes to the target or leaks the URL path). All pass.
- Live run of the checker in Node against the real services for 8.8.8.8, github.com and a bit.ly link: ports, location, blocklists and DNS answered.
- Popup page in real headless Chrome 159 (loaded from files with a stubbed storage API): rendered a full result from live data for `https://bit.ly/abc`. Screenshot checked by eye.
- Real Chrome 159, extension loaded unpacked (through the DevTools `Extensions.loadUnpacked` call, because branded Chrome ignores `--load-extension`): the manifest is accepted, including the Firefox `background.scripts` key next to `service_worker`. The service worker ran, the "Check with KRYPTIK" menu item exists, and firing its click handler with a link stored the value and opened the popup window as the fallback, which then ran a live check from inside the extension (so the host permissions work and the stored value was cleared). An earlier note here claimed the worker was registered; that was wrong, it had matched a built in Chrome extension.
- Real Chrome, popup: IP, domain and URL checks, the Paste button (clipboard read then automatic check), WHOIS style details from RDAP, and a URL from the OpenPhish feed that was in the data then (flagged as listed; KRYPTIK has no phishing URL feed at the moment, so this check currently finds nothing). Opening the KRYPTIK lookup link in a fresh tab shows the guest or Google sign in gate, then lands directly on the lookup for that value.
- Tor: with the live `netintel.json`, a listed Tor exit address returned "Likely malicious" with the Tor signal.
- IPv6 live: 2001:4860:4860::8888 and 2606:4700:4700::1111 returned ports and network owner. The popup now says blocklist and range checks are IPv4 only.

Not done:
- The handler was fired by a script, not by a human right click, so Chrome's native `openPopup` with a real user gesture is still unverified (script fired clicks have no gesture and took the fallback window path).
- Not loaded in Firefox or Edge. Firefox needs 140 or newer (the manifest sets that as its minimum, because the data collection declaration needs it); `action.openPopup` support there is unconfirmed, and the fallback window is the safety net. The Firefox id is `kryptik@areeebs.github.io`.
- Node's default user agent is blocked by rdap.org (HTTP 403), so the Node live run could not show domain age. In Chrome the popup did show it (bit.ly, 6794 days).
- Range and blocklist checks are IPv4 only (IPv6 ports and owner work live).
- No store packaging, review, or publishing. No accounts created, no keys used.

## Audit (24 Dec 2026)

Checked against the raw sources: Shodan InternetDB ports and tags match what the popup shows; all five blocklists return a listing for the standard test address 127.0.0.2, and the 12 KRYPTIK listed compromised IPs sampled were each on at least one of them (so the blocklist path works for positives, not only negatives); RDAP age and registrar for .com and .co.uk match. Input handling was tightened after an edge case sweep: `1.2.3` was read as 1.2.0.3, two lines were joined into one domain, `-bad.com` was accepted, and private or reserved addresses (10.x, 192.168.x, 127.x, 100.64.x, ::1, fe80:) would have been sent to outside services. They are now refused before anything is sent. Scoring sanity run: 7 well known sites and IPs scored 0%, 5 samples from KRYPTIK's own threat feeds scored 60 to 100% (those samples come from the same feeds the tool reads, so that half is a consistency check, not independent proof). rdap.org returns HTTP 429 when asked many times in a row, so a retry was added; domain endings it has no record for (.de, .io, .ru in my run) now say registration data is not available instead of showing an error.

## Known limits and ideas

- Tor: the live `netintel.json` on the site holds 1346 Tor exit addresses (a stale local copy had none, which is where an earlier wrong note came from). The popup says so only if the live list is ever empty.
- Free services can rate limit or change, and heavy use may get a user throttled by them. The popup reports missing sources instead of guessing.
- Spamhaus is not queried because it refuses shared public DNS.
- Later: an options page, and caching results for a few minutes.
