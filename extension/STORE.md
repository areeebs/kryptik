# Store submission pack (Edge and Firefox are free; Chrome costs a one time $5)

Nothing here has been submitted. Accounts and sign in are yours to create; everything else is ready.

Package to upload: run `sh extension/package.sh`, then use `extension/dist/kryptik-quick-check-0.1.0.zip` (same file for Edge and Firefox, and Chrome if you ever pay the fee). It contains only the extension files, no tests.
Assets: `extension/store/logo-300.png` (300x300 logo) and `extension/store/screenshots/` (four 1280x800 screenshots).
Privacy policy URL (live after you push the site): https://areeebs.github.io/kryptik/privacy.html#extension

## Listing text

**Name:** KRYPTIK Quick Check
**Short summary (under 132 characters):** Check an IP, domain, URL, email, CVE or hash in one click. Decode text, check payloads, read email headers. No tracking.

**Description:**
KRYPTIK Quick Check gives you a fast, plain verdict on anything suspicious, from free public sources, without ever opening the thing you are checking.

Paste or right click an IP address, domain, URL, email address, CVE ID or file hash and see:
- A risk percentage with the exact warning signs behind it
- Open ports Shodan has seen, network owner, location, hostname
- Domain age, registrar, nameservers and certificate history
- Blocklist, phishing feed and botnet feed matches
- Whether the address is a Tor exit, an iCloud Private Relay address, a VPN or a cloud server
- For a CVE: severity, whether it is being exploited, the chance it will be, the threat groups that use it and open Sigma detection rules
- Paste a whole sentence, log or report and it finds the indicators for you

Also included: a Bulk tab that checks up to 30 indicators at once, a Decode tab (Base64, hex, URL encoding, PowerShell encoded commands, gzip, JWT and more) that runs entirely on your device, an Email tab that analyzes raw email headers (SPF, DKIM, DMARC, route, reply-to tricks), a Payload tab that decodes a pasted script or command and flags known attack patterns with MITRE ATT&CK technique IDs (it never runs anything), ready made hunt queries for Sentinel, Splunk, CrowdStrike, Elastic and more, and defang buttons for safe sharing.

Private by design: no account, no analytics, no tracking, no KRYPTIK server. The site you check is never contacted. Free.

Honest limits: it does not run a sandbox or detonate files, and a low risk result is not a guarantee of safety.

**Category:** Developer Tools (or Productivity). **Search terms (Edge, 30 characters each):** threat intelligence, ip checker, phishing check, malware analysis, security tools, cve lookup, osint

## Single purpose statement
Check whether an IP address, domain, URL, email address, CVE or file hash looks malicious, using free public data sources, and help analysts decode and share the result.

## Permission justifications (paste these into the review form)
- **contextMenus:** adds one "Check with KRYPTIK" item to the right click menu of links and selected text.
- **storage:** keeps a short cache of KRYPTIK's published data files (6 hours), the last query language you picked, and hands a right clicked value to the popup. Nothing leaves the device.
- **clipboardRead:** used only when the user presses the paste button in the popup, to fill the input box. It is never read in the background.
- **Host access (each used only for the lookup it names):** dns.google (DNS and blocklist queries), internetdb.shodan.io (open ports), ipwho.is (network owner and place), rdap.org (domain registration), api.certspotter.com (certificate history), services.nvd.nist.gov and api.first.org (CVE details and exploit probability), api.xposedornot.com (email breach check, only on a button press), areeebs.github.io/kryptik/data (KRYPTIK threat feed files).
- No content scripts, no tabs permission, no access to browsing history, no access to the pages you visit.

## Review form answers
- **Remote code:** No. All code is in the package. Only data files (JSON) are downloaded.
- **Data collection:** the developer collects none. The extension transmits what the user types to the services above to do the lookup, and says so in the privacy policy. Firefox: declared as required "searchTerms" (what the user types for lookup) and optional "personallyIdentifyingInfo" (an email address, only on a button press).
- **Obfuscation or minification:** none. The code is readable.
- **Test instructions for reviewers:** open the popup, type `8.8.8.8` or `github.com` and press Check. Type `CVE-2021-44228`. Open the Decode tab and paste `SGVsbG8gd29ybGQsIHRoaXMgaXMgYSB0ZXN0`. No login or key is needed.
- **Source code:** https://github.com/areeebs/kryptik (folder `extension/`).

## Steps
**Edge (free):** 1) Sign in at https://partner.microsoft.com/dashboard/microsoftedge/overview with a Microsoft account and register (no fee). 2) New extension, upload the zip. 3) Paste the listing text, logo and screenshots, privacy policy URL, and the answers above. 4) Submit. Review takes up to about 7 business days.
**Firefox (free):** 1) Sign in at https://addons.mozilla.org/developers/ with a free account. 2) Submit a New Add-on, choose "On this site", upload the zip. 3) Reviewers may ask for the source; point them to the GitHub folder. 4) Firefox signs the file, and users install from AMO.
**Chrome ($5, optional):** https://chrome.google.com/webstore/devconsole. Skip unless you decide to pay.

## Before you submit
- Push the site so the privacy page with the `#extension` section is live, and so the daily data pipeline has published `sigma.json` and the new network ranges.
- Replace the Firefox id if you prefer another one (changing it later creates a new add-on).
