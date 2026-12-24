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
| `storage` | The daily counter, plus handing a right clicked value to the popup |
| host: `dns.google`, `internetdb.shodan.io`, `ipwho.is`, `rdap.org` | The lookups. Declared so the browser lets the popup read the replies |
| host: `areeebs.github.io/kryptik/data/*` | Tor and cloud ranges from `netintel.json` |

No `tabs`, no `activeTab`, no `<all_urls>`, no content scripts, no remote code. Extension pages use a strict CSP (`script-src 'self'`) and all page text is written with `textContent`.

## How a check works

1. Parse the input (IPv4, IPv6, domain, http or https URL, defanged forms such as `hxxp://a[.]com`).
2. URL heuristics, the same rules as the KRYPTIK URL analyzer: punycode, raw IP, `@` tricks, shorteners, cheap endings, deep subdomains, long links, http, phishing words.
3. Domain: A record via dns.google, domain age via RDAP.
4. IP (given, or the first A record): open ports, CVEs and tags from Shodan InternetDB, owner and place from ipwho.is, five DNS blocklists asked through dns.google, Tor and AWS, Google Cloud, Cloudflare ranges from `netintel.json`.
5. Score signals (high 3, medium 2, low 1): 5 or more is "Likely malicious", 3 or more "Suspicious signals", otherwise "Minor notes only" or "No signals found".

Honesty rules built into the UI: "No signals found" is never worded as "safe". If a source does not answer, the popup says which one and calls the verdict incomplete. Blocklist and port data for a domain describe the server it points to, not the page. DNSBL replies in 127.255.255.x are refusals, not listings, and are not counted. The verdict is a heuristic, not a reputation database.

## What is NOT included: remote isolation or detonation

A real sandbox (loading the page in a remote isolated browser, watching what it does, screenshots, file detonation) needs servers. This extension has none and never opens the target. It does not claim otherwise. Instead the popup links to urlscan.io and VirusTotal, which run that sort of scan themselves. Those links open only when you click.

## Usage limit and paywall (read this before charging anyone)

- `config.js` holds `dailyFreeChecks` (default 10) and `upgradeUrl` (default empty). A counter in `chrome.storage.local` resets each local day. Invalid input does not use a check.
- When the limit is hit the popup shows a limit screen. It shows an Upgrade button only if `upgradeUrl` is set. Empty means no button and no promise of a paid plan.
- **This limit is client side and can be bypassed.** Anyone can clear extension storage, reinstall, edit the unpacked files, or call the same public APIs directly. Any paywall that lives only in the extension has the same weakness. It is a polite nudge, not security.
- **Real payment needs a licence service** that the owner sets up: for example ExtensionPay, or Stripe Payment Links plus a small licence check endpoint the extension calls. Even then the check is easy to patch out of an unpacked copy, so expect some leakage. Nothing here collects payment details and no prices are set.
- **Pricing note.** At $1 a month card fees (typically 2.9% plus a fixed 30 cents) take about a third before tax, and refunds and support cost more than that. A licence service adds its own fee. $3 to 5 a month, or a yearly plan, loses a much smaller share. Confirm current fees with the provider you pick.
- Free sources have their own rate limits, so a high daily cap could get a user throttled by them, not by us.

## Privacy: what each request sends where

No analytics, no accounts, no cookies (`credentials: omit`), no third party scripts or fonts. Requests start only when you press Check or use the menu, and go directly from your browser. The checked site is never contacted. Every service also sees your own IP address, as any web request does.

| Service | Receives | When |
| --- | --- | --- |
| dns.google (Google Public DNS) | The domain, plus the IP written backwards with each blocklist zone name | Domain, URL and IP checks |
| internetdb.shodan.io | The IP address | IP checks, or the IP a domain points to |
| ipwho.is | The IP address | Same |
| rdap.org, then the registry it redirects to | The registrable domain | Domain and URL checks |
| areeebs.github.io | A request for `netintel.json`, nothing about your input | Every check |
| urlscan.io, virustotal.com | The host (or URL for VirusTotal) | Only if you click those links |
| KRYPTIK lookup page | The checked value in the link | Only if you click the link |

Stored locally: the daily counter, and for a moment the value you right clicked. The full URL path and query are not sent to the lookup services, only the host (VirusTotal gets the full URL if you click its link).

## Testing: what was and was not done

Done:
- `node extension/tests/check.test.js`: 9 logic tests with mocked network replies (parsing, CIDR, URL heuristics, scoring, blocklist refusal codes, failure reporting, usage counter and day rollover, and a check that no request goes to the target or leaks the URL path). All pass.
- Live run of the checker in Node against the real services for 8.8.8.8, github.com and a bit.ly link: ports, location, blocklists and DNS answered.
- Popup page in real headless Chrome 159 (loaded from files with a stubbed storage API): rendered a full result from live data for `https://bit.ly/abc`, and the limit screen with and without `upgradeUrl`. Screenshot checked by eye.
- Chrome 159 loaded the unpacked extension from this folder and registered its service worker, so the manifest, including the Firefox `background.scripts` key next to `service_worker`, is accepted.

Not done:
- Clicking the right click menu item and the `openPopup` call (with its fallback to a small window) were not exercised in a real browser session.
- Not loaded in Firefox or Edge. Firefox needs 115 or newer; `action.openPopup` support there is unconfirmed, and the fallback window is the safety net. The Firefox id `quickcheck@kryptik.invalid` is a placeholder; set a real one before signing.
- Node's default user agent is blocked by rdap.org (HTTP 403), so the Node live run could not show domain age. In Chrome the popup did show it (bit.ly, 6794 days).
- IPv6 parsing is unit tested, but IPv6 results from the live services were not checked. Range and blocklist checks are IPv4 only.
- No store packaging, review, or publishing. No accounts created, no keys used.

## Known limits and ideas

- The Tor exit list in `netintel.json` is currently empty, so Tor is not checked until the data pipeline fills it (the popup says so).
- Free services can rate limit or change. The popup reports missing sources instead of guessing.
- Spamhaus is not queried because it refuses shared public DNS.
- Later: an options page, caching results for a few minutes so repeat checks do not use the counter, a licence check behind `upgradeUrl`.
