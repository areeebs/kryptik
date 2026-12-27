"""Extra feeds for the threat map, all checked to work on 27 Dec 2026. Plain public RSS and Atom. They feed the map only, not the news page."""
EXTRA = [
 {
  "id": "x-au-theconv",
  "name": "The Conversation (Australia, cybersecurity)",
  "group": "News",
  "url": "https://theconversation.com/au/topics/cybersecurity-1244/articles.atom"
 },
 {
  "id": "x-au-guardian-cyber",
  "name": "The Guardian, computer security",
  "group": "News",
  "url": "https://www.theguardian.com/technology/data-computer-security/rss"
 },
 {
  "id": "x-au-guardian-au",
  "name": "The Guardian Australia",
  "group": "News",
  "url": "https://www.theguardian.com/australia-news/rss",
  "filter": True
 },
 {
  "id": "x-au-smh-tech",
  "name": "Sydney Morning Herald, technology",
  "group": "News",
  "url": "https://www.smh.com.au/rss/technology.xml",
  "filter": True
 },
 {
  "id": "x-au-age-tech",
  "name": "The Age, technology",
  "group": "News",
  "url": "https://www.theage.com.au/rss/technology.xml",
  "filter": True
 },
 {
  "id": "x-au-arn",
  "name": "ARN (Australia)",
  "group": "News",
  "url": "https://www.arnnet.com.au/rss",
  "filter": True
 },
 {
  "id": "x-au-zdnet",
  "name": "ZDNET security",
  "group": "News",
  "url": "https://www.zdnet.com/topic/security/rss.xml",
  "filter": True
 },
 {
  "id": "x-nz-rnz",
  "name": "RNZ (New Zealand)",
  "group": "News",
  "url": "https://www.rnz.co.nz/rss/national.xml",
  "filter": True
 },
 {
  "id": "x-nz-stuff",
  "name": "Stuff (New Zealand)",
  "group": "News",
  "url": "https://www.stuff.co.nz/rss",
  "filter": True
 },
 {
  "id": "x-nz-nzherald-tech",
  "name": "NZ Herald, technology",
  "group": "News",
  "url": "https://www.nzherald.co.nz/arc/outboundfeeds/rss/section/business/technology/?outputType=xml",
  "filter": True
 },
 {
  "id": "x-bbc-tech",
  "name": "BBC technology",
  "group": "News",
  "url": "http://feeds.bbci.co.uk/news/technology/rss.xml",
  "filter": True
 },
 {
  "id": "x-nyt-tech",
  "name": "New York Times technology",
  "group": "News",
  "url": "https://rss.nytimes.com/services/xml/rss/nyt/Technology.xml",
  "filter": True
 },
 {
  "id": "x-ars-sec",
  "name": "Ars Technica security",
  "group": "News",
  "url": "https://arstechnica.com/security/feed/"
 },
 {
  "id": "x-techcrunch-sec",
  "name": "TechCrunch security",
  "group": "News",
  "url": "https://techcrunch.com/category/security/feed/"
 },
 {
  "id": "x-cw-sec",
  "name": "Computerworld security",
  "group": "News",
  "url": "https://www.computerworld.com/security/feed/",
  "filter": True
 },
 {
  "id": "x-cyberscoop",
  "name": "CyberScoop",
  "group": "News",
  "url": "https://cyberscoop.com/feed/"
 },
 {
  "id": "x-cyberexpress",
  "name": "The Cyber Express",
  "group": "News",
  "url": "https://thecyberexpress.com/feed/"
 },
 {
  "id": "x-databreaches",
  "name": "DataBreaches.net",
  "group": "News",
  "url": "https://databreaches.net/feed/"
 },
 {
  "id": "x-infosecbuzz",
  "name": "Information Security Buzz",
  "group": "News",
  "url": "https://informationsecuritybuzz.com/feed/"
 },
 {
  "id": "x-secboulevard",
  "name": "Security Boulevard",
  "group": "News",
  "url": "https://securityboulevard.com/feed/"
 },
 {
  "id": "x-socradar",
  "name": "SOCRadar",
  "group": "Threat intel",
  "url": "https://socradar.io/feed/"
 },
 {
  "id": "x-recfut",
  "name": "Recorded Future",
  "group": "Threat intel",
  "url": "https://www.recordedfuture.com/feed"
 },
 {
  "id": "x-aws-sec",
  "name": "AWS Security Blog",
  "group": "Threat intel",
  "url": "https://aws.amazon.com/blogs/security/feed/"
 },
 {
  "id": "x-imperva",
  "name": "Imperva",
  "group": "Threat intel",
  "url": "https://www.imperva.com/blog/feed/"
 },
 {
  "id": "x-troyhunt",
  "name": "Troy Hunt",
  "group": "News",
  "url": "https://www.troyhunt.com/rss/"
 },
 {
  "id": "x-risky",
  "name": "Risky Business News",
  "group": "News",
  "url": "https://news.risky.biz/rss/"
 },
 {
  "id": "x-sentinel",
  "name": "SentinelOne Blog",
  "group": "Threat intel",
  "url": "https://www.sentinelone.com/blog/feed/"
 },
 {
  "id": "x-kaspersky-blog",
  "name": "Kaspersky Daily",
  "group": "Threat intel",
  "url": "https://www.kaspersky.com/blog/feed/"
 },
 {
  "id": "x-citizenlab",
  "name": "Citizen Lab",
  "group": "Threat intel",
  "url": "https://citizenlab.ca/feed/"
 },
 {
  "id": "x-eff",
  "name": "EFF",
  "group": "News",
  "url": "https://www.eff.org/rss/updates.xml",
  "filter": True
 },
 {
  "id": "x-sans-diaries",
  "name": "SANS ISC full feed",
  "group": "Threat intel",
  "url": "https://isc.sans.edu/rssfeed_full.xml"
 },
 {
  "id": "x-cert-fr",
  "name": "CERT-FR (France)",
  "group": "Advisories",
  "url": "https://www.cert.ssi.gouv.fr/feed/"
 },
 {
  "id": "x-ncsc-nl",
  "name": "NCSC-NL advisories (Netherlands)",
  "group": "Advisories",
  "url": "https://advisories.ncsc.nl/rss/advisories"
 },
 {
  "id": "x-cert-pl",
  "name": "CERT Polska",
  "group": "Advisories",
  "url": "https://cert.pl/en/rss.xml"
 },
 {
  "id": "x-hkcert",
  "name": "HKCERT (Hong Kong)",
  "group": "Advisories",
  "url": "https://www.hkcert.org/getrss/security-bulletin"
 },
 {
  "id": "x-us-cert-ics",
  "name": "CISA alerts",
  "group": "Advisories",
  "url": "https://www.cisa.gov/cybersecurity-advisories/alerts.xml",
  "filter": True
 },
 {
  "id": "x-cisa-blog",
  "name": "CISA news",
  "group": "Advisories",
  "url": "https://www.cisa.gov/news.xml",
  "filter": True
 },
 {
  "id": "x-fbi-news",
  "name": "FBI news",
  "group": "Advisories",
  "url": "https://www.fbi.gov/feeds/fbi-in-the-news/rss.xml",
  "filter": True
 },
 {
  "id": "x-doj-cyber",
  "name": "US Department of Justice press releases",
  "group": "Advisories",
  "url": "https://www.justice.gov/news/rss?type=press_release&component=2",
  "filter": True
 },
 {
  "id": "x-europol",
  "name": "Europol",
  "group": "Advisories",
  "url": "https://www.europol.europa.eu/rss.xml",
  "filter": True
 },
 {
  "id": "x-nist-news",
  "name": "NIST news",
  "group": "Advisories",
  "url": "https://www.nist.gov/news-events/news/rss.xml",
  "filter": True
 },
 {
  "id": "x-ncsc-uk-news",
  "name": "UK NCSC news",
  "group": "Advisories",
  "url": "https://www.ncsc.gov.uk/api/1/services/v1/news-rss-feed.xml"
 },
 {
  "id": "x-ncsc-uk-report",
  "name": "UK NCSC reports",
  "group": "Advisories",
  "url": "https://www.ncsc.gov.uk/api/1/services/v1/report-rss-feed.xml"
 },
 {
  "id": "x-jp-ipa",
  "name": "IPA Japan alerts",
  "group": "Advisories",
  "url": "https://www.ipa.go.jp/security/rss/alert.rdf"
 },
 {
  "id": "x-ca-ccirc",
  "name": "Canadian Cyber Centre news",
  "group": "Advisories",
  "url": "https://www.cyber.gc.ca/api/cccs/rss/v1/get?feed=cyber_centre_news&lang=en"
 },
 {
  "id": "x-us-sec-press",
  "name": "SEC press releases",
  "group": "Advisories",
  "url": "https://www.sec.gov/news/pressreleases.rss",
  "filter": True
 }
]
EXTRA_HOME = {
 "x-au-theconv": "AU",
 "x-au-guardian-au": "AU",
 "x-au-smh-tech": "AU",
 "x-au-age-tech": "AU",
 "x-au-arn": "AU",
 "x-nz-rnz": "NZ",
 "x-nz-stuff": "NZ",
 "x-nz-nzherald-tech": "NZ",
 "x-cert-fr": "FR",
 "x-ncsc-nl": "NL",
 "x-cert-pl": "PL",
 "x-hkcert": "HK",
 "x-us-cert-ics": "US",
 "x-cisa-blog": "US",
 "x-fbi-news": "US",
 "x-doj-cyber": "US",
 "x-nist-news": "US",
 "x-ncsc-uk-news": "GB",
 "x-ncsc-uk-report": "GB",
 "x-jp-ipa": "JP",
 "x-ca-ccirc": "CA",
 "x-us-sec-press": "US"
}
