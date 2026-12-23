/* KRYPTIK rule builder: turn an article, or a plain description, into a detection rule for ten platforms.
   It pulls out the indicators, vulnerabilities and ATT&CK techniques, matches your words to a library of known
   behaviours, then writes the rule in the language you pick. It is a template engine, not an AI: review every rule
   against your own logs before you switch it on. Runs entirely in your browser. */
(function () {
  "use strict";
  var G = typeof window !== "undefined" ? window : {}, C = G.Charts || { esc: function (s) { return String(s); } }, esc = C.esc;

  /* ---------- known behaviours written once, compiled into every language ---------- */
  var BEH = [
    { id: "enc_ps", t: "Encoded or hidden PowerShell", tech: "T1059.001", kw: ["encoded powershell", "powershell -enc", "encodedcommand", "base64 powershell", "obfuscated powershell", "powershell"], img: ["powershell.exe", "pwsh.exe"], cmd: ["-enc", "-encodedcommand", "frombase64string", "-w hidden", "-windowstyle hidden", "downloadstring", "iex "] },
    { id: "certutil", t: "certutil used to download or decode files", tech: "T1105", kw: ["certutil"], img: ["certutil.exe"], cmd: ["urlcache", "-split", "-decode", "http"] },
    { id: "shadow", t: "Backups and shadow copies deleted (ransomware preparation)", tech: "T1490", kw: ["shadow cop", "vssadmin", "delete backups", "ransomware", "encrypts files", "encrypt files"], img: ["vssadmin.exe", "wmic.exe", "bcdedit.exe", "wbadmin.exe"], cmd: ["delete shadows", "shadowcopy delete", "recoveryenabled no", "delete catalog", "resize shadowstorage"] },
    { id: "lsass", t: "Credential dumping from LSASS", tech: "T1003.001", kw: ["credential dump", "lsass", "mimikatz", "dump credentials", "steal credentials", "password dump"], img: ["procdump.exe", "rundll32.exe", "mimikatz.exe"], cmd: ["sekurlsa", "lsadump", "lsass", "comsvcs.dll", "minidump"] },
    { id: "office", t: "Office app starting a script or command shell", tech: "T1204.002", kw: ["malicious document", "from word", "winword", "macro", "word document", "excel", "phishing attachment", "office document", "malicious attachment"], parent: ["winword.exe", "excel.exe", "powerpnt.exe", "outlook.exe"], img: ["powershell.exe", "cmd.exe", "wscript.exe", "cscript.exe", "mshta.exe"], cmd: [] },
    { id: "newadmin", t: "New local administrator account created", tech: "T1136.001", kw: ["new account", "create account", "backdoor account", "add user", "local administrator"], img: ["net.exe", "net1.exe"], cmd: ["/add", "localgroup administrators"] },
    { id: "schtask", t: "Scheduled task created for persistence", tech: "T1053.005", kw: ["scheduled task", "persistence", "schtasks"], img: ["schtasks.exe"], cmd: ["/create"] },
    { id: "lolbin", t: "Signed Windows tool used to run remote code", tech: "T1218", kw: ["mshta", "regsvr32", "living off the land", "lolbin", "proxy execution"], img: ["mshta.exe", "regsvr32.exe", "rundll32.exe"], cmd: ["http://", "https://", "scrobj.dll", "javascript:"] },
    { id: "wmi", t: "WMI used to run commands on other machines", tech: "T1047", kw: ["wmi", "lateral movement", "remote execution", "wmic"], img: ["wmic.exe"], cmd: ["/node:", "process call create"] },
    { id: "defender", t: "Security tooling disabled", tech: "T1562.001", kw: ["disable defender", "disables antivirus", "disable security", "turn off protection", "tamper", "edr killer", "kills security"], img: ["powershell.exe", "sc.exe", "cmd.exe"], cmd: ["set-mppreference", "disablerealtimemonitoring", "stop windefend", "tamperprotection"] },
    { id: "clearlogs", t: "Event logs cleared", tech: "T1070.001", kw: ["clear logs", "wipes logs", "delete logs", "cover tracks", "clear event"], img: ["wevtutil.exe", "powershell.exe"], cmd: [" cl ", "clear-eventlog", "clear-log"] }
  ];
  var BENIGN = /(^|\.)(microsoft|google|github|apple|amazon|cloudflare|bleepingcomputer|thehackernews|krebsonsecurity|darkreading|securityweek|mitre|cisa|nist|twitter|x|linkedin|youtube|wikipedia|virustotal|example)\.(com|org|gov|net|io)$/i;

  /* ---------- extraction ---------- */
  function refang(t) { return String(t).replace(/\[\.\]|\(\.\)|\[dot\]/gi, ".").replace(/hxxp/gi, "http").replace(/\[:\]/g, ":"); }
  function uniq(a) { var s = {}; return a.filter(function (x) { if (s[x]) return false; s[x] = 1; return true; }); }
  function extract(text, techList) {
    var t = refang(text), low = t.toLowerCase(), out = {};
    out.ips = uniq((t.match(/\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b/g) || []).filter(function (ip) { return !/^(10\.|127\.|0\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|169\.254\.)/.test(ip) && !/^\d+\.\d+\.\d+\.\d+\.\d/.test(ip); }));
    out.urls = uniq((t.match(/https?:\/\/[^\s"'<>)\]]+/gi) || []).map(function (u) { return u.replace(/[.,;]+$/, ""); }).filter(function (u) { var h = (u.split("/")[2] || "").replace(/:\d+$/, ""); return !BENIGN.test(h); }));
    var urlHosts = out.urls.map(function (u) { return (u.split("/")[2] || "").replace(/:\d+$/, "").toLowerCase(); });
    out.domains = uniq((t.match(/\b(?:[a-z0-9-]{1,63}\.)+(?:com|net|org|io|ru|cn|xyz|top|info|biz|co|app|site|online|cc|tk|ml|ga|cf|gq|pw|su|click|shop|icu|ws|me|in|de|uk|fr|nl|br|kr|jp|ir|ua|pl|tr)\b/gi) || []).map(function (d) { return d.toLowerCase(); }).filter(function (d) { return !BENIGN.test(d) && !/\.(exe|dll|js|ps1|bat|py|sh)$/.test(d) && !/^\d/.test(d); }).filter(function (d) { return urlHosts.indexOf(d) < 0; }));
    out.md5 = uniq((t.match(/\b[a-f0-9]{32}\b/gi) || []).map(function (h) { return h.toLowerCase(); }));
    out.sha1 = uniq((t.match(/\b[a-f0-9]{40}\b/gi) || []).map(function (h) { return h.toLowerCase(); }));
    out.sha256 = uniq((t.match(/\b[a-f0-9]{64}\b/gi) || []).map(function (h) { return h.toLowerCase(); }));
    out.cves = uniq((t.match(/\bCVE-\d{4}-\d{4,}\b/gi) || []).map(function (c) { return c.toUpperCase(); }));
    out.files = uniq((t.match(/\b[\w.-]{2,40}\.(?:exe|dll|ps1|bat|vbs|hta|msi|scr|lnk|jar|elf)\b/gi) || []).map(function (f) { return f.toLowerCase(); }));
    var tech = (t.match(/\bT\d{4}(?:\.\d{3})?\b/g) || []);
    (techList || []).forEach(function (x) { if (x.name.length >= 9 && low.indexOf(x.name.toLowerCase()) >= 0) tech.push(x.id); });
    out.tech = uniq(tech);
    out.beh = BEH.filter(function (b) { return b.kw.some(function (k) { return low.indexOf(k) >= 0; }) || out.tech.indexOf(b.tech) >= 0; });
    // a bare word like "powershell" alone is weak, so only keep it with a stronger cue
    out.beh = out.beh.filter(function (b) { if (b.id !== "enc_ps") return true; return /encod|-enc|base64|obfuscat|hidden|downloadstring/.test(low) || out.tech.indexOf("T1059.001") >= 0; });
    return out;
  }
  function conds(sel) {
    var c = [];
    sel.beh.forEach(function (b) { c.push({ k: "process", name: b.t, tech: b.tech, img: b.img, cmd: b.cmd, parent: b.parent || [] }); });
    if (sel.files.length) c.push({ k: "file", v: sel.files });
    var h = sel.sha256.concat(sel.sha1, sel.md5); if (h.length) c.push({ k: "hash", v: sel.sha256, v1: sel.sha1, v5: sel.md5 });
    if (sel.ips.length) c.push({ k: "ip", v: sel.ips });
    if (sel.domains.length) c.push({ k: "domain", v: sel.domains });
    if (sel.urls.length) c.push({ k: "url", v: sel.urls });
    return c;
  }

  /* ---------- quoting helpers ---------- */
  function q(s) { return '"' + String(s).replace(/\\/g, "\\\\").replace(/"/g, '\\"') + '"'; }
  function ql(a) { return a.map(q).join(", "); }
  function qs(s) { return "'" + String(s).replace(/'/g, "''") + "'"; }
  function rx(s) { return String(s).replace(/[.*+?^${}()|[\]\\\/]/g, "\\$&"); }
  function slug(s) { return String(s).toLowerCase().replace(/[^a-z0-9]+/g, "_").replace(/^_|_$/g, "").slice(0, 40) || "rule"; }
  function uuid() { var u = ""; for (var i = 0; i < 32; i++) u += Math.floor(Math.random() * 16).toString(16); return u.slice(0, 8) + "-" + u.slice(8, 12) + "-4" + u.slice(13, 16) + "-a" + u.slice(17, 20) + "-" + u.slice(20, 32); }
  function yq(s) { return "'" + String(s).replace(/'/g, "''") + "'"; }
  function allHashes(c) { return (c.v || []).concat(c.v1 || [], c.v5 || []); }

  /* ---------- backends ---------- */
  var BACK = {};
  BACK.kql = function (cs, m) {
    var br = cs.map(function (c) {
      switch (c.k) {
        case "process": return "DeviceProcessEvents\n| where FileName in~ (" + ql(c.img) + ")" + (c.cmd.length ? "\n| where ProcessCommandLine has_any (" + ql(c.cmd) + ")" : "") + (c.parent.length ? "\n| where InitiatingProcessFileName in~ (" + ql(c.parent) + ")" : "") + '\n| project Timestamp, DeviceName, DeviceId, ReportId, AccountName, Detail = ProcessCommandLine, Source = ' + q(c.name);
        case "file": return "DeviceProcessEvents\n| where FileName in~ (" + ql(c.v) + ')\n| project Timestamp, DeviceName, DeviceId, ReportId, AccountName, Detail = ProcessCommandLine, Source = "Known bad file name"';
        case "hash": return "DeviceFileEvents\n| where " + [c.v.length ? "SHA256 in~ (" + ql(c.v) + ")" : "", c.v1.length ? "SHA1 in~ (" + ql(c.v1) + ")" : "", c.v5.length ? "MD5 in~ (" + ql(c.v5) + ")" : ""].filter(Boolean).join(" or ") + '\n| project Timestamp, DeviceName, DeviceId, ReportId, AccountName = InitiatingProcessAccountName, Detail = FileName, Source = "Known bad file hash"';
        case "ip": return "DeviceNetworkEvents\n| where RemoteIP in (" + ql(c.v) + ')\n| project Timestamp, DeviceName, DeviceId, ReportId, AccountName = InitiatingProcessAccountName, Detail = strcat(RemoteIP, ":", RemotePort), Source = "Known bad IP"';
        case "domain": return "DeviceNetworkEvents\n| where RemoteUrl has_any (" + ql(c.v) + ')\n| project Timestamp, DeviceName, DeviceId, ReportId, AccountName = InitiatingProcessAccountName, Detail = RemoteUrl, Source = "Known bad domain"';
        case "url": return "DeviceNetworkEvents\n| where RemoteUrl has_any (" + ql(c.v.map(function (u) { return u.replace(/^https?:\/\//, ""); })) + ')\n| project Timestamp, DeviceName, DeviceId, ReportId, AccountName = InitiatingProcessAccountName, Detail = RemoteUrl, Source = "Known bad URL"';
      }
    });
    return "// " + m.title + "\n// " + m.desc.replace(/\n/g, "\n// ") + "\n" + (br.length > 1 ? "union\n(" + br.join("\n),\n(") + "\n)" : br[0]) + "\n| order by Timestamp desc";
  };
  BACK.sentinel = function (cs, m) {
    var tac = (m.tactics || []).map(function (t) { return t.split("-").map(function (p) { return p[0].toUpperCase() + p.slice(1); }).join(""); });
    var query = BACK.kql(cs, m).split("\n").map(function (l) { return "  " + l; }).join("\n");
    return "id: " + uuid() + "\nname: " + yq(m.title) + "\ndescription: |\n  " + m.desc.replace(/\n/g, "\n  ") + "\nseverity: " + m.sev + "\nstatus: Available\nrequiredDataConnectors:\n  - connectorId: MicrosoftThreatProtection\n    dataTypes:\n      - DeviceProcessEvents\n      - DeviceNetworkEvents\n      - DeviceFileEvents\nqueryFrequency: 1h\nqueryPeriod: 1h\ntriggerOperator: gt\ntriggerThreshold: 0\ntactics:\n" + (tac.length ? tac.map(function (t) { return "  - " + t; }).join("\n") : "  - Execution") + "\nrelevantTechniques:\n" + (m.tech.length ? m.tech.map(function (t) { return "  - " + t; }).join("\n") : "  - T1059") + "\nquery: |\n" + query + "\nentityMappings:\n  - entityType: Host\n    fieldMappings:\n      - identifier: HostName\n        columnName: DeviceName\nversion: 1.0.0\nkind: Scheduled\n";
  };
  BACK.yaral = function (cs, m) {
    var rules = cs.map(function (c, i) {
      var ev;
      switch (c.k) {
        case "process": ev = '    $e.metadata.event_type = "PROCESS_LAUNCH"\n    $e.target.process.file.full_path = /(?i)(' + c.img.map(rx).join("|") + ')$/' + (c.cmd.length ? "\n    $e.target.process.command_line = /(?i)(" + c.cmd.map(rx).join("|") + ")/" : "") + (c.parent.length ? "\n    $e.principal.process.file.full_path = /(?i)(" + c.parent.map(rx).join("|") + ")$/" : ""); break;
        case "file": ev = '    $e.metadata.event_type = "PROCESS_LAUNCH"\n    $e.target.process.file.full_path = /(?i)(' + c.v.map(rx).join("|") + ")$/"; break;
        case "hash": ev = "    (" + [c.v.map(function (h) { return '$e.target.file.sha256 = "' + h + '"'; }), c.v1.map(function (h) { return '$e.target.file.sha1 = "' + h + '"'; }), c.v5.map(function (h) { return '$e.target.file.md5 = "' + h + '"'; })].reduce(function (a, b) { return a.concat(b); }, []).join(" or ") + ")"; break;
        case "ip": ev = '    $e.metadata.event_type = "NETWORK_CONNECTION"\n    (' + c.v.map(function (ip) { return '$e.target.ip = "' + ip + '"'; }).join(" or ") + ")"; break;
        case "domain": ev = "    $e.network.dns.questions.name = /(?i)(^|\\.)(" + c.v.map(rx).join("|") + ")$/"; break;
        case "url": ev = "    $e.target.url = /(?i)(" + c.v.map(rx).join("|") + ")/"; break;
      }
      return "rule " + slug(m.title) + "_" + (i + 1) + " {\n  meta:\n    author = \"KRYPTIK\"\n    description = " + q(m.title + ". " + m.desc.split("\n")[0].slice(0, 160)) + "\n    severity = \"" + m.sev.toUpperCase() + "\"\n" + ((c.tech || m.tech[0]) ? "    mitre_attack_technique = \"" + (c.tech || m.tech[0]) + "\"\n" : "") + "  events:\n" + ev + "\n  condition:\n    $e\n}";
    });
    return rules.join("\n\n");
  };
  BACK.spl = function (cs, m) {
    var parts = cs.map(function (c) {
      switch (c.k) {
        case "process": return "(" + "(" + c.img.map(function (i) { return "Image=" + q("*\\" + i); }).join(" OR ") + ")" + (c.cmd.length ? " (" + c.cmd.map(function (x) { return "CommandLine=" + q("*" + x + "*"); }).join(" OR ") + ")" : "") + (c.parent.length ? " (" + c.parent.map(function (x) { return "ParentImage=" + q("*\\" + x); }).join(" OR ") + ")" : "") + ")";
        case "file": return "(" + c.v.map(function (x) { return "Image=" + q("*\\" + x); }).join(" OR ") + ")";
        case "hash": return "(" + allHashes(c).map(function (h) { return "Hashes=" + q("*" + h + "*"); }).join(" OR ") + ")";
        case "ip": return "(dest_ip IN (" + ql(c.v) + ") OR src_ip IN (" + ql(c.v) + "))";
        case "domain": return "(query IN (" + ql(c.v) + ") OR url_domain IN (" + ql(c.v) + "))";
        case "url": return "(url IN (" + ql(c.v.map(function (u) { return "*" + u.replace(/^https?:\/\//, "") + "*"; })) + "))";
      }
    });
    return "`comment(\"" + m.title + ". Review field names for your add-ons.\")`\nindex=* (" + parts.join("\n  OR ") + ")\n| stats count earliest(_time) as first latest(_time) as last by index, sourcetype, host\n| convert ctime(first) ctime(last)\n| sort - count";
  };
  BACK.logscale = function (cs, m) {
    var parts = cs.map(function (c) {
      switch (c.k) {
        case "process": return "(#event_simpleName=ProcessRollup2 ImageFileName=/(" + c.img.map(rx).join("|") + ")$/i" + (c.cmd.length ? " CommandLine=/(" + c.cmd.map(rx).join("|") + ")/i" : "") + (c.parent.length ? " ParentBaseFileName=/^(" + c.parent.map(rx).join("|") + ")$/i" : "") + ")";
        case "file": return "(#event_simpleName=ProcessRollup2 ImageFileName=/(" + c.v.map(rx).join("|") + ")$/i)";
        case "hash": return "(#event_simpleName=/ProcessRollup2|NewExecutableWritten/ (" + [c.v.length ? "SHA256HashData in(values=[" + ql(c.v) + "])" : "", c.v5.length ? "MD5HashData in(values=[" + ql(c.v5) + "])" : ""].filter(Boolean).join(" or ") + "))";
        case "ip": return "(#event_simpleName=NetworkConnectIP4 RemoteAddressIP4 in(values=[" + ql(c.v) + "]))";
        case "domain": return "(#event_simpleName=DnsRequest DomainName=/(^|\\.)(" + c.v.map(rx).join("|") + ")$/i)";
        case "url": return "(#event_simpleName=DnsRequest DomainName=/(" + c.v.map(function (u) { return rx((u.replace(/^https?:\/\//, "").split("/")[0])); }).join("|") + ")/i)";
      }
    });
    return "// " + m.title + "\n" + parts.join("\nor ") + "\n| groupBy([ComputerName, #event_simpleName], function=[count(), min(@timestamp, as=first), max(@timestamp, as=last)])\n| sort(_count, order=desc)";
  };
  BACK.aql = function (cs, m) {
    function like(x) { return "UTF8(payload) ILIKE '%" + String(x).replace(/'/g, "''").replace(/%/g, "") + "%'"; }
    var parts = cs.map(function (c) {
      switch (c.k) {
        case "process": return "(" + "(" + c.img.map(like).join(" OR ") + ")" + (c.cmd.length ? " AND (" + c.cmd.map(like).join(" OR ") + ")" : "") + ")";
        case "file": return "(" + c.v.map(like).join(" OR ") + ")";
        case "hash": return "(" + allHashes(c).map(like).join(" OR ") + ")";
        case "ip": return "(sourceip IN (" + c.v.map(qs).join(", ") + ") OR destinationip IN (" + c.v.map(qs).join(", ") + "))";
        case "domain": return "(" + c.v.map(like).join(" OR ") + ")";
        case "url": return "(" + c.v.map(function (u) { return like(u.replace(/^https?:\/\//, "")); }).join(" OR ") + ")";
      }
    });
    return "SELECT DATEFORMAT(starttime, 'YYYY-MM-dd HH:mm:ss') AS Time, sourceip, destinationip, LOGSOURCENAME(logsourceid) AS LogSource, QIDNAME(qid) AS Event\nFROM events\nWHERE " + parts.join("\n  OR ") + "\nLAST 24 HOURS";
  };
  BACK.esql = function (cs, m) {
    var parts = cs.map(function (c) {
      switch (c.k) {
        case "process": return "(process.name IN (" + ql(c.img) + ")" + (c.cmd.length ? " AND (" + c.cmd.map(function (x) { return "process.command_line LIKE " + q("*" + x + "*"); }).join(" OR ") + ")" : "") + (c.parent.length ? " AND process.parent.name IN (" + ql(c.parent) + ")" : "") + ")";
        case "file": return "process.name IN (" + ql(c.v) + ")";
        case "hash": return "(" + [c.v.length ? "file.hash.sha256 IN (" + ql(c.v) + ")" : "", c.v1.length ? "file.hash.sha1 IN (" + ql(c.v1) + ")" : "", c.v5.length ? "file.hash.md5 IN (" + ql(c.v5) + ")" : ""].filter(Boolean).join(" OR ") + ")";
        case "ip": return "(TO_STRING(destination.ip) IN (" + ql(c.v) + ") OR TO_STRING(source.ip) IN (" + ql(c.v) + "))";
        case "domain": return "(dns.question.name IN (" + ql(c.v) + ") OR url.domain IN (" + ql(c.v) + "))";
        case "url": return "url.full IN (" + ql(c.v) + ")";
      }
    });
    return "// " + m.title + "\nFROM logs-*, winlogbeat-*, filebeat-*\n| WHERE " + parts.join("\n   OR ") + "\n| STATS events = COUNT(*), first = MIN(@timestamp), last = MAX(@timestamp) BY host.name\n| SORT events DESC\n| LIMIT 500";
  };
  BACK.xql = function (cs, m) {
    var parts = cs.map(function (c) {
      switch (c.k) {
        case "process": return "(event_type = ENUM.PROCESS and action_process_image_name in (" + ql(c.img) + ")" + (c.cmd.length ? " and (" + c.cmd.map(function (x) { return "action_process_image_command_line contains " + q(x); }).join(" or ") + ")" : "") + (c.parent.length ? " and causality_actor_process_image_name in (" + ql(c.parent) + ")" : "") + ")";
        case "file": return "(event_type = ENUM.PROCESS and action_process_image_name in (" + ql(c.v) + "))";
        case "hash": return "(" + [c.v.length ? "action_file_sha256 in (" + ql(c.v) + ")" : "", c.v5.length ? "action_file_md5 in (" + ql(c.v5) + ")" : ""].filter(Boolean).join(" or ") + ")";
        case "ip": return "(action_remote_ip in (" + ql(c.v) + "))";
        case "domain": return "(dns_query_name in (" + ql(c.v) + ") or action_external_hostname in (" + ql(c.v) + "))";
        case "url": return "(" + c.v.map(function (u) { return "action_external_hostname contains " + q((u.replace(/^https?:\/\//, "").split("/")[0])); }).join(" or ") + ")";
      }
    });
    return "// " + m.title + "\ndataset = xdr_data\n| filter " + parts.join("\n  or ") + "\n| fields _time, agent_hostname, actor_effective_username, action_process_image_name, action_process_image_command_line, action_remote_ip\n| sort desc _time";
  };
  BACK.sigma = function (cs, m) {
    return cs.map(function (c, i) {
      var head = "title: " + yq(m.title + (cs.length > 1 ? " (part " + (i + 1) + ")" : "")) + "\nid: " + uuid() + "\nstatus: experimental\ndescription: " + yq(m.desc.split("\n")[0]) + "\nreferences:\n  - " + yq(m.ref || "https://areeebs.github.io/kryptik/") + "\nauthor: KRYPTIK\ndate: " + new Date().toISOString().slice(0, 10).replace(/-/g, "/") + "\ntags:\n" + (m.tech.length ? m.tech.map(function (t) { return "  - attack." + t.toLowerCase(); }).join("\n") : "  - attack.execution") + "\n";
      function list(k, arr) { return "    " + k + ":\n" + arr.map(function (v) { return "      - " + yq(v); }).join("\n") + "\n"; }
      var det, ls;
      switch (c.k) {
        case "process": ls = "logsource:\n  category: process_creation\n  product: windows\n";
          det = "detection:\n  selection_img:\n    Image|endswith:\n" + c.img.map(function (i) { return "      - " + yq("\\" + i); }).join("\n") + "\n" +
            (c.cmd.length ? "  selection_cmd:\n    CommandLine|contains:\n" + c.cmd.map(function (x) { return "      - " + yq(x); }).join("\n") + "\n" : "") +
            (c.parent.length ? "  selection_parent:\n    ParentImage|endswith:\n" + c.parent.map(function (x) { return "      - " + yq("\\" + x); }).join("\n") + "\n" : "") + "  condition: all of selection_*\n"; break;
        case "file": ls = "logsource:\n  category: process_creation\n  product: windows\n"; det = "detection:\n  selection:\n    Image|endswith:\n" + c.v.map(function (x) { return "      - " + yq("\\" + x); }).join("\n") + "\n  condition: selection\n"; break;
        case "hash": ls = "logsource:\n  category: process_creation\n  product: windows\n"; det = "detection:\n  selection:\n    Hashes|contains:\n" + allHashes(c).map(function (x) { return "      - " + yq(x); }).join("\n") + "\n  condition: selection\n"; break;
        case "ip": ls = "logsource:\n  category: network_connection\n  product: windows\n"; det = "detection:\n  selection:\n    DestinationIp:\n" + c.v.map(function (x) { return "      - " + yq(x); }).join("\n") + "\n  condition: selection\n"; break;
        case "domain": ls = "logsource:\n  category: dns_query\n  product: windows\n"; det = "detection:\n  selection:\n    QueryName|endswith:\n" + c.v.map(function (x) { return "      - " + yq(x); }).join("\n") + "\n  condition: selection\n"; break;
        case "url": ls = "logsource:\n  category: proxy\n"; det = "detection:\n  selection:\n    c-uri|contains:\n" + c.v.map(function (x) { return "      - " + yq(x.replace(/^https?:\/\//, "")); }).join("\n") + "\n  condition: selection\n"; break;
      }
      return head + ls + det + "falsepositives:\n  - Review in your environment before enabling\nlevel: " + m.sev;
    }).join("\n---\n");
  };
  var LANGS = [["sentinel", "Microsoft Sentinel rule"], ["kql", "Defender XDR (KQL)"], ["yaral", "Google SecOps (YARA-L)"], ["sigma", "Sigma"], ["spl", "Splunk (SPL)"], ["logscale", "CrowdStrike LogScale"], ["aql", "IBM QRadar (AQL)"], ["esql", "Elastic (ES|QL)"], ["xql", "Palo Alto Cortex (XQL)"]];

  function make(lang, sel, meta) { var cs = conds(sel); if (!cs.length) return ""; return BACK[lang](cs, meta); }

  /* ---------- page ---------- */
  function render(arg, ctx) {
    var D = ctx.D, news = (D.news && D.news.items) || [], parts = String(arg || "").split("/"), st = { mode: parts[0] === "describe" ? "describe" : "story", id: parts[0] === "story" ? parts[1] : "", text: "", title: "", ref: "", sel: null, lang: "" };
    var techById = {}; D.techniques.forEach(function (t) { techById[t.id] = t; });
    if (st.id) { var s0 = news.filter(function (n) { return n.id === st.id; })[0]; if (s0) { st.text = s0.t + ". " + s0.x; st.title = s0.t; st.ref = s0.u; } }
    function chips(label, arr, key) { return arr.length ? '<div style="margin:8px 0"><b>' + label + '</b> <span class="muted">(untick to leave out)</span><div class="tags" style="margin-top:6px">' + arr.map(function (v, i) { return '<label class="pill" style="cursor:pointer"><input type="checkbox" data-s="' + key + '" data-i="' + i + '" checked> ' + esc(String(v).length > 60 ? String(v).slice(0, 60) + "…" : v) + "</label>"; }).join("") + "</div></div>" : ""; }
    function analyse() {
      var ex = extract(st.text, D.techniques); st.ex = ex; st.sel = JSON.parse(JSON.stringify(ex)); st.sel.beh = ex.beh;
      var box = document.getElementById("rb-and"), n = ex.ips.length + ex.domains.length + ex.urls.length + ex.md5.length + ex.sha1.length + ex.sha256.length + ex.files.length + ex.beh.length;
      box.innerHTML = '<div class="card mt"><header><h2>What I found</h2><span class="muted">review before you build</span></header>' +
        (ex.beh.length ? '<div style="margin:8px 0"><b>Behaviours matched</b><div class="tags" style="margin-top:6px">' + ex.beh.map(function (b, i) { return '<label class="pill" style="cursor:pointer"><input type="checkbox" data-s="beh" data-i="' + i + '" checked> ' + esc(b.t) + " " + b.tech + "</label>"; }).join("") + "</div></div>" : "") +
        chips("IP addresses", ex.ips, "ips") + chips("Domains", ex.domains, "domains") + chips("URLs", ex.urls, "urls") + chips("File names", ex.files, "files") + chips("SHA-256", ex.sha256, "sha256") + chips("SHA-1", ex.sha1, "sha1") + chips("MD5", ex.md5, "md5") +
        (ex.cves.length ? '<div style="margin:8px 0"><b>Vulnerabilities</b><div class="tags" style="margin-top:6px">' + ex.cves.map(function (c) { return '<a class="pill" href="#/vulns/' + esc(c) + '">' + esc(c) + "</a>"; }).join("") + "</div></div>" : "") +
        (ex.tech.length ? '<div style="margin:8px 0"><b>ATT&amp;CK techniques</b><div class="tags" style="margin-top:6px">' + ex.tech.map(function (t) { return '<a class="pill" href="#/hunts/' + esc(t) + '">' + esc(t) + (techById[t] ? " " + esc(techById[t].name) : "") + "</a>"; }).join("") + "</div></div>" : "") +
        (n ? "" : '<div class="empty">No indicators or known behaviours found. Add detail, such as an IP, a file name, or words like encoded PowerShell, credential dumping or scheduled task.</div>') +
        (n ? '<h3 style="margin:16px 0 8px">Pick a platform to get the rule</h3><div class="tags">' + LANGS.map(function (l) { return '<button class="btn' + (st.lang === l[0] ? " pri" : "") + '" data-lang="' + l[0] + '" type="button">' + l[1] + "</button>"; }).join("") + '</div><div id="rb-out"></div>' : "") + "</div>";
      if (st.lang && n) showRule();
    }
    function current() {
      var s = { ips: [], domains: [], urls: [], files: [], sha256: [], sha1: [], md5: [], beh: [] };
      Object.keys(s).forEach(function (k) { s[k] = (st.ex[k] || []).filter(function (v, i) { var cb = document.querySelector('[data-s="' + k + '"][data-i="' + i + '"]'); return !cb || cb.checked; }); });
      return s;
    }
    function showRule() {
      var sel = current(), ex = st.ex, techs = ex.tech.length ? ex.tech : sel.beh.map(function (b) { return b.tech; }), main = techs.filter(function (t) { return techById[t]; });
      var tactics = []; main.forEach(function (t) { (techById[t].tactics || []).forEach(function (x) { if (tactics.indexOf(x) < 0) tactics.push(x); }); });
      var title = st.title ? "Detect activity from: " + st.title.slice(0, 70) : (sel.beh[0] ? sel.beh[0].t : "Detect reported indicators");
      var desc = (st.title ? "Built from the article: " + st.title + ".\n" : "Built from a plain description.\n") + "Matches " + [sel.ips.length && sel.ips.length + " IPs", sel.domains.length && sel.domains.length + " domains", sel.urls.length && sel.urls.length + " URLs", (sel.sha256.length + sel.sha1.length + sel.md5.length) && (sel.sha256.length + sel.sha1.length + sel.md5.length) + " hashes", sel.files.length && sel.files.length + " file names", sel.beh.length && sel.beh.length + " behaviours"].filter(Boolean).join(", ") + ".";
      var meta = { title: title, desc: desc, tech: uniq(techs), tactics: tactics, sev: ex.cves.some(function (c) { return D.kev.some(function (k) { return k.id === c; }); }) || sel.beh.some(function (b) { return b.id === "shadow" || b.id === "lsass"; }) ? "high" : "medium", ref: st.ref };
      var code = make(st.lang, sel, meta), out = document.getElementById("rb-out");
      if (!code) { out.innerHTML = '<p class="muted">Tick at least one item above.</p>'; return; }
      var hunt = ""; if (st.lang === "kql" || st.lang === "sentinel" || st.lang === "yaral") main.forEach(function (t) { var h = D.hunts && D.hunts.techniques && D.hunts.techniques[t]; var src = h && (st.lang === "yaral" ? h.yaral : h.kql); if (src && !hunt) hunt = "\n\n// ---- Curated hunt from the KRYPTIK library for " + t + " ----\n" + src; });
      out.innerHTML = '<div style="display:flex;gap:10px;margin:14px 0 8px;flex-wrap:wrap"><button class="btn pri" data-act="copy" type="button">Copy rule</button><button class="btn" data-act="dl" type="button">Download</button></div><pre class="code"><code id="rb-code"></code></pre><p class="muted">Generated from templates. Field names follow each product\'s standard schema, so check them against your logs, test on historical data, and tune out false positives before you alert on it.</p>';
      document.getElementById("rb-code").textContent = code + (st.lang === "sentinel" ? "" : hunt);
    }
    ctx.view.innerHTML = '<div class="ph"><h1>Rule builder</h1><p>Turn an article or a plain description into a detection rule for the platform you use. It finds the indicators and techniques, then writes the rule.</p></div>' +
      '<div class="tags" style="margin-bottom:14px"><a class="pill' + (st.mode === "story" ? " on" : "") + '" href="#/rules">From an article</a><a class="pill' + (st.mode === "describe" ? " on" : "") + '" href="#/rules/describe">Describe what you want</a></div><div id="rb-src"></div><div id="rb-and"></div>';
    var src = document.getElementById("rb-src");
    if (st.mode === "describe") {
      src.innerHTML = '<div class="card"><label class="sr" for="rb-t">Describe the detection</label><textarea id="rb-t" rows="6" style="width:100%" placeholder="Example: Alert when PowerShell runs with an encoded command launched from Word, or when anything connects to 185.220.101.4 or evil-updates.com. Also watch for T1003 credential dumping."></textarea><div style="display:flex;gap:10px;margin-top:10px"><button class="btn pri" data-act="go" type="button">Build the rule</button></div><p class="muted" style="margin-top:8px">Mention indicators (IPs, domains, hashes, file names), techniques or behaviours such as credential dumping, scheduled task persistence, shadow copy deletion or macros. The more you give it, the better the rule.</p></div>';
    } else {
      src.innerHTML = '<div class="card"><label class="muted">Pick a story from the last two weeks</label><div class="filters"><input id="rb-q" placeholder="Search stories" style="flex:1"></div><div id="rb-list"></div><details style="margin-top:10px"><summary class="muted">Or paste the article text</summary><textarea id="rb-p" rows="6" style="width:100%;margin-top:8px" placeholder="Paste the full article text for better results"></textarea><button class="btn pri" data-act="paste" type="button" style="margin-top:8px">Use this text</button></details></div>';
      var list = document.getElementById("rb-list");
      var drawList = function () { var qv = (document.getElementById("rb-q").value || "").toLowerCase(); var l = news.filter(function (n) { return !qv || (n.t + " " + n.x).toLowerCase().indexOf(qv) >= 0; }).slice(0, 12); list.innerHTML = l.map(function (n) { return '<div class="rule"><b><a href="#/rules/story/' + esc(n.id) + '">' + esc(n.t) + '</a></b><span class="muted">' + esc(n.d.slice(0, 10)) + "</span></div>"; }).join("") || '<p class="muted">No stories match.</p>'; };
      document.getElementById("rb-q").oninput = drawList; drawList();
      if (st.text) { src.insertAdjacentHTML("afterbegin", '<div class="card" style="margin-bottom:12px"><b>Using:</b> ' + esc(st.title) + ' <a class="muted" href="#/rules">choose another</a></div>'); analyse(); }
    }
    ctx.view.onclick = function (e) {
      var l = e.target.closest("[data-lang]"); if (l) { st.lang = l.getAttribute("data-lang"); [].forEach.call(ctx.view.querySelectorAll("[data-lang]"), function (b) { b.classList.toggle("pri", b === l); }); showRule(); return; }
      var a = e.target.closest("[data-act]"); if (!a) return; var act = a.getAttribute("data-act");
      if (act === "go") { st.text = document.getElementById("rb-t").value; st.title = ""; st.ref = ""; analyse(); }
      else if (act === "paste") { st.text = document.getElementById("rb-p").value; st.title = ""; st.ref = ""; analyse(); }
      else if (act === "copy") { var t = document.getElementById("rb-code").textContent; (navigator.clipboard && navigator.clipboard.writeText ? navigator.clipboard.writeText(t) : Promise.reject()).then(function () { a.textContent = "Copied"; }, function () { prompt("Copy the rule", t); }); }
      else if (act === "dl") { var blob = new Blob([document.getElementById("rb-code").textContent], { type: "text/plain" }), u = URL.createObjectURL(blob), x = document.createElement("a"); x.href = u; x.download = "kryptik_rule_" + st.lang + (st.lang === "sentinel" || st.lang === "sigma" ? ".yaml" : ".txt"); document.body.appendChild(x); x.click(); x.remove(); setTimeout(function () { URL.revokeObjectURL(u); }, 500); }
    };
    ctx.view.onchange = function (e) { if (e.target.matches("[data-s]") && st.lang) showRule(); };
  }
  G.Rules = { render: render, extract: extract, make: make, conds: conds };
  if (typeof module !== "undefined") module.exports = G.Rules;
})();
