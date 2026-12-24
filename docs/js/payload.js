/* KRYPTIK payload checker. Looks at a pasted script, command, URL, request or encoded blob and says which known
   malicious patterns it contains, after peeling encodings (Base64, PowerShell -enc, URL, hex, charcode).
   It runs entirely in the browser and never executes anything. It can only say "signs found" or "no known signs".
   It never says "safe", because a clean result proves nothing. Pure functions, no page access, so the extension can reuse this file. */
(function (root) {
  "use strict";
  var RULES = [
    ["ps_enc", "Encoded PowerShell command", "high", "T1059.001", /(?:powershell|pwsh)(?:\.exe)?[^\n]{0,100}\s-(?:e|ec|en|enc|enco\w*|encodedcommand)\s+["']?[A-Za-z0-9+\/=]{20,}/i, "Attackers hide PowerShell in Base64 so filters do not read it."],
    ["ps_cradle", "Download and run cradle", "high", "T1105", /(?:\biex\b|invoke-expression)[\s\S]{0,100}(?:downloadstring|downloadfile|new-object\s+net\.webclient|invoke-webrequest|\biwr\b|\birm\b|\bcurl\b|\bwget\b|responsetext)|(?:downloadstring|invoke-webrequest|\biwr\b|\birm\b)[\s\S]{0,160}\|\s*(?:iex|invoke-expression)/i, "Fetches code from the internet and runs it straight away."],
    ["ps_hidden", "Hidden or policy bypassing PowerShell", "medium", "T1059.001", /-w(?:indowstyle)?\s+hidden|\s-nop(?:rofile)?\b|\s-noni(?:nteractive)?\b|-ep\s+bypass|executionpolicy\s+bypass/i, "Flags that hide the window or skip safety settings."],
    ["amsi", "Tries to switch off AMSI", "high", "T1562.001", /amsiutils|amsiinitfailed|\[ref\]\.assembly\.gettype/i, "AMSI is how Windows scans scripts. Disabling it is a clear evasion step."],
    ["inmem", "In memory code loading or shellcode", "high", "T1055", /\[system\.reflection\.assembly\]::load|virtualalloc|createthread|writeprocessmemory|marshal\]::copy|add-type[^\n]{0,60}dllimport/i, "Loads and runs code without writing a file."],
    ["certutil", "certutil used to download or decode", "high", "T1105", /certutil(?:\.exe)?[^\n]*-(?:urlcache|decode|f)\b/i, "A signed Windows tool abused to fetch or unpack files."],
    ["mshta", "mshta running remote or script content", "high", "T1218.005", /mshta(?:\.exe)?\s+(?:https?:|vbscript:|javascript:)/i, "Runs a script from a web address through a trusted Windows binary."],
    ["regsvr", "regsvr32 or rundll32 running a script", "high", "T1218.010", /regsvr32[^\n]*(?:\/i:https?:|scrobj\.dll)|rundll32(?:\.exe)?\s+javascript:/i, "Known way to run remote scripts without a download prompt."],
    ["bits", "bitsadmin file transfer", "medium", "T1197", /bitsadmin[^\n]*\/transfer|start-bitstransfer[^\n]*https?:/i, "Background transfer service used to pull down payloads."],
    ["wscript", "Windows script host file", "medium", "T1059.005", /(?:wscript|cscript)(?:\.exe)?[^\n]*\.(?:vbs|js|jse|vbe|wsf)\b/i, "Runs a VBScript or JScript file."],
    ["macro", "Office macro auto run or shell creation", "high", "T1059.005", /auto_?open|document_open|workbook_open|createobject\(\s*["']wscript\.shell["']\s*\)/i, "Macros that start by themselves and spawn a shell."],
    ["revshell", "Reverse shell", "high", "T1059.004", /bash\s+-i\s*>&\s*\/dev\/tcp\/|\/dev\/tcp\/\d{1,3}\.|nc(?:at)?(?:\s+[^\n]*)?\s-[ce]\s+\/bin\/(?:ba)?sh|mkfifo[^\n]*\bnc\s|socket\.socket\([^)]*\)[\s\S]{0,240}(?:pty\.spawn|os\.dup2|subprocess)|perl\s+-e[^\n]{0,120}socket\s*\(|use\s+socket[\s\S]{0,200}exec\s*\(\s*["']\/bin\/(?:ba)?sh|fsockopen\([^\n]*\)[\s\S]{0,120}(?:exec|shell_exec|system|proc_open)|socat\s+[^\n]*tcp:[^\n]*exec:|ruby\s+-rsocket|net\.sockets\.tcpclient[\s\S]{0,200}(?:iex|invoke-expression|\.getstream)/i, "Connects a shell back to the attacker."],
    ["pipesh", "Download piped into a shell", "high", "T1105", /(?:curl|wget)\s[^\n|]*\|\s*(?:sudo\s+)?(?:ba|z)?sh\b|(?:ba|z)?sh\s+-c\s+["']?\$\(\s*(?:curl|wget)\s/i, "Runs whatever the server returns, with no chance to inspect it."],
    ["tmpexec", "Marks a temp file executable", "medium", "T1059.004", /chmod\s+(?:\+x|[0-7]*7[0-7]*)\s+\/(?:tmp|dev\/shm|var\/tmp)\//i, "Typical step after dropping a binary in a temporary folder."],
    ["webshell", "Web shell", "high", "T1505.003", /(?:eval|assert|system|passthru|shell_exec|exec)\s*\(\s*(?:base64_decode\s*\(\s*)?\$_(?:post|get|request|cookie)|runtime\.getruntime\(\)\.exec\(\s*request\.getparameter|process\.start\([^)]*request[\[(]|eval\s*\(\s*request[\[(.]/i, "Runs commands sent in a web request."],
    ["log4shell", "Log4Shell style lookup (CVE-2021-44228)", "high", "T1190", /\$\{(?:jndi|\$\{[^}]{0,80}\}|lower|upper|env|sys)[^}]{0,60}:/i, "A JNDI lookup string that targets vulnerable Log4j servers."],
    ["sqli", "SQL injection", "medium", "T1190", /(?:'|")\s*(?:or|and)\s+(?:\d+\s*=\s*\d+|'[^']*'\s*=\s*'[^']*)|(?:['")\d]\s*|\))union(?:\s|\/\*[^*]{0,40}\*\/){1,6}(?:all(?:\s|\/\*[^*]{0,40}\*\/){1,6})?select|union(?:\s|\/\*[^*]{0,40}\*\/){1,6}(?:all(?:\s|\/\*[^*]{0,40}\*\/){1,6})?select(?:\s|\/\*[^*]{0,40}\*\/){1,6}(?:null\b|\d|@@|concat|group_concat|[\w.]+\s*,|\*)|;\s*drop\s+table|sleep\(\s*\d+\s*\)|benchmark\(|xp_cmdshell|information_schema/i, "Input shaped to change a database query."],
    ["xss", "Cross site scripting", "medium", "T1189", /<script(?=[\s>])(?![^>]*\ssrc\s*=)|<script[^>]*\ssrc\s*=\s*["']?(?:https?:)?\/\/(?:\d{1,3}\.){3}\d{1,3}|\bonerror\s*=|\bonload\s*=|javascript:|<svg[^>]*onload|document\.cookie/i, "Script injected into a page."],
    ["traversal", "Path traversal", "medium", "T1190", /(?:\.\.[\/\\]){2,}|%2e%2e%2f|\/etc\/passwd|\bboot\.ini\b|\bwin\.ini\b/i, "Tries to read files outside the allowed folder."],
    ["cmdinj", "Command injection", "medium", "T1059", /(?:;|\||&&|`|\$\()\s*(?:id|whoami|uname\s+-a|cat\s+\/etc\/passwd|curl\s|wget\s|nc\s)\b|;\s*[a-z]{2,6}\$\{?ifs\}?\/(?:etc|bin|tmp)\//i, "Chains a system command onto normal input."],
    ["jsobf", "Obfuscated JavaScript", "medium", "T1027", /eval\s*\(\s*(?:atob|unescape|string\.fromcharcode)|eval\s*\(\s*function\s*\(\s*p\s*,\s*a\s*,\s*c\s*,\s*k|new\s+function\s*\(|(?:\\x[0-9a-f]{2}){12,}|(?:\\u[0-9a-f]{4}){10,}/i, "Code built at run time to dodge simple scanners."],
    ["pe", "A Windows executable hidden in text", "high", "T1027", /\bTVqQAAMAAAAEAAAA|\bTVpQAAIAAAAEAAAA|^MZ \[Windows executable/m, "The text decodes to a program file (it starts with MZ)."],
    ["creds", "Credential theft tooling", "high", "T1003", /mimikatz|sekurlsa|procdump[^\n]*lsass|comsvcs\.dll[^\n]*minidump|\blsass(?:\.dmp)?\b/i, "Reads passwords or tickets from memory."],
    ["persist", "Persistence setup", "medium", "T1053", /schtasks[^\n]*\/create|reg\s+add[^\n]*\\currentversion\\run|new-service\b|\bsc(?:\.exe)?\s+create\b|crontab\s+-(?:\s|$)|\/etc\/ld\.so\.preload|>>\s*\S*\.ssh\/authorized_keys/i, "Makes the code start again after a reboot."],
    ["impact", "Disables recovery or defences", "high", "T1490", /vssadmin(?:\.exe)?\s+(?:delete\s+shadows|resize\s+shadowstorage)|wmic\s+shadowcopy\s+delete|win32_shadowcopy[^\n]*delete|wbadmin\s+delete|bcdedit[^\n]*recoveryenabled\s+no|wevtutil\s+cl\b|set-mppreference[^\n]*-disable|add-mppreference[^\n]*exclusion/i, "Deletes backups, clears logs or turns off antivirus. Common before ransomware."],
    ["discover", "Host and domain discovery", "low", "T1087", /whoami\s+\/all|net\s+(?:user|group)[^\n]*\/domain|nltest\s+\/dclist|systeminfo\b/i, "Reconnaissance commands attackers run first."],
    ["obf_ps", "PowerShell command obfuscation", "medium", "T1027.010", /\$PSHome\[\s*\d{1,3}\s*\]\s*\+\s*\$PSHome\[|\$ShellId\[\s*\d{1,3}\s*\]\s*\+|\$env:(?:Public|ComSpec)\[\s*\d{1,3}\s*,|-join\s*\(?\s*\(?\s*\[char\[\]\]|\[char\]\s*\d{2,3}\s*\+\s*\[char\]|\[-1\.\.-\d+\]|(?:\{\d+\}){3,}["']\s*-f\b/i, "Builds command names from pieces so simple filters miss them. A known Invoke-Obfuscation pattern."],
    ["ps_compress", "Compressed or encoded stager run in memory", "high", "T1027", /io\.compression\.(?:gzip|deflate)stream[\s\S]{0,400}(?:frombase64string|\biex\b|invoke-expression|readtoend)|frombase64string[\s\S]{0,300}(?:gzip|deflate)stream/i, "Unpacks a hidden script and runs it without writing a file."],
    ["dl_exec", "Downloads a file then runs it", "high", "T1105", /downloadfile\([^)]*\)[\s\S]{0,160}(?:start-process|invoke-item|&\s*["'$])/i, "Fetches a program and starts it straight away."],
    ["wmic_xsl", "WMIC loading a remote script", "high", "T1220", /wmic[^\n]*\/format:\s*["']?https?:/i, "Uses a style sheet from the internet to run code."],
    ["wmic_exec", "Process created through WMI", "medium", "T1047", /wmic[^\n]*process\s+call\s+create|invoke-wmimethod[^\n]*win32_process/i, "Starts a program through WMI, often for lateral movement."],
    ["msi_remote", "Installer run from a web address", "medium", "T1218.007", /msiexec[^\n]*\s\/i\s*["']?https?:/i, "Installs a package straight from the internet."],
    ["lolbin_dev", "Developer tool used to run code", "medium", "T1127.001", /installutil(?:\.exe)?[^\n]*\/logtoconsole=false|msbuild(?:\.exe)?\s+[^\n]*(?:\\users\\public\\|\\temp\\|\\programdata\\|\\appdata\\)[^\n]*\.(?:xml|proj|csproj)/i, "Trusted build tools can run attacker code from a temporary folder."],
    ["b64sh", "Encoded command piped to a shell", "high", "T1027", /base64\s+(?:-d|--decode|-D)\b[^\n]*\|\s*(?:ba|z)?sh\b|eval\s+["']?\$\(\s*[^\n)]*base64\s+(?:-d|--decode)|(?:exec|eval)\s*\(\s*(?:base64\.b64decode|codecs\.decode)/i, "Hides the real command in Base64 and runs it."],
    ["ssrf", "Server side request forgery target", "medium", "T1190", /169\.254\.169\.254|metadata\.google\.internal|\/latest\/meta-data|100\.100\.100\.200|gopher:\/\/|dict:\/\/|file:\/\/\/(?:etc|c:)/i, "Points a server at its own cloud metadata or internal files."],
    ["deser", "Unsafe object deserialization", "high", "T1190", /rO0AB[A-Za-z0-9+\/=]{20,}|\baced0005|\bO:\d+:"[A-Za-z_\\]+":\d+:\{|ysoserial|AAEAAAD\/{5}|pickle\.loads|__reduce__/i, "Serialized objects that can run code when a server reads them."],
    ["ssti", "Template injection", "medium", "T1190", /\{\{[^}]{0,80}(?:__class__|__globals__|__import__|config\.|lipsum|cycler|joiner|request\.application)[^}]*\}\}|\{\{\s*7\s*\*\s*7\s*\}\}|\$\{\s*7\s*\*\s*7\s*\}|<%=\s*7\s*\*\s*7\s*%>/i, "Runs expressions inside a web template."],
    ["webrce", "Java web framework remote code execution", "high", "T1190", /class\.(?:module\.)?classloader\.|t\(java\.lang\.runtime\)|%\{\(#_=['"]multipart\/form-data/i, "Known exploit strings for Spring4Shell, Spring expressions and Struts."]
  ];
  var SW = { high: 3, medium: 2, low: 1 };

  function b64(b) {
    try {
      var bin = atob(b); if (bin.length < 8) return null;
      var pr = 0, i; for (i = 0; i < bin.length; i++) { var c = bin.charCodeAt(i); if (c === 9 || c === 10 || c === 13 || (c >= 32 && c < 127)) pr++; }
      if (pr / bin.length > 0.9) return bin;
      if (bin.length % 2 === 0) { var s = "", z = 0; for (var j = 0; j < bin.length; j += 2) { if (bin.charCodeAt(j + 1) === 0) { z++; s += bin.charAt(j); } else { s = null; break; } } if (s && z > 3) return s; }
      if (bin.slice(0, 2) === "MZ") return "MZ [Windows executable bytes]";
    } catch (e) { }
    return null;
  }
  function decodeAll(x) {
    var r = [], m;
    (x.match(/[A-Za-z0-9+\/]{24,}={0,2}/g) || []).slice(0, 8).forEach(function (b) { var s = b64(b); if (s) r.push(s); });
    if (/%[0-9a-f]{2}/i.test(x)) { try { r.push(decodeURIComponent(x)); } catch (e) { } }
    if (/(?:\\x[0-9a-f]{2}){6,}/i.test(x)) r.push(x.replace(/\\x([0-9a-f]{2})/gi, function (a, h) { return String.fromCharCode(parseInt(h, 16)); }));
    if (/(?:[A-Za-z0-9]\^){4,}/.test(x)) r.push(x.replace(/\^/g, ""));
    if (/\w`\w`\w/.test(x)) r.push(x.replace(/`/g, ""));
    if ((x.match(/['"]\s*\+\s*['"]/g) || []).length >= 2) r.push(x.replace(/['"]\s*\+\s*['"]/g, ""));
    if ((m = x.match(/fromCharCode\(\s*([\d,\s]+)\)/i))) r.push(m[1].split(",").map(function (n) { return String.fromCharCode(+n); }).join(""));
    return r.filter(function (s) { return s && s.length > 3 && s !== x; });
  }
  function layers(text) {
    var out = [{ n: 0, t: text }], cur = [text], seen = {}; seen[text] = 1;
    for (var d = 1; d <= 4 && out.length < 14; d++) {
      var next = []; cur.forEach(function (x) { decodeAll(x).forEach(function (y) { if (!seen[y] && out.length < 14) { seen[y] = 1; next.push(y); out.push({ n: d, t: y.slice(0, 20000) }); } }); });
      cur = next; if (!next.length) break;
    }
    return out;
  }
  function indicators(text) {
    var o = { ip: {}, url: {}, domain: {} }, m;
    (text.match(/https?:\/\/[^\s"'<>)\]]{4,200}/gi) || []).slice(0, 20).forEach(function (u) { o.url[u] = 1; });
    (text.match(/\b(?:\d{1,3}\.){3}\d{1,3}\b/g) || []).filter(function (ip) { return ip.split(".").every(function (p) { return +p <= 255; }) && !/^(?:10\.|127\.|192\.168\.|0\.)/.test(ip); }).slice(0, 20).forEach(function (ip) { o.ip[ip] = 1; });
    Object.keys(o.url).forEach(function (u) { try { var h = new URL(u).hostname; if (!/^\d/.test(h)) o.domain[h] = 1; } catch (e) { } });
    return { ips: Object.keys(o.ip), urls: Object.keys(o.url), domains: Object.keys(o.domain) };
  }
  function analyze(input) {
    var text = String(input == null ? "" : input).slice(0, 200000), ls = layers(text), found = {}, order = [];
    ls.forEach(function (L) {
      RULES.forEach(function (r) {
        if (found[r[0]]) return; var m = r[4].exec(L.t); if (!m) return;
        found[r[0]] = { id: r[0], title: r[1], sev: r[2], tech: r[3], why: r[5], layer: L.n, snippet: m[0].replace(/\s+/g, " ").slice(0, 140) }; order.push(found[r[0]]);
      });
    });
    order.sort(function (a, b) { return SW[b.sev] - SW[a.sev]; });
    var score = order.reduce(function (a, f) { return a + SW[f.sev]; }, 0);
    var verdict = !text.trim() ? "Nothing to check" : score >= 6 ? "Very likely a malicious payload" : order.some(function (f) { return f.sev === "high"; }) ? "Likely malicious" : score >= 3 ? "Suspicious" : score >= 1 ? "Minor signs" : "No known signs";
    var ind = indicators(ls.map(function (l) { return l.t; }).join("\n"));
    return { verdict: verdict, score: score, findings: order, layers: ls, indicators: ind, note: score ? "These are signs, not proof. Check the context before acting." : "No known pattern matched. That does not prove the content is safe." };
  }
  root.KPayload = { analyze: analyze, RULES: RULES.length };
})(typeof window !== "undefined" ? window : globalThis);
