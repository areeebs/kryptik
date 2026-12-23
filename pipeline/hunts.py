"""Starter hunt templates keyed by MITRE ATT&CK technique ID.

Every template has a Microsoft Sentinel / Defender KQL query and, where the
telemetry maps cleanly, a Google SecOps YARA-L 2.0 rule. They are starting
points for a threat hunter, not finished detections: tune them to your
environment and test them in your own tenant before alerting on them.

The YARA-L rules are generated from a small spec so that the KQL and the
YARA-L describe the same behaviour.
"""

# --------------------------------------------------------------------------
# YARA-L helpers
# --------------------------------------------------------------------------

def _rule_name(tid: str) -> str:
    return "ith_" + tid.lower().replace(".", "_")


def _yaral(tid: str, title: str, body: str, severity: str = "MEDIUM") -> str:
    return (
        f"rule {_rule_name(tid)} {{\n"
        f"  meta:\n"
        f'    author = "intel-to-hunt"\n'
        f'    description = "{title}"\n'
        f'    mitre_attack_technique = "{tid}"\n'
        f'    severity = "{severity}"\n'
        f'    status = "starter, tune before use"\n'
        f"  events:\n"
        f"{body}\n"
        f"  condition:\n"
        f"    $e\n"
        f"}}"
    )


def proc(tid, title, img=None, cmd=None, parent=None, severity="MEDIUM"):
    """YARA-L for a process launch. Each argument is a regex, matched with nocase."""
    lines = ['    $e.metadata.event_type = "PROCESS_LAUNCH"']
    if img:
        lines.append(f"    $e.target.process.file.full_path = /{img}/ nocase")
    if cmd:
        lines.append(f"    $e.target.process.command_line = /{cmd}/ nocase")
    if parent:
        lines.append(f"    $e.principal.process.file.full_path = /{parent}/ nocase")
    return _yaral(tid, title, "\n".join(lines), severity)


def agg(tid, title, body, match_var, window, cond, severity="MEDIUM", outcome=""):
    out = f"  outcome:\n{outcome}\n" if outcome else ""
    return (
        f"rule {_rule_name(tid)} {{\n"
        f"  meta:\n"
        f'    author = "intel-to-hunt"\n'
        f'    description = "{title}"\n'
        f'    mitre_attack_technique = "{tid}"\n'
        f'    severity = "{severity}"\n'
        f'    status = "starter, tune before use"\n'
        f"  events:\n{body}\n"
        f"  match:\n    {match_var} over {window}\n"
        f"{out}"
        f"  condition:\n    {cond}\n"
        f"}}"
    )


OFFICE = r"\\(winword|excel|powerpnt|outlook|onenote)\.exe$"
SCRIPTHOST = r"\\(wscript|cscript|mshta|cmd|powershell|pwsh|rundll32|regsvr32)\.exe$"

# --------------------------------------------------------------------------
# Templates
# --------------------------------------------------------------------------

HUNTS = {}


def add(tid, name, tactic, sources, kql, yaral, note, fp):
    HUNTS[tid] = {
        "id": tid,
        "name": name,
        "tactic": tactic,
        "data_sources": sources,
        "kql": kql.strip(),
        "yaral": yaral.strip() if yaral else None,
        "note": note,
        "false_positives": fp,
    }


add(
    "T1059.001", "PowerShell with encoded or download cradle arguments", "execution",
    ["Defender for Endpoint DeviceProcessEvents"],
    """
DeviceProcessEvents
| where FileName in~ ("powershell.exe", "pwsh.exe")
| where ProcessCommandLine has_any ("-enc", "-encodedcommand", "FromBase64String",
    "Invoke-Expression", "IEX", "DownloadString", "DownloadFile", "-w hidden", "-windowstyle hidden")
| project Timestamp, DeviceName, AccountName, InitiatingProcessFileName, ProcessCommandLine
""",
    proc("T1059.001", "PowerShell with encoded or download cradle arguments",
         img=r"\\(powershell|pwsh)\.exe$",
         cmd=r"(-enc|-encodedcommand|frombase64string|invoke-expression|downloadstring|downloadfile|-w(indowstyle)?\s+hidden)",
         severity="HIGH"),
    "Encoded and hidden PowerShell is a staple of commodity and targeted intrusions.",
    "Admin scripts, software deployment tools and some monitoring agents use encoded commands.",
)

add(
    "T1059.005", "Script host launched from a user writable path", "execution",
    ["Defender for Endpoint DeviceProcessEvents"],
    """
DeviceProcessEvents
| where FileName in~ ("wscript.exe", "cscript.exe")
| where ProcessCommandLine has_any (@"\\AppData\\", @"\\Temp\\", @"\\Downloads\\", @"\\Users\\Public\\")
| project Timestamp, DeviceName, AccountName, InitiatingProcessFileName, ProcessCommandLine
""",
    proc("T1059.005", "Script host launched from a user writable path",
         img=r"\\(wscript|cscript)\.exe$",
         cmd=r"\\(appdata|temp|downloads|users\\public)\\"),
    "VBScript and JScript droppers often run from temp and download folders.",
    "Legitimate login scripts rarely run from these paths, but some installers do.",
)

add(
    "T1059.003", "Command shell spawned by an Office application", "execution",
    ["Defender for Endpoint DeviceProcessEvents"],
    """
DeviceProcessEvents
| where InitiatingProcessFileName in~ ("winword.exe", "excel.exe", "powerpnt.exe", "outlook.exe", "onenote.exe")
| where FileName =~ "cmd.exe"
| project Timestamp, DeviceName, AccountName, InitiatingProcessFileName, ProcessCommandLine
""",
    proc("T1059.003", "Command shell spawned by an Office application",
         img=r"\\cmd\.exe$", parent=OFFICE, severity="HIGH"),
    "Office applications almost never need to start a command shell.",
    "Some macros in finance and operations workbooks do this on purpose.",
)

add(
    "T1204.002", "Office application spawning a script host or living off the land binary", "execution",
    ["Defender for Endpoint DeviceProcessEvents"],
    """
DeviceProcessEvents
| where InitiatingProcessFileName in~ ("winword.exe", "excel.exe", "powerpnt.exe", "outlook.exe")
| where FileName in~ ("powershell.exe", "wscript.exe", "cscript.exe", "mshta.exe", "rundll32.exe", "regsvr32.exe")
| project Timestamp, DeviceName, AccountName, InitiatingProcessFileName, FileName, ProcessCommandLine
""",
    proc("T1204.002", "Office application spawning a script host or living off the land binary",
         img=r"\\(powershell|wscript|cscript|mshta|rundll32|regsvr32)\.exe$",
         parent=OFFICE, severity="HIGH"),
    "A malicious document is the usual start of this process chain.",
    "Rare. Add-ins and a few ERP integrations can trigger it.",
)

add(
    "T1047", "WMI used to create processes or reach remote hosts", "execution",
    ["Defender for Endpoint DeviceProcessEvents"],
    """
DeviceProcessEvents
| where (FileName =~ "wmic.exe" and ProcessCommandLine has_any ("process call create", "/node:"))
    or (InitiatingProcessFileName =~ "wmiprvse.exe" and FileName in~ ("cmd.exe", "powershell.exe"))
| project Timestamp, DeviceName, AccountName, InitiatingProcessFileName, FileName, ProcessCommandLine
""",
    proc("T1047", "WMI used to create processes",
         img=r"\\wmic\.exe$", cmd=r"(process\s+call\s+create|/node:)"),
    "WMI is a common lateral movement and execution path.",
    "Inventory and management tooling uses WMI heavily.",
)

add(
    "T1569.002", "Service control manager launching a shell", "execution",
    ["Defender for Endpoint DeviceProcessEvents"],
    """
DeviceProcessEvents
| where InitiatingProcessFileName =~ "services.exe"
| where FileName in~ ("cmd.exe", "powershell.exe")
| project Timestamp, DeviceName, AccountName, FileName, ProcessCommandLine
""",
    proc("T1569.002", "Service control manager launching a shell",
         img=r"\\(cmd|powershell)\.exe$", parent=r"\\services\.exe$", severity="HIGH"),
    "This is the typical footprint of PsExec style remote execution.",
    "Some software installers do this.",
)

add(
    "T1053.005", "Scheduled task created with a suspicious action", "persistence",
    ["Defender for Endpoint DeviceProcessEvents"],
    """
DeviceProcessEvents
| where FileName =~ "schtasks.exe" and ProcessCommandLine has "/create"
| where ProcessCommandLine has_any ("/ru system", "powershell", "cmd.exe", "mshta", "rundll32", @"\\Temp\\", @"\\AppData\\")
| project Timestamp, DeviceName, AccountName, InitiatingProcessFileName, ProcessCommandLine
""",
    proc("T1053.005", "Scheduled task created with a suspicious action",
         img=r"\\schtasks\.exe$",
         cmd=r"/create.*(/ru\s+system|powershell|cmd\.exe|mshta|rundll32|\\temp\\|\\appdata\\)"),
    "Scheduled tasks are one of the most used persistence mechanisms.",
    "Software updaters create tasks. Compare against a known good baseline.",
)

add(
    "T1543.003", "New Windows service installed", "persistence",
    ["Windows System event log (Event ID 7045)"],
    """
Event
| where EventLog == "System" and Source == "Service Control Manager" and EventID == 7045
| project TimeGenerated, Computer, RenderedDescription
""",
    None,
    "Event 7045 records every new service. Look at the image path for temp folders and odd names.",
    "Driver and software installs create services regularly.",
)

add(
    "T1547.001", "Registry Run key persistence", "persistence",
    ["Defender for Endpoint DeviceRegistryEvents"],
    """
DeviceRegistryEvents
| where ActionType == "RegistryValueSet"
| where RegistryKey has_any (@"\\CurrentVersion\\Run", @"\\CurrentVersion\\RunOnce")
| where RegistryValueData has_any ("powershell", "cmd.exe", "mshta", "rundll32", @"\\Temp\\", @"\\AppData\\", "http")
| project Timestamp, DeviceName, InitiatingProcessFileName, RegistryKey, RegistryValueName, RegistryValueData
""",
    _yaral("T1547.001", "Registry Run key persistence",
           '    $e.metadata.event_type = "REGISTRY_MODIFICATION"\n'
           '    $e.target.registry.registry_key = /\\\\CurrentVersion\\\\Run(Once)?$/ nocase\n'
           '    $e.target.registry.registry_value_data = /(powershell|cmd\\.exe|mshta|rundll32|\\\\temp\\\\|\\\\appdata\\\\|http)/ nocase'),
    "Run keys launch a program at every logon.",
    "Many legitimate applications add Run keys. The value data filter keeps the noise down.",
)

add(
    "T1136.001", "Local account created", "persistence",
    ["Windows Security event log (Event ID 4720)"],
    """
SecurityEvent
| where EventID == 4720
| project TimeGenerated, Computer, TargetUserName, SubjectUserName, SubjectLogonId
""",
    None,
    "New local accounts on servers are rare and worth a review.",
    "Provisioning tools and imaging create accounts.",
)

add(
    "T1098", "Privileged role assigned in Entra ID", "persistence",
    ["Entra ID AuditLogs"],
    """
AuditLogs
| where OperationName has_any ("Add member to role", "Add eligible member to role")
| where Result == "success"
| extend Actor = tostring(InitiatedBy.user.userPrincipalName),
         Target = tostring(TargetResources[0].userPrincipalName),
         Role = tostring(TargetResources[0].modifiedProperties[1].newValue)
| project TimeGenerated, OperationName, Actor, Target, Role
""",
    None,
    "Attackers who gain access often grant themselves a privileged role.",
    "Planned admin changes. Compare to change tickets.",
)

add(
    "T1078", "Successful sign in from several countries in one hour", "initial-access",
    ["Entra ID SigninLogs"],
    """
SigninLogs
| where ResultType == 0
| extend Country = tostring(LocationDetails.countryOrRegion)
| summarize Countries = dcount(Country), IPs = dcount(IPAddress), CountryList = make_set(Country)
    by UserPrincipalName, bin(TimeGenerated, 1h)
| where Countries >= 2
""",
    None,
    "A rough impossible travel check for valid account abuse.",
    "VPN and proxy exit changes, mobile users on roaming.",
)

add(
    "T1110", "Many failed sign ins for one account", "credential-access",
    ["Entra ID SigninLogs"],
    """
SigninLogs
| where ResultType in ("50126", "50053", "50055")
| summarize Failures = count(), SourceIPs = dcount(IPAddress)
    by UserPrincipalName, bin(TimeGenerated, 15m)
| where Failures >= 10
""",
    agg("T1110", "Many failed logins for one account",
        '    $e.metadata.event_type = "USER_LOGIN"\n'
        '    $e.security_result.action = "BLOCK"\n'
        '    $user = $e.target.user.userid',
        "$user", "15m", "#e >= 10"),
    "Password guessing and spraying show up as repeated failures.",
    "Users who forgot a password, expired service credentials.",
)

add(
    "T1621", "Burst of MFA prompts for one user", "credential-access",
    ["Entra ID SigninLogs"],
    """
SigninLogs
| where ResultType == 500121
| summarize Prompts = count() by UserPrincipalName, bin(TimeGenerated, 10m)
| where Prompts >= 5
""",
    None,
    "Repeated push prompts are the signature of MFA fatigue attacks.",
    "A user with a broken authenticator app.",
)

add(
    "T1003.001", "LSASS access or dump tooling", "credential-access",
    ["Defender for Endpoint DeviceProcessEvents"],
    """
DeviceProcessEvents
| where ProcessCommandLine has "lsass"
| where ProcessCommandLine has_any ("procdump", "comsvcs", "MiniDump", "sekurlsa", "-ma ")
| project Timestamp, DeviceName, AccountName, InitiatingProcessFileName, ProcessCommandLine
""",
    proc("T1003.001", "LSASS access or dump tooling",
         cmd=r"lsass.*(procdump|comsvcs|minidump|sekurlsa)|(procdump|comsvcs|minidump|sekurlsa).*lsass",
         severity="HIGH"),
    "Dumping LSASS memory is a core credential theft step.",
    "Some EDR and crash tools touch LSASS. Confirm the parent process.",
)

add(
    "T1003.003", "NTDS.dit extraction", "credential-access",
    ["Defender for Endpoint DeviceProcessEvents"],
    """
DeviceProcessEvents
| where ProcessCommandLine has "ntds.dit"
    or (FileName =~ "ntdsutil.exe" and ProcessCommandLine has_any ("ifm", "snapshot"))
    or (FileName =~ "vssadmin.exe" and ProcessCommandLine has "create shadow")
| project Timestamp, DeviceName, AccountName, InitiatingProcessFileName, ProcessCommandLine
""",
    proc("T1003.003", "NTDS.dit extraction",
         cmd=r"(ntds\.dit|ntdsutil.*(ifm|snapshot)|vssadmin.*create\s+shadow)", severity="HIGH"),
    "Copying the domain database gives every password hash in the domain.",
    "Backup software can create shadow copies.",
)

add(
    "T1558.003", "Kerberoasting pattern", "credential-access",
    ["Windows Security event log (Event ID 4769)"],
    """
SecurityEvent
| where EventID == 4769 and TicketEncryptionType == "0x17"
| where ServiceName !endswith "$" and ServiceName != "krbtgt"
| summarize Services = dcount(ServiceName) by IpAddress, TargetUserName, bin(TimeGenerated, 10m)
| where Services >= 5
""",
    None,
    "Requests for many RC4 service tickets from one account are a sign of Kerberoasting.",
    "Old applications that still use RC4.",
)

add(
    "T1550.002", "NTLM network logons to many hosts from one account", "lateral-movement",
    ["Windows Security event log (Event ID 4624)"],
    """
SecurityEvent
| where EventID == 4624 and LogonType == 3
| where AuthenticationPackageName == "NTLM" and TargetUserName !endswith "$"
| summarize Hosts = dcount(Computer) by TargetUserName, IpAddress, bin(TimeGenerated, 30m)
| where Hosts >= 5
""",
    None,
    "One account using NTLM against many hosts quickly can mean pass the hash.",
    "Vulnerability scanners and inventory tools.",
)

add(
    "T1021.001", "RDP logons to many hosts from one source", "lateral-movement",
    ["Defender for Endpoint DeviceLogonEvents"],
    """
DeviceLogonEvents
| where LogonType == "RemoteInteractive" and ActionType == "LogonSuccess"
| summarize Targets = dcount(DeviceName) by AccountName, RemoteIP, bin(Timestamp, 1h)
| where Targets >= 3
""",
    agg("T1021.001", "RDP logons to several hosts",
        '    $e.metadata.event_type = "USER_LOGIN"\n'
        '    $e.extensions.auth.mechanism = "REMOTE_INTERACTIVE"\n'
        '    $user = $e.target.user.userid',
        "$user", "1h", "$e and $hosts >= 3",
        outcome="    $hosts = count_distinct($e.target.hostname)"),
    "An account hopping across hosts over RDP can indicate lateral movement.",
    "Jump servers and admin workstations.",
)

add(
    "T1218.011", "Rundll32 with remote or script content", "stealth",
    ["Defender for Endpoint DeviceProcessEvents"],
    """
DeviceProcessEvents
| where FileName =~ "rundll32.exe"
| where ProcessCommandLine has_any ("javascript:", "http://", "https://", @"\\AppData\\", @"\\Temp\\", @"\\Users\\Public\\")
| project Timestamp, DeviceName, AccountName, InitiatingProcessFileName, ProcessCommandLine
""",
    proc("T1218.011", "Rundll32 with remote or script content",
         img=r"\\rundll32\.exe$",
         cmd=r"(javascript:|https?://|\\appdata\\|\\temp\\|\\users\\public\\)"),
    "Rundll32 is a common proxy for running malicious DLLs.",
    "Some installers load DLLs from temp.",
)

add(
    "T1218.005", "Mshta running remote or script content", "stealth",
    ["Defender for Endpoint DeviceProcessEvents"],
    """
DeviceProcessEvents
| where FileName =~ "mshta.exe"
| where ProcessCommandLine has_any ("http", "javascript:", "vbscript:")
| project Timestamp, DeviceName, AccountName, InitiatingProcessFileName, ProcessCommandLine
""",
    proc("T1218.005", "Mshta running remote or script content",
         img=r"\\mshta\.exe$", cmd=r"(http|javascript:|vbscript:)", severity="HIGH"),
    "Mshta executing remote content is rarely legitimate.",
    "Very few. Legacy HTA based tools.",
)

add(
    "T1562.001", "Security tooling disabled from the command line", "defense-impairment",
    ["Defender for Endpoint DeviceProcessEvents"],
    """
DeviceProcessEvents
| where ProcessCommandLine has_any ("DisableRealtimeMonitoring", "sc stop WinDefend",
    "sc config WinDefend start= disabled", "advfirewall set allprofiles state off", "Add-MpPreference -ExclusionPath")
| project Timestamp, DeviceName, AccountName, InitiatingProcessFileName, ProcessCommandLine
""",
    proc("T1562.001", "Security tooling disabled from the command line",
         cmd=r"(disablerealtimemonitoring|sc\s+stop\s+windefend|allprofiles\s+state\s+off|add-mppreference\s+-exclusionpath)",
         severity="HIGH"),
    "Turning off antivirus or the firewall is a common step before ransomware.",
    "IT staff adding exclusions during troubleshooting.",
)

add(
    "T1070.001", "Windows event logs cleared", "stealth",
    ["Defender for Endpoint DeviceProcessEvents"],
    """
DeviceProcessEvents
| where (FileName =~ "wevtutil.exe" and ProcessCommandLine has_any (" cl ", "clear-log"))
    or ProcessCommandLine has "Clear-EventLog"
| project Timestamp, DeviceName, AccountName, InitiatingProcessFileName, ProcessCommandLine
""",
    proc("T1070.001", "Windows event logs cleared",
         cmd=r"(wevtutil.*(\scl\s|clear-log)|clear-eventlog)", severity="HIGH"),
    "Clearing logs hides activity and is rarely done by normal staff.",
    "Lab and build machines that get reset.",
)

add(
    "T1027", "Long base64 blob on a script host command line", "stealth",
    ["Defender for Endpoint DeviceProcessEvents"],
    """
DeviceProcessEvents
| where FileName in~ ("powershell.exe", "cmd.exe", "wscript.exe", "cscript.exe")
| where ProcessCommandLine matches regex @"[A-Za-z0-9+/]{200,}={0,2}"
| project Timestamp, DeviceName, AccountName, InitiatingProcessFileName, ProcessCommandLine
""",
    proc("T1027", "Long base64 blob on a script host command line",
         img=r"\\(powershell|cmd|wscript|cscript)\.exe$", cmd=r"[A-Za-z0-9+/]{200,}={0,2}"),
    "Large encoded strings often carry a hidden payload.",
    "Deployment scripts that pass certificates or config blobs.",
)

add(
    "T1055", "Remote thread or APC injection into another process", "stealth",
    ["Defender for Endpoint DeviceEvents"],
    """
DeviceEvents
| where ActionType in ("CreateRemoteThreadApiCall", "QueueUserApcRemoteApiCall", "NtMapViewOfSectionRemoteApiCall")
| where InitiatingProcessFileName !in~ ("csrss.exe", "svchost.exe", "MsMpEng.exe", "lsass.exe")
| project Timestamp, DeviceName, InitiatingProcessFileName, FileName, ActionType
""",
    None,
    "Injection hides code inside a trusted process. Expect noise from security products.",
    "EDR, DLP and some game anti cheat tools.",
)

add(
    "T1105", "Download of tools with certutil, bitsadmin or curl", "command-and-control",
    ["Defender for Endpoint DeviceProcessEvents"],
    """
DeviceProcessEvents
| where (FileName =~ "certutil.exe" and ProcessCommandLine has_all ("urlcache", "-f"))
    or (FileName =~ "bitsadmin.exe" and ProcessCommandLine has "/transfer")
    or (FileName in~ ("curl.exe", "wget.exe") and ProcessCommandLine has_any ("http://", "https://")
        and ProcessCommandLine has_any (".exe", ".dll", ".ps1", ".bat"))
| project Timestamp, DeviceName, AccountName, InitiatingProcessFileName, ProcessCommandLine
""",
    proc("T1105", "Download of tools with certutil, bitsadmin or curl",
         cmd=r"(certutil.*urlcache.*-f|bitsadmin.*/transfer|(curl|wget).*https?://.*\.(exe|dll|ps1|bat))",
         severity="HIGH"),
    "Built in tools are used to pull in attacker tooling.",
    "Admins downloading installers.",
)

add(
    "T1071.001", "Non browser process with steady web traffic to one address", "command-and-control",
    ["Defender for Endpoint DeviceNetworkEvents"],
    """
DeviceNetworkEvents
| where ActionType == "ConnectionSuccess" and RemotePort in (80, 443, 8080, 8443)
| where InitiatingProcessFileName !in~ ("chrome.exe", "msedge.exe", "firefox.exe", "teams.exe", "outlook.exe")
| summarize Connections = count(), ActiveDays = dcount(bin(Timestamp, 1d))
    by DeviceName, InitiatingProcessFileName, RemoteIP
| where Connections > 500 and ActiveDays >= 2
""",
    None,
    "A rough beaconing check. Review the owner and reputation of the remote address.",
    "Updaters, sync clients and monitoring agents.",
)

add(
    "T1219", "Remote access software running", "command-and-control",
    ["Defender for Endpoint DeviceProcessEvents"],
    """
DeviceProcessEvents
| where FileName in~ ("anydesk.exe", "teamviewer.exe", "rustdesk.exe", "ngrok.exe",
    "screenconnect.windowsclient.exe", "splashtop.exe")
| project Timestamp, DeviceName, AccountName, FileName, FolderPath, ProcessCommandLine
""",
    proc("T1219", "Remote access software running",
         img=r"\\(anydesk|teamviewer|rustdesk|ngrok|screenconnect\.windowsclient|splashtop)\.exe$"),
    "Remote access tools give attackers a quiet way back in.",
    "Approved support tools. Keep an allow list.",
)

add(
    "T1046", "Port or host scanning from one device", "discovery",
    ["Defender for Endpoint DeviceNetworkEvents"],
    """
DeviceNetworkEvents
| where ActionType == "ConnectionFailed"
| summarize Ports = dcount(RemotePort), Hosts = dcount(RemoteIP) by DeviceName, bin(Timestamp, 5m)
| where Ports > 50 or Hosts > 50
""",
    None,
    "Many failed connections to many ports or hosts looks like scanning.",
    "Vulnerability scanners and network discovery tools.",
)

add(
    "T1087.002", "Domain account and group discovery commands", "discovery",
    ["Defender for Endpoint DeviceProcessEvents"],
    """
DeviceProcessEvents
| where ProcessCommandLine has_any ("net group \\"domain admins\\"", "net user /domain", "nltest /dclist",
    "dsquery", "Get-ADUser", "Get-ADGroupMember")
| summarize Commands = dcount(ProcessCommandLine) by DeviceName, AccountName, bin(Timestamp, 15m)
| where Commands >= 2
""",
    proc("T1087.002", "Domain account and group discovery commands",
         cmd=r"(net\s+group\s+.domain\s+admins|net\s+user\s+/domain|nltest\s+/dclist|dsquery|get-aduser|get-adgroupmember)"),
    "Attackers map the domain right after landing.",
    "Admin scripts and help desk work.",
)

add(
    "T1082", "Several system discovery commands in a short time", "discovery",
    ["Defender for Endpoint DeviceProcessEvents"],
    """
DeviceProcessEvents
| where ProcessCommandLine has_any ("systeminfo", "whoami /all", "wmic os get", "ipconfig /all", "hostname")
| summarize Commands = dcount(ProcessCommandLine) by DeviceName, AccountName, InitiatingProcessFileName, bin(Timestamp, 10m)
| where Commands >= 4
""",
    None,
    "Hands on keyboard discovery usually runs several of these in a row.",
    "Support staff troubleshooting.",
)

add(
    "T1560.001", "Archive tool with password or collection paths", "collection",
    ["Defender for Endpoint DeviceProcessEvents"],
    """
DeviceProcessEvents
| where FileName in~ ("7z.exe", "7za.exe", "rar.exe", "winrar.exe")
| where ProcessCommandLine has_any (" a ", " -p", " -hp")
| project Timestamp, DeviceName, AccountName, InitiatingProcessFileName, ProcessCommandLine
""",
    proc("T1560.001", "Archive tool with password or collection paths",
         img=r"\\(7z|7za|rar|winrar)\.exe$", cmd=r"(\sa\s|\s-p|\s-hp)"),
    "Data is usually staged in a password protected archive before exfiltration.",
    "Users compressing files for sharing.",
)

add(
    "T1567", "Upload to a file sharing or paste site", "exfiltration",
    ["Defender for Endpoint DeviceNetworkEvents"],
    """
DeviceNetworkEvents
| where RemoteUrl has_any ("mega.nz", "anonfiles", "transfer.sh", "file.io", "pastebin.com", "gofile.io")
| where InitiatingProcessFileName !in~ ("chrome.exe", "msedge.exe", "firefox.exe")
| project Timestamp, DeviceName, InitiatingProcessFileName, RemoteUrl
""",
    None,
    "Command line tools sending data to these sites deserve a look.",
    "Developers using paste services from a terminal.",
)

add(
    "T1041", "Large outbound transfer to one destination", "exfiltration",
    ["CommonSecurityLog from a firewall"],
    """
CommonSecurityLog
| where TimeGenerated > ago(1d)
| summarize SentGB = sum(SentBytes) / 1073741824.0 by SourceIP, DestinationIP, bin(TimeGenerated, 1h)
| where SentGB > 0.5
""",
    None,
    "Large one way transfers to a single address can be exfiltration.",
    "Backups and cloud sync.",
)

add(
    "T1486", "Mass file renames on one device", "impact",
    ["Defender for Endpoint DeviceFileEvents"],
    """
DeviceFileEvents
| where ActionType == "FileRenamed"
| summarize Renamed = count() by DeviceName, InitiatingProcessFileName, bin(Timestamp, 5m)
| where Renamed > 300
""",
    agg("T1486", "Mass file moves from one host",
        '    $e.metadata.event_type = "FILE_MOVE"\n'
        '    $host = $e.principal.hostname',
        "$host", "5m", "#e > 300", severity="HIGH"),
    "Ransomware renames or rewrites many files very quickly.",
    "File sync clients and bulk reorganisations.",
)

add(
    "T1490", "Recovery options removed", "impact",
    ["Defender for Endpoint DeviceProcessEvents"],
    """
DeviceProcessEvents
| where (FileName =~ "vssadmin.exe" and ProcessCommandLine has_all ("delete", "shadows"))
    or (FileName =~ "wmic.exe" and ProcessCommandLine has_all ("shadowcopy", "delete"))
    or (FileName =~ "bcdedit.exe" and ProcessCommandLine has_any ("recoveryenabled no", "ignoreallfailures"))
    or ProcessCommandLine has "wbadmin delete"
| project Timestamp, DeviceName, AccountName, InitiatingProcessFileName, ProcessCommandLine
""",
    proc("T1490", "Recovery options removed",
         cmd=r"(vssadmin.*delete.*shadows|wmic.*shadowcopy.*delete|bcdedit.*(recoveryenabled\s+no|ignoreallfailures)|wbadmin\s+delete)",
         severity="CRITICAL"),
    "Deleting shadow copies and backups is a near certain ransomware step.",
    "Rare. Backup software maintenance can delete old shadow copies.",
)

add(
    "T1190", "Exploit style alerts on a public facing service", "initial-access",
    ["CommonSecurityLog from a WAF or IPS"],
    """
CommonSecurityLog
| where DeviceVendor in~ ("Palo Alto Networks", "Fortinet", "F5", "Imperva", "Check Point")
| where Message has_any ("exploit", "injection", "traversal", "remote code execution")
| summarize Alerts = count() by SourceIP, DestinationIP, DestinationPort, bin(TimeGenerated, 1h)
| where Alerts >= 5
""",
    agg("T1190", "Repeated exploit alerts from one source",
        '    $e.metadata.event_type = "NETWORK_HTTP"\n'
        '    $e.security_result.category = "EXPLOIT"\n'
        '    $src = $e.principal.ip',
        "$src", "1h", "#e >= 5"),
    "Repeated exploit hits from one address usually mean automated exploitation attempts.",
    "Security scanners run by your own team.",
)

add(
    "T1566.001", "Delivered email with a risky attachment type", "initial-access",
    ["Defender for Office 365 EmailEvents, EmailAttachmentInfo"],
    """
EmailAttachmentInfo
| where FileType in~ ("doc", "docm", "xlsm", "iso", "lnk", "html", "one", "zip", "rar")
| join kind=inner (EmailEvents | where DeliveryAction == "Delivered") on NetworkMessageId
| project Timestamp, SenderFromAddress, RecipientEmailAddress, Subject, FileName, FileType
""",
    None,
    "Review delivered mail with attachment types that attackers use as loaders.",
    "Normal business documents. Prioritise unknown senders.",
)

add(
    "T1566.002", "Same link delivered to many recipients", "initial-access",
    ["Defender for Office 365 EmailEvents, EmailUrlInfo"],
    """
EmailUrlInfo
| join kind=inner (EmailEvents | where DeliveryAction == "Delivered") on NetworkMessageId
| summarize Recipients = dcount(RecipientEmailAddress), Senders = dcount(SenderFromAddress) by Url
| where Recipients >= 5
""",
    None,
    "A phishing campaign tends to send the same link to many people.",
    "Newsletters and shared internal links.",
)


# --------------------------------------------------------------------------
# IOC templates
# --------------------------------------------------------------------------

IOC_HUNTS = {
    "ip": {
        "kql": """
// Load the IPs as a Sentinel watchlist named intel_to_hunt_ips (alias, key column: IP)
let bad = _GetWatchlist('intel_to_hunt_ips') | project IP = tostring(SearchKey);
DeviceNetworkEvents
| where RemoteIP in (bad)
| project Timestamp, DeviceName, InitiatingProcessFileName, RemoteIP, RemotePort, ActionType
""".strip(),
        "yaral": """
rule ith_ioc_ip_match {
  meta:
    author = "intel-to-hunt"
    description = "Network connection to an IP on the intel_to_hunt_ips reference list"
    severity = "MEDIUM"
  events:
    $e.metadata.event_type = "NETWORK_CONNECTION"
    $e.target.ip in cidr %intel_to_hunt_ips
  condition:
    $e
}
""".strip(),
    },
    "url": {
        "kql": """
let bad = _GetWatchlist('intel_to_hunt_urls') | project Url = tostring(SearchKey);
DeviceNetworkEvents
| where RemoteUrl in~ (bad)
| project Timestamp, DeviceName, InitiatingProcessFileName, RemoteUrl
""".strip(),
        "yaral": """
rule ith_ioc_url_match {
  meta:
    author = "intel-to-hunt"
    description = "Web request to a URL on the intel_to_hunt_urls reference list"
    severity = "MEDIUM"
  events:
    $e.metadata.event_type = "NETWORK_HTTP"
    $e.target.url in %intel_to_hunt_urls
  condition:
    $e
}
""".strip(),
    },
}
