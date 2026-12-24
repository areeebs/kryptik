/* Hunt queries for the checked value, copied from KRYPTIK's lookup page so analysts can search their own logs.
   Field names follow each product's standard schema. Runs offline. */
(function (G) {
  "use strict";
  var LANGS = [
    ["kql-xdr", "Microsoft Defender XDR (KQL)"], ["kql-sent", "Microsoft Sentinel (KQL)"],
    ["secops", "Google SecOps (UDM search)"], ["yaral", "Google SecOps (YARA-L rule)"],
    ["spl", "Splunk (SPL)"], ["cs", "CrowdStrike Falcon (LogScale)"], ["qradar", "IBM QRadar (AQL)"],
    ["xql", "Palo Alto Cortex XDR (XQL)"], ["elastic", "Elastic (ES|QL)"], ["forti", "FortiSIEM (filter)"]
  ];
  // Only values that look like an IP, a host name or a hex hash are accepted, so nothing can break out of the quotes.
  function safe(kind, v) {
    v = String(v);
    if (kind === "ip") return /^[0-9a-f:.]{2,45}$/i.test(v);
    if (kind === "hash") return /^[0-9a-f]{32,128}$/i.test(v);
    return /^[a-z0-9._-]{3,253}$/i.test(v);
  }
  function query(lang, kind, v) {
    if (!safe(kind, v)) return "";
    var ip = kind === "ip", q = '"' + v + '"';
    if (kind === "hash") {
      switch (lang) {
        case "kql-xdr": return "DeviceFileEvents\n| where SHA256 == " + q + " or SHA1 == " + q + " or MD5 == " + q + "\n| summarize Events=count(), First=min(Timestamp), Last=max(Timestamp) by DeviceName, FileName, FolderPath\n| order by Events desc";
        case "spl": return "index=* (file_hash=" + q + " OR SHA256=" + q + " OR MD5=" + q + " OR sha1=" + q + ")\n| stats count earliest(_time) as first latest(_time) as last by index, sourcetype, host, file_name, file_path\n| convert ctime(first) ctime(last)\n| sort - count";
        case "cs": return "#event_simpleName=/ProcessRollup2|SyntheticProcessRollup2/ (SHA256HashData=" + v + " OR MD5HashData=" + v + ")\n| groupBy([ComputerName, ImageFileName], function=[count(), min(@timestamp, as=first), max(@timestamp, as=last)])\n| sort(_count, order=desc)";
        case "elastic": return "FROM logs-*, filebeat-*\n| WHERE file.hash.sha256 == " + q + " OR file.hash.md5 == " + q + " OR file.hash.sha1 == " + q + "\n| STATS events = COUNT(*), first = MIN(@timestamp), last = MAX(@timestamp) BY host.name, file.path\n| SORT events DESC";
        case "secops": return "target.file.sha256 = " + q + " OR target.file.md5 = " + q + " OR target.file.sha1 = " + q;
        case "xql": return "dataset = xdr_data\n| filter action_file_sha256 = " + q + " or action_file_md5 = " + q + " or actor_process_image_sha256 = " + q + "\n| comp count() as events, min(_time) as first, max(_time) as last by agent_hostname, action_file_path\n| sort desc events";
      }
      return "";
    }
    switch (lang) {
      case "kql-xdr": return ip ? "DeviceNetworkEvents\n| where RemoteIP == " + q + " or LocalIP == " + q + "\n| summarize Connections=count(), First=min(Timestamp), Last=max(Timestamp) by DeviceName, RemotePort, InitiatingProcessFileName\n| order by Connections desc" :
        "DeviceNetworkEvents\n| where RemoteUrl has " + q + "\n| summarize Connections=count(), First=min(Timestamp), Last=max(Timestamp) by DeviceName, RemoteUrl, InitiatingProcessFileName\n| order by Connections desc";
      case "kql-sent": return ip ? "CommonSecurityLog\n| where SourceIP == " + q + " or DestinationIP == " + q + "\n| summarize Events=count(), First=min(TimeGenerated), Last=max(TimeGenerated) by DeviceVendor, Activity, DestinationPort, DeviceAction\n| order by Events desc" :
        "DnsEvents\n| where Name has " + q + "\n| summarize Queries=count(), First=min(TimeGenerated), Last=max(TimeGenerated) by Computer, ClientIP, Name, IPAddresses\n| order by Queries desc";
      case "secops": return ip ? "principal.ip = " + q + " OR target.ip = " + q : "network.dns.questions.name = " + q + " OR target.hostname = " + q;
      case "yaral": return "rule kryptik_" + (ip ? "ip" : "domain") + "_match {\n  meta:\n    author = \"KRYPTIK\"\n    description = \"Activity involving " + v + "\"\n    severity = \"HIGH\"\n  events:\n" +
        (ip ? "    $e.principal.ip = " + q + " or $e.target.ip = " + q : "    $e.network.dns.questions.name = " + q + " or $e.target.hostname = " + q) + "\n  condition:\n    $e\n}";
      case "spl": return ip ? "index=* (src=" + q + " OR dest=" + q + " OR src_ip=" + q + " OR dest_ip=" + q + ")\n| stats count earliest(_time) as first latest(_time) as last by index, sourcetype, src, dest, dest_port, action\n| convert ctime(first) ctime(last)\n| sort - count" :
        "index=* (query=" + q + " OR url_domain=" + q + " OR dest_host=" + q + ")\n| stats count earliest(_time) as first latest(_time) as last by index, sourcetype, src, query, url_domain\n| convert ctime(first) ctime(last)\n| sort - count";
      case "cs": return ip ? "#event_simpleName=NetworkConnectIP4 RemoteAddressIP4=" + v + "\n| groupBy([ComputerName, ImageFileName, RemotePort], function=[count(), min(@timestamp, as=first), max(@timestamp, as=last)])\n| sort(_count, order=desc)" :
        "#event_simpleName=DnsRequest DomainName=" + v + "\n| groupBy([ComputerName, ImageFileName], function=[count(), min(@timestamp, as=first), max(@timestamp, as=last)])\n| sort(_count, order=desc)";
      case "qradar": return ip ? "SELECT DATEFORMAT(starttime, 'YYYY-MM-dd HH:mm:ss') AS Time, sourceip, destinationip, destinationport, LOGSOURCENAME(logsourceid) AS LogSource, QIDNAME(qid) AS Event\nFROM events\nWHERE sourceip = '" + v + "' OR destinationip = '" + v + "'\nLAST 7 DAYS" :
        "SELECT DATEFORMAT(starttime, 'YYYY-MM-dd HH:mm:ss') AS Time, sourceip, LOGSOURCENAME(logsourceid) AS LogSource, QIDNAME(qid) AS Event\nFROM events\nWHERE UTF8(payload) ILIKE '%" + v + "%'\nLAST 7 DAYS";
      case "xql": return ip ? "dataset = xdr_data\n| filter action_remote_ip = " + q + " or action_local_ip = " + q + "\n| comp count() as events, min(_time) as first, max(_time) as last by agent_hostname, actor_process_image_name, action_remote_port\n| sort desc events" :
        "dataset = xdr_data\n| filter dns_query_name = " + q + " or action_external_hostname = " + q + "\n| comp count() as events, min(_time) as first, max(_time) as last by agent_hostname, actor_process_image_name\n| sort desc events";
      case "elastic": return ip ? "FROM logs-*, filebeat-*\n| WHERE source.ip == TO_IP(" + q + ") OR destination.ip == TO_IP(" + q + ")\n| STATS events = COUNT(*), first = MIN(@timestamp), last = MAX(@timestamp) BY host.name, destination.port, event.action\n| SORT events DESC" :
        "FROM logs-*, filebeat-*\n| WHERE dns.question.name == " + q + " OR url.domain == " + q + "\n| STATS events = COUNT(*), first = MIN(@timestamp), last = MAX(@timestamp) BY host.name, process.name\n| SORT events DESC";
      case "forti": return ip ? "srcIpAddr = " + q + " OR destIpAddr = " + q : "destName = " + q + " OR hostName = " + q;
    }
    return "";
  }
  var API = { LANGS: LANGS, query: query };
  if (typeof module !== "undefined" && module.exports) module.exports = API; else G.KryptikQueries = API;
})(typeof self !== "undefined" ? self : globalThis);
