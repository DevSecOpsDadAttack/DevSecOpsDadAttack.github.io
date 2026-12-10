---
layout: post
title: "Detection Engineering Brief - Thursday, December 10, 2026"
subtitle: "Threat intelligence translated into detection engineering action."
date: 2026-12-10
author: DevSecOpsDad
tags:
  - detection-engineering
  - kql
  - CVE-2026-142748
  - T1190
  - Microsoft IIS
  - ASP.NET
  - .NET Framework
  - browser extensions
  - T1059
---

## Detection Engineering Summary

This brief produced 4 detection candidates.

1 production candidate, 1 hunting-only, 2 require environment mapping, and 0 rejected.

4 detections include KQL. 3 include ATT&CK mappings. 4 include triage guidance.

Search metadata extracted for this run includes: CVE-2026-142748, T1190, Microsoft IIS, ASP.NET, .NET Framework, browser extensions, T1059.

No explicit IOCs were preserved for this run.

Deployment blockers or scheduling gates were identified for: CVE-2026-142748 NemesIIS - IIS 500 Error Followed by w3wp.exe Child Process Spawn; CVE-2026-142748 NemesIIS - Anomalous HTTP POST to ASP.NET Compilation Endpoints from Unauthenticated Sources; ClickFix Campaign - Malicious Browser Extension Written by Non-Browser Process.

Detection candidates were derived from recent cybersecurity reporting, operational threat research, RSS intelligence feeds, and related detection engineering sources.

<br/>
---
<br/>

## Detection 1: CVE-2026-142748 NemesIIS - IIS 500 Error Followed by w3wp.exe Child Process Spawn

### Detection Opportunity

Actively exploited unauthenticated RCE against Microsoft IIS ASP.NET resulting in unexpected child process spawning from w3wp.exe following HTTP 5xx errors.

### Intelligence Context

- Unit 42: NemesIIS: Critical Unauthenticated Vulnerability in Microsoft IIS ASP.NET Actively Exploited — [https://unit42.paloaltonetworks.com/nemesiis-cve-2026-142748/](https://unit42.paloaltonetworks.com/nemesiis-cve-2026-142748/)
  - Context: Unit 42 confirmed active exploitation of CVE-2026-142748 where unauthenticated attackers send crafted HTTP requests to IIS ASP.NET endpoints, triggering 5xx error responses followed by code execution under the IIS worker process identity. Correlating IIS error responses with subsequent w3wp.exe child process spawning provides a viable behavioral detection signal.

### Search Metadata

- CVEs: CVE-2026-142748
- Threat actors: Not specified
- ATT&CK tags: T1190, T1059
- Products: Microsoft IIS, ASP.NET, .NET Framework
- Platforms: Not specified
- Malware: Not specified
- Tools: Not specified
- Search tags: CVE-2026-142748, T1190, Microsoft IIS, ASP.NET, .NET Framework, T1059

### Relevant IOCs

No explicit IOCs were preserved for this detection.

### Metadata

- Readiness: requires environment mapping
- Platform: Both
- Analytic type: correlation
- Severity recommendation: high
- MITRE ATT&CK: Initial Access: T1190 Exploit Public-Facing Application (high); Execution: T1059 Command and Scripting Interpreter (medium)

### Deployment Gates

- W3CIISLog requires the Azure Monitor IIS Logs connector or AMA-based IIS log collection to be configured; it is not available by default in all Sentinel deployments.
- Defender for Endpoint file-event coverage must be confirmed on the target host population.

**Required telemetry:**
- W3CIISLog, DeviceProcessEvents

### KQL

```kql
let lookback = 30m;
let errorWindow = 5m;
let suspiciousChildProcesses = dynamic(["cmd.exe", "powershell.exe", "pwsh.exe", "cscript.exe", "wscript.exe", "mshta.exe", "certutil.exe", "bitsadmin.exe", "curl.exe", "wget.exe"]);
let iisErrors = W3CIISLog
    | where TimeGenerated >= ago(lookback)
    | where scStatus between (500 .. 599)
    | where csUriStem has_any (".aspx", ".ashx", ".asmx", ".axd")
    | where csMethod in ("POST", "GET")
    | summarize ErrorCount = count(), FirstError = min(TimeGenerated), LastError = max(TimeGenerated) by cIp, sComputerName
    | where ErrorCount >= 3
    | extend NormalizedHost = tolower(tostring(sComputerName));
let w3wpChildren = DeviceProcessEvents
    | where Timestamp >= ago(lookback)
    | where InitiatingProcessFileName =~ "w3wp.exe"
    | where FileName in~ (suspiciousChildProcesses)
    | extend NormalizedHost = tolower(DeviceName)
    | project Timestamp, DeviceName, NormalizedHost, AccountName, FileName, ProcessCommandLine, InitiatingProcessFileName;
iisErrors
| join kind=inner (
    w3wpChildren
) on $left.NormalizedHost == $right.NormalizedHost
| where Timestamp between (FirstError .. (LastError + errorWindow))
| project
    FirstError,
    LastError,
    AttackerIP = cIp,
    IISHost = sComputerName,
    MDEHost = DeviceName,
    ErrorCount,
    AccountName,
    SpawnedProcess = FileName,
    CommandLine = ProcessCommandLine,
    ParentProcess = InitiatingProcessFileName,
    ProcessTime = Timestamp
| sort by FirstError desc
```

### False Positives / Tuning / Risks / Caveats

**Expected false positives:**
- Application health checks or monitoring agents that generate 5xx responses coinciding with scheduled maintenance tasks spawning cmd.exe or powershell.exe from IIS application pools.
- Legitimate ASP.NET applications that invoke shell commands as part of normal operation (e.g., report generation, file conversion pipelines).
- Deployment pipelines that restart IIS worker processes and spawn child processes during the same window as transient 5xx errors.

**Tuning notes:**
- Baseline 5xx error rates per sComputerName over 7 days to set an appropriate ErrorCount threshold.
- If sComputerName in W3CIISLog contains FQDNs, apply split(sComputerName, '.')[0] to extract the short hostname for the join.
- Add AccountName exclusions for known IIS application pool service accounts that legitimately spawn child processes.
- Expand suspiciousChildProcesses with environment-specific binaries observed in threat intelligence for this CVE.

**Risks / caveats:**
- W3CIISLog requires the Azure Monitor IIS Logs connector or AMA-based IIS log collection to be configured; it is not available by default in all Sentinel deployments.
- DeviceProcessEvents requires Microsoft Defender for Endpoint onboarding on IIS hosts; not available without MDE licensing.
- sComputerName in W3CIISLog and DeviceName in DeviceProcessEvents may not match in format (FQDN vs. short name vs. custom) causing the join to produce zero results without hostname normalization.
- The 30-minute lookback window may miss slow-burn exploitation attempts that spread error bursts over longer periods; consider extending to 1h for broader coverage at the cost of increased join cardinality.

### Triage Runbook

**First 15 minutes:**
- Validate the IIS host, attacker IP, and exact time window against the alert fields FirstError, LastError, ErrorCount, SpawnedProcess, and CommandLine.
- Check whether the spawned process is a known administrative or application-specific action for that IIS site or app pool account.
- Review IIS logs around the error burst for repeated requests to the same ASP.NET endpoint, unusual user agents, and unusual source IPs.
- Look for immediate follow-on activity from the child process such as outbound connections, file writes, new services, scheduled tasks, or additional child processes.

**Evidence to collect:**
- IIS request details for the alert window: source IP, URI stem, method, status codes, user agent, and request frequency.
- Process tree for w3wp.exe and the spawned child process, including parent command line and account context.
- Any network activity from the spawned process, especially external connections and destination ports.
- Recent file, registry, service, and scheduled task changes on the IIS host within the same time window.

**Pivot points:**
- W3CIISLog for the IIS host and source IP over at least 30 minutes before and after FirstError.
- DeviceProcessEvents for the IIS host filtered to w3wp.exe and the child process name in the alert.
- DeviceNetworkEvents for the IIS host and child process to identify outbound connections.
- If available, DeviceFileEvents and DeviceRegistryEvents on the IIS host for post-exploitation artifacts.

**Benign explanations:**
- Application health checks or monitoring jobs causing transient 5xx responses while a legitimate maintenance script runs under the IIS worker process.
- Known ASP.NET functionality that legitimately spawns shell or scripting processes for report generation, file conversion, or integration tasks.
- Deployment or restart activity that coincides with temporary 5xx errors and expected child process creation.

**Escalation criteria:**
- The child process is cmd.exe, powershell.exe, pwsh.exe, mshta.exe, certutil.exe, curl.exe, wget.exe, or another clearly suspicious utility with no approved business justification.
- The child process makes external network connections, drops files, or launches additional suspicious processes.
- The IIS logs show repeated crafted requests to ASP.NET endpoints from an untrusted source IP with no legitimate application context.
- You find evidence of persistence, credential access, lateral movement, or web shell deployment on the host.

**Containment actions:**
- Isolate the IIS host from the network if there is evidence of active exploitation or post-exploitation activity.
- Disable or recycle the affected application pool only if it is necessary to stop ongoing malicious execution and business impact is understood.
- Block the attacker source IP at the perimeter or WAF if the traffic is still active and the IP is clearly malicious.
- Preserve volatile evidence before rebooting or reimaging the server.

**Closure criteria:**
- The spawned process is confirmed as a documented, approved application behavior and no other suspicious activity is present.
- IIS logs show no repeated exploit-like requests beyond normal application or maintenance activity.
- No outbound connections, persistence, or additional malicious artifacts are found on the host.
- The event is attributed to a known maintenance, deployment, or monitoring workflow and documented for future allowlisting.

<br/>
---
<br/>

## Detection 2: CVE-2026-142748 NemesIIS - Anomalous HTTP POST to ASP.NET Compilation Endpoints from Unauthenticated Sources

### Detection Opportunity

Unauthenticated attacker sends specially crafted HTTP requests targeting ASP.NET runtime compilation endpoints on Microsoft IIS.

### Intelligence Context

- Rapid7: NemesIIS (CVE-2026-142748): Critical Unauthenticated Remote Code Execution In Microsoft .NET Framework — [https://www.rapid7.com/blog/post/etr-nemesiis-cve-2026-142748-critical-unauthenticated-remote-code-execution-in-microsoft-net-framework](https://www.rapid7.com/blog/post/etr-nemesiis-cve-2026-142748-critical-unauthenticated-remote-code-execution-in-microsoft-net-framework)
  - Context: Rapid7 reported that an unauthenticated attacker can send a specially crafted HTTP request to an affected ASP.NET application that uses runtime compilation, achieving code execution with web application permissions without user interaction. The attack surface is ASP.NET compilation-related endpoints accessible without authentication.

### Search Metadata

- CVEs: CVE-2026-142748
- Threat actors: Not specified
- ATT&CK tags: T1190, T1059
- Products: ASP.NET, .NET Framework, Microsoft IIS
- Platforms: Not specified
- Malware: Not specified
- Tools: Not specified
- Search tags: CVE-2026-142748, T1190, ASP.NET, .NET Framework, Microsoft IIS, T1059

### Relevant IOCs

No explicit IOCs were preserved for this detection.

### Metadata

- Readiness: requires environment mapping
- Platform: Microsoft Sentinel
- Analytic type: hunting
- Severity recommendation: medium
- MITRE ATT&CK: Initial Access: T1190 Exploit Public-Facing Application (medium); Execution: T1059 Command and Scripting Interpreter (high)

### Deployment Gates

- W3CIISLog requires the Azure Monitor IIS Logs connector or AMA IIS extension to be configured; not available by default.

**Required telemetry:**
- W3CIISLog

### KQL

```kql
let lookback = 1h;
let compilationPaths = dynamic(["aspnet_compiler", "Temporary ASP.NET Files", "_vti_bin", "WebResource.axd", "ScriptResource.axd"]);
let suspiciousRequests = W3CIISLog
    | where TimeGenerated >= ago(lookback)
    | where csMethod == "POST"
    | where scStatus between (500 .. 599)
    | where csUriStem has_any (compilationPaths) or csUriQuery has_any (compilationPaths)
    | summarize
        SuspiciousCount = count(),
        FirstSeen = min(TimeGenerated),
        LastSeen = max(TimeGenerated),
        Paths = make_set(csUriStem, 10),
        UserAgents = make_set(csUserAgent, 5)
        by cIp, sComputerName;
let successfulSources = W3CIISLog
    | where TimeGenerated >= ago(lookback)
    | where scStatus between (200 .. 299)
    | summarize SuccessCount = count() by cIp, sComputerName;
suspiciousRequests
| join kind=leftanti (
    successfulSources
) on cIp, sComputerName
| project
    FirstSeen,
    LastSeen,
    AttackerIP = cIp,
    IISHost = sComputerName,
    SuspiciousPostCount = SuspiciousCount,
    TargetPaths = Paths,
    UserAgents
| sort by SuspiciousPostCount desc, FirstSeen asc
```

### False Positives / Tuning / Risks / Caveats

**Expected false positives:**
- Vulnerability scanners and web application security testing tools that probe ASP.NET endpoints and never receive 2xx responses.
- Legitimate external API consumers whose requests always return non-2xx codes (e.g., 401, 403, 500) due to misconfiguration, which would pass the leftanti filter.
- Load balancer health checks that POST to ASP.NET endpoints and receive 5xx during maintenance windows.

**Tuning notes:**
- Review csUriStem values in W3CIISLog for the target environment and add application-specific compilation endpoint paths to compilationPaths.
- Add a SuspiciousCount >= 2 filter after baselining to reduce single-probe scanner noise.
- If the environment uses WAF or reverse proxy, cIp may reflect proxy IP rather than attacker IP; validate cIp field semantics against the IIS logging configuration.

**Risks / caveats:**
- W3CIISLog requires the Azure Monitor IIS Logs connector or AMA IIS extension to be configured; not available by default.
- csUriQuery field population depends on IIS logging configuration; if not enabled, query-string-based path matching will be incomplete.
- The leftanti join on successful 2xx responses as a proxy for unauthenticated access is a heuristic — IIS sites that serve no 2xx responses to any IP (e.g., API-only endpoints returning 3xx redirects) will incorrectly flag all source IPs.
- The compilationPaths list is based on known ASP.NET path fragments; environment-specific compilation endpoint paths may not be covered and should be added after reviewing IIS logs.

### Triage Runbook

**First 15 minutes:**
- Review FirstSeen, LastSeen, SuspiciousPostCount, TargetPaths, and UserAgents to understand the scope and pattern of the requests.
- Confirm whether the target IIS host actually exposes runtime compilation or the listed ASP.NET paths in this environment.
- Check whether the source IP has any successful 2xx interactions with the same host and whether the leftanti heuristic may be suppressing or misclassifying context.
- Look for correlated process execution, 5xx bursts, or other signs of exploitation on the same host around the same time.

**Evidence to collect:**
- Raw IIS log entries for the suspicious POSTs, including URI stem, query string, status code, source IP, and user agent.
- Application configuration or deployment notes showing whether runtime compilation or the referenced ASP.NET paths are expected.
- Any correlated server-side errors, exception logs, or application logs from the same time window.
- If available, process telemetry from the host to see whether the requests were followed by w3wp.exe child process creation.

**Pivot points:**
- W3CIISLog for the IIS host, source IP, and TargetPaths over a broader window to identify repeated probing.
- DeviceProcessEvents on the IIS host for w3wp.exe child processes near FirstSeen and LastSeen.
- Application logs or Windows Event Logs for ASP.NET runtime errors and compilation failures.
- DeviceNetworkEvents if a suspicious process was spawned and may have made outbound connections.

**Benign explanations:**
- Vulnerability scanners or web application testing tools probing ASP.NET endpoints without successful authentication.
- Misconfigured API clients or load balancer health checks that POST to endpoints and receive non-2xx responses.
- Legitimate application behavior where a protected or unavailable endpoint returns 500-series errors during maintenance or deployment.

**Escalation criteria:**
- Multiple suspicious POSTs target the same compilation-related endpoint from an external or untrusted IP range.
- The same host also shows w3wp.exe child process spawning, web shell indicators, or other post-exploitation behavior.
- The requests are accompanied by unusual user agents, repeated path variations, or evidence of deliberate probing across multiple endpoints.
- The application owner confirms the paths should not be publicly reachable or should require authentication.

**Containment actions:**
- Block or rate-limit the source IP at the WAF or perimeter if the traffic is clearly malicious and ongoing.
- Temporarily restrict access to the affected ASP.NET endpoint if business impact is acceptable and exploitation is suspected.
- Increase monitoring on the host and application until the activity stops or is explained.
- Preserve logs and configuration evidence before making changes.

**Closure criteria:**
- The requests are confirmed to be scanner or test traffic with no evidence of exploitation or follow-on activity.
- The target paths are documented as expected application behavior and the source is a known internal or approved tester.
- No correlated process execution, persistence, or outbound activity is found on the host.
- The alert is explained by maintenance or deployment activity and recorded for tuning or allowlisting.

<br/>
---
<br/>

## Detection 3: CVE-2026-142748 NemesIIS - Suspicious Child Process Spawned by IIS Worker Process Post-Exploitation

### Detection Opportunity

Attacker executes code with web application permissions on the server by causing w3wp.exe or aspnet_compiler.exe to spawn unexpected shell or network-capable child processes.

### Intelligence Context

- Rapid7: NemesIIS (CVE-2026-142748): Critical Unauthenticated Remote Code Execution In Microsoft .NET Framework — [https://www.rapid7.com/blog/post/etr-nemesiis-cve-2026-142748-critical-unauthenticated-remote-code-execution-in-microsoft-net-framework](https://www.rapid7.com/blog/post/etr-nemesiis-cve-2026-142748-critical-unauthenticated-remote-code-execution-in-microsoft-net-framework)
  - Context: Rapid7 reported that successful exploitation of CVE-2026-142748 results in code execution with the permissions of the web application process. Post-exploitation activity would manifest as unexpected child processes spawned by w3wp.exe or aspnet_compiler.exe, including shells or network utilities used for follow-on actions.

### Search Metadata

- CVEs: CVE-2026-142748
- Threat actors: Not specified
- ATT&CK tags: T1190, T1059
- Products: ASP.NET, .NET Framework, Microsoft IIS
- Platforms: Not specified
- Malware: Not specified
- Tools: Not specified
- Search tags: CVE-2026-142748, T1190, ASP.NET, .NET Framework, Microsoft IIS, T1059

### Relevant IOCs

No explicit IOCs were preserved for this detection.

### Metadata

- Readiness: production candidate
- Platform: Defender XDR
- Analytic type: scheduled_rule
- Severity recommendation: high
- MITRE ATT&CK: Initial Access: T1190 Exploit Public-Facing Application (medium); Execution: T1059 Command and Scripting Interpreter (high)

### Deployment Gates

- Defender for Endpoint file-event coverage must be confirmed on the target host population.

**Required telemetry:**
- DeviceProcessEvents, DeviceNetworkEvents

### KQL

```kql
let lookback = 1h;
let networkCorrelationWindow = 10m;
let iisParents = dynamic(["w3wp.exe", "aspnet_compiler.exe"]);
let shellProcesses = dynamic(["cmd.exe", "powershell.exe", "pwsh.exe", "cscript.exe", "wscript.exe", "mshta.exe", "certutil.exe", "bitsadmin.exe", "curl.exe", "wget.exe", "net.exe", "net1.exe", "whoami.exe", "ipconfig.exe", "nltest.exe"]);
let suspiciousSpawns = DeviceProcessEvents
    | where Timestamp >= ago(lookback)
    | where InitiatingProcessFileName in~ (iisParents)
    | where FileName in~ (shellProcesses)
    | project
        SpawnTime = Timestamp,
        DeviceName,
        AccountName,
        ParentProcess = InitiatingProcessFileName,
        InitiatingProcessCommandLine,
        ChildProcess = FileName,
        ProcessCommandLine,
        ProcessId,
        InitiatingProcessId;
let networkActivity = DeviceNetworkEvents
    | where Timestamp >= ago(lookback)
    | where InitiatingProcessFileName in~ (shellProcesses)
    | where ActionType == "ConnectionSuccess"
    | where RemoteIP !startswith "10."
        and RemoteIP !startswith "172.16."
        and RemoteIP !startswith "172.17."
        and RemoteIP !startswith "172.18."
        and RemoteIP !startswith "172.19."
        and RemoteIP !startswith "172.20."
        and RemoteIP !startswith "172.21."
        and RemoteIP !startswith "172.22."
        and RemoteIP !startswith "172.23."
        and RemoteIP !startswith "172.24."
        and RemoteIP !startswith "172.25."
        and RemoteIP !startswith "172.26."
        and RemoteIP !startswith "172.27."
        and RemoteIP !startswith "172.28."
        and RemoteIP !startswith "172.29."
        and RemoteIP !startswith "172.30."
        and RemoteIP !startswith "172.31."
        and RemoteIP !startswith "192.168."
        and RemoteIP != "127.0.0.1"
    | project
        NetTime = Timestamp,
        DeviceName,
        InitiatingProcessFileName,
        InitiatingProcessId,
        RemoteIP,
        RemotePort;
suspiciousSpawns
| join kind=leftouter (
    networkActivity
) on DeviceName,
    $left.ChildProcess == $right.InitiatingProcessFileName,
    $left.ProcessId == $right.InitiatingProcessId
| where isempty(NetTime) or (NetTime >= SpawnTime and NetTime <= SpawnTime + networkCorrelationWindow)
| project
    SpawnTime,
    DeviceName,
    AccountName,
    ParentProcess,
    InitiatingProcessCommandLine,
    ChildProcess,
    ProcessCommandLine,
    NetTime,
    OutboundIP = RemoteIP,
    OutboundPort = RemotePort
| sort by SpawnTime desc
```

### False Positives / Tuning / Risks / Caveats

**Expected false positives:**
- Legitimate ASP.NET applications that invoke cmd.exe or powershell.exe for report generation, file processing, or integration tasks.
- IIS-hosted DevOps or CI/CD endpoints that spawn shell processes as part of build or deployment pipelines.
- Monitoring agents or health check scripts that run under IIS application pool identity and spawn diagnostic utilities.

**Tuning notes:**
- Use ipv4_is_private(RemoteIP) function if available in the target Defender XDR KQL environment as a cleaner alternative to prefix enumeration for RFC 1918 exclusion.
- Add AccountName exclusions for known IIS application pool service accounts that legitimately spawn child processes.
- Review InitiatingProcessCommandLine values for w3wp.exe to identify application pool names associated with legitimate shell invocations and exclude them.
- Consider adding SHA256 to the projection if DeviceProcessEvents includes it, to enable hash-based threat intelligence lookups on spawned processes.

**Risks / caveats:**
- DeviceProcessEvents and DeviceNetworkEvents require Microsoft Defender for Endpoint onboarding on IIS hosts; not available without MDE licensing on those servers.
- The RFC 1918 exclusion uses prefix matching for 172.16.0.0/12 by enumerating all /24 prefixes in the 172.16-172.31 range; this is verbose but correct since KQL lacks native CIDR matching for this range without ipv4_is_private().
- ProcessId-based join precision depends on MDE telemetry capturing ProcessId consistently; in high-process-churn environments, ProcessId reuse within the lookback window could cause minor join inaccuracies.
- The 10-minute network correlation window may miss delayed outbound connections from long-running shell sessions; adjust based on observed attacker dwell patterns.

### Triage Runbook

**First 15 minutes:**
- Validate the parent process, child process, account, and spawn time in the alert and confirm whether the child process is expected for that application pool.
- Inspect the full process tree around the spawn to see whether the child process launched additional tools or scripts.
- Check for outbound connections from the child process and whether the destination is external or unusual for the server.
- Review recent IIS logs and server events for signs of exploitation, especially 5xx bursts, unusual POSTs, or endpoint probing.

**Evidence to collect:**
- Process tree for the IIS worker process, including InitiatingProcessCommandLine and any child/grandchild processes.
- DeviceNetworkEvents for the child process, including RemoteIP, RemotePort, and connection timing.
- DeviceFileEvents and DeviceRegistryEvents for any files dropped or persistence changes around the same time.
- IIS logs and application logs showing the requests that preceded the process spawn, if available.

**Pivot points:**
- DeviceProcessEvents for the host and parent process names w3wp.exe and aspnet_compiler.exe over the alert window.
- DeviceNetworkEvents for the child process name and ProcessId or InitiatingProcessId to identify outbound activity.
- DeviceFileEvents for the host to find dropped scripts, binaries, or web shells.
- W3CIISLog for the same host to correlate suspicious requests or 5xx responses before the process spawn.

**Benign explanations:**
- A legitimate ASP.NET application that uses shell commands for report generation, file conversion, or integration tasks.
- An IIS-hosted deployment or CI/CD workflow that intentionally launches command-line utilities under the application pool identity.
- Monitoring or diagnostic scripts run by an approved service account that happen to originate from the IIS worker process.

**Escalation criteria:**
- The child process is a known attacker utility or shell and there is no approved business reason for it to run from IIS.
- The child process makes external network connections or downloads additional payloads.
- You find evidence of web shell placement, persistence, credential theft, or lateral movement.
- The IIS host is internet-facing and there is corroborating evidence of exploitation in the web logs.

**Containment actions:**
- Isolate the host if the process activity appears malicious or if follow-on actions are still occurring.
- Terminate the suspicious child process only if containment is needed and evidence preservation has been addressed.
- Disable the affected application pool or remove public access to the vulnerable application while investigation continues.
- Block suspicious outbound destinations if they are clearly malicious and still reachable.

**Closure criteria:**
- The process is confirmed as a documented, approved application or maintenance action.
- No suspicious network, file, registry, or persistence activity is found beyond the initial spawn.
- The host shows no additional signs of exploitation and web logs do not support malicious requests.
- The alert is tied to a known deployment or admin workflow and added to an allowlist or tuning note.

<br/>
---
<br/>

## Detection 4: ClickFix Campaign - Malicious Browser Extension Written by Non-Browser Process

### Detection Opportunity

Malicious browser extension deployed as part of ClickFix campaign targeting cryptocurrency users, written to browser extension directories by non-browser or command-line processes.

### Intelligence Context

- Microsoft Security Blog: ClickFix campaign targets crypto users with AI coding agent — [https://www.microsoft.com/en-us/security/blog/2026/12/08/clickfix-campaign-targets-crypto-users-with-ai-coding-agent/](https://www.microsoft.com/en-us/security/blog/2026/12/08/clickfix-campaign-targets-crypto-users-with-ai-coding-agent/)
  - Context: Microsoft reported a ClickFix campaign targeting cryptocurrency users that deploys a malicious browser extension and abuses a legitimate AI coding agent to steal data. The extension deployment leaves file system artifacts in browser extension directories that can be detected when written by non-browser processes or via command-line invocation outside normal browser update paths.

### Search Metadata

- CVEs: Not specified
- Threat actors: Not specified
- ATT&CK tags: Not specified
- Products: browser extensions
- Platforms: Not specified
- Malware: Not specified
- Tools: Not specified
- Search tags: browser extensions

### Relevant IOCs

No explicit IOCs were preserved for this detection.

### Metadata

- Readiness: hunting-only
- Platform: Defender XDR
- Analytic type: hunting
- Severity recommendation: medium
- MITRE ATT&CK: Not mapped

### Deployment Gates

- Do not schedule yet; validate as an analyst-led hunt first.
- Defender for Endpoint file-event coverage must be confirmed on the target host population.

**Required telemetry:**
- DeviceFileEvents

### KQL

```kql
let lookback = 24h;
let browserProcesses = dynamic(["chrome.exe", "msedge.exe", "firefox.exe", "brave.exe", "opera.exe", "GoogleUpdate.exe", "MicrosoftEdgeUpdate.exe", "EdgeUpdate.exe", "BraveBrowserUpdate.exe"]);
let extensionPaths = dynamic([
    "\\AppData\\Local\\Google\\Chrome\\User Data\\",
    "\\AppData\\Local\\Microsoft\\Edge\\User Data\\",
    "\\AppData\\Roaming\\Mozilla\\Firefox\\Profiles\\"
]);
let suspiciousInstallers = dynamic(["cmd.exe", "powershell.exe", "pwsh.exe", "cscript.exe", "wscript.exe", "mshta.exe", "curl.exe", "wget.exe", "python.exe", "python3.exe", "node.exe", "bitsadmin.exe", "certutil.exe"]);
let knownBenignSystemProcesses = dynamic(["svchost.exe", "explorer.exe", "msiexec.exe", "TrustedInstaller.exe"]);
DeviceFileEvents
| where Timestamp >= ago(lookback)
| where ActionType in ("FileCreated", "FileModified")
| where FolderPath has_any (extensionPaths)
| where FolderPath has "Extensions"
| where FileName endswith ".js"
    or FileName endswith ".json"
    or FileName endswith ".crx"
    or FileName endswith ".xpi"
| where InitiatingProcessFileName !in~ (browserProcesses)
| where InitiatingProcessFileName !in~ (knownBenignSystemProcesses)
| where InitiatingProcessFileName in~ (suspiciousInstallers)
    or InitiatingProcessFileName !in~ (browserProcesses)
| project
    Timestamp,
    DeviceName,
    AccountUpn,
    ActionType,
    FileName,
    FolderPath,
    InstallerProcess = InitiatingProcessFileName,
    InstallerCommandLine = InitiatingProcessCommandLine,
    SHA256
| sort by Timestamp desc
```

### False Positives / Tuning / Risks / Caveats

**Expected false positives:**
- Enterprise software deployment tools (e.g., SCCM, Intune, PDQ Deploy) that push managed browser extensions by writing directly to extension directories.
- Browser extension management scripts run by IT administrators via PowerShell or cmd.exe.
- Developer workflows where node.exe or python.exe build and install browser extensions locally.
- Browser extension synchronization or backup tools that write to profile directories.

**Tuning notes:**
- Add enterprise software deployment process names (e.g., ccmexec.exe for SCCM, IntuneManagementExtension.exe) to the browserProcesses exclusion list to suppress managed extension deployment noise.
- Restrict FileName filter to .crx and .xpi only for a higher-fidelity signal targeting packed extension files, at the cost of missing staged multi-file drops.
- Consider adding a DeviceProcessEvents join to surface the full process tree above the installer process for additional context on how the installer was invoked.
- After initial hunting runs, promote to scheduled_rule by adding an AccountUpn exclusion list for known IT administrator accounts that legitimately deploy extensions.

**Risks / caveats:**
- DeviceFileEvents requires Microsoft Defender for Endpoint onboarding on endpoints; not available without MDE licensing.
- FolderPath population in DeviceFileEvents depends on MDE telemetry verbosity settings; AppData subdirectory paths may not be captured at all MDE coverage tiers.
- The extensionPaths list covers standard Windows user profile layouts only; non-standard browser installation paths or roaming profile configurations will not be detected.
- The suspiciousInstallers branch may miss novel delivery mechanisms that use legitimate but uncommon binaries not in the list.

### Triage Runbook

**First 15 minutes:**
- Identify the device, user account, installer process, and exact folder path from the alert fields.
- Check whether the writing process is a known enterprise tool, script, or developer workflow that legitimately manages browser extensions.
- Review the file type and contents if available, especially manifest.json, .crx, .xpi, or other extension artifacts.
- Look for related process activity on the same host such as downloads, script execution, browser launches, or credential theft behavior.

**Evidence to collect:**
- DeviceFileEvents for the extension directory write, including FileName, FolderPath, ActionType, SHA256, and InitiatingProcessCommandLine.
- DeviceProcessEvents for the installer process and its parent chain to determine how the write was initiated.
- Any browser-related process activity on the host around the same time, including extension installation or profile modification.
- If available, file hash reputation or threat intelligence results for SHA256 and any related downloaded files.

**Pivot points:**
- DeviceFileEvents for the same DeviceName and FolderPath to find other extension-related writes or modifications.
- DeviceProcessEvents for the installer process name and its parent process tree.
- DeviceNetworkEvents for the installer process to identify downloads or command-and-control activity.
- Browser or endpoint management logs if the environment uses managed extension deployment tools.

**Benign explanations:**
- Managed browser extension deployment by SCCM, Intune, PDQ Deploy, or another endpoint management platform.
- IT administrator scripts that install or update approved browser extensions for support or testing.
- Developer workflows that build or sideload extensions locally using node.exe, python.exe, or similar tools.
- Browser sync, backup, or profile migration tools that write extension files during legitimate user activity.

**Escalation criteria:**
- The writing process is an unexpected script, downloader, or command shell with no approved administrative purpose.
- The extension files are associated with a suspicious hash, unusual command line, or a user who should not be installing extensions.
- The host also shows credential theft, browser session abuse, or other ClickFix-related activity.
- Multiple endpoints show the same extension artifact or the same installer behavior, suggesting campaign spread.

**Containment actions:**
- Remove or quarantine the suspicious extension files if they are confirmed malicious and the browser profile is still active.
- Isolate the endpoint if there are signs of active credential theft, malicious scripting, or additional payload execution.
- Disable the user session or reset credentials if the extension is confirmed to be stealing browser data or tokens.
- Block the associated file hash or delivery mechanism if it is clearly malicious and repeatable.

**Closure criteria:**
- The file write is confirmed to be a managed deployment, approved admin action, or legitimate developer workflow.
- The extension artifact is benign after review and no related suspicious process or network activity is found.
- No other endpoints show the same malicious extension or installer behavior.
- The event is documented and the relevant process or account is added to an allowlist if appropriate.

<br/>
---
<br/>

## Recommended Next Actions

### Pre-Deployment Checklist by Dependency Type

**Telemetry availability:**
- CVE-2026-142748 NemesIIS - IIS 500 Error Followed by w3wp.exe Child Process Spawn: W3CIISLog requires the Azure Monitor IIS Logs connector or AMA-based IIS log collection to be configured; it is not available by default in all Sentinel deployments.
- CVE-2026-142748 NemesIIS - Anomalous HTTP POST to ASP.NET Compilation Endpoints from Unauthenticated Sources: W3CIISLog requires the Azure Monitor IIS Logs connector or AMA IIS extension to be configured; not available by default.

**Other deployment dependency:**
- CVE-2026-142748 NemesIIS - IIS 500 Error Followed by w3wp.exe Child Process Spawn: Defender for Endpoint file-event coverage must be confirmed on the target host population.
- CVE-2026-142748 NemesIIS - Suspicious Child Process Spawned by IIS Worker Process Post-Exploitation: Defender for Endpoint file-event coverage must be confirmed on the target host population.
- ClickFix Campaign - Malicious Browser Extension Written by Non-Browser Process: Defender for Endpoint file-event coverage must be confirmed on the target host population.

**Schema / correlation keys:**
- ClickFix Campaign - Malicious Browser Extension Written by Non-Browser Process: Do not schedule yet; validate as an analyst-led hunt first.

**Shared-table notes:**
- W3CIISLog: shared by CVE-2026-142748 NemesIIS - IIS 500 Error Followed by w3wp.exe Child Process Spawn; CVE-2026-142748 NemesIIS - Anomalous HTTP POST to ASP.NET Compilation Endpoints from Unauthenticated Sources
- DeviceProcessEvents: shared by CVE-2026-142748 NemesIIS - IIS 500 Error Followed by w3wp.exe Child Process Spawn; CVE-2026-142748 NemesIIS - Suspicious Child Process Spawned by IIS Worker Process Post-Exploitation

### Sequenced Deployment Plan

1. Start with production candidates that have no gate-level blockers: CVE-2026-142748 NemesIIS - Suspicious Child Process Spawned by IIS Worker Process Post-Exploitation.
2. Resolve environment-mapping detections next: CVE-2026-142748 NemesIIS - IIS 500 Error Followed by w3wp.exe Child Process Spawn; CVE-2026-142748 NemesIIS - Anomalous HTTP POST to ASP.NET Compilation Endpoints from Unauthenticated Sources.
3. Keep hunting-only detections in analyst-led mode until their promotion criteria are met: ClickFix Campaign - Malicious Browser Extension Written by Non-Browser Process.

### Hunting Agenda and Promotion Criteria

- ClickFix Campaign - Malicious Browser Extension Written by Non-Browser Process: Do not schedule yet; validate as an analyst-led hunt first.; baseline expected benign activity and define an alert-volume threshold; prove correlation keys join correctly on real tenant telemetry.
- CVE-2026-142748 NemesIIS - IIS 500 Error Followed by w3wp.exe Child Process Spawn: W3CIISLog requires the Azure Monitor IIS Logs connector or AMA-based IIS log collection to be configured; it is not available by default in all Sentinel deployments.; baseline expected benign activity and define an alert-volume threshold; prove correlation keys join correctly on real tenant telemetry.
- CVE-2026-142748 NemesIIS - Anomalous HTTP POST to ASP.NET Compilation Endpoints from Unauthenticated Sources: W3CIISLog requires the Azure Monitor IIS Logs connector or AMA IIS extension to be configured; not available by default.; prove correlation keys join correctly on real tenant telemetry.

### Unique Blind Spot Callout

No unique blind spot was isolated beyond the detection-specific gates above.

<br/>
---
<br/>

_Generated by DevSecOpsDadAttack threat intelligence and detection engineering. Validate detections before deployment._
