---
layout: post
title: "Detection Engineering Brief - Wednesday, December 9, 2026"
subtitle: "Threat intelligence translated into detection engineering action."
date: 2026-12-09
author: DevSecOpsDad
tags:
  - detection-engineering
  - kql
  - CVE-2026-142748
  - T1190
  - T1059
  - .NET Framework
  - ASP.NET
  - Microsoft .NET Framework
---

## Detection Engineering Summary

This brief produced 3 detection candidates.

1 production candidate, 1 hunting-only, 1 require environment mapping, and 0 rejected.

3 detections include KQL. 3 include ATT&CK mappings. 3 include triage guidance.

Search metadata extracted for this run includes: CVE-2026-142748, T1190, T1059, .NET Framework, ASP.NET, Microsoft .NET Framework.

No explicit IOCs were preserved for this run.

Deployment blockers or scheduling gates were identified for: CVE-2026-142748 NemesIIS - Suspicious File Write by IIS AppPool Identity Following w3wp Execution; CVE-2026-142748 NemesIIS - Anomalous HTTP POST to ASP.NET Compilation Endpoints from External IPs.

Detection candidates were derived from recent cybersecurity reporting, operational threat research, RSS intelligence feeds, and related detection engineering sources.

<br/>
---
<br/>

## Detection 1: CVE-2026-142748 NemesIIS - IIS Worker Process Spawning Suspicious Child Process

### Detection Opportunity

IIS worker process (w3wp.exe) spawning unexpected child processes such as cmd.exe or powershell.exe, indicating post-exploitation code execution via CVE-2026-142748 ASP.NET runtime compilation vulnerability.

### Intelligence Context

- Rapid7: NemesIIS (CVE-2026-142748): Critical Unauthenticated Remote Code Execution In Microsoft .NET Framework — [https://www.rapid7.com/blog/post/etr-nemesiis-cve-2026-142748-critical-unauthenticated-remote-code-execution-in-microsoft-net-framework](https://www.rapid7.com/blog/post/etr-nemesiis-cve-2026-142748-critical-unauthenticated-remote-code-execution-in-microsoft-net-framework)
  - Context: Rapid7 reported that CVE-2026-142748 allows an unauthenticated attacker to exploit the ASP.NET runtime compilation pipeline via a crafted HTTP request, resulting in code execution under the web application's IIS AppPool identity. Post-exploitation manifests as unexpected child processes spawned by w3wp.exe.

### Search Metadata

- CVEs: CVE-2026-142748
- Threat actors: Not specified
- ATT&CK tags: T1190, T1059
- Products: .NET Framework, ASP.NET
- Platforms: Microsoft .NET Framework
- Malware: Not specified
- Tools: Not specified
- Search tags: CVE-2026-142748, T1190, T1059, .NET Framework, ASP.NET, Microsoft .NET Framework

### Relevant IOCs

No explicit IOCs were preserved for this detection.

### Metadata

- Readiness: production candidate
- Platform: Defender XDR
- Analytic type: scheduled_rule
- Severity recommendation: high
- MITRE ATT&CK: Initial Access: T1190 Exploit Public-Facing Application (high)

### Deployment Gates

- Defender for Endpoint file-event coverage must be confirmed on the target host population.

**Required telemetry:**
- DeviceProcessEvents

### KQL

```kql
DeviceProcessEvents
| where Timestamp > ago(1d)
| where InitiatingProcessFileName =~ "w3wp.exe"
| where FileName in~ (
    "cmd.exe",
    "powershell.exe",
    "pwsh.exe",
    "wscript.exe",
    "cscript.exe",
    "mshta.exe",
    "certutil.exe",
    "bitsadmin.exe",
    "rundll32.exe"
)
| project
    Timestamp,
    DeviceName,
    AccountName,
    AccountDomain,
    InitiatingProcessFileName,
    InitiatingProcessCommandLine,
    InitiatingProcessParentFileName,
    InitiatingProcessId,
    FileName,
    FolderPath,
    ProcessCommandLine,
    ProcessId
| order by Timestamp desc
```

### False Positives / Tuning / Risks / Caveats

**Expected false positives:**
- Legitimate administrative scripts or monitoring agents that invoke cmd.exe or powershell.exe from IIS worker processes in development or staging environments.
- Application health-check or deployment automation that shells out from w3wp.exe as part of normal operations.
- certutil.exe or bitsadmin.exe invoked by legitimate application code for certificate operations or file downloads.

**Tuning notes:**
- Add a DeviceName filter against a watchlist or dynamic group of IIS servers to reduce scope to relevant hosts.
- Consider suppressing alerts where ProcessCommandLine matches known-good patterns specific to the environment (e.g., specific health-check scripts).
- If pwsh.exe is not present in the environment, it can be removed from the child process list to reduce false positives from PowerShell 7 installations.

**Risks / caveats:**
- Defender for Endpoint must be onboarded on IIS-hosting Windows servers and process creation telemetry must be enabled; if MDE is not deployed on web servers, DeviceProcessEvents will return no results for those hosts.
- Environments with high w3wp.exe activity across many application pools may generate volume; scoping DeviceName to known IIS server inventory will reduce noise.
- The 1-day lookback window may miss exploitation that occurred before the rule was deployed; initial hunting should use a longer window.
- rundll32.exe and certutil.exe may have legitimate invocations from certain ASP.NET applications; baseline before alerting on those specific binaries.

### Triage Runbook

**First 15 minutes:**
- Identify the host, application pool identity, and exact child process command line; treat cmd.exe, powershell.exe, pwsh.exe, wscript.exe, cscript.exe, mshta.exe, certutil.exe, bitsadmin.exe, and rundll32.exe as high-risk unless clearly explained.
- Check whether the parent w3wp.exe instance is tied to a public-facing IIS server and whether the timing aligns with recent inbound web requests or other suspicious web activity.
- Review the child process tree for follow-on actions such as network connections, file writes, scheduled task creation, service creation, or additional process spawning.
- Validate whether the account is a normal IIS AppPool identity and whether the command line matches a known deployment, health-check, or monitoring script.
- If the child process is interactive or clearly attacker-like and no approved admin activity explains it, escalate immediately as likely compromise.

**Evidence to collect:**
- DeviceName, Timestamp, AccountName, AccountDomain, InitiatingProcessFileName, InitiatingProcessCommandLine, InitiatingProcessParentFileName, InitiatingProcessId, FileName, FolderPath, ProcessCommandLine, and ProcessId from the alert.
- Any preceding and subsequent process events on the same host for the same w3wp.exe instance, especially network utilities, script hosts, archive tools, or credential access tools.
- Recent IIS or web access logs for the same host and time window to identify the source IP, URI, and request pattern that preceded the process spawn.
- Any file creation or modification events associated with the spawned process, especially in temp, system, ProgramData, or user profile paths.
- Host inventory context showing whether the server is production, staging, or development and whether the application is expected to execute scripts from IIS.

**Pivot points:**
- DeviceProcessEvents for the same DeviceName and a wider time window to reconstruct the full process tree around w3wp.exe.
- DeviceNetworkEvents for the same DeviceName and ProcessId to identify outbound connections made by the spawned child process.
- DeviceFileEvents for the same DeviceName and ProcessId to find dropped payloads, scripts, or modified web content.
- W3CIISLog or equivalent IIS access logs to correlate the alert time with suspicious POST requests, source IPs, and URI paths.
- DeviceLogonEvents and DeviceRegistryEvents if available, to look for persistence or lateral movement after the initial spawn.

**Benign explanations:**
- A legitimate deployment, health-check, or monitoring script invoked from the web application under the AppPool identity.
- Administrative automation or a custom application feature that shells out to cmd.exe or PowerShell from IIS in a development or staging environment.
- Legitimate use of certutil.exe or bitsadmin.exe by application code for certificate handling or file transfer tasks.
- PowerShell 7 or other approved tooling installed on the server and used by a known maintenance workflow.

**Escalation criteria:**
- The child process is an interactive shell or script host with no documented business justification.
- The spawned process performs network activity, writes files outside the web root, or launches additional suspicious processes.
- The IIS server is internet-facing and the alert coincides with suspicious or unauthenticated web requests.
- Multiple w3wp.exe instances or multiple hosts show the same pattern, suggesting active exploitation at scale.

**Containment actions:**
- If the activity is confirmed or strongly suspected to be malicious, isolate the host from the network using your endpoint containment process.
- Preserve volatile evidence before rebooting or terminating processes, including process tree, command lines, and active network connections.
- Disable or recycle the affected application pool only if it is necessary to stop ongoing exploitation and business impact is understood.
- Block the source IPs or web request patterns at the edge if they are clearly malicious and still active.

**Closure criteria:**
- The child process is confirmed to be part of an approved administrative or application workflow and no other suspicious follow-on activity is present.
- No suspicious network, file, registry, or persistence activity is found for the same host and time window.
- The IIS server is confirmed to be a non-production test system where the behavior is expected and documented.
- The alert is attributable to a known-good script or monitoring agent and the process command line matches the approved baseline.

<br/>
---
<br/>

## Detection 2: CVE-2026-142748 NemesIIS - Suspicious File Write by IIS AppPool Identity Following w3wp Execution

### Detection Opportunity

Code executed under IIS AppPool identity writing files outside expected web root directories, consistent with post-exploitation activity following CVE-2026-142748 exploitation of the ASP.NET runtime compilation pipeline.

### Intelligence Context

- Rapid7: NemesIIS (CVE-2026-142748): Critical Unauthenticated Remote Code Execution In Microsoft .NET Framework — [https://www.rapid7.com/blog/post/etr-nemesiis-cve-2026-142748-critical-unauthenticated-remote-code-execution-in-microsoft-net-framework](https://www.rapid7.com/blog/post/etr-nemesiis-cve-2026-142748-critical-unauthenticated-remote-code-execution-in-microsoft-net-framework)
  - Context: Rapid7 reported that code executed via CVE-2026-142748 runs with the permissions of the web application's IIS AppPool identity. Post-exploitation activity under this identity writing files to sensitive system paths outside the web root is a strong indicator of adversary action following successful exploitation.

### Search Metadata

- CVEs: CVE-2026-142748
- Threat actors: Not specified
- ATT&CK tags: T1190, T1059
- Products: .NET Framework, ASP.NET
- Platforms: Microsoft .NET Framework
- Malware: Not specified
- Tools: Not specified
- Search tags: CVE-2026-142748, T1190, T1059, .NET Framework, ASP.NET, Microsoft .NET Framework

### Relevant IOCs

No explicit IOCs were preserved for this detection.

### Metadata

- Readiness: hunting-only
- Platform: Defender XDR
- Analytic type: hunting
- Severity recommendation: high
- MITRE ATT&CK: Initial Access: T1190 Exploit Public-Facing Application (high)

### Deployment Gates

- Do not schedule yet; validate as an analyst-led hunt first.

**Required telemetry:**
- DeviceProcessEvents, DeviceFileEvents

### KQL

```kql
let lookback = 1h;
let iis_hosts =
    DeviceProcessEvents
    | where Timestamp > ago(lookback)
    | where InitiatingProcessFileName =~ "w3wp.exe"
    | distinct DeviceName;
DeviceFileEvents
| where Timestamp > ago(lookback)
| where DeviceName in (iis_hosts)
| where AccountName startswith "IIS APPPOOL"
| where ActionType in ("FileCreated", "FileModified")
| where FolderPath !startswith @"C:\inetpub"
| where FolderPath matches regex @"(?i)(\\windows\\system32|\\windows\\temp|\\users\\|\\programdata\\)"
| project
    Timestamp,
    DeviceName,
    AccountName,
    AccountDomain,
    InitiatingProcessFileName,
    InitiatingProcessCommandLine,
    FileName,
    FolderPath,
    ActionType,
    SHA256,
    FileSize
| order by Timestamp desc
```

### False Positives / Tuning / Risks / Caveats

**Expected false positives:**
- Legitimate ASP.NET applications that write temporary files to Windows Temp directories as part of normal operation.
- Application deployment or update processes running under AppPool identity that write to ProgramData.
- Logging frameworks or diagnostic tools that write to user profile paths under the AppPool identity.

**Tuning notes:**
- Validate that AccountName in DeviceFileEvents for AppPool processes appears as 'IIS APPPOOL\<name>' before relying on the startswith filter.
- If the web root is not C:\inetpub, update the FolderPath exclusion prefix to match the actual path.
- Consider adding a file extension filter (e.g., .exe, .dll, .ps1, .bat, .vbs) to reduce noise from legitimate temporary file writes.
- For scheduling, extend the lookback window and consider using a join with a time delta tolerance rather than a shared DeviceName lookup to improve correlation accuracy.

**Risks / caveats:**
- Defender for Endpoint must be onboarded on IIS-hosting Windows servers; DeviceFileEvents will not contain AppPool file write activity if MDE is not deployed on those hosts.
- The AccountName representation of IIS AppPool identities in DeviceFileEvents may differ from the 'IIS APPPOOL\' prefix depending on MDE sensor version and Windows IIS configuration; this filter must be validated against actual telemetry before the query produces meaningful results.
- The AccountName startswith 'IIS APPPOOL' filter must be validated against actual DeviceFileEvents telemetry in the target environment before this query is relied upon; MDE may represent AppPool identities differently.
- The FolderPath exclusion assumes the web root is C:\inetpub; environments with non-standard web root paths will produce false positives for legitimate web application file writes.

### Triage Runbook

**First 15 minutes:**
- Confirm the exact file path, file name, action type, and SHA256 for each write event and determine whether the path is outside the normal web root or application temp location.
- Check whether the write occurred under an IIS AppPool identity and whether the initiating w3wp.exe process is associated with a public-facing server.
- Look for companion process activity from the same host around the same time, especially shells, script hosts, archive tools, or download utilities.
- Assess whether the file is executable, script-based, web-accessible, or a known persistence mechanism such as a DLL, EXE, PS1, BAT, VBS, or ASPX file.
- If the file is suspicious and not part of a documented deployment or application update, escalate as likely compromise and preserve the file hash and path.

**Evidence to collect:**
- DeviceName, Timestamp, AccountName, AccountDomain, InitiatingProcessFileName, InitiatingProcessCommandLine, FileName, FolderPath, ActionType, SHA256, and FileSize from the alert.
- The full file path and whether it resides in system directories, temp directories, ProgramData, user profiles, or other non-web-root locations.
- Any related DeviceProcessEvents for the same host and time window to identify the process that created the file and any subsequent execution of that file.
- Any DeviceNetworkEvents tied to the same host and time window to determine whether the host communicated with external infrastructure after the write.
- IIS access logs or web telemetry that show the request pattern preceding the file write, if available.

**Pivot points:**
- DeviceFileEvents for the same DeviceName and SHA256 to find additional writes, renames, or deletions of the same artifact.
- DeviceProcessEvents for the same DeviceName to identify whether the written file was later executed or spawned by w3wp.exe or another process.
- DeviceNetworkEvents for the same DeviceName to identify outbound connections after the file write.
- DeviceRegistryEvents for the same host to look for persistence changes if the written file is part of a startup or service mechanism.
- W3CIISLog or web server logs to correlate the file write with suspicious inbound requests.

**Benign explanations:**
- A legitimate application deployment or update process writing files under an AppPool identity.
- Normal ASP.NET runtime or logging behavior writing temporary files to approved directories outside the web root.
- Diagnostic or logging frameworks writing to ProgramData or user profile paths as part of expected application behavior.
- A development or staging environment where the application intentionally writes generated content to system or temp locations.

**Escalation criteria:**
- The file is written to a sensitive or unusual path such as system directories, temp, ProgramData, or a user profile and is not part of a known workflow.
- The file is executable, script-based, or web-accessible and appears to be a payload, web shell, or persistence artifact.
- The same host also shows suspicious child processes from w3wp.exe, outbound connections, or additional file writes.
- Multiple suspicious file writes occur under the AppPool identity or across multiple IIS hosts.

**Containment actions:**
- If malicious file creation is confirmed or strongly suspected, isolate the host from the network.
- Quarantine or preserve the suspicious file for analysis before deletion, if your process allows safe collection.
- Disable or recycle the affected application pool only if needed to stop ongoing malicious writes or execution.
- Block known malicious source IPs or web request patterns if they are still active and tied to the write activity.

**Closure criteria:**
- The file path and file type are confirmed as expected for a documented application deployment or runtime behavior.
- The SHA256 matches a known-good artifact or approved software package.
- No suspicious execution, persistence, or network activity is associated with the file write.
- The AppPool identity and target directory are validated as normal for the application and environment.

<br/>
---
<br/>

## Detection 3: CVE-2026-142748 NemesIIS - Anomalous HTTP POST to ASP.NET Compilation Endpoints from External IPs

### Detection Opportunity

Unauthenticated external HTTP POST requests targeting ASP.NET runtime compilation endpoints returning HTTP 200, consistent with exploitation attempts against CVE-2026-142748.

### Intelligence Context

- Rapid7: NemesIIS (CVE-2026-142748): Critical Unauthenticated Remote Code Execution In Microsoft .NET Framework — [https://www.rapid7.com/blog/post/etr-nemesiis-cve-2026-142748-critical-unauthenticated-remote-code-execution-in-microsoft-net-framework](https://www.rapid7.com/blog/post/etr-nemesiis-cve-2026-142748-critical-unauthenticated-remote-code-execution-in-microsoft-net-framework)
  - Context: Rapid7 reported that CVE-2026-142748 is triggered by a specially crafted HTTP request sent by an unauthenticated attacker targeting the ASP.NET runtime compilation pipeline. Successful exploitation returns HTTP 200 and results in code execution.

### Search Metadata

- CVEs: CVE-2026-142748
- Threat actors: Not specified
- ATT&CK tags: T1190
- Products: .NET Framework, ASP.NET
- Platforms: Microsoft .NET Framework
- Malware: Not specified
- Tools: Not specified
- Search tags: CVE-2026-142748, T1190, .NET Framework, ASP.NET, Microsoft .NET Framework

### Relevant IOCs

No explicit IOCs were preserved for this detection.

### Metadata

- Readiness: requires environment mapping
- Platform: Microsoft Sentinel
- Analytic type: hunting
- Severity recommendation: high
- MITRE ATT&CK: Initial Access: T1190 Exploit Public-Facing Application (high)

### Deployment Gates

- The csUriStem, csMethod, scStatus, and cIP fields must be enabled in the IIS W3C logging configuration on each server; if these fields are not selected in the IIS logging settings, they will be null in the ingested data.

**Required telemetry:**
- W3CIISLog

### KQL

```kql
W3CIISLog
| where TimeGenerated > ago(24h)
| where csMethod =~ "POST"
| where scStatus == 200
| where isnotempty(cIP)
| where not(cIP matches regex @"^[0-9a-fA-F:]+:[0-9a-fA-F:]+")
| where ipv4_is_private(cIP) == false
| where csUriStem matches regex @"(?i)(\.aspx|WebResource\.axd|ScriptResource\.axd|compilation)"
| project
    TimeGenerated,
    sComputerName,
    sSiteName,
    cIP,
    csMethod,
    csUriStem,
    csUriQuery,
    scStatus,
    scBytes,
    csBytes,
    csUserAgent,
    csReferer,
    TimeTaken
| order by TimeGenerated desc
```

### False Positives / Tuning / Risks / Caveats

**Expected false positives:**
- Legitimate external users submitting forms or uploading content to .aspx pages that return HTTP 200.
- CDN or reverse proxy health checks that POST to ASP.NET endpoints from external IP ranges.
- Automated vulnerability scanners from security teams that POST to web application endpoints.
- WebResource.axd and ScriptResource.axd are standard ASP.NET resource handler endpoints that receive legitimate POST requests from browsers.

**Tuning notes:**
- Once the specific ASP.NET compilation endpoint path exploited by CVE-2026-142748 is confirmed from threat intelligence or incident response findings, narrow the csUriStem regex to that exact path.
- Add a csUserAgent filter to prioritize requests with empty, null, or known exploit-framework user-agent strings: extend the query with '| where isempty(csUserAgent) or csUserAgent in ("curl", "python-requests", "-")' as a starting point.
- If IIS is behind a reverse proxy, configure IIS to log the X-Forwarded-For header and use that field instead of cIP for source IP analysis.
- Consider adding a volume threshold (e.g., summarize count() by cIP and filter on count > 5) to surface scanning behavior rather than single-request exploitation attempts.

**Risks / caveats:**
- W3CIISLog requires the Microsoft Sentinel IIS logs data connector to be enabled and IIS W3C extended logging to be configured on the target servers; if this connector is not deployed, the table will not exist or will be empty.
- The cIP field in W3CIISLog may contain IPv6 addresses or X-Forwarded-For values depending on IIS configuration and reverse proxy placement; ipv4_is_private() will not correctly classify IPv6 addresses and may fail or return unexpected results for those rows.
- The csUriStem, csMethod, scStatus, and cIP fields must be enabled in the IIS W3C logging configuration on each server; if these fields are not selected in the IIS logging settings, they will be null in the ingested data.
- The csUriStem regex targets generic ASP.NET endpoint patterns; the specific URL path exploited by CVE-2026-142748 is not confirmed in current public reporting and may differ from these patterns, reducing detection precision.

### Triage Runbook

**First 15 minutes:**
- Review the source IP, user agent, URI stem, query string, and response details to determine whether the request looks like a scanner, exploit attempt, or normal user traffic.
- Check whether the target server is internet-facing and whether the request hit a known ASP.NET resource or compilation-related endpoint.
- Look for follow-on signs of compromise on the same host, including w3wp.exe spawning shells, file writes, or outbound connections shortly after the request.
- Compare the request pattern against known application behavior, especially if the endpoint is used by forms, uploads, or browser-driven ASP.NET resources.
- If the request is from an external IP and there is any evidence of post-request execution or file activity, escalate immediately.

**Evidence to collect:**
- TimeGenerated, sComputerName, sSiteName, cIP, csMethod, csUriStem, csUriQuery, scStatus, scBytes, csBytes, csUserAgent, csReferer, and TimeTaken from the alert.
- The full IIS access log context around the request, including adjacent requests from the same source IP and to the same site.
- Any process events on the target host within a short window after the request, especially w3wp.exe child processes or unusual command lines.
- Any file creation or modification events on the target host that occurred after the request and before the alert time window ended.
- Host role information showing whether the server is production, staging, or development and whether the endpoint is expected to receive external POSTs.

**Pivot points:**
- W3CIISLog for the same source IP, site, and URI stem over a wider time window to identify repeated attempts or scanning behavior.
- DeviceProcessEvents for the same sComputerName to identify post-request process spawning by w3wp.exe.
- DeviceFileEvents for the same host to look for dropped files or modified web content after the request.
- DeviceNetworkEvents for the same host to identify outbound connections after the suspicious POST.
- Threat intelligence or proxy logs, if available, to determine whether the source IP is associated with scanning or exploit activity.

**Benign explanations:**
- A legitimate user submitting a form or uploading content to an ASP.NET page that returns HTTP 200.
- A CDN, reverse proxy, or health-check system posting to the application as part of normal operation.
- An internal or authorized security scan that originated from an external-looking IP range.
- Standard browser traffic to ASP.NET resource handlers such as WebResource.axd or ScriptResource.axd.

**Escalation criteria:**
- The source IP is external and the request is followed by suspicious process spawning, file writes, or outbound connections on the server.
- The URI stem or query string matches a known exploit pattern or unusual compilation-related path.
- Multiple POSTs from the same source IP or across multiple IIS hosts indicate active probing or exploitation.
- The server is internet-facing and there is no business justification for the request pattern.

**Containment actions:**
- If exploitation is suspected and the server shows post-request compromise indicators, isolate the host from the network.
- Block the source IP or offending request pattern at the edge if the activity is ongoing and clearly malicious.
- Preserve IIS logs and host telemetry before making disruptive changes.
- If needed to stop active exploitation, temporarily disable the affected site or application pool after coordinating with service owners.

**Closure criteria:**
- The request is confirmed as legitimate application traffic, a known health check, or an approved security test.
- No suspicious process, file, or network activity is found on the host after the request.
- The source IP and user agent are validated as belonging to a trusted service or expected client population.
- The URI and request pattern are consistent with normal ASP.NET behavior and not with exploitation.

<br/>
---
<br/>

## Recommended Next Actions

### Pre-Deployment Checklist by Dependency Type

**Other deployment dependency:**
- CVE-2026-142748 NemesIIS - IIS Worker Process Spawning Suspicious Child Process: Defender for Endpoint file-event coverage must be confirmed on the target host population.

**Schema / correlation keys:**
- CVE-2026-142748 NemesIIS - Suspicious File Write by IIS AppPool Identity Following w3wp Execution: Do not schedule yet; validate as an analyst-led hunt first.
- CVE-2026-142748 NemesIIS - Anomalous HTTP POST to ASP.NET Compilation Endpoints from External IPs: The csUriStem, csMethod, scStatus, and cIP fields must be enabled in the IIS W3C logging configuration on each server; if these fields are not selected in the IIS logging settings, they will be null in the ingested data.

**Shared-table notes:**
- DeviceProcessEvents: shared by CVE-2026-142748 NemesIIS - IIS Worker Process Spawning Suspicious Child Process; CVE-2026-142748 NemesIIS - Suspicious File Write by IIS AppPool Identity Following w3wp Execution

### Sequenced Deployment Plan

1. Start with production candidates that have no gate-level blockers: CVE-2026-142748 NemesIIS - IIS Worker Process Spawning Suspicious Child Process.
2. Resolve environment-mapping detections next: CVE-2026-142748 NemesIIS - Anomalous HTTP POST to ASP.NET Compilation Endpoints from External IPs.
3. Keep hunting-only detections in analyst-led mode until their promotion criteria are met: CVE-2026-142748 NemesIIS - Suspicious File Write by IIS AppPool Identity Following w3wp Execution.

### Hunting Agenda and Promotion Criteria

- CVE-2026-142748 NemesIIS - Suspicious File Write by IIS AppPool Identity Following w3wp Execution: Do not schedule yet; validate as an analyst-led hunt first.; baseline expected benign activity and define an alert-volume threshold; prove correlation keys join correctly on real tenant telemetry.
- CVE-2026-142748 NemesIIS - Anomalous HTTP POST to ASP.NET Compilation Endpoints from External IPs: The csUriStem, csMethod, scStatus, and cIP fields must be enabled in the IIS W3C logging configuration on each server; if these fields are not selected in the IIS logging settings, they will be null in the ingested data.; baseline expected benign activity and define an alert-volume threshold.

### Unique Blind Spot Callout

No unique blind spot was isolated beyond the detection-specific gates above.

<br/>
---
<br/>

_Generated by DevSecOpsDadAttack threat intelligence and detection engineering. Validate detections before deployment._
