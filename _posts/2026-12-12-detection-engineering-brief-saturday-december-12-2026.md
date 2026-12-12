---
layout: post
title: "Detection Engineering Brief - Saturday, December 12, 2026"
subtitle: "Threat intelligence translated into detection engineering action."
date: 2026-12-12
author: DevSecOpsDad
tags:
  - detection-engineering
  - kql
  - CVE-2026-142748
  - T1190
  - T1059
  - ASP.NET
  - .NET Framework
  - IIS
  - Windows
  - CVE-2026-105519
  - Microsoft Defender
  - Secret Blizzard
  - ShadowWraith
  - FrostyMorph
  - .NET
  - T1505.003
  - T1505
  - T1021
  - T1087
  - T1547.001
  - T1053.005
  - T1547
  - T1053
---

## Detection Engineering Summary

This brief produced 5 detection candidates.

3 production candidates, 2 hunting-only, 0 require environment mapping, and 0 rejected.

5 detections include KQL. 5 include ATT&CK mappings. 5 include triage guidance.

Search metadata extracted for this run includes: CVE-2026-142748, T1190, T1059, ASP.NET, .NET Framework, IIS, Windows, CVE-2026-105519, Microsoft Defender, Secret Blizzard, ShadowWraith, FrostyMorph, .NET, T1505.003, T1505, T1021, T1087, T1547.001, T1053.005, T1547, ....

No explicit IOCs were preserved for this run.

Deployment blockers or scheduling gates were identified for: NemesIIS - Post-Exploitation Lateral Movement Following IIS Worker Process Anomaly; Secret Blizzard - .NET Implant Persistence via Registry Run Key Modification.

Detection candidates were derived from recent cybersecurity reporting, operational threat research, RSS intelligence feeds, and related detection engineering sources.

<br/>
---
<br/>

## Detection 1: NemesIIS - IIS Worker Process Spawning Command Shell for Reconnaissance

### Detection Opportunity

IIS worker process (w3wp.exe) spawning cmd.exe or powershell.exe for reconnaissance following active exploitation of CVE-2026-142748

### Intelligence Context

- Rapid7: Exploit-Agnostic WebShell Detections: How Rapid7 Caught NemesIIS (CVE-2026-142748) on Day Zero — [https://www.rapid7.com/blog/post/ra-exploit-agnostic-webshell-detections-how-rapid7-caught-nemesiis-cve-2026-142748-on-day-zero](https://www.rapid7.com/blog/post/ra-exploit-agnostic-webshell-detections-how-rapid7-caught-nemesiis-cve-2026-142748-on-day-zero)
  - Context: Rapid7 observed active exploitation of CVE-2026-142748 across customer environments. A named detection 'Webshell - IIS Spawns CMD For Reconnaissance' surfaced, confirming w3wp.exe spawning cmd.exe as a direct post-exploitation indicator.

### Search Metadata

- CVEs: CVE-2026-142748
- Threat actors: Not specified
- ATT&CK tags: T1190, T1059, T1505.003, T1505
- Products: ASP.NET, .NET Framework, IIS
- Platforms: Windows
- Malware: Not specified
- Tools: Not specified
- Search tags: CVE-2026-142748, T1190, T1059, ASP.NET, .NET Framework, IIS, Windows, T1505.003, T1505

### Relevant IOCs

No explicit IOCs were preserved for this detection.

### Metadata

- Readiness: production candidate
- Platform: Both
- Analytic type: scheduled_rule
- Severity recommendation: high
- MITRE ATT&CK: Persistence: T1505 Server Software Component/ T1505.003 Web Shell (high); Execution: T1059 Command and Scripting Interpreter (medium)

### Deployment Gates

- No gate-level deployment blockers identified.

**Required telemetry:**
- DeviceProcessEvents

### KQL

```kql
DeviceProcessEvents
| where Timestamp > ago(24h)
| where InitiatingProcessFileName =~ "w3wp.exe"
| where InitiatingProcessFolderPath has_any (
    "\\Windows\\System32\\inetsrv",
    "\\inetpub"
  )
| where FileName in~ ("cmd.exe", "powershell.exe", "powershell_ise.exe")
| project
    Timestamp,
    DeviceName,
    AccountName,
    InitiatingProcessFileName,
    InitiatingProcessFolderPath,
    InitiatingProcessCommandLine,
    FileName,
    FolderPath,
    ProcessCommandLine,
    SHA256
```

### False Positives / Tuning / Risks / Caveats

**Expected false positives:**
- CI/CD or deployment pipelines that invoke PowerShell through IIS application pool identity during automated deployments.
- IIS-hosted management tools or monitoring agents that shell out to PowerShell for health checks.
- Development or staging IIS instances where developers run scripts through the application pool context.

**Tuning notes:**
- Exclude known CI/CD service account names in AccountName using a not in~ filter once a baseline of legitimate accounts is established.
- Consider adding an allowlist of known-good ProcessCommandLine patterns for deployment tooling that legitimately invokes PowerShell from IIS context.
- Reduce lookback to 1h for scheduled rule frequency of 1h to avoid duplicate alerting on the same events.

**Risks / caveats:**
- Environments with non-standard IIS installation paths may not match the InitiatingProcessFolderPath filter and would require path adjustment.
- 24-hour lookback window may miss low-and-slow exploitation; consider reducing to 1 hour for near-real-time alerting in high-sensitivity environments.
- Ingestion delay in Sentinel deployments may cause events near the lookback boundary to be missed; standard ingestion lag tuning applies.

### Triage Runbook

**First 15 minutes:**
- Confirm the parent process is a legitimate IIS worker process from an expected IIS path and not a masquerading binary.
- Review the child process command line for reconnaissance activity such as directory listing, environment checks, or scripted command execution.
- Check whether the same host shows recent web root file writes, suspicious scheduled tasks, or additional child processes from w3wp.exe.
- Identify the account context and whether it matches a known deployment or service account used for legitimate automation.

**Evidence to collect:**
- DeviceProcessEvents for the parent w3wp.exe and spawned cmd.exe/powershell.exe/powershell_ise.exe process tree.
- ProcessCommandLine, InitiatingProcessCommandLine, FolderPath, and SHA256 for the child process.
- Recent DeviceFileEvents on the same host for .aspx/.ashx/.asmx writes under inetpub or wwwroot.
- Any related DeviceNetworkEvents from the same host around the alert time to identify follow-on activity.

**Pivot points:**
- DeviceProcessEvents for all child processes spawned by w3wp.exe on the same DeviceName in the last 24 hours.
- DeviceFileEvents for the same DeviceName and time window to look for web shell drops or overwrites.
- DeviceNetworkEvents for the same host to identify outbound connections after the shell spawn.
- If available, correlate with IIS logs or web server request logs for suspicious requests preceding the process spawn.

**Benign explanations:**
- Planned deployment or maintenance activity that legitimately invokes PowerShell from an IIS application pool identity.
- IIS-hosted management or monitoring tools that shell out for health checks or diagnostics.
- Development or staging servers where developers intentionally run scripts through the application pool context.

**Escalation criteria:**
- The spawned shell runs reconnaissance commands, downloads tools, or launches additional processes.
- You find a recent web shell drop, suspicious file modification under the web root, or other post-exploitation behavior on the same host.
- The parent process path or command line is inconsistent with a normal IIS worker process.
- The host is internet-facing and there is no approved operational reason for IIS to spawn a shell.

**Containment actions:**
- Isolate the host if there is evidence of active attacker control or additional malicious activity beyond a single suspicious shell spawn.
- Disable or recycle the affected IIS application pool only if doing so will not disrupt critical business services and compromise is likely.
- Preserve volatile evidence and collect relevant process, file, and network telemetry before remediation.
- Block any confirmed malicious child process hashes or follow-on binaries identified during triage.

**Closure criteria:**
- The child process is confirmed to be part of approved deployment or monitoring activity and matches a known-good account and command line.
- No additional suspicious file writes, network activity, or follow-on processes are found on the host.
- The parent process path and command line are consistent with legitimate IIS operation and the alert is attributable to documented admin activity.
- Any required allowlist or tuning action has been documented for the specific account or command pattern.

<br/>
---
<br/>

## Detection 2: NemesIIS - IIS Worker Process Launching User Enumeration Commands Post-Exploitation

### Detection Opportunity

Webserver process w3wp.exe launching discovery and user enumeration commands such as whoami, net user, or nltest following exploitation of CVE-2026-142748

### Intelligence Context

- Rapid7: Exploit-Agnostic WebShell Detections: How Rapid7 Caught NemesIIS (CVE-2026-142748) on Day Zero — [https://www.rapid7.com/blog/post/ra-exploit-agnostic-webshell-detections-how-rapid7-caught-nemesiis-cve-2026-142748-on-day-zero](https://www.rapid7.com/blog/post/ra-exploit-agnostic-webshell-detections-how-rapid7-caught-nemesiis-cve-2026-142748-on-day-zero)
  - Context: Rapid7 named detections 'Webshell - Discovery and User Enumeration' and 'Webshell - Commands Launched by Webserver' surfaced post-exploitation, confirming that w3wp.exe was observed spawning enumeration utilities including net.exe, whoami, and nltest.

### Search Metadata

- CVEs: CVE-2026-142748
- Threat actors: Not specified
- ATT&CK tags: T1190, T1059, T1505.003, T1505
- Products: ASP.NET, .NET Framework, IIS
- Platforms: Windows
- Malware: Not specified
- Tools: Not specified
- Search tags: CVE-2026-142748, T1190, T1059, ASP.NET, .NET Framework, IIS, Windows, T1505.003, T1505

### Relevant IOCs

No explicit IOCs were preserved for this detection.

### Metadata

- Readiness: production candidate
- Platform: Both
- Analytic type: scheduled_rule
- Severity recommendation: high
- MITRE ATT&CK: Persistence: T1505 Server Software Component/ T1505.003 Web Shell (high); Execution: T1059 Command and Scripting Interpreter (medium)

### Deployment Gates

- No gate-level deployment blockers identified.

**Required telemetry:**
- DeviceProcessEvents

### KQL

```kql
DeviceProcessEvents
| where Timestamp > ago(24h)
| where InitiatingProcessFileName =~ "w3wp.exe"
| where InitiatingProcessFolderPath has_any (
    "\\Windows\\System32\\inetsrv",
    "\\inetpub"
  )
| where FileName in~ (
    "whoami.exe",
    "net.exe",
    "net1.exe",
    "nltest.exe",
    "ipconfig.exe",
    "systeminfo.exe",
    "quser.exe",
    "wmic.exe"
  )
| project
    Timestamp,
    DeviceName,
    AccountName,
    InitiatingProcessFileName,
    InitiatingProcessFolderPath,
    InitiatingProcessCommandLine,
    FileName,
    FolderPath,
    ProcessCommandLine,
    SHA256
```

### False Positives / Tuning / Risks / Caveats

**Expected false positives:**
- IIS-hosted management or monitoring applications that invoke net.exe or ipconfig.exe for health or network diagnostics.
- Environments using WMI-based health monitoring invoked through IIS application logic may generate wmic.exe events.
- Custom IIS modules that shell out to systeminfo.exe or ipconfig.exe for diagnostic endpoints.

**Tuning notes:**
- Remove wmic.exe from the FileName list if the environment uses WMI-based health monitoring invoked through IIS application logic and FP volume is high.
- Scope DeviceName to internet-facing IIS servers using a watchlist or dynamic group to reduce noise from internal application servers.
- Add a not in~ filter on AccountName for known service accounts confirmed to legitimately invoke these utilities after baselining.

**Risks / caveats:**
- Non-standard IIS installation paths will not match the InitiatingProcessFolderPath filter and may require path additions.
- wmic.exe may generate false positives in environments with WMI-based IIS health monitoring; baseline review recommended before suppressing.
- 24-hour lookback may produce duplicate alerts if the scheduled rule runs more frequently than the lookback window.

### Triage Runbook

**First 15 minutes:**
- Validate that the parent process is a legitimate IIS worker process from an expected path.
- Inspect the spawned command line for whoami, net user, nltest, quser, ipconfig, systeminfo, or wmic usage.
- Check whether the host also shows web shell file creation, suspicious outbound connections, or additional child processes from w3wp.exe.
- Determine whether the account context is a known service account used for legitimate diagnostics or automation.

**Evidence to collect:**
- DeviceProcessEvents showing the full process tree from w3wp.exe to the enumeration utility.
- ProcessCommandLine and InitiatingProcessCommandLine for the alerting event.
- DeviceFileEvents for recent web root writes on the same host.
- DeviceNetworkEvents for outbound connections from the host around the alert time, especially to unusual destinations.

**Pivot points:**
- DeviceProcessEvents for the same DeviceName and a 24-hour window to find all w3wp.exe child processes.
- DeviceFileEvents for .aspx/.ashx/.asmx writes under inetpub or wwwroot on the same host.
- DeviceNetworkEvents for the same host to identify any suspicious outbound traffic after enumeration.
- If available, review IIS access logs for requests immediately before the enumeration commands were launched.

**Benign explanations:**
- A legitimate IIS application or admin tool that invokes system diagnostics or account checks.
- Health monitoring or troubleshooting scripts that run under the application pool identity.
- Development or staging environments where enumeration commands are used for testing or automation.

**Escalation criteria:**
- Enumeration commands are followed by additional suspicious processes, file writes, or outbound connections.
- The host shows evidence of web shell deployment or other post-exploitation behavior.
- The command line indicates attacker-style discovery rather than approved diagnostics.
- The activity occurs on an internet-facing IIS server with no documented operational need for these commands.

**Containment actions:**
- Isolate the host if the enumeration appears to be part of active compromise or is accompanied by other malicious behavior.
- Suspend or recycle the affected application pool only if necessary to stop ongoing attacker activity and service impact is acceptable.
- Preserve process and network evidence before remediation.
- Block any confirmed malicious hashes or remote destinations identified during investigation.

**Closure criteria:**
- The commands are confirmed as approved diagnostics or monitoring and match a known-good account and command pattern.
- No supporting evidence of compromise is found in file, process, or network telemetry.
- The parent-child relationship is explained by documented application behavior or maintenance activity.
- Any tuning or allowlisting is recorded for the specific service account or command line.

<br/>
---
<br/>

## Detection 3: NemesIIS - Webshell File Drop Under IIS Web Root by Worker Process

### Detection Opportunity

IIS worker process w3wp.exe creating .aspx or .ashx files under web root directories, indicating webshell deployment following exploitation of CVE-2026-142748

### Intelligence Context

- Rapid7: Exploit-Agnostic WebShell Detections: How Rapid7 Caught NemesIIS (CVE-2026-142748) on Day Zero — [https://www.rapid7.com/blog/post/ra-exploit-agnostic-webshell-detections-how-rapid7-caught-nemesiis-cve-2026-142748-on-day-zero](https://www.rapid7.com/blog/post/ra-exploit-agnostic-webshell-detections-how-rapid7-caught-nemesiis-cve-2026-142748-on-day-zero)
  - Context: Rapid7 observed webshell-related detections surfacing across customer environments during active exploitation of CVE-2026-142748. Webshell drops under IIS web roots by the worker process are a direct artifact of this exploitation chain.

### Search Metadata

- CVEs: CVE-2026-142748
- Threat actors: Not specified
- ATT&CK tags: T1190, T1059, T1505.003, T1505
- Products: ASP.NET, .NET Framework, IIS
- Platforms: Windows
- Malware: Not specified
- Tools: Not specified
- Search tags: CVE-2026-142748, T1190, T1059, ASP.NET, .NET Framework, IIS, Windows, T1505.003, T1505

### Relevant IOCs

No explicit IOCs were preserved for this detection.

### Metadata

- Readiness: production candidate
- Platform: Both
- Analytic type: hunting
- Severity recommendation: high
- MITRE ATT&CK: Persistence: T1505 Server Software Component/ T1505.003 Web Shell (high); Execution: T1059 Command and Scripting Interpreter (medium)

### Deployment Gates

- No gate-level deployment blockers identified.

**Required telemetry:**
- DeviceFileEvents

### KQL

```kql
DeviceFileEvents
| where Timestamp > ago(7d)
| where InitiatingProcessFileName =~ "w3wp.exe"
| where InitiatingProcessFolderPath has_any (
    "\\Windows\\System32\\inetsrv",
    "\\inetpub"
  )
| where ActionType in ("FileCreated", "FileModified")
| where FileName endswith ".aspx"
    or FileName endswith ".ashx"
    or FileName endswith ".asmx"
| where FolderPath has_any ("inetpub", "wwwroot")
| project
    Timestamp,
    DeviceName,
    InitiatingProcessFileName,
    InitiatingProcessFolderPath,
    InitiatingProcessAccountName,
    FileName,
    FolderPath,
    ActionType,
    SHA256
```

### False Positives / Tuning / Risks / Caveats

**Expected false positives:**
- Automated application deployment pipelines that write .aspx files to the web root through the IIS worker process identity.
- CMS platforms or web frameworks that dynamically compile and write .aspx files to disk at runtime.
- IIS-hosted development environments where developers publish directly to the web root.

**Tuning notes:**
- Extend FolderPath filter to include any non-standard web root paths used in the environment.
- Add a not in~ filter on InitiatingProcessAccountName for known deployment service accounts after baselining.
- Reduce lookback to 24h and schedule at 1h frequency when promoting from hunting to scheduled rule.
- Correlate SHA256 values against threat intelligence or submit to sandbox for webshell content confirmation during triage.

**Risks / caveats:**
- SHA256 population in DeviceFileEvents depends on MDE file hash collection policy; SHA256 may be null for FileModified events if the file was not fully read by the sensor at modification time.
- Non-standard IIS web root paths outside of inetpub and wwwroot will not be detected; path filter should be reviewed against the environment's IIS site configurations.
- SHA256 may be null for FileModified events depending on MDE sensor collection policy; null SHA256 values should not be treated as benign.
- 7-day lookback is appropriate for hunting but may produce high result volumes in active deployment environments; reduce to 24h for scheduled rule promotion.

### Triage Runbook

**First 15 minutes:**
- Verify the file extension and path to determine whether the file is an ASPX, ASHX, or ASMX file under inetpub or wwwroot.
- Confirm the initiating process is a legitimate IIS worker process from an expected IIS path.
- Check whether the file was newly created or modified and whether the timing aligns with suspicious web requests or other post-exploitation activity.
- Look for additional suspicious files or repeated writes from the same process or account.

**Evidence to collect:**
- DeviceFileEvents for the created or modified file, including ActionType, FolderPath, FileName, and SHA256.
- DeviceProcessEvents for the same host to identify any child processes spawned by w3wp.exe around the same time.
- Any available IIS access logs or web server logs for requests preceding the file write.
- Hash reputation or sandbox results for the dropped file if SHA256 is available.

**Pivot points:**
- DeviceFileEvents on the same DeviceName for other .aspx/.ashx/.asmx files written in the same time window.
- DeviceProcessEvents for all w3wp.exe child processes on the same host in the last 24 hours.
- DeviceNetworkEvents for the same host to identify outbound connections after the file write.
- If available, search web server logs for requests to the affected path or unusual upload activity.

**Benign explanations:**
- Automated deployment pipelines that publish ASP.NET content through the IIS worker process identity.
- CMS or web frameworks that legitimately generate or update .aspx files at runtime.
- Developer activity on staging or test IIS servers where direct publishing to the web root is expected.

**Escalation criteria:**
- The file contents, hash, or surrounding activity indicate a web shell or attacker-controlled script.
- The file write is accompanied by shell spawning, enumeration commands, or outbound connections from the same host.
- The file path is in a production web root and there is no approved deployment activity matching the event.
- Multiple suspicious script files are created or modified in a short period.

**Containment actions:**
- Isolate the host if the file is confirmed or strongly suspected to be a web shell.
- Remove or quarantine the malicious file only after preserving a copy for analysis.
- Recycle or disable the affected IIS application pool if needed to stop active exploitation.
- Block any confirmed malicious hashes and investigate for additional persistence on the host.

**Closure criteria:**
- The file is confirmed as benign application content, runtime-generated content, or approved deployment output.
- No other suspicious process, file, or network activity is found on the host.
- The file hash and path are matched to a documented application release or maintenance action.
- The alert is attributable to a known-good service account or deployment pipeline and is documented.

<br/>
---
<br/>

## Detection 4: NemesIIS - Post-Exploitation Lateral Movement Following IIS Worker Process Anomaly

### Detection Opportunity

Logon events or outbound network connections originating from an IIS host shortly after w3wp.exe spawns unexpected child processes, indicating lateral movement following IIS compromise via CVE-2026-142748 or CVE-2026-105519

### Intelligence Context

- Microsoft Security Blog: Critical ASP.NET and IIS vulnerabilities: Exploitation, mitigation, and Microsoft guidance — [https://www.microsoft.com/en-us/security/blog/2026/12/11/critical-asp-net-iis-vulnerabilities-exploitation-mitigation-microsoft-defender-guidance/](https://www.microsoft.com/en-us/security/blog/2026/12/11/critical-asp-net-iis-vulnerabilities-exploitation-mitigation-microsoft-defender-guidance/)
  - Context: Microsoft confirmed active exploitation of CVE-2026-142748 and CVE-2026-105519 and provided investigation guidance. Post-exploitation lateral movement following IIS compromise is an expected follow-on behavior identified in Microsoft's detection guidance.

### Search Metadata

- CVEs: CVE-2026-142748, CVE-2026-105519
- Threat actors: Not specified
- ATT&CK tags: T1190, T1021, T1087
- Products: ASP.NET, .NET Framework, IIS, Microsoft Defender
- Platforms: Not specified
- Malware: Not specified
- Tools: Not specified
- Search tags: CVE-2026-142748, CVE-2026-105519, T1190, ASP.NET, .NET Framework, IIS, Microsoft Defender, T1021, T1087

### Relevant IOCs

No explicit IOCs were preserved for this detection.

### Metadata

- Readiness: hunting-only
- Platform: Both
- Analytic type: hunting
- Severity recommendation: high
- MITRE ATT&CK: Lateral Movement: T1021 Remote Services (low); Discovery: T1087 Account Discovery (medium)

### Deployment Gates

- Do not schedule yet; validate as an analyst-led hunt first.

**Required telemetry:**
- DeviceProcessEvents, DeviceNetworkEvents

### KQL

```kql
let IISAnomalies = DeviceProcessEvents
| where Timestamp > ago(24h)
| where InitiatingProcessFileName =~ "w3wp.exe"
| where InitiatingProcessFolderPath has_any (
    "\\Windows\\System32\\inetsrv",
    "\\inetpub"
  )
| where FileName in~ (
    "cmd.exe",
    "powershell.exe",
    "whoami.exe",
    "net.exe",
    "net1.exe",
    "nltest.exe"
  )
| project AnomalyTime = Timestamp, DeviceName, AccountName, SpawnedProcess = FileName, ProcessCommandLine;
let OutboundConns = DeviceNetworkEvents
| where Timestamp > ago(24h)
| where ActionType == "ConnectionSuccess"
| where RemoteIP !startswith "127."
    and RemoteIP !startswith "10."
    and RemoteIP !startswith "192.168."
    and RemoteIP !startswith "169.254."
    and not (RemoteIP startswith "172." and split(RemoteIP, ".")[1] between ("16" .. "31"))
| where RemotePort !in (80, 443)
| project ConnTime = Timestamp, DeviceName, RemoteIP, RemotePort, RemoteUrl, NetworkInitiatingProcess = InitiatingProcessFileName;
IISAnomalies
| join kind=inner OutboundConns on DeviceName
| where ConnTime >= AnomalyTime and ConnTime <= datetime_add('minute', 30, AnomalyTime)
| project
    AnomalyTime,
    ConnTime,
    DeviceName,
    AccountName,
    SpawnedProcess,
    ProcessCommandLine,
    NetworkInitiatingProcess,
    RemoteIP,
    RemotePort,
    RemoteUrl
```

### False Positives / Tuning / Risks / Caveats

**Expected false positives:**
- IIS application tier hosts that make legitimate outbound connections to databases, caches, or external APIs on non-standard ports will generate high FP volume.
- Monitoring or APM agents running on IIS hosts that initiate outbound connections shortly after any process event.
- Scheduled tasks or health checks that run on IIS hosts and make outbound connections within the 30-minute window of any w3wp.exe child spawn.

**Tuning notes:**
- Add RemotePort exclusions for all known legitimate outbound ports used by the IIS application tier after reviewing DeviceNetworkEvents baseline for IIS hosts.
- Reduce the correlation window from 30 minutes to 10 minutes after validating that the exploitation-to-lateral-movement dwell time in the environment supports the tighter window.
- Consider scoping DeviceName to a watchlist of internet-facing IIS servers to reduce noise from internal application servers.
- Validate the 172.16/12 range exclusion logic against actual data before relying on it for production suppression.

**Risks / caveats:**
- DeviceNetworkEvents ActionType value 'ConnectionSuccess' must be confirmed as available in the deployed MDE schema version; some environments may see 'NetworkConnectionEvents' or different ActionType strings depending on sensor version.
- The RFC1918 exclusion using string prefix matching for the 172.16.0.0/12 range is an approximation; the between operator on string split values may not behave as a numeric range comparison in all KQL contexts and should be validated against the environment's data.
- RemotePort exclusion of only 80 and 443 is insufficient for most IIS application tiers; additional port exclusions for known legitimate outbound services must be added after environment baselining.
- The 30-minute correlation window is wide and will capture unrelated network activity on busy IIS hosts; reducing to 10 minutes improves precision but may miss slow-moving lateral movement.

### Triage Runbook

**First 15 minutes:**
- Validate the initial w3wp.exe anomaly and confirm whether it involved shell spawning or other suspicious child processes.
- Review the correlated logon or outbound connection event to determine the destination, protocol, and initiating process.
- Check whether the host also shows web shell file drops, scheduled task creation, or registry persistence activity.
- Assess whether the destination is internal or external and whether the connection pattern is consistent with normal application behavior.

**Evidence to collect:**
- DeviceProcessEvents for the w3wp.exe child process that preceded the network or logon event.
- DeviceNetworkEvents including RemoteIP, RemotePort, RemoteUrl, and initiating process details.
- Any available logon telemetry or authentication logs tied to the same DeviceName and time window.
- DeviceFileEvents and DeviceRegistryEvents on the same host to look for persistence or web shell artifacts.

**Pivot points:**
- DeviceProcessEvents for the same host to identify all suspicious child processes from w3wp.exe in the last 24 hours.
- DeviceNetworkEvents for the same DeviceName to identify unusual outbound destinations and ports.
- DeviceLogonEvents or equivalent authentication telemetry to identify suspicious logons from the IIS host.
- DeviceRegistryEvents and DeviceFileEvents to look for persistence or web shell activity on the same host.

**Benign explanations:**
- IIS application servers that legitimately make outbound connections to databases, caches, APIs, or monitoring services.
- Health checks or scheduled maintenance tasks that run shortly after application activity and generate network traffic.
- Internal administrative activity that uses the IIS host as a jump point in tightly controlled environments.

**Escalation criteria:**
- The host shows evidence of web shell activity, persistence, or repeated suspicious child processes from w3wp.exe.
- Outbound connections target unusual systems, especially administrative services or hosts not normally contacted by the IIS server.
- Authentication activity suggests unauthorized access or lateral movement from the IIS host.
- There is no documented business reason for the observed network or logon behavior.

**Containment actions:**
- Isolate the IIS host if lateral movement or active compromise is suspected.
- Disable or rotate credentials used by the affected application pool or service account if they may be exposed.
- Block suspicious remote destinations or ports identified during triage.
- Preserve process, network, and authentication evidence before remediation.

**Closure criteria:**
- The network or logon activity is confirmed as expected application behavior and matches baseline destinations and ports.
- No supporting evidence of compromise is found in process, file, registry, or authentication telemetry.
- The suspicious child process is explained by approved operational activity.
- Any required tuning for known application destinations or service accounts is documented.

<br/>
---
<br/>

## Detection 5: Secret Blizzard - .NET Implant Persistence via Registry Run Key Modification

### Detection Opportunity

Unknown or unsigned .NET processes modifying registry run keys or creating scheduled tasks to establish persistence, consistent with ShadowWraith and FrostyMorph implant behavior attributed to Secret Blizzard

### Intelligence Context

- Microsoft Security Blog: ShadowWraith & FrostyMorph: Reverse engineering Secret Blizzard's .NET arsenal — [https://www.microsoft.com/en-us/security/blog/2026/12/11/shadowwraith-frostymorph-reverse-engineering-secret-blizzards-net-arsenal/](https://www.microsoft.com/en-us/security/blog/2026/12/11/shadowwraith-frostymorph-reverse-engineering-secret-blizzards-net-arsenal/)
  - Context: Microsoft reverse engineered ShadowWraith and FrostyMorph, custom .NET espionage frameworks used by Secret Blizzard for long-term access. The frameworks use custom obfuscation and modular persistence mechanisms. Registry run keys and scheduled tasks are common .NET implant persistence methods consistent with the long-term access objective described.

### Search Metadata

- CVEs: Not specified
- Threat actors: Secret Blizzard
- ATT&CK tags: T1547.001, T1053.005, T1547, T1053
- Products: Not specified
- Platforms: Windows, .NET
- Malware: ShadowWraith, FrostyMorph
- Tools: Not specified
- Search tags: Secret Blizzard, ShadowWraith, FrostyMorph, Windows, .NET, T1547.001, T1053.005, T1547, T1053

### Relevant IOCs

No explicit IOCs were preserved for this detection.

### Metadata

- Readiness: hunting-only
- Platform: Both
- Analytic type: hunting
- Severity recommendation: high
- MITRE ATT&CK: Persistence: T1547 Boot or Logon Autostart Execution/ T1547.001 Registry Run Keys / Startup Folder (high); Persistence: T1053 Scheduled Task/Job/ T1053.005 Scheduled Task (medium)

### Deployment Gates

- Do not schedule yet; validate as an analyst-led hunt first.

**Required telemetry:**
- DeviceRegistryEvents, DeviceProcessEvents

### KQL

```kql
let SuspiciousRunKeyMods = DeviceRegistryEvents
| where Timestamp > ago(7d)
| where ActionType in ("RegistryValueSet", "RegistryKeyCreated")
| where RegistryKey has_any (
    "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run",
    "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\RunOnce",
    "SOFTWARE\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Run"
  )
| where InitiatingProcessFileName endswith ".exe"
| where tolower(InitiatingProcessFolderPath) has_any ("temp", "appdata", "programdata")
| project
    RegEventTime = Timestamp,
    DeviceName,
    AccountName,
    RegistryKey,
    RegistryValueName,
    RegistryValueData,
    InitiatingProcessFileName,
    InitiatingProcessFolderPath,
    InitiatingProcessCommandLine,
    InitiatingProcessSHA256,
    ActionType;
let SuspiciousProcesses = DeviceProcessEvents
| where Timestamp > ago(7d)
| where FileName endswith ".exe"
| where tolower(FolderPath) has_any ("temp", "appdata", "programdata")
| where ProcessCommandLine has_any (".dll", "reflection", "assembly", "-enc", "-encodedcommand")
| project
    ProcEventTime = Timestamp,
    DeviceName,
    JoinedProcessFileName = FileName,
    JoinedFolderPath = FolderPath,
    JoinedProcessCommandLine = ProcessCommandLine,
    JoinedSHA256 = SHA256;
SuspiciousRunKeyMods
| join kind=leftouter SuspiciousProcesses on DeviceName
| where ProcEventTime >= RegEventTime and ProcEventTime <= datetime_add('minute', 5, RegEventTime)
| project
    RegEventTime,
    DeviceName,
    AccountName,
    RegistryKey,
    RegistryValueName,
    RegistryValueData,
    InitiatingProcessFileName,
    InitiatingProcessFolderPath,
    InitiatingProcessCommandLine,
    InitiatingProcessSHA256,
    ActionType,
    JoinedProcessFileName,
    JoinedFolderPath,
    JoinedProcessCommandLine,
    JoinedSHA256
```

### False Positives / Tuning / Risks / Caveats

**Expected false positives:**
- Legitimate software installers and updaters that run from AppData or Temp paths and modify run keys during installation.
- User-installed applications that persist via run keys from non-standard paths.
- Software distribution tools such as SCCM or Intune that deploy applications to AppData or ProgramData and register run key persistence.
- .NET-based development tools or IDEs that load assemblies via reflection and modify run keys for auto-start.

**Tuning notes:**
- Scope DeviceName to high-value hosts such as domain controllers, executive workstations, or servers with access to sensitive data to reduce FP volume during initial hunting.
- Submit InitiatingProcessSHA256 values to threat intelligence platforms or VirusTotal during triage to identify unsigned or malicious binaries.
- Extend the FolderPath filter to include additional non-standard paths observed in the environment after reviewing baseline run key modification activity.
- Consider adding a filter on InitiatingProcessSHA256 not in a known-good hash allowlist once a baseline of legitimate software modifying run keys from these paths is established.

**Risks / caveats:**
- RegistryValueData is not consistently populated in DeviceRegistryEvents across all MDE sensor versions; the field may be null or truncated for large registry values, limiting the ability to inspect the persistence payload path.
- The join on DeviceName and filename equality between DeviceRegistryEvents.InitiatingProcessFileName and DeviceProcessEvents.FileName is a weak correlation that does not guarantee the same process instance performed both actions; process ID or process creation time correlation would be more precise but requires ProcessId field availability.
- No specific IOCs, file names, or registry value names are available for ShadowWraith or FrostyMorph; the detection relies entirely on behavioral heuristics and will require significant analyst triage to separate true positives from FPs.
- The FolderPath filter on temp, appdata, and programdata will miss implants deployed to other non-standard paths such as ProgramFiles subdirectories or custom application directories.

### Triage Runbook

**First 15 minutes:**
- Review the registry key, value name, and value data to identify what is being persisted and where it points.
- Validate the initiating process path, command line, and SHA256 to determine whether it is a known application or an unusual .NET binary.
- Check for related scheduled task creation, additional registry changes, or suspicious process activity from the same host and account.
- Assess whether the activity occurred on a high-value host or a system where the process path is unusual, such as Temp or AppData.

**Evidence to collect:**
- DeviceRegistryEvents for the run key or scheduled task modification, including RegistryKey, RegistryValueName, RegistryValueData, and InitiatingProcessSHA256.
- DeviceProcessEvents for the same host and time window to identify the process that made the change and any related child processes.
- Hash reputation or sandbox results for InitiatingProcessSHA256 and any joined process hashes.
- Any available scheduled task or autorun inventory from the host to confirm the persistence mechanism.

**Pivot points:**
- DeviceRegistryEvents on the same DeviceName for additional run key or scheduled task changes in the last 7 days.
- DeviceProcessEvents for the same host to identify suspicious .NET processes running from Temp, AppData, or ProgramData.
- DeviceFileEvents for related binaries or dropped payloads on the same host.
- If available, query autoruns or scheduled task inventory to confirm whether the persistence entry is active.

**Benign explanations:**
- Legitimate software installers or updaters that create run keys during installation.
- Enterprise software deployment tools that stage applications in AppData or ProgramData and register auto-start entries.
- Approved .NET utilities or developer tools that use persistence for user convenience or auto-update behavior.

**Escalation criteria:**
- The registry value points to an unknown or suspicious executable, script, or command line.
- The initiating process is unsigned, unknown, or runs from an unusual path and has a suspicious hash.
- The same host also shows additional persistence, suspicious network activity, or other signs of malware.
- The activity occurs on a sensitive system and there is no approved software installation or update in progress.

**Containment actions:**
- Isolate the host if the persistence appears malicious or is accompanied by other compromise indicators.
- Disable or remove the malicious run key or scheduled task only after preserving evidence and confirming the payload path.
- Quarantine or block the suspicious binary if the hash is confirmed malicious.
- Rotate credentials if the persistence mechanism may have been established using a compromised account.

**Closure criteria:**
- The registry change is confirmed as part of a legitimate installation, update, or approved software behavior.
- The initiating process hash and path match a known-good application and no other suspicious activity is present.
- No malicious payload, scheduled task abuse, or follow-on execution is found on the host.
- The event is documented and any necessary allowlist or baseline update is completed.

<br/>
---
<br/>

## Recommended Next Actions

### Pre-Deployment Checklist by Dependency Type

**Schema / correlation keys:**
- NemesIIS - Post-Exploitation Lateral Movement Following IIS Worker Process Anomaly: Do not schedule yet; validate as an analyst-led hunt first.
- Secret Blizzard - .NET Implant Persistence via Registry Run Key Modification: Do not schedule yet; validate as an analyst-led hunt first.

**Shared-table notes:**
- DeviceProcessEvents: shared by NemesIIS - IIS Worker Process Spawning Command Shell for Reconnaissance; NemesIIS - IIS Worker Process Launching User Enumeration Commands Post-Exploitation; NemesIIS - Post-Exploitation Lateral Movement Following IIS Worker Process Anomaly; Secret Blizzard - .NET Implant Persistence via Registry Run Key Modification

### Sequenced Deployment Plan

1. Start with production candidates that have no gate-level blockers: NemesIIS - IIS Worker Process Spawning Command Shell for Reconnaissance; NemesIIS - IIS Worker Process Launching User Enumeration Commands Post-Exploitation; NemesIIS - Webshell File Drop Under IIS Web Root by Worker Process.
2. Keep hunting-only detections in analyst-led mode until their promotion criteria are met: NemesIIS - Post-Exploitation Lateral Movement Following IIS Worker Process Anomaly; Secret Blizzard - .NET Implant Persistence via Registry Run Key Modification.

### Hunting Agenda and Promotion Criteria

- NemesIIS - Post-Exploitation Lateral Movement Following IIS Worker Process Anomaly: Do not schedule yet; validate as an analyst-led hunt first.; baseline expected benign activity and define an alert-volume threshold.
- Secret Blizzard - .NET Implant Persistence via Registry Run Key Modification: Do not schedule yet; validate as an analyst-led hunt first.; baseline expected benign activity and define an alert-volume threshold; prove correlation keys join correctly on real tenant telemetry.

### Unique Blind Spot Callout

No unique blind spot was isolated beyond the detection-specific gates above.

<br/>
---
<br/>

_Generated by DevSecOpsDadAttack threat intelligence and detection engineering. Validate detections before deployment._
