---
layout: post
title: "Detection Engineering Brief - Friday, December 11, 2026"
subtitle: "Threat intelligence translated into detection engineering action."
date: 2026-12-11
author: DevSecOpsDad
tags:
  - detection-engineering
  - kql
  - CVE-2026-142748
  - T1190
  - Microsoft IIS
  - ASP.NET
  - Microsoft .NET Framework
  - Windows Server
  - CVE-2024-12847
  - Netgear router
  - network devices
  - Monero miner
  - T1071
  - T1505
  - T1505.003
---

## Detection Engineering Summary

This brief produced 4 detection candidates.

2 production candidates, 1 hunting-only, 1 require environment mapping, and 0 rejected.

4 detections include KQL. 4 include ATT&CK mappings. 4 include triage guidance.

Search metadata extracted for this run includes: CVE-2026-142748, T1190, Microsoft IIS, ASP.NET, Microsoft .NET Framework, Windows Server, CVE-2024-12847, Netgear router, network devices, Monero miner, T1071, T1505, T1505.003.

No explicit IOCs were preserved for this run.

Deployment blockers or scheduling gates were identified for: NemesIIS CVE-2026-142748 - IIS Worker Process Initiating Outbound Network Connection; Netgear CVE-2024-12847 - Outbound Connections to Monero Mining Pool Infrastructure from Network Edge.

Detection candidates were derived from recent cybersecurity reporting, operational threat research, RSS intelligence feeds, and related detection engineering sources.

<br/>
---
<br/>

## Detection 1: NemesIIS CVE-2026-142748 - Suspicious Child Process Spawned by IIS Worker Process

### Detection Opportunity

Unauthenticated RCE exploitation of Microsoft IIS/ASP.NET via CVE-2026-142748 resulting in w3wp.exe spawning unexpected child processes

### Intelligence Context

- Unit 42: NemesIIS: Critical Unauthenticated Vulnerability in Microsoft IIS ASP.NET Actively Exploited — [https://unit42.paloaltonetworks.com/nemesiis-cve-2026-142748/](https://unit42.paloaltonetworks.com/nemesiis-cve-2026-142748/)
  - Context: Unit 42 reported active exploitation of CVE-2026-142748, a critical unauthenticated RCE in Microsoft IIS/ASP.NET. Successful exploitation results in attacker-controlled code execution under the IIS worker process (w3wp.exe), making child process spawning the primary detectable post-exploitation signal.

### Search Metadata

- CVEs: CVE-2026-142748
- Threat actors: Not specified
- ATT&CK tags: T1190, T1071
- Products: Microsoft IIS, ASP.NET, Microsoft .NET Framework
- Platforms: Windows Server
- Malware: Not specified
- Tools: Not specified
- Search tags: CVE-2026-142748, T1190, Microsoft IIS, ASP.NET, Microsoft .NET Framework, Windows Server, T1071

### Relevant IOCs

No explicit IOCs were preserved for this detection.

### Metadata

- Readiness: production candidate
- Platform: Defender XDR
- Analytic type: scheduled_rule
- Severity recommendation: high
- MITRE ATT&CK: command-and-control: T1071 Application Layer Protocol (low)

### Deployment Gates

- Defender for Endpoint file-event coverage must be confirmed on the target host population.

**Required telemetry:**
- DeviceProcessEvents

### KQL

```kql
DeviceProcessEvents
| where Timestamp > ago(1h)
| where InitiatingProcessFileName =~ "w3wp.exe"
| where FileName in~ (
    "cmd.exe",
    "powershell.exe",
    "pwsh.exe",
    "cscript.exe",
    "wscript.exe",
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
    InitiatingProcessId,
    InitiatingProcessCommandLine,
    FileName,
    FolderPath,
    ProcessCommandLine,
    SHA256
| order by Timestamp desc
```

### False Positives / Tuning / Risks / Caveats

**Expected false positives:**
- Automated deployment pipelines that invoke cmd.exe or powershell.exe via IIS-hosted build agents.
- IIS-hosted diagnostic or monitoring endpoints that shell out to system utilities.
- Application pools running custom CLR hosts that invoke cscript.exe or wscript.exe for legacy scripting.

**Tuning notes:**
- After baseline review, add a not operator filtering known-legitimate ProcessCommandLine patterns specific to the environment's IIS application stack.
- Consider scoping DeviceName to IIS server device group tags in Defender XDR to exclude developer workstations that may run IIS Express with w3wp.exe.
- bitsadmin.exe and mshta.exe as IIS children are near-zero false-positive signals and can be promoted to Critical severity independently.

**Risks / caveats:**
- Defender for Endpoint must be onboarded on Windows Server IIS hosts and process creation telemetry must be enabled; if MDE is not deployed on IIS servers, DeviceProcessEvents will return no results for w3wp.exe.
- Environments with IIS-hosted build agents or deployment automation may generate false positives from cmd.exe and powershell.exe child processes; allowlisting by ProcessCommandLine pattern is recommended after baseline review.
- The 1h lookback assumes the scheduled rule runs hourly; adjust to match the actual rule run frequency to avoid coverage gaps or duplicate alerts.
- No threshold or deduplication is applied; high-volume exploitation attempts against a single host will generate one alert per process creation event.

### Triage Runbook

**First 15 minutes:**
- Confirm the parent process is w3wp.exe and note the child process name, command line, hash, and folder path.
- Check whether the child process is one of the known noisy but potentially legitimate binaries for this environment, especially cmd.exe, powershell.exe, rundll32.exe, certutil.exe, bitsadmin.exe, cscript.exe, or wscript.exe.
- Review the initiating account and account domain to determine whether the process ran under a service identity tied to the IIS application pool or under an unexpected account.
- Look for nearby alerts on the same host for file drops, outbound connections, or additional child processes from w3wp.exe.
- Assess whether the child process command line indicates download, script execution, encoded commands, or staging behavior.

**Evidence to collect:**
- Device name, timestamp, parent process ID, child process ID, child process command line, and SHA256.
- IIS application pool identity and the associated service account context.
- Any related DeviceFileEvents showing web root writes or temporary script drops on the same host.
- Any related DeviceNetworkEvents showing outbound connections from w3wp.exe or the spawned child process.
- Recent IIS logs or web request telemetry around the same timestamp to identify the triggering request.

**Pivot points:**
- DeviceProcessEvents for the same DeviceName and InitiatingProcessId to enumerate sibling and descendant processes.
- DeviceFileEvents for the same DeviceName to look for web root or script file creation around the alert time.
- DeviceNetworkEvents for the same DeviceName and InitiatingProcessFileName in w3wp.exe to identify outbound connections.
- IIS web server logs to correlate the request path, source IP, and user agent that preceded the process spawn.

**Benign explanations:**
- A legitimate IIS-hosted application may shell out to cmd.exe, powershell.exe, or scripting hosts for deployment, diagnostics, or legacy integration.
- Some environments use IIS-hosted build or automation endpoints that invoke system utilities under the application pool identity.
- Custom .NET applications may legitimately call rundll32.exe or certutil.exe for environment-specific tasks, though this should be rare and reviewed carefully.

**Escalation criteria:**
- The child process is bitsadmin.exe, mshta.exe, powershell.exe with encoded or download behavior, or another uncommon binary for the IIS application.
- The command line shows download, execution, obfuscation, or staging activity, or the binary is launched from an unusual path.
- There is corroborating evidence of web root file drops, suspicious outbound connections, or multiple child processes from the same w3wp.exe instance.
- The host is an internet-facing IIS server and the activity cannot be tied to a known deployment or maintenance workflow.

**Containment actions:**
- If the activity is suspicious and not attributable to a known maintenance task, isolate the affected Windows Server from the network.
- Suspend or recycle the affected IIS application pool only if doing so will not cause unacceptable service impact and after capturing evidence.
- Block the observed child process hash or command pattern if confirmed malicious and supported by your endpoint control process.
- Preserve volatile evidence and avoid rebooting until process, network, and file artifacts are collected.

**Closure criteria:**
- The child process is confirmed as a documented, recurring, and approved IIS application behavior.
- No related file creation, outbound network activity, or additional suspicious descendants are found on the host.
- The command line, hash, and folder path match an approved baseline or allowlisted deployment pattern.
- The alert is documented with the approved exception or tuning note for future suppression.

<br/>
---
<br/>

## Detection 2: NemesIIS CVE-2026-142748 - Web Shell or Script Drop in IIS Web Root Following Anomalous HTTP Request

### Detection Opportunity

Post-exploitation file creation under IIS web root directories following exploitation of CVE-2026-142748, consistent with web shell staging

### Intelligence Context

- Securelist: Critical RCE vulnerability in Microsoft IIS ASP.NET (CVE-2026-142748) — [https://securelist.com/tr/cve-2026-142748-nemesiis/122238/](https://securelist.com/tr/cve-2026-142748-nemesiis/122238/)
  - Context: Securelist analysis of CVE-2026-142748 attack mechanics identified post-exploitation artifacts including file drops and script execution under IIS web root directories as key indicators of successful exploitation. This correlates file creation events initiated by w3wp.exe with web-accessible script extensions.

### Search Metadata

- CVEs: CVE-2026-142748
- Threat actors: Not specified
- ATT&CK tags: T1190, T1505, T1505.003
- Products: Microsoft IIS, ASP.NET, Microsoft .NET Framework
- Platforms: Windows Server
- Malware: Not specified
- Tools: Not specified
- Search tags: CVE-2026-142748, T1190, Microsoft IIS, ASP.NET, Microsoft .NET Framework, Windows Server, T1505, T1505.003

### Relevant IOCs

No explicit IOCs were preserved for this detection.

### Metadata

- Readiness: production candidate
- Platform: Defender XDR
- Analytic type: scheduled_rule
- Severity recommendation: high
- MITRE ATT&CK: persistence: T1505 Server Software Component/ T1505.003 Web Shell (high)

### Deployment Gates

- No gate-level deployment blockers identified.

**Required telemetry:**
- DeviceFileEvents

### KQL

```kql
let WebShellExtensions = dynamic([".aspx", ".asp", ".ashx", ".asmx", ".php", ".jsp", ".ps1", ".bat", ".cmd", ".vbs", ".js", ".config"]);
let IISWebRoots = dynamic(["\\inetpub\\", "\\wwwroot\\", "\\WebSites\\", "\\Web Sites\\"]);
DeviceFileEvents
| where Timestamp > ago(1h)
| where InitiatingProcessFileName =~ "w3wp.exe"
| where ActionType in ("FileCreated", "FileModified")
| where FolderPath has_any (IISWebRoots)
| where FileName has_any (WebShellExtensions)
| extend FileExtension = tostring(split(FileName, ".")[-1])
| where FileExtension in~ ("aspx", "asp", "ashx", "asmx", "php", "jsp", "ps1", "bat", "cmd", "vbs", "js", "config")
| project
    Timestamp,
    DeviceName,
    InitiatingProcessFileName,
    InitiatingProcessAccountName,
    InitiatingProcessAccountDomain,
    InitiatingProcessId,
    InitiatingProcessCommandLine,
    ActionType,
    FileName,
    FolderPath,
    SHA256
| order by Timestamp desc
```

### False Positives / Tuning / Risks / Caveats

**Expected false positives:**
- Automated application deployments performed by CI/CD pipelines running under the IIS application pool identity.
- ASP.NET applications that dynamically compile or write temporary .aspx or .ashx files to disk as part of normal operation.
- Web application frameworks that write .config files during runtime configuration updates.

**Tuning notes:**
- Extend IISWebRoots with any non-standard web root paths used in the environment after initial validation.
- Add an exclusion for known CI/CD service account names in InitiatingProcessAccountName to suppress deployment pipeline noise.
- For environments where ASP.NET dynamic compilation is expected, add a FolderPath not contains filter for Temporary ASP.NET Files if that path appears in results.
- .aspx, .ashx, and .php drops are near-zero false-positive signals in most environments and can be promoted to Critical severity independently.

**Risks / caveats:**
- Defender for Endpoint must be onboarded on Windows Server IIS hosts with file creation telemetry enabled; if MDE is not deployed on IIS servers, DeviceFileEvents will return no results for w3wp.exe-initiated file writes.
- DeviceFileEvents does not always capture FileModified events for all file types depending on MDE sensor configuration; FileCreated events are more reliably captured.
- The IISWebRoots filter covers standard IIS installation paths; environments with non-default web root locations will miss file drops outside these paths until FolderPath values are reviewed and extended.
- FileModified events may not be consistently captured by MDE depending on sensor configuration; FileCreated is the higher-fidelity signal.

### Triage Runbook

**First 15 minutes:**
- Identify the exact file name, extension, folder path, and SHA256 of the created or modified file.
- Verify whether the path is a live IIS web root or a known deployment directory versus a temporary or application-managed location.
- Check the initiating process account and command line to confirm whether the write came from the IIS worker process and whether it aligns with a known deployment workflow.
- Look for companion files or multiple script drops in the same directory, especially .aspx, .ashx, .php, .jsp, .ps1, .bat, .cmd, .vbs, or .js files.
- Correlate the timestamp with IIS logs to identify the request that preceded the file creation.

**Evidence to collect:**
- File path, file name, action type, SHA256, and the initiating process details from DeviceFileEvents.
- Directory listing or file inventory for the affected web root to identify related suspicious files.
- IIS logs showing the source IP, URL, HTTP method, and user agent around the event time.
- Any DeviceProcessEvents showing follow-on execution of the dropped file or related script hosts.
- Any DeviceNetworkEvents from the same host that indicate outbound callback or staging activity.

**Pivot points:**
- DeviceFileEvents for the same DeviceName and FolderPath to find additional file drops or modifications.
- DeviceProcessEvents for the same DeviceName to identify execution of the dropped file or script host activity.
- DeviceNetworkEvents for the same DeviceName to identify outbound connections after the file write.
- IIS logs to correlate the request path and source IP that likely triggered the write.

**Benign explanations:**
- A CI/CD pipeline or deployment tool may legitimately write application files into the IIS web root.
- ASP.NET applications may create or update configuration files during normal operation or startup.
- Dynamic compilation or framework behavior may create temporary script or configuration artifacts, especially in managed application environments.

**Escalation criteria:**
- The file is a web-accessible script or executable content that is not part of a documented deployment.
- Multiple suspicious files are created in the web root, especially with web shell-like extensions or unusual names.
- The file hash is unknown and the path is not associated with a known application release or maintenance window.
- There is evidence of subsequent execution, outbound callback, or interactive use of the dropped file.

**Containment actions:**
- If the file is suspicious and not part of an approved deployment, quarantine or remove the file after preserving a copy for analysis.
- Isolate the host if there are signs of active web shell use, repeated file drops, or follow-on execution.
- Disable or restrict the affected IIS application or site if operationally feasible while preserving evidence.
- Block the file hash or related indicators if confirmed malicious.

**Closure criteria:**
- The file is confirmed as a legitimate deployment artifact or expected runtime-generated file.
- No additional suspicious files, executions, or outbound connections are associated with the event.
- The folder path and file extension match an approved application behavior and the hash is known-good or allowlisted.
- The alert is linked to a documented deployment or maintenance activity.

<br/>
---
<br/>

## Detection 3: NemesIIS CVE-2026-142748 - IIS Worker Process Initiating Outbound Network Connection

### Detection Opportunity

Post-exploitation outbound network activity initiated by w3wp.exe following unauthenticated RCE exploitation of CVE-2026-142748

### Intelligence Context

- Unit 42: NemesIIS: Critical Unauthenticated Vulnerability in Microsoft IIS ASP.NET Actively Exploited — [https://unit42.paloaltonetworks.com/nemesiis-cve-2026-142748/](https://unit42.paloaltonetworks.com/nemesiis-cve-2026-142748/)
  - Context: Unit 42 confirmed active exploitation of CVE-2026-142748 enabling unauthenticated RCE. Post-exploitation activity from the IIS worker process initiating outbound connections to attacker infrastructure is a high-fidelity indicator of successful compromise, as w3wp.exe does not normally initiate external connections.

### Search Metadata

- CVEs: CVE-2026-142748
- Threat actors: Not specified
- ATT&CK tags: T1190, T1071
- Products: Microsoft IIS, ASP.NET, Microsoft .NET Framework
- Platforms: Windows Server
- Malware: Not specified
- Tools: Not specified
- Search tags: CVE-2026-142748, T1190, Microsoft IIS, ASP.NET, Microsoft .NET Framework, Windows Server, T1071

### Relevant IOCs

No explicit IOCs were preserved for this detection.

### Metadata

- Readiness: hunting-only
- Platform: Defender XDR
- Analytic type: hunting
- Severity recommendation: medium
- MITRE ATT&CK: command-and-control: T1071 Application Layer Protocol (low)

### Deployment Gates

- Do not schedule yet; validate as an analyst-led hunt first.

**Required telemetry:**
- DeviceNetworkEvents

### KQL

```kql
DeviceNetworkEvents
| where Timestamp > ago(7d)
| where InitiatingProcessFileName =~ "w3wp.exe"
| where ActionType == "ConnectionSuccess"
| where isnotempty(RemoteIP)
| where not(ipv4_is_private(RemoteIP))
| where RemoteIP !in ("127.0.0.1", "::1", "0.0.0.0")
| where not(RemoteIP startswith "169.254.")
| summarize
    ConnectionCount = count(),
    Ports = make_set(RemotePort, 50),
    RemoteUrls = make_set(RemoteUrl, 20),
    FirstSeen = min(Timestamp),
    LastSeen = max(Timestamp),
    SampleCommandLine = take_any(InitiatingProcessCommandLine),
    InitiatingProcessAccountName = take_any(InitiatingProcessAccountName),
    LocalIP = take_any(LocalIP),
    Protocol = take_any(Protocol)
    by DeviceName, RemoteIP
| order by ConnectionCount desc
```

### False Positives / Tuning / Risks / Caveats

**Expected false positives:**
- IIS-hosted applications with legitimate external API integrations.
- Application health-check or telemetry endpoints calling external monitoring services.
- IIS-hosted applications using Azure services, CDNs, or third-party SaaS APIs.

**Tuning notes:**
- To promote to a scheduled rule: reduce Timestamp to ago(1h), remove the summarize aggregation, add a ConnectionCount threshold filter, and add a RemoteIP not in exclusion list for known-legitimate external destinations.
- Cross-reference RemoteIP values from hunting results against Microsoft Defender Threat Intelligence or external TI feeds to prioritize triage.
- Scope DeviceName to IIS server device group tags to exclude developer workstations running IIS Express.

**Risks / caveats:**
- Defender for Endpoint must be onboarded on Windows Server IIS hosts with network telemetry enabled; if MDE is not deployed on IIS servers, DeviceNetworkEvents will return no results for w3wp.exe.
- ipv4_is_private() does not handle IPv6 addresses; RemoteIP values in IPv6 format will not be filtered by this function and may appear in results.
- Without an allowlist of known-legitimate external IPs called by IIS-hosted applications, this query will produce significant noise in environments where applications make external API calls.
- ipv4_is_private() does not filter IPv6 external addresses; if the environment uses IPv6 for external connectivity, additional filtering on RemoteIP format is needed.

### Triage Runbook

**First 15 minutes:**
- Review the destination IP, port, and RemoteUrl to determine whether the connection is to a known business dependency or an unfamiliar external host.
- Check the initiating account and command line to see whether the connection originated from a normal application pool context or from a suspicious process chain.
- Assess the connection count and timing to determine whether this is a one-off application call or repeated beacon-like behavior.
- Look for related process creation or file write alerts on the same host around the same time.
- Compare the destination against known vendor, SaaS, CDN, and API endpoints used by the IIS application.

**Evidence to collect:**
- DeviceName, RemoteIP, RemoteUrl, RemotePort, Protocol, LocalIP, and connection timestamps.
- InitiatingProcessAccountName, InitiatingProcessCommandLine, and InitiatingProcessId for the w3wp.exe instance.
- Connection frequency and first/last seen times for the destination.
- Any related DeviceProcessEvents or DeviceFileEvents on the same host.
- Application owner or service owner confirmation of whether the destination is expected.

**Pivot points:**
- DeviceNetworkEvents for the same DeviceName and RemoteIP to expand the connection history.
- DeviceProcessEvents for the same DeviceName and InitiatingProcessId to identify child processes or suspicious descendants.
- DeviceFileEvents for the same DeviceName to look for web root drops or staging artifacts.
- Proxy, firewall, or DNS logs to validate whether the destination is a known application dependency.

**Benign explanations:**
- The IIS application may legitimately call external APIs, SaaS services, telemetry endpoints, or CDNs.
- Windows or application update activity may generate outbound connections from the application pool identity in some environments.
- Health checks, monitoring integrations, or third-party libraries may initiate external traffic from the web server.

**Escalation criteria:**
- The destination is unknown, newly observed, or associated with suspicious infrastructure.
- The connection pattern is repetitive, periodic, or otherwise consistent with beaconing.
- There are concurrent signs of compromise such as child process spawning, file drops, or suspicious IIS log activity.
- The host is internet-facing and the connection cannot be explained by a documented application dependency.

**Containment actions:**
- If the destination is suspicious and the host shows additional compromise indicators, isolate the server from the network.
- Block the destination IP or domain at the firewall or proxy if confirmed malicious and operationally appropriate.
- Disable or recycle the affected application pool only if needed to stop active malicious traffic and after preserving evidence.
- Preserve network telemetry and process context before making disruptive changes.

**Closure criteria:**
- The destination is confirmed as a legitimate application dependency or approved service endpoint.
- No supporting evidence of exploitation, staging, or malicious follow-on activity is found.
- The connection pattern matches documented baseline behavior for the application.
- The destination is added to an approved allowlist or monitoring baseline if appropriate.

<br/>
---
<br/>

## Detection 4: Netgear CVE-2024-12847 - Outbound Connections to Monero Mining Pool Infrastructure from Network Edge

### Detection Opportunity

Compromised Netgear routers deploying Monero cryptocurrency miner and establishing outbound connections to mining pool infrastructure following exploitation of CVE-2024-12847

### Intelligence Context

- SANS ISC: The Best Gift You Can Give This Holiday Season: A Secure Network, (Thu, Dec 10th) — [https://isc.sans.edu/diary/rss/33604](https://isc.sans.edu/diary/rss/33604)
  - Context: SANS ISC reported active exploitation of a 12-year-old Netgear router vulnerability (CVE-2024-12847) in the wild, with compromised routers being used to install a Monero cryptocurrency miner. The miner produces distinctive outbound network connections to mining pool infrastructure on well-known ports.

### Search Metadata

- CVEs: CVE-2024-12847
- Threat actors: Not specified
- ATT&CK tags: T1190, T1071
- Products: Netgear router
- Platforms: network devices
- Malware: Monero miner
- Tools: Not specified
- Search tags: CVE-2024-12847, T1190, Netgear router, network devices, Monero miner, T1071

### Relevant IOCs

No explicit IOCs were preserved for this detection.

### Metadata

- Readiness: requires environment mapping
- Platform: Microsoft Sentinel
- Analytic type: hunting
- Severity recommendation: high
- MITRE ATT&CK: command-and-control: T1071 Application Layer Protocol (low)

### Deployment Gates

- DnsEvents requires a DNS connector to be configured in the Sentinel workspace; this table is not populated by default and requires Windows DNS debug logging forwarded via the Log Analytics agent or a third-party DNS security connector.

**Required telemetry:**
- CommonSecurityLog, DnsEvents

### KQL

```kql
let MiningPorts = dynamic([3333, 4444, 5555, 7777, 9999, 14444, 45700]);
let MiningDomainPatterns = dynamic(["xmrpool", "moneropool", "minexmr", "supportxmr", "nanopool", "hashvault", "miningpoolhub", "c3pool"]);
let NetworkHits = CommonSecurityLog
| where TimeGenerated > ago(7d)
| where DestinationPort in (MiningPorts)
| where DeviceVendor has_any ("Netgear", "NETGEAR") or DeviceProduct has_any ("router", "Router", "gateway", "Gateway")
| project
    TimeGenerated,
    ResultType = "NetworkFlow",
    SourceIP,
    DestinationIP,
    DestinationPort = tostring(DestinationPort),
    DeviceVendor,
    DeviceProduct,
    Activity,
    QueryName = "",
    QueryType = "";
let DnsHits = DnsEvents
| where TimeGenerated > ago(7d)
| where QueryName has_any (MiningDomainPatterns)
| project
    TimeGenerated,
    ResultType = "DnsQuery",
    SourceIP = ClientIP,
    DestinationIP = "",
    DestinationPort = "",
    DeviceVendor = "DNS",
    DeviceProduct = "DnsEvents",
    Activity = "",
    QueryName,
    QueryType = tostring(QueryType);
NetworkHits
| union DnsHits
| order by TimeGenerated desc
```

### False Positives / Tuning / Risks / Caveats

**Expected false positives:**
- Development or test servers using ports 3333, 4444, or 5555 for non-mining purposes.
- Security research workstations querying mining pool domains for threat intelligence purposes.
- Internal DNS resolvers forwarding queries that include mining pool domain strings in passthrough or logging mode.

**Tuning notes:**
- Restrict SourceIP in the NetworkHits branch to the known management IP subnet or DHCP range assigned to Netgear devices to significantly improve signal specificity.
- Validate DeviceVendor and DeviceProduct values by running CommonSecurityLog → where TimeGenerated > ago(1d) → summarize count() by DeviceVendor, DeviceProduct before deploying.
- Extend MiningDomainPatterns with additional mining pool domains from current threat intelligence as the Monero mining ecosystem evolves.
- After SourceIP scoping is applied and telemetry is confirmed, this query can be promoted to a scheduled rule with a 1h lookback.

**Risks / caveats:**
- CommonSecurityLog will return no Netgear-relevant rows unless Netgear routers are configured to forward CEF or syslog events to the Sentinel workspace via a Log Analytics agent or CEF connector.
- DnsEvents requires a DNS connector to be configured in the Sentinel workspace; this table is not populated by default and requires Windows DNS debug logging forwarded via the Log Analytics agent or a third-party DNS security connector.
- DeviceVendor and DeviceProduct values in CommonSecurityLog are determined by the syslog/CEF sender configuration on the Netgear device; the exact string values must be confirmed against actual ingested data before the vendor filter will match.
- The union of CommonSecurityLog and DnsEvents with mismatched schemas requires careful field aliasing; the current approach assigns DestinationPort=0 and DestinationIP=empty string for DNS rows, which may cause type conflicts in some Sentinel workspace configurations.

### Triage Runbook

**First 15 minutes:**
- Confirm the SourceIP is a Netgear device and identify the exact destination IP, port, or DNS query involved.
- Check whether the destination matches a known mining pool, mining port, or suspicious domain pattern.
- Validate whether the router is expected to make any outbound connections to that destination or whether the traffic is anomalous for the device role.
- Review recent router management access, configuration changes, and authentication events if available.
- Look for additional signs of compromise such as repeated connections to multiple mining endpoints or unusual DNS lookups from the same device.

**Evidence to collect:**
- SourceIP, DestinationIP, DestinationPort, Activity, TimeGenerated, QueryName, and QueryType.
- DeviceVendor and DeviceProduct values to confirm the device identity in CommonSecurityLog.
- Any router logs showing login events, configuration changes, or process anomalies if the device exposes them.
- DNS logs or resolver telemetry showing repeated mining-related lookups from the same source.
- Network flow history to determine whether the behavior is persistent or isolated.

**Pivot points:**
- CommonSecurityLog for the same SourceIP to enumerate all recent outbound destinations and ports.
- DnsEvents for the same ClientIP to identify additional mining-related or suspicious domain lookups.
- Firewall or proxy logs to confirm whether the router is reaching external mining infrastructure directly.
- Asset inventory or CMDB records to validate the device role, owner, and expected management subnet.

**Benign explanations:**
- A non-router device on the same network may be using the same ports for unrelated software, so SourceIP validation is critical.
- Security research or testing activity may query mining-related domains without malicious intent.
- Some internal tools or sandboxes may generate DNS lookups that resemble mining infrastructure checks.

**Escalation criteria:**
- The SourceIP is confirmed as a Netgear router and the destination is a known or likely mining pool.
- There are repeated connections to mining ports or multiple mining-related DNS queries from the same device.
- The router shows signs of unauthorized access, configuration tampering, or other suspicious management activity.
- The behavior cannot be explained by a documented test, lab, or approved security research activity.

**Containment actions:**
- If compromise is likely, remove the router from service or isolate it from the network segment if operationally feasible.
- Block the mining destination at the perimeter to stop outbound miner traffic.
- Reset router credentials and review firmware status if the device is confirmed compromised.
- Preserve logs and configuration evidence before performing a factory reset or firmware reflash.

**Closure criteria:**
- The traffic is confirmed to be from a non-router source or an approved test environment.
- The destination is validated as benign and not associated with mining infrastructure.
- No additional suspicious network or DNS activity is observed from the device after review.
- The event is documented with the confirmed device identity and a justified benign explanation.

<br/>
---
<br/>

## Recommended Next Actions

### Pre-Deployment Checklist by Dependency Type

**Other deployment dependency:**
- NemesIIS CVE-2026-142748 - Suspicious Child Process Spawned by IIS Worker Process: Defender for Endpoint file-event coverage must be confirmed on the target host population.

**Schema / correlation keys:**
- NemesIIS CVE-2026-142748 - IIS Worker Process Initiating Outbound Network Connection: Do not schedule yet; validate as an analyst-led hunt first.

**Telemetry availability:**
- Netgear CVE-2024-12847 - Outbound Connections to Monero Mining Pool Infrastructure from Network Edge: DnsEvents requires a DNS connector to be configured in the Sentinel workspace; this table is not populated by default and requires Windows DNS debug logging forwarded via the Log Analytics agent or a third-party DNS security connector.

**Shared-table notes:**
- No major shared table dependency identified across this run.

### Sequenced Deployment Plan

1. Start with production candidates that have no gate-level blockers: NemesIIS CVE-2026-142748 - Suspicious Child Process Spawned by IIS Worker Process; NemesIIS CVE-2026-142748 - Web Shell or Script Drop in IIS Web Root Following Anomalous HTTP Request.
2. Resolve environment-mapping detections next: Netgear CVE-2024-12847 - Outbound Connections to Monero Mining Pool Infrastructure from Network Edge.
3. Keep hunting-only detections in analyst-led mode until their promotion criteria are met: NemesIIS CVE-2026-142748 - IIS Worker Process Initiating Outbound Network Connection.

### Hunting Agenda and Promotion Criteria

- NemesIIS CVE-2026-142748 - IIS Worker Process Initiating Outbound Network Connection: Do not schedule yet; validate as an analyst-led hunt first.; baseline expected benign activity and define an alert-volume threshold.
- Netgear CVE-2024-12847 - Outbound Connections to Monero Mining Pool Infrastructure from Network Edge: DnsEvents requires a DNS connector to be configured in the Sentinel workspace; this table is not populated by default and requires Windows DNS debug logging forwarded via the Log Analytics agent or a third-party DNS security connector..

### Unique Blind Spot Callout

No unique blind spot was isolated beyond the detection-specific gates above.

<br/>
---
<br/>

_Generated by DevSecOpsDadAttack threat intelligence and detection engineering. Validate detections before deployment._
