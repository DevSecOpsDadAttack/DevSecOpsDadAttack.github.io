---
layout: post
title: "Detection Engineering Brief - Tuesday, December 22, 2026"
subtitle: "Threat intelligence translated into detection engineering action."
date: 2026-12-22
author: DevSecOpsDad
tags:
  - detection-engineering
  - kql
  - virtual machines
  - Microsoft Perception
  - Microsoft Defender
  - web applications
  - CyberStrikeAI
  - T1018
  - T1190
  - T1595
  - T1059
  - T1071
---

## Detection Engineering Summary

This brief produced 4 detection candidates.

0 production candidates, 3 hunting-only, 1 require environment mapping, and 0 rejected.

4 detections include KQL. 4 include ATT&CK mappings. 4 include triage guidance.

Search metadata extracted for this run includes: virtual machines, Microsoft Perception, Microsoft Defender, web applications, CyberStrikeAI, T1018, T1190, T1595, T1059, T1071.

No explicit IOCs were preserved for this run.

Deployment blockers or scheduling gates were identified for: High-Volume Logon Activity Correlated with Rapid Child Process Spawning on Single Device; Single Process Initiating Connections to High Count of Distinct Remote IPs in Short Interval; High-Rate HTTP Requests from Single Source IP Across Diverse Web Application Endpoints; Anomalous Spike in Process Creation Rate Correlated with Outbound Connection Burst from Single Device.

Detection candidates were derived from recent cybersecurity reporting, operational threat research, RSS intelligence feeds, and related detection engineering sources.

<br/>
---
<br/>

## Detection 1: High-Volume Logon Activity Correlated with Rapid Child Process Spawning on Single Device

### Detection Opportunity

Automated credential collection workflow executing across virtual machines, combining high-volume logon attempts with scripting engines spawning many child processes in rapid succession

### Intelligence Context

- Rapid7: Inside an ARTEX Operator Workflow: How Automation Scales Credential Theft and Follow-on Access — [https://www.rapid7.com/blog/post/inside-an-artex-operator-workflow-how-automation-scales-credential-theft-and-follow-on-access](https://www.rapid7.com/blog/post/inside-an-artex-operator-workflow-how-automation-scales-credential-theft-and-follow-on-access)
  - Context: ARTEX operators automated credential collection across multiple virtual machines, tracking throughput and adjusting worker counts and task concurrency via scripts. Hundreds of targets were loaded at a time, with scripting engines driving high-volume logon and process activity.

### Search Metadata

- CVEs: Not specified
- Threat actors: Not specified
- ATT&CK tags: T1018
- Products: Not specified
- Platforms: virtual machines
- Malware: Not specified
- Tools: Not specified
- Search tags: virtual machines, T1018

### Relevant IOCs

No explicit IOCs were preserved for this detection.

### Metadata

- Readiness: hunting-only
- Platform: Defender XDR
- Analytic type: hunting
- Severity recommendation: medium
- MITRE ATT&CK: Discovery: T1018 Remote System Discovery (low)

### Deployment Gates

- Do not schedule yet; validate as an analyst-led hunt first.
- Entra ID P2 is required for RiskLevelDuringSignIn-based identity-risk detections.

**Required telemetry:**
- DeviceLogonEvents, DeviceProcessEvents

### KQL

```kql
let timeWindow = 10m;
let logonThreshold = 50;
let childProcThreshold = 20;
let scriptingEngines = dynamic(["powershell.exe", "python.exe", "python3", "cmd.exe", "wscript.exe", "cscript.exe", "bash", "sh"]);
let relevantLogonTypes = dynamic([2, 3, 7, 10]);
let highLogonDevices =
    DeviceLogonEvents
    | where Timestamp > ago(1h)
    | where LogonType in (relevantLogonTypes)
    | where ActionType in ("LogonSuccess", "LogonFailed")
    | summarize
        LogonCount = count(),
        UniqueAccounts = dcount(AccountName)
        by DeviceName, bin(Timestamp, timeWindow)
    | where LogonCount >= logonThreshold;
let highChildProcDevices =
    DeviceProcessEvents
    | where Timestamp > ago(1h)
    | where InitiatingProcessFileName in~ (scriptingEngines)
    | summarize
        ChildProcCount = count(),
        ScriptingEngine = any(InitiatingProcessFileName),
        SampleChildProcesses = make_set(FileName, 5)
        by DeviceName, bin(Timestamp, timeWindow)
    | where ChildProcCount >= childProcThreshold;
highLogonDevices
| join kind=inner highChildProcDevices on DeviceName, Timestamp
| project
    TimeWindow = Timestamp,
    DeviceName,
    LogonCount,
    UniqueAccounts,
    ScriptingEngine,
    ChildProcCount,
    SampleChildProcesses
| order by LogonCount desc
```

### False Positives / Tuning / Risks / Caveats

**Expected false positives:**
- Domain controllers processing high authentication volumes during business hours will routinely exceed the logon threshold.
- CI/CD agents and build servers running parallel test pipelines will exceed both the logon and child process thresholds.
- Patch management or software deployment systems that invoke scripting engines across many accounts simultaneously.
- VDI infrastructure where many users log on to a shared host within a short window.

**Tuning notes:**
- Baseline logon and child process counts per device over a 7-day period before setting production thresholds.
- Consider adding a DeviceName exclusion list for known high-activity hosts after initial baselining.
- Narrowing LogonType to type 3 (network) only will reduce noise if the target scenario is remote credential stuffing rather than interactive logon abuse.
- Increasing childProcThreshold to 50 or higher may be necessary in environments with active scripting-heavy automation.

**Risks / caveats:**
- DeviceLogonEvents and DeviceProcessEvents require Microsoft Defender for Endpoint P1/P2 licensing and active sensor deployment on the target virtual machines. If MDE is not deployed on the VM fleet, both tables will return no rows for those devices.
- Thresholds of 50 logons and 20 child processes are starting points and must be baselined against the specific VM fleet before scheduling as a rule.
- The 1-hour lookback window may introduce ingestion-delay gaps for high-volume environments; consider extending to ago(2h) if late-arriving events are common.
- The query does not distinguish between failed and successful logons in the count, which may inflate the signal on hosts with high authentication failure rates from unrelated causes such as expired service account passwords.

### Triage Runbook

**First 15 minutes:**
- Confirm the device is in the approved VM fleet and identify the owner, purpose, and expected automation on that host.
- Review the alert window for the account mix: determine whether the activity is concentrated on one account or spread across many distinct accounts.
- Inspect the sample child processes and scripting engine to see whether the activity is driven by powershell.exe, python.exe, cmd.exe, wscript.exe, or another known automation tool.
- Check whether the logons are mostly successful, mostly failed, or a mix, and whether the logon types are interactive or network-based.
- Look for concurrent signs of remote access, password spraying, or unusual source hosts tied to the same device and time window.

**Evidence to collect:**
- DeviceName, TimeWindow, LogonCount, UniqueAccounts, ScriptingEngine, ChildProcCount, and SampleChildProcesses from the alert.
- Individual AccountName values from DeviceLogonEvents for the same device and time window.
- Process tree and command line for the scripting engine and its child processes.
- Source IPs or remote hosts associated with the logon attempts, if available in adjacent telemetry.
- Any change tickets, scheduled jobs, or automation runbooks that explain the burst.

**Pivot points:**
- DeviceLogonEvents filtered to the same DeviceName and time window to enumerate AccountName, LogonType, and ActionType.
- DeviceProcessEvents for the same DeviceName and time window to review parent/child process chains and command lines.
- DeviceNetworkEvents for the same device to identify whether the scripting engine or child processes made outbound connections.
- Identity or Entra sign-in logs for the involved accounts to check for concurrent sign-in anomalies.
- CMDB or VM inventory to confirm whether the host is a build agent, domain controller, VDI host, or other high-activity system.

**Benign explanations:**
- CI/CD or build automation running scripted tasks across many accounts or test targets.
- Patch management, software deployment, or orchestration tooling that legitimately performs repeated logons and spawns many child processes.
- Domain controller or VDI activity during business hours that naturally produces high authentication volume.
- Legitimate admin scripting from a jump host or automation server.
- Load or functional testing performed by an internal engineering team.

**Escalation criteria:**
- Escalate if the activity involves many distinct user accounts with no approved automation explanation.
- Escalate if the scripting engine is unusual for the host or the command line indicates credential harvesting, remote execution, or password testing.
- Escalate if the device is not a known automation host and the activity coincides with other suspicious telemetry such as lateral movement or privilege escalation.
- Escalate if failed logons dominate and the source pattern resembles spraying or brute-force behavior.
- Escalate if the host is a VM with no MDE coverage history or the telemetry suggests the activity is broader than the expected workload.

**Containment actions:**
- None documented.

**Closure criteria:**
- Documented approval or change record explains the activity and matches the observed time window and process names.
- The host is confirmed as a known automation or build system and the logon/process pattern is consistent with its baseline.
- No suspicious accounts, command lines, or follow-on activity are found after pivoting.
- The alert is attributable to expected administrative or testing activity and no additional detections are present.
- Analyst records the benign process names and host identity for future exclusion review.

<br/>
---
<br/>

## Detection 2: Single Process Initiating Connections to High Count of Distinct Remote IPs in Short Interval

### Detection Opportunity

Automated workflow loading hundreds of targets and initiating bulk outbound network connections from a single process, consistent with ARTEX-style target intake at scale

### Intelligence Context

- Rapid7: Inside an ARTEX Operator Workflow: How Automation Scales Credential Theft and Follow-on Access — [https://www.rapid7.com/blog/post/inside-an-artex-operator-workflow-how-automation-scales-credential-theft-and-follow-on-access](https://www.rapid7.com/blog/post/inside-an-artex-operator-workflow-how-automation-scales-credential-theft-and-follow-on-access)
  - Context: ARTEX operators loaded hundreds of targets at a time into an automated workflow. This bulk target intake is expected to produce a high volume of outbound connections to distinct remote IPs from a single initiating process within a short time window.

### Search Metadata

- CVEs: Not specified
- Threat actors: Not specified
- ATT&CK tags: T1018
- Products: Not specified
- Platforms: virtual machines
- Malware: Not specified
- Tools: Not specified
- Search tags: virtual machines, T1018

### Relevant IOCs

No explicit IOCs were preserved for this detection.

### Metadata

- Readiness: hunting-only
- Platform: Defender XDR
- Analytic type: hunting
- Severity recommendation: medium
- MITRE ATT&CK: Discovery: T1018 Remote System Discovery (low)

### Deployment Gates

- Do not schedule yet; validate as an analyst-led hunt first.
- Entra ID P2 is required for RiskLevelDuringSignIn-based identity-risk detections.

**Required telemetry:**
- DeviceNetworkEvents

### KQL

```kql
let timeWindow = 10m;
let distinctIPThreshold = 100;
let privateIPPattern = @"^(10\.|172\.(1[6-9]|2[0-9]|3[01])\.|192\.168\.)"; 
DeviceNetworkEvents
| where Timestamp > ago(1h)
| where ActionType in ("ConnectionSuccess", "ConnectionAttempt")
| where isnotempty(RemoteIP)
| where isnotempty(InitiatingProcessFileName)
| where RemoteIP !matches regex privateIPPattern
| summarize
    DistinctRemoteIPs = dcount(RemoteIP),
    ConnectionCount = count(),
    DistinctRemotePorts = dcount(RemotePort),
    SampleRemoteIPs = make_set(RemoteIP, 10),
    SampleCommandLine = any(InitiatingProcessCommandLine)
    by DeviceName, InitiatingProcessFileName, bin(Timestamp, timeWindow)
| where DistinctRemoteIPs >= distinctIPThreshold
| project
    TimeWindow = Timestamp,
    DeviceName,
    InitiatingProcessFileName,
    SampleCommandLine,
    DistinctRemoteIPs,
    ConnectionCount,
    DistinctRemotePorts,
    SampleRemoteIPs
| order by DistinctRemoteIPs desc
```

### False Positives / Tuning / Risks / Caveats

**Expected false positives:**
- Network monitoring agents such as those used by SIEM collectors or APM tools that poll many endpoints.
- Backup agents initiating connections to many storage targets simultaneously.
- CDN-connected application processes that resolve and connect to many distinct IPs as part of normal content delivery.
- Authorized internal vulnerability scanners running from a VM.

**Tuning notes:**
- After initial hunting runs, build an exclusion list of InitiatingProcessFileName values that consistently appear and are confirmed as authorized tools.
- Consider splitting the query into two variants: one for scripting engines (powershell.exe, python.exe, cmd.exe) and one for all other processes, with different thresholds for each.
- Raising distinctIPThreshold to 200 or 500 will reduce noise from legitimate monitoring tools while still catching bulk target-loading at ARTEX scale.
- Adding a RemotePort filter (e.g., port 22, 3389, 445) can narrow the signal to credential-relevant services.

**Risks / caveats:**
- DeviceNetworkEvents requires Microsoft Defender for Endpoint P1/P2 licensing and active sensor deployment on the target virtual machines. Network telemetry collection must be enabled in the MDE policy for the device group covering the VM fleet.
- The distinctIPThreshold of 100 is a starting point and must be baselined against the VM fleet before scheduling.
- The RFC1918 exclusion regex covers standard private ranges but will not exclude CGNAT (100.64.0.0/10) or link-local (169.254.0.0/16) ranges; extend the regex if those ranges are relevant.
- InitiatingProcessCommandLine may be truncated for long command lines in MDE telemetry; full command reconstruction may require a separate DeviceProcessEvents pivot.

### Triage Runbook

**First 15 minutes:**
- Identify the initiating process and confirm whether it is a known scanner, monitoring agent, browser, updater, or scripting engine.
- Review the sample remote IPs and ports to see whether the connections are external, credential-relevant services, or a mix of unrelated destinations.
- Check the command line for target lists, loops, scripts, or automation flags that explain the burst.
- Confirm the device role and whether it is an approved scanning or monitoring host.
- Look for concurrent alerts from the same host that indicate broader malicious activity.

**Evidence to collect:**
- DeviceName, InitiatingProcessFileName, SampleCommandLine, DistinctRemoteIPs, ConnectionCount, DistinctRemotePorts, and SampleRemoteIPs from the alert.
- Process hash and parent process for the initiating process, if available from adjacent telemetry.
- Remote port distribution and whether the traffic is concentrated on services such as 22, 3389, 445, or 443.
- Any allowlist or change record for authorized scanning, monitoring, or backup tools on that host.
- Network direction and destination classification for the sampled IPs, if available.

**Pivot points:**
- DeviceNetworkEvents for the same DeviceName and InitiatingProcessFileName to review full connection history and destination patterns.
- DeviceProcessEvents for the same host to inspect parent process, command line, and process ancestry.
- Threat and vulnerability management or scanner inventory to verify whether the host is an approved security tool.
- Firewall, proxy, or DNS logs to confirm whether the process is resolving and contacting many external targets.
- CMDB or VM inventory to determine whether the host is a scanner, proxy, backup node, or general-purpose VM.

**Benign explanations:**
- Authorized vulnerability scanner or network discovery tool.
- Monitoring, APM, or SIEM collector polling many endpoints.
- Backup or replication software connecting to multiple storage or service endpoints.
- CDN-backed or cloud-connected application that naturally reaches many IPs.
- Proxy or DNS infrastructure that opens connections on behalf of many clients.

**Escalation criteria:**
- Escalate if the process is not a known approved tool and the command line suggests target loading, enumeration, or scripted connection attempts.
- Escalate if the sampled destinations are external and include credential-relevant ports or services.
- Escalate if the host is not expected to perform scanning but is contacting many distinct IPs in a short interval.
- Escalate if the process is a scripting engine or an unusual binary with no business justification.
- Escalate if other detections on the same host indicate execution, credential access, or lateral movement.

**Containment actions:**
- None documented.

**Closure criteria:**
- The process is identified as an approved scanner, monitor, backup, or application component and matches expected behavior.
- The destination set is consistent with documented business activity and no suspicious command-line indicators are present.
- No additional malicious telemetry is found on the host or related accounts.
- The activity is attributable to a known maintenance window, test, or change request.
- The analyst records the approved process name and host role for future tuning.

<br/>
---
<br/>

## Detection 3: High-Rate HTTP Requests from Single Source IP Across Diverse Web Application Endpoints

### Detection Opportunity

Agentic automated attack tool generating high-volume HTTP requests against multiple distinct web application endpoints from a single source IP, consistent with automated web application penetration activity described in ARTEX context

### Intelligence Context

- Microsoft Security Blog: Meeting the pace of AI-powered attacks: New agentic defenses against ARTEX — [https://www.microsoft.com/en-us/security/blog/2026/12/21/meeting-the-pace-of-ai-powered-attacks-new-agentic-defenses-against-artex/](https://www.microsoft.com/en-us/security/blog/2026/12/21/meeting-the-pace-of-ai-powered-attacks-new-agentic-defenses-against-artex/)
  - Context: The article describes agentic attacks like ARTEX targeting web applications at automated speed and scale, including automated web application penetration testing activity generating high request volumes across diverse endpoints.

### Search Metadata

- CVEs: Not specified
- Threat actors: Not specified
- ATT&CK tags: T1190, T1595
- Products: Microsoft Perception, Microsoft Defender
- Platforms: web applications
- Malware: Not specified
- Tools: Not specified
- Search tags: Microsoft Perception, Microsoft Defender, web applications, T1190, T1595

### Relevant IOCs

No explicit IOCs were preserved for this detection.

### Metadata

- Readiness: requires environment mapping
- Platform: Microsoft Sentinel
- Analytic type: hunting
- Severity recommendation: high
- MITRE ATT&CK: Initial Access: T1190 Exploit Public-Facing Application (medium); Reconnaissance: T1595 Active Scanning (medium)

### Deployment Gates

- Environment-specific telemetry or field mapping must be resolved for Microsoft Sentinel: CommonSecurityLog before scheduling.

**Required telemetry:**
- CommonSecurityLog

### KQL

```kql
let timeWindow = 5m;
let requestThreshold = 200;
let distinctPathThreshold = 20;
let errorRateThreshold = 0.30;
CommonSecurityLog
| where TimeGenerated > ago(1h)
| where isnotempty(RequestURL) and isnotempty(SourceIP)
| extend StatusCode = toint(extract(@"(\d{3})", 1, Activity))
| summarize
    TotalRequests = count(),
    DistinctPaths = dcount(RequestURL),
    ErrorRequests = countif(StatusCode >= 400 and isnotnull(StatusCode)),
    StatusCodeNullCount = countif(isnull(StatusCode)),
    SampleURLs = make_set(RequestURL, 5),
    DestHost = any(DestinationHostName),
    DeviceVendor = any(DeviceVendor),
    DeviceProduct = any(DeviceProduct)
    by SourceIP, bin(TimeGenerated, timeWindow)
| where TotalRequests >= requestThreshold
| where DistinctPaths >= distinctPathThreshold
| extend ErrorRate = iff(TotalRequests > 0 and (TotalRequests - StatusCodeNullCount) > 0,
    todouble(ErrorRequests) / todouble(TotalRequests - StatusCodeNullCount),
    todouble(0))
| where ErrorRate >= errorRateThreshold
| project
    TimeWindow = TimeGenerated,
    SourceIP,
    DestHost,
    DeviceVendor,
    DeviceProduct,
    TotalRequests,
    DistinctPaths,
    ErrorRequests,
    ErrorRate = round(ErrorRate, 3),
    StatusCodeNullCount,
    SampleURLs
| order by TotalRequests desc
```

### False Positives / Tuning / Risks / Caveats

**Expected false positives:**
- Legitimate load testing tools running against the application from a single source IP.
- Web crawlers and search engine bots that traverse many distinct URL paths.
- Monitoring and synthetic transaction agents that probe many endpoints from a single IP.
- CDN health check probes that generate high request volumes from a small set of IPs.

**Tuning notes:**
- Before scheduling, confirm which DeviceVendor and DeviceProduct values appear in CommonSecurityLog for your WAF connector and validate that RequestURL and Activity are populated as expected for those rows.
- For Azure Application Gateway WAF, the HTTP status code is available in a dedicated field in the AzureDiagnostics table rather than CommonSecurityLog; consider a separate query variant targeting AzureDiagnostics for that connector.
- Add a DeviceVendor filter to scope the query to the specific WAF connector once the connector is identified, to avoid mixing incompatible log formats.
- Consider extracting only the URL path without query string using extract(@"^([^?]+)", 1, RequestURL) to reduce DistinctPaths inflation from parameterized requests.

**Risks / caveats:**
- CommonSecurityLog is populated only when a CEF-compatible WAF or proxy connector is configured in Sentinel. If no such connector is active, the table will be empty or will not contain web request data.
- The HTTP status code extraction relies on a three-digit number pattern in the Activity field. This field is vendor-specific: Azure Application Gateway WAF logs status codes in a dedicated field, while other vendors embed them differently. The regex extract may return null for many vendors, causing ErrorRate to be calculated as 0 for all rows and the error rate filter to never fire.
- RequestURL population in CommonSecurityLog is not guaranteed across all WAF vendors. Some vendors populate this field as the full URI while others populate only the path or leave it empty, which would cause DistinctPaths to be undercounted.
- DeviceAction field referenced in the original required_fields list is not used in the query logic and has been removed from the improved query to avoid confusion.

### Triage Runbook

**First 15 minutes:**
- Identify the source IP owner and determine whether it belongs to an approved scanner, tester, CDN, or internal monitoring system.
- Review the destination host, URL paths, and error rate to see whether the traffic is broad probing, repeated failures, or targeted exploitation.
- Check whether the requests are concentrated on production applications or also hit staging and development environments.
- Look for signs of exploitation such as unusual parameter patterns, repeated 4xx/5xx responses, or requests to sensitive endpoints.
- Correlate the source IP with any WAF, reverse proxy, or application alerts in the same time window.

**Evidence to collect:**
- SourceIP, DestHost, DeviceVendor, DeviceProduct, TotalRequests, DistinctPaths, ErrorRate, ErrorRequests, and SampleURLs from the alert.
- WAF or reverse proxy logs showing request method, response codes, and any blocked or challenged requests.
- Application logs for the targeted host to confirm whether requests reached the app and whether errors or exceptions occurred.
- Source IP reputation and ownership information, including whether it is internal, cloud-hosted, or external.
- Any change ticket or approved test window for load testing or security validation.

**Pivot points:**
- CommonSecurityLog for the same SourceIP and time window to review the full request sequence and response behavior.
- WAF-specific logs or AzureDiagnostics, if applicable, to validate the status code mapping and request details.
- Application server logs for the destination host to determine whether requests caused errors or unusual backend activity.
- Firewall or proxy logs to confirm whether the source IP is external and whether traffic was blocked or allowed.
- Threat intelligence or allowlist records for the source IP to determine whether it is an approved tester or known scanner.

**Benign explanations:**
- Authorized penetration test or load test from a single source IP.
- Synthetic monitoring or uptime checks traversing many endpoints.
- Search engine crawler or web indexing bot.
- CDN or health-check infrastructure generating repeated requests.
- Broken client or integration repeatedly retrying requests across endpoints.

**Escalation criteria:**
- Escalate immediately if the source IP is unrecognized, external, and the traffic targets production endpoints with high error rates.
- Escalate if the request pattern suggests exploitation attempts, credential attacks, or enumeration of sensitive paths.
- Escalate if the application shows signs of impact such as crashes, elevated errors, or unusual backend load.
- Escalate if the source IP is not on an approved testing list and there is no change record.
- Escalate if multiple web detections or host alerts align with the same source IP or destination host.

**Containment actions:**
- Block or rate-limit the source IP at the WAF or reverse proxy if the activity is confirmed malicious or clearly unauthorized.
- Engage the application owner to protect the affected endpoint and validate whether any sensitive data exposure occurred.
- If exploitation is suspected, preserve logs before making changes and coordinate with incident response before broader blocking.
- Temporarily restrict access to the targeted application path if the attack is causing service degradation.
- Add the source IP to a temporary watchlist while validation is in progress.

**Closure criteria:**
- The source IP is confirmed as authorized testing, monitoring, or a benign crawler.
- WAF and application logs show no successful exploitation, no sensitive endpoint access, and no service impact.
- The request pattern is explained by a documented change, test, or known integration.
- The analyst validates the vendor field mapping and confirms the alert was not caused by malformed telemetry.
- Any malicious source IP has been blocked and the application owner confirms normal service restoration.

<br/>
---
<br/>

## Detection 4: Anomalous Spike in Process Creation Rate Correlated with Outbound Connection Burst from Single Device

### Detection Opportunity

Agentic offensive framework executing intrusion techniques at high speed, producing correlated spikes in process creation rate and outbound network connection rate from a single device within a short interval

### Intelligence Context

- Microsoft Security Blog: Beyond ARTEX: What CyberStrikeAI teaches defenders about agentic offensive frameworks — [https://www.microsoft.com/en-us/security/blog/2026/12/21/beyond-artex-what-cyberstrikeai-teaches-defenders-about-agentic-offensive-frameworks/](https://www.microsoft.com/en-us/security/blog/2026/12/21/beyond-artex-what-cyberstrikeai-teaches-defenders-about-agentic-offensive-frameworks/)
  - Context: CyberStrikeAI is described as an agentic offensive framework that executes familiar intrusion techniques with agentic speed and scale. Microsoft examined observed activity from this framework. The compound behavioral signature is an abnormal burst of process creation combined with a simultaneous burst of outbound connections from the same host.

### Search Metadata

- CVEs: Not specified
- Threat actors: Not specified
- ATT&CK tags: T1059, T1071
- Products: Microsoft Defender
- Platforms: Not specified
- Malware: Not specified
- Tools: CyberStrikeAI
- Search tags: Microsoft Defender, CyberStrikeAI, T1059, T1071

### Relevant IOCs

No explicit IOCs were preserved for this detection.

### Metadata

- Readiness: hunting-only
- Platform: Defender XDR
- Analytic type: hunting
- Severity recommendation: high
- MITRE ATT&CK: Execution: T1059 Command and Scripting Interpreter (low); Command and Control: T1071 Application Layer Protocol (low)

### Deployment Gates

- Do not schedule yet; validate as an analyst-led hunt first.
- Entra ID P2 is required for RiskLevelDuringSignIn-based identity-risk detections.

**Required telemetry:**
- DeviceProcessEvents, DeviceNetworkEvents

### KQL

```kql
let timeWindow = 5m;
let procThreshold = 50;
let netThreshold = 75;
let highProcDevices =
    DeviceProcessEvents
    | where Timestamp > ago(1h)
    | summarize
        ProcCount = count(),
        SampleProcessNames = make_set(FileName, 10),
        SampleParentProcessNames = make_set(InitiatingProcessFileName, 5),
        SampleCommandLines = make_set(ProcessCommandLine, 3)
        by DeviceName, bin(Timestamp, timeWindow)
    | where ProcCount >= procThreshold;
let highNetDevices =
    DeviceNetworkEvents
    | where Timestamp > ago(1h)
    | where ActionType in ("ConnectionSuccess", "ConnectionAttempt")
    | summarize
        NetCount = count(),
        DistinctRemoteIPs = dcount(RemoteIP),
        SampleRemoteIPs = make_set(RemoteIP, 10),
        SampleRemotePorts = make_set(RemotePort, 10)
        by DeviceName, bin(Timestamp, timeWindow)
    | where NetCount >= netThreshold;
highProcDevices
| join kind=inner highNetDevices on DeviceName, Timestamp
| project
    TimeWindow = Timestamp,
    DeviceName,
    ProcCount,
    SampleProcessNames,
    SampleParentProcessNames,
    SampleCommandLines,
    NetCount,
    DistinctRemoteIPs,
    SampleRemoteIPs,
    SampleRemotePorts
| order by ProcCount desc
```

### False Positives / Tuning / Risks / Caveats

**Expected false positives:**
- CI/CD pipeline agents running parallel build and test jobs that spawn many processes and open many network connections simultaneously.
- Software deployment systems pushing updates to many endpoints and spawning installer processes.
- Antivirus or EDR tools performing scheduled scans that create many child processes while simultaneously checking in with cloud services.
- Backup agents that spawn multiple worker processes and open connections to backup targets.

**Tuning notes:**
- Baseline peak process creation and network connection counts per device over a 7-day period before setting production thresholds.
- Consider adding a FileName exclusion list for known high-frequency legitimate processes such as conhost.exe, svchost.exe, and RuntimeBroker.exe to reduce noise in SampleProcessNames.
- Narrowing the ActionType filter to RemoteConnectionSuccess or adding a RemoteIPType filter to exclude private IP ranges can focus the network signal on external connections.
- Increasing procThreshold to 100 or higher and netThreshold to 150 or higher may be necessary in environments with active build pipelines.

**Risks / caveats:**
- DeviceProcessEvents and DeviceNetworkEvents require Microsoft Defender for Endpoint P1/P2 licensing and active sensor deployment. If MDE sensors are not deployed on the target devices, both tables will return no rows for those hosts.
- Thresholds of 50 processes and 75 network connections per 5-minute window are starting points and must be baselined against the specific endpoint fleet before scheduling.
- The query does not filter on outbound-only connections; ConnectionSuccess and ConnectionAttempt include both inbound and outbound events in some MDE sensor configurations. Validate ActionType values in your environment.
- SampleCommandLines uses make_set with a limit of 3, which may not capture the most representative commands during a large burst; analysts should pivot to DeviceProcessEvents for the full command line list.

### Triage Runbook

**First 15 minutes:**
- Identify the top process names, parent processes, and command lines involved in the burst.
- Check whether the device is a build server, deployment host, developer workstation, or other system expected to create many processes and connections.
- Review the sampled remote IPs and ports to determine whether the traffic is external, internal, or concentrated on a suspicious service.
- Look for concurrent signs of scripting, remote execution, credential theft, or persistence on the same host.
- Confirm whether the burst aligns with a scheduled job, software update, or maintenance window.

**Evidence to collect:**
- DeviceName, TimeWindow, ProcCount, SampleProcessNames, SampleParentProcessNames, SampleCommandLines, NetCount, DistinctRemoteIPs, SampleRemoteIPs, and SampleRemotePorts from the alert.
- Process tree and hashes for the most frequent or unusual processes.
- Network destination details, including whether the remote IPs are external and whether ports are common for remote access or web traffic.
- Any related alerts on the same host, especially execution, persistence, or credential access detections.
- Change records or job schedules that explain the burst if it is legitimate.

**Pivot points:**
- DeviceProcessEvents for the same host and time window to inspect full process ancestry and command lines.
- DeviceNetworkEvents for the same host and time window to review destination IPs, ports, and connection attempts.
- DeviceFileEvents and DeviceRegistryEvents, if available, to look for persistence or dropped artifacts.
- Identity logs or remote access logs if the host is used for administrative activity.
- CMDB or endpoint inventory to confirm whether the host is a known automation or build system.

**Benign explanations:**
- CI/CD pipeline activity or automated build/test execution.
- Software deployment or patching tools spawning many processes and connections.
- Endpoint security tools performing scheduled scans and cloud check-ins.
- Backup or synchronization software with bursty worker activity.
- Developer or lab systems running containers, emulators, or test harnesses.

**Escalation criteria:**
- Escalate if the process names or command lines are unusual, obfuscated, or clearly scripted without a business explanation.
- Escalate if the outbound connections are to many external IPs or to suspicious ports and services.
- Escalate if the host is not an approved automation system and the burst is outside normal operating hours or change windows.
- Escalate if related telemetry shows persistence, credential access, or lateral movement.
- Escalate if the device is a user workstation rather than a server or lab system and the activity is unexplained.

**Containment actions:**
- If malicious activity is confirmed or strongly suspected, isolate the host from the network to stop further execution and outbound communication.
- Preserve volatile evidence and process/network telemetry before remediation.
- Disable or reset any accounts used by the suspicious process if credential abuse is suspected.
- Block suspicious outbound destinations if they are clearly malicious and not business-critical.
- Coordinate with incident response before killing processes if the host may contain evidence needed for investigation.

**Closure criteria:**
- The burst is explained by approved automation, deployment, or maintenance activity and matches the expected process names and destinations.
- No suspicious parent-child process chains, command lines, or external destinations are found.
- No follow-on detections, persistence indicators, or account anomalies are present on the host.
- The host role and baseline support the observed process and network volume.
- Any confirmed malicious activity has been contained and remediated, with evidence preserved.

<br/>
---
<br/>

## Recommended Next Actions

### Pre-Deployment Checklist by Dependency Type

**Schema / correlation keys:**
- High-Volume Logon Activity Correlated with Rapid Child Process Spawning on Single Device: Do not schedule yet; validate as an analyst-led hunt first.
- Single Process Initiating Connections to High Count of Distinct Remote IPs in Short Interval: Do not schedule yet; validate as an analyst-led hunt first.
- Anomalous Spike in Process Creation Rate Correlated with Outbound Connection Burst from Single Device: Do not schedule yet; validate as an analyst-led hunt first.

**Licensing / identity risk fields:**
- Entra ID P2 is required for RiskLevelDuringSignIn-based identity-risk detections.

**Telemetry availability:**
- High-Rate HTTP Requests from Single Source IP Across Diverse Web Application Endpoints: Environment-specific telemetry or field mapping must be resolved for Microsoft Sentinel: CommonSecurityLog before scheduling.

**Shared-table notes:**
- DeviceProcessEvents: shared by High-Volume Logon Activity Correlated with Rapid Child Process Spawning on Single Device; Anomalous Spike in Process Creation Rate Correlated with Outbound Connection Burst from Single Device
- DeviceNetworkEvents: shared by Single Process Initiating Connections to High Count of Distinct Remote IPs in Short Interval; Anomalous Spike in Process Creation Rate Correlated with Outbound Connection Burst from Single Device

### Sequenced Deployment Plan

1. Resolve environment-mapping detections next: High-Rate HTTP Requests from Single Source IP Across Diverse Web Application Endpoints.
2. Keep hunting-only detections in analyst-led mode until their promotion criteria are met: High-Volume Logon Activity Correlated with Rapid Child Process Spawning on Single Device; Single Process Initiating Connections to High Count of Distinct Remote IPs in Short Interval; Anomalous Spike in Process Creation Rate Correlated with Outbound Connection Burst from Single Device.

### Hunting Agenda and Promotion Criteria

- High-Volume Logon Activity Correlated with Rapid Child Process Spawning on Single Device: Do not schedule yet; validate as an analyst-led hunt first.; baseline expected benign activity and define an alert-volume threshold.
- Single Process Initiating Connections to High Count of Distinct Remote IPs in Short Interval: Do not schedule yet; validate as an analyst-led hunt first.; baseline expected benign activity and define an alert-volume threshold.
- Anomalous Spike in Process Creation Rate Correlated with Outbound Connection Burst from Single Device: Do not schedule yet; validate as an analyst-led hunt first.; baseline expected benign activity and define an alert-volume threshold.
- High-Rate HTTP Requests from Single Source IP Across Diverse Web Application Endpoints: Environment-specific telemetry or field mapping must be resolved for Microsoft Sentinel: CommonSecurityLog before scheduling.; baseline expected benign activity and define an alert-volume threshold.

### Unique Blind Spot Callout

No unique blind spot was isolated beyond the detection-specific gates above.

<br/>
---
<br/>

_Generated by DevSecOpsDadAttack threat intelligence and detection engineering. Validate detections before deployment._
