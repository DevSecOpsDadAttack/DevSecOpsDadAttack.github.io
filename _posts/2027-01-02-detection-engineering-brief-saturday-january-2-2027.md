---
layout: post
title: "Detection Engineering Brief - Saturday, January 2, 2027"
subtitle: "Threat intelligence translated into detection engineering action."
date: 2027-01-02
author: DevSecOpsDad
tags:
  - detection-engineering
  - kql
  - ScreenConnect
  - AnyDesk
  - T1190
  - T1219
  - T1059
---

## Detection Engineering Summary

This brief produced 4 detection candidates.

2 production candidates, 0 hunting-only, 2 require environment mapping, and 0 rejected.

4 detections include KQL. 4 include ATT&CK mappings. 4 include triage guidance.

Search metadata extracted for this run includes: ScreenConnect, AnyDesk, T1190, T1219, T1059.

No explicit IOCs were preserved for this run.

Deployment blockers or scheduling gates were identified for: High-Frequency ToolShell Exploit Path Requests from Single Source IP; ToolShell Exploit Probe Detected via Network Firewall Logs.

Detection candidates were derived from recent cybersecurity reporting, operational threat research, RSS intelligence feeds, and related detection engineering sources.

<br/>
---
<br/>

## Detection 1: RMM Tool First Execution on Endpoint Without Prior RMM History

### Detection Opportunity

First-time installation or launch of ScreenConnect or AnyDesk on an endpoint with no prior RMM usage, consistent with attacker-deployed remote access tooling.

### Intelligence Context

- Unit 42: Abuse With RMMs: The Needle in a Haystack — [https://unit42.paloaltonetworks.com/rmm-abuse-threat-hunting/](https://unit42.paloaltonetworks.com/rmm-abuse-threat-hunting/)
  - Context: Unit 42 reporting identified attackers deploying ScreenConnect and AnyDesk as malicious remote access tools. First-time execution on endpoints with no prior RMM history is flagged as a high-fidelity hunting signal.

### Search Metadata

- CVEs: Not specified
- Threat actors: Not specified
- ATT&CK tags: T1219, T1059
- Products: ScreenConnect, AnyDesk
- Platforms: Not specified
- Malware: Not specified
- Tools: ScreenConnect, AnyDesk
- Search tags: ScreenConnect, AnyDesk, T1219, T1059

### Relevant IOCs

No explicit IOCs were preserved for this detection.

### Metadata

- Readiness: production candidate
- Platform: Defender XDR
- Analytic type: hunting
- Severity recommendation: high
- MITRE ATT&CK: Command and Control: T1219 Remote Access Software (high); Execution: T1059 Command and Scripting Interpreter (medium)

### Deployment Gates

- No gate-level deployment blockers identified.

**Required telemetry:**
- DeviceProcessEvents

### KQL

```kql
let lookback = 7d;
let baseline_window = 30d;
let rmm_binaries = dynamic(["ScreenConnect.ClientService.exe", "ScreenConnect.WindowsClient.exe", "AnyDesk.exe"]);
let baseline_devices = DeviceProcessEvents
    | where Timestamp between (ago(baseline_window) .. ago(lookback))
    | where FileName in~ (rmm_binaries)
    | summarize by DeviceId;
DeviceProcessEvents
| where Timestamp > ago(lookback)
| where FileName in~ (rmm_binaries)
| join kind=leftanti baseline_devices on DeviceId
| project
    Timestamp,
    DeviceName,
    DeviceId,
    FileName,
    FolderPath,
    SHA256,
    ProcessCommandLine,
    InitiatingProcessFileName,
    InitiatingProcessFolderPath,
    AccountName,
    AccountDomain
| order by Timestamp desc
```

### False Positives / Tuning / Risks / Caveats

**Expected false positives:**
- Legitimate IT-initiated RMM deployments on newly provisioned endpoints that have no 30-day history.
- Endpoints that were offline or not reporting telemetry during the baseline window will appear as first-seen even if RMM was previously installed.
- Scheduled software distribution of ScreenConnect or AnyDesk by IT teams to new device groups.

**Tuning notes:**
- Extend baseline_window to 60 or 90 days in environments with infrequent but legitimate RMM deployments to reduce FP rate.
- Maintain a watchlist of known IT admin AccountName or DeviceId values and apply a pre-filter exclusion to suppress authorized deployments.
- Consider adding a SHA256 allowlist for known-good RMM installer hashes distributed by IT.

**Risks / caveats:**
- DeviceProcessEvents is only populated for devices onboarded to Microsoft Defender for Endpoint. Endpoints without MDE coverage will produce no results.
- If the baseline_window does not contain 30 days of ingested data (e.g., new Sentinel workspace or recent MDE onboarding), the baseline exclusion will be incomplete and false positives will increase.
- Endpoints that were offline during the baseline window will not appear in baseline_devices and will generate alerts on reconnection.
- The query does not distinguish between user-initiated installs and process-spawned installs; InitiatingProcessFileName triage is required to differentiate.

### Triage Runbook

**First 15 minutes:**
- Confirm the endpoint is not in a known IT-managed rollout, imaging, or remote support group before treating it as malicious.
- Review the process command line, folder path, and initiating process to determine whether the RMM binary was user-installed, silently dropped, or launched by another executable.
- Check the account that executed the process against known admin/help desk accounts and verify whether the activity aligns with an approved change window.
- Look for immediate follow-on activity on the same host such as PowerShell, cmd.exe, wscript.exe, or new service creation after the RMM launch.

**Evidence to collect:**
- Timestamp, DeviceName, DeviceId, FileName, FolderPath, SHA256, and ProcessCommandLine for the first-seen RMM execution.
- InitiatingProcessFileName and InitiatingProcessFolderPath to identify the installer or parent process.
- AccountName and AccountDomain to validate whether the actor is an authorized administrator.
- Any prior or subsequent process activity on the host that indicates post-install execution, persistence, or lateral movement.

**Pivot points:**
- DeviceProcessEvents for the same DeviceId over the prior 24 to 72 hours to find installer activity, child processes, and persistence artifacts.
- DeviceFileEvents and DeviceRegistryEvents for evidence of dropped binaries, autoruns, or service creation tied to the RMM install.
- DeviceNetworkEvents for outbound connections from the RMM binary to vendor infrastructure or suspicious external IPs.
- Identity and account activity for AccountName and AccountDomain to confirm whether the user recently authenticated from an unusual location or device.

**Benign explanations:**
- IT or help desk deployed ScreenConnect or AnyDesk to a newly provisioned endpoint with no prior telemetry history.
- The device was offline or not onboarded during the baseline window, making a legitimate prior installation appear first-seen.
- A scheduled software deployment or remote support rollout introduced the tool as part of standard operations.

**Escalation criteria:**
- The RMM binary was launched by an unexpected parent process, script, or downloaded installer rather than an approved software deployment mechanism.
- The account is not a known IT administrator or the execution occurred outside a documented maintenance window.
- There is evidence of follow-on command execution, persistence, credential access, or outbound connections consistent with attacker use.
- The endpoint is a high-value asset, server, or privileged workstation and the RMM tool was not expected there.

**Containment actions:**
- If unauthorized use is likely, isolate the endpoint from the network to prevent remote control and further payload delivery.
- Disable or reset the suspected user account if it is not an approved admin account and compromise is plausible.
- Block the RMM binary hash or path only after confirming it is not a sanctioned enterprise deployment.
- Preserve volatile evidence and avoid rebooting until process lineage and network context are captured.

**Closure criteria:**
- Confirmed legitimate IT deployment with supporting change record, approved account, and expected endpoint scope.
- No suspicious parent process, no follow-on malicious activity, and the binary hash matches an approved software package.
- The endpoint was offline during the baseline window and the alert is explained by delayed telemetry ingestion.
- Any required allowlist or suppression has been documented for managed IT endpoints.

<br/>
---
<br/>

## Detection 2: Suspicious Child Process Spawned by RMM Agent

### Detection Opportunity

ScreenConnect or AnyDesk spawning unexpected child processes inconsistent with normal remote session activity, indicating potential malware deployment via abused RMM tooling.

### Intelligence Context

- Unit 42: Abuse With RMMs: The Needle in a Haystack — [https://unit42.paloaltonetworks.com/rmm-abuse-threat-hunting/](https://unit42.paloaltonetworks.com/rmm-abuse-threat-hunting/)
  - Context: Unit 42 identified attackers using ScreenConnect and AnyDesk to deploy malware by executing commands through the RMM agent. Child process lineage from RMM binaries is a key hunting signal for malicious use.

### Search Metadata

- CVEs: Not specified
- Threat actors: Not specified
- ATT&CK tags: T1219, T1059
- Products: ScreenConnect, AnyDesk
- Platforms: Not specified
- Malware: Not specified
- Tools: ScreenConnect, AnyDesk
- Search tags: ScreenConnect, AnyDesk, T1219, T1059

### Relevant IOCs

No explicit IOCs were preserved for this detection.

### Metadata

- Readiness: production candidate
- Platform: Defender XDR
- Analytic type: hunting
- Severity recommendation: high
- MITRE ATT&CK: Command and Control: T1219 Remote Access Software (high); Execution: T1059 Command and Scripting Interpreter (medium)

### Deployment Gates

- No gate-level deployment blockers identified.

**Required telemetry:**
- DeviceProcessEvents, DeviceNetworkEvents

### KQL

```kql
let lookback = 7d;
let correlation_window = 5m;
let rmm_binaries = dynamic(["ScreenConnect.ClientService.exe", "ScreenConnect.WindowsClient.exe", "AnyDesk.exe"]);
let suspicious_children = dynamic(["cmd.exe", "powershell.exe", "wscript.exe", "cscript.exe", "mshta.exe", "rundll32.exe", "certutil.exe", "bitsadmin.exe", "regsvr32.exe"]);
let rmm_child_procs = DeviceProcessEvents
    | where Timestamp > ago(lookback)
    | where InitiatingProcessFileName in~ (rmm_binaries)
    | where FileName in~ (suspicious_children)
    | project
        Timestamp,
        DeviceName,
        DeviceId,
        InitiatingProcessFileName,
        FileName,
        ProcessCommandLine,
        FolderPath,
        ProcessId,
        InitiatingProcessId,
        AccountName,
        AccountDomain;
let child_net = DeviceNetworkEvents
    | where Timestamp > ago(lookback)
    | where InitiatingProcessFileName in~ (suspicious_children)
    | project
        NetTimestamp = Timestamp,
        DeviceId,
        NetProcessName = InitiatingProcessFileName,
        RemoteIP,
        RemotePort,
        RemoteUrl;
rmm_child_procs
| join kind=leftouter (
    child_net
) on DeviceId
| where isnull(NetTimestamp) or (NetTimestamp >= Timestamp and NetTimestamp <= Timestamp + correlation_window)
| summarize
    RemoteIPs = make_set(RemoteIP, 10),
    RemotePorts = make_set(RemotePort, 10),
    RemoteUrls = make_set(RemoteUrl, 10)
    by
    Timestamp,
    DeviceName,
    DeviceId,
    InitiatingProcessFileName,
    FileName,
    ProcessCommandLine,
    FolderPath,
    ProcessId,
    InitiatingProcessId,
    AccountName,
    AccountDomain
| order by Timestamp desc
```

### False Positives / Tuning / Risks / Caveats

**Expected false positives:**
- Authorized IT use of RMM tools to execute PowerShell scripts for patch management or configuration.
- Help desk sessions where technicians open cmd.exe or PowerShell through ScreenConnect or AnyDesk for legitimate troubleshooting.
- Automated RMM-based software deployment scripts that invoke certutil or bitsadmin for legitimate downloads.

**Tuning notes:**
- Narrow suspicious_children to powershell.exe, mshta.exe, and regsvr32.exe for lowest-FP scheduled rule variant.
- Add a DeviceId exclusion list for known IT workstations or service accounts to suppress authorized RMM administrative activity.
- Consider adding a ProcessCommandLine exclusion for known-good PowerShell script signatures used by IT automation.

**Risks / caveats:**
- DeviceProcessEvents and DeviceNetworkEvents are only populated for devices onboarded to Microsoft Defender for Endpoint.
- InitiatingProcessFileName in DeviceNetworkEvents reflects the process that opened the network connection, not necessarily the grandparent RMM process. The correlation relies on matching child process names, which may collide across unrelated process trees on the same device.
- The network correlation matches on DeviceId and process name only, not on ProcessId, because DeviceNetworkEvents InitiatingProcessId may not reliably match across the join in all MDE schema versions. Analysts should manually verify process tree lineage for high-severity hits.
- The 5-minute correlation window may miss delayed network callbacks from staged payloads.

### Triage Runbook

**First 15 minutes:**
- Inspect the child process name and command line to determine whether it is a normal admin action or a suspicious interpreter/download utility.
- Review the parent-child lineage to confirm the process was spawned by ScreenConnect or AnyDesk and not by another unrelated process on the host.
- Check whether the account associated with the session is a known IT admin and whether the activity matches a support ticket or maintenance window.
- Look for immediate network activity, file writes, or registry changes associated with the child process.

**Evidence to collect:**
- Timestamp, DeviceName, DeviceId, InitiatingProcessFileName, FileName, ProcessCommandLine, FolderPath, ProcessId, and InitiatingProcessId.
- AccountName and AccountDomain for the session operator.
- RemoteIP, RemotePort, and RemoteUrl from correlated network events if present.
- Any additional child processes spawned by the suspicious process and any files dropped to disk.

**Pivot points:**
- DeviceProcessEvents for the same DeviceId and ProcessId tree to identify additional spawned processes and persistence behavior.
- DeviceNetworkEvents for the suspicious child process and nearby timestamps to identify downloads, C2, or lateral movement.
- DeviceFileEvents for dropped executables, scripts, archives, or staged payloads.
- DeviceRegistryEvents and DeviceLogonEvents to check for service creation, autoruns, or new logons after the RMM session.

**Benign explanations:**
- Authorized IT staff used the RMM tool to run PowerShell or cmd.exe for patching, configuration, or troubleshooting.
- Help desk personnel launched administrative utilities during a legitimate remote support session.
- Automated RMM-based software deployment scripts used certutil, bitsadmin, or similar tools for approved package retrieval.

**Escalation criteria:**
- The child process is a known suspicious interpreter or downloader and the command line indicates encoded, obfuscated, or remote content execution.
- The session operator is not an approved admin or the activity occurred on a non-IT endpoint or server.
- Network evidence shows suspicious external connections, payload retrieval, or beaconing from the child process.
- The process tree includes multiple suspicious children or evidence of persistence, credential theft, or lateral movement.

**Containment actions:**
- Isolate the host if the child process appears malicious or if payload execution is confirmed.
- Terminate the suspicious process tree if containment is needed and the business impact is understood.
- Disable the associated account or revoke active sessions if the operator identity is untrusted.
- Block malicious domains, IPs, or hashes identified during triage.

**Closure criteria:**
- The child process is verified as part of an approved admin workflow and the command line is consistent with documented maintenance.
- No suspicious network, file, or registry activity is found beyond the expected support action.
- The alert is attributable to a known IT automation script or sanctioned software deployment.
- Any required exclusions for approved RMM activity have been documented and approved.

<br/>
---
<br/>

## Detection 3: High-Frequency ToolShell Exploit Path Requests from Single Source IP

### Detection Opportunity

A single source IP generating a high volume of HTTP requests to ToolShell-associated URI paths against web-facing infrastructure, consistent with active scanning or exploitation attempts.

### Intelligence Context

- SANS ISC: Scan or Attack? 51 ToolShell Requests Hit My Honeypot [Guest Diary], (Tue, Dec 29th) — [https://isc.sans.edu/diary/rss/33658](https://isc.sans.edu/diary/rss/33658)
  - Context: SANS ISC honeypot data recorded 51 ToolShell-related HTTP requests from external sources, indicating active scanning or exploitation attempts against web-facing services using ToolShell exploit paths.

### Search Metadata

- CVEs: Not specified
- Threat actors: Not specified
- ATT&CK tags: T1190
- Products: Not specified
- Platforms: Not specified
- Malware: Not specified
- Tools: Not specified
- Search tags: T1190

### Relevant IOCs

No explicit IOCs were preserved for this detection.

### Metadata

- Readiness: requires environment mapping
- Platform: Microsoft Sentinel
- Analytic type: scheduled_rule
- Severity recommendation: high
- MITRE ATT&CK: Initial Access: T1190 Exploit Public-Facing Application (high)

### Deployment Gates

- Environment-specific telemetry or field mapping must be resolved for Microsoft Sentinel: W3CIISLog before scheduling.

**Required telemetry:**
- W3CIISLog

### KQL

```kql
let time_window = 10m;
let request_threshold = 20;
let private_ranges = dynamic(["10.", "172.16.", "172.17.", "172.18.", "172.19.", "172.20.", "172.21.", "172.22.", "172.23.", "172.24.", "172.25.", "172.26.", "172.27.", "172.28.", "172.29.", "172.30.", "172.31.", "192.168.", "127."]);
W3CIISLog
| where TimeGenerated > ago(1d)
| where not(cIp has_any (private_ranges))
| where csUriStem has_any ("ToolShell", "/_layouts/", "/webshell", "shellex", "shell.aspx", "cmd.aspx")
| summarize
    RequestCount = count(),
    URIs = make_set(csUriStem, 20),
    Methods = make_set(csMethod, 10),
    StatusCodes = make_set(scStatus, 10),
    UserAgents = make_set(csUserAgent, 5),
    Hosts = make_set(csHost, 5),
    WindowStart = min(TimeGenerated),
    WindowEnd = max(TimeGenerated)
    by cIp, bin(TimeGenerated, time_window)
| where RequestCount >= request_threshold
| project
    TimeGenerated,
    WindowStart,
    WindowEnd,
    SourceIP = cIp,
    RequestCount,
    URIs,
    Methods,
    StatusCodes,
    UserAgents,
    Hosts
| order by RequestCount desc
```

### False Positives / Tuning / Risks / Caveats

**Expected false positives:**
- Authorized penetration testing or vulnerability scanning tools targeting IIS infrastructure from external IPs.
- Legitimate web crawlers or monitoring tools that probe multiple URI paths at high frequency.
- Load balancer health checks or synthetic monitoring probes hitting similar URI patterns.

**Tuning notes:**
- Replace the private_ranges has_any filter with ipv4_is_private(cIp) if the Sentinel workspace KQL version supports it, for more accurate RFC 1918 exclusion.
- Adjust request_threshold above 20 if authorized vulnerability scanners generate similar volumes against the same URI patterns.
- Add a secondary alert tier filtering StatusCodes contains '200' to prioritize potentially successful exploitation over pure scanning noise.

**Risks / caveats:**
- W3CIISLog requires the IIS Logs data connector to be enabled and IIS servers configured to forward logs to the Sentinel workspace. If this connector is not deployed, the query returns no results.
- The csUriStem field must be populated by the IIS logging configuration; if IIS is configured to omit URI stems, the filter will not match.
- The URI pattern list (ToolShell, shell.aspx, cmd.aspx, /_layouts/, shellex) is derived from generic webshell and SharePoint exploit path conventions. Actual ToolShell exploit paths for the specific targeted product must be confirmed from observed traffic before this rule is scheduled.
- The 10-minute bin window is a fixed tumbling window, not a sliding window. Requests that straddle a bin boundary may fall below the threshold even if 20+ requests occur within any 10-minute span.

### Triage Runbook

**First 15 minutes:**
- Identify the target hosts and confirm whether any requests returned successful status codes such as 200 or other non-error responses.
- Check whether the source IP is known internal scanning infrastructure, a vendor scanner, or an external internet host.
- Review the sampled URIs and user agents to determine whether the traffic resembles automated scanning, exploit tooling, or a benign monitoring probe.
- Validate whether the affected web application is internet-facing and whether the observed paths match known exploit patterns in your environment.

**Evidence to collect:**
- TimeGenerated, WindowStart, WindowEnd, SourceIP, RequestCount, URIs, Methods, StatusCodes, UserAgents, and Hosts.
- Any successful response codes and the specific URI paths requested.
- Firewall, WAF, or IIS logs for the same source IP and time window to confirm request volume and target scope.
- Server-side indicators of compromise such as new files, unexpected webshells, or anomalous authentication events if a target host is identified.

**Pivot points:**
- W3CIISLog for the same SourceIP and Hosts to determine whether the requests reached web servers and whether any returned successful responses.
- CommonSecurityLog or WAF logs to correlate the same source IP across perimeter devices.
- Endpoint or server telemetry for the targeted host to look for dropped webshells, new processes, or suspicious file writes.
- Authentication and application logs on the target system to identify unusual logons or post-exploitation activity.

**Benign explanations:**
- An authorized vulnerability scanner or penetration test generated the requests.
- A web monitoring or synthetic transaction tool probed multiple paths at high frequency.
- A load balancer, health check, or security appliance produced repetitive requests that resemble exploit traffic.

**Escalation criteria:**
- The source IP is external and not associated with approved scanning or monitoring activity.
- Any target host returned successful responses or shows signs of webshell placement, file modification, or suspicious logons.
- The request pattern is sustained, distributed across multiple hosts, or accompanied by suspicious user agents and methods.
- There is evidence that the application is vulnerable and the traffic aligns with active exploitation rather than passive scanning.

**Containment actions:**
- Block or rate-limit the source IP at the perimeter if it is confirmed malicious and not part of an approved test.
- Place the affected web application or host under heightened monitoring and preserve logs for incident response.
- If compromise is suspected, isolate the target server from the network after capturing volatile evidence.
- Coordinate with web application owners to apply mitigations or emergency patches if exploitation is plausible.

**Closure criteria:**
- The source IP is confirmed as an approved scanner, tester, or monitoring system.
- No successful responses, no server-side compromise indicators, and no suspicious follow-on activity are found.
- The traffic is attributable to benign health checks or synthetic monitoring with documented ownership.
- The detection has been tuned or suppressed for known authorized sources after validation.

<br/>
---
<br/>

## Detection 4: ToolShell Exploit Probe Detected via Network Firewall Logs

### Detection Opportunity

Single external IP generating repeated requests to exploit-associated URIs against web infrastructure, detected via network perimeter logs consistent with ToolShell scanning activity.

### Intelligence Context

- SANS ISC: Scan or Attack? 51 ToolShell Requests Hit My Honeypot [Guest Diary], (Tue, Dec 29th) — [https://isc.sans.edu/diary/rss/33658](https://isc.sans.edu/diary/rss/33658)
  - Context: SANS ISC honeypot observed 51 ToolShell HTTP requests from external IPs, suggesting active exploitation probing. Network perimeter logs provide an alternative detection surface when IIS logs are unavailable.

### Search Metadata

- CVEs: Not specified
- Threat actors: Not specified
- ATT&CK tags: T1190
- Products: Not specified
- Platforms: Not specified
- Malware: Not specified
- Tools: Not specified
- Search tags: T1190

### Relevant IOCs

No explicit IOCs were preserved for this detection.

### Metadata

- Readiness: requires environment mapping
- Platform: Microsoft Sentinel
- Analytic type: hunting
- Severity recommendation: high
- MITRE ATT&CK: Initial Access: T1190 Exploit Public-Facing Application (high)

### Deployment Gates

- CommonSecurityLog RequestURL field is not populated by all firewall or WAF vendors. Vendors that do not log HTTP request URLs at the perimeter will produce no results regardless of traffic volume.

**Required telemetry:**
- CommonSecurityLog

### KQL

```kql
let time_window = 10m;
let request_threshold = 20;
CommonSecurityLog
| where TimeGenerated > ago(1d)
| where DestinationPort in (80, 443)
| where isnotempty(RequestURL)
| where not(ipv4_is_private(SourceIP))
| where RequestURL has_any ("ToolShell", "shell.aspx", "cmd.aspx", "/_layouts/", "shellex")
| summarize
    RequestCount = count(),
    SampledURLs = make_set(RequestURL, 10),
    WindowStart = min(TimeGenerated),
    WindowEnd = max(TimeGenerated)
    by SourceIP, DeviceVendor, DeviceProduct, bin(TimeGenerated, time_window)
| where RequestCount >= request_threshold
| project
    TimeGenerated,
    WindowStart,
    WindowEnd,
    SourceIP,
    RequestCount,
    SampledURLs,
    DeviceVendor,
    DeviceProduct
| order by RequestCount desc
```

### False Positives / Tuning / Risks / Caveats

**Expected false positives:**
- Authorized external vulnerability scanners probing web infrastructure.
- Legitimate web application monitoring or synthetic transaction tools hitting similar URI patterns.
- Firewall vendors that partially populate RequestURL may produce inconsistent match rates leading to threshold misses or false hits.

**Tuning notes:**
- Run a preliminary query grouping by DeviceVendor and checking isnotempty(RequestURL) to confirm which vendors in the environment populate this field before relying on this detection.
- Increase request_threshold if authorized external scanners generate similar volumes against the same URI patterns.
- Add a DeviceVendor filter to restrict the query to only vendors confirmed to populate RequestURL with HTTP paths.

**Risks / caveats:**
- CommonSecurityLog RequestURL field is not populated by all firewall or WAF vendors. Vendors that do not log HTTP request URLs at the perimeter will produce no results regardless of traffic volume.
- CommonSecurityLog requires a CEF-compatible data connector to be configured for the perimeter device. Without an active connector, the table will not contain relevant records.
- The ipv4_is_private() function requires the SourceIP field to contain a valid IPv4 address string. If the field contains hostnames or malformed values from certain vendors, the function may error or produce unexpected results.
- RequestURL field population must be confirmed for the specific DeviceVendor in the environment before this query is used for hunting or scheduling.

### Triage Runbook

**First 15 minutes:**
- Confirm the source IP is external and not an approved internal scanner or vendor monitoring service.
- Review the sampled RequestURL values to verify the traffic matches exploit-associated paths rather than normal application browsing.
- Check whether the destination service is internet-facing and whether the same source IP targeted multiple hosts or ports.
- Look for any correlated alerts, web server errors, or unusual authentication activity on the destination environment.

**Evidence to collect:**
- TimeGenerated, WindowStart, WindowEnd, SourceIP, RequestCount, SampledURLs, DeviceVendor, and DeviceProduct.
- Destination host or service context from the firewall or WAF if available.
- Any status or response information available from the perimeter device or downstream web logs.
- Server-side indicators on the targeted host if the traffic appears to have reached a web application.

**Pivot points:**
- CommonSecurityLog for the same SourceIP, DeviceVendor, and DeviceProduct to expand the request timeline and identify other targeted URLs.
- W3CIISLog or web server logs on the destination host to confirm whether the requests were received and how they were handled.
- WAF or reverse proxy logs to determine whether the traffic was blocked, challenged, or forwarded.
- Endpoint telemetry on the destination server for suspicious file creation, process execution, or new web content.

**Benign explanations:**
- An approved external vulnerability assessment or red-team exercise generated the traffic.
- A legitimate web crawler or monitoring service probed multiple paths on the site.
- A firewall or WAF vendor normalized request paths in a way that resembles exploit probes.

**Escalation criteria:**
- The source IP is not recognized and the request pattern is consistent with active exploitation attempts.
- The destination host shows signs of compromise, such as webshell files, unexpected processes, or suspicious logons.
- The same source IP is probing multiple internet-facing assets or the request volume is sustained and aggressive.
- The perimeter device indicates successful forwarding of suspicious requests to the web server.

**Containment actions:**
- Block the source IP at the perimeter if it is confirmed malicious and not part of an approved test.
- Increase monitoring on the targeted web application and preserve relevant firewall, WAF, and server logs.
- If compromise is suspected, isolate the affected server or application tier after evidence capture.
- Coordinate emergency patching or mitigation with the application owner if the exploit path is validated.

**Closure criteria:**
- The source IP is confirmed as authorized scanning or monitoring activity.
- No server-side compromise indicators are found and the traffic was blocked or harmlessly rejected.
- The request pattern is explained by a known vendor, crawler, or synthetic monitoring system.
- The alert is documented as benign and any necessary allowlist decisions are approved.

<br/>
---
<br/>

## Recommended Next Actions

### Pre-Deployment Checklist by Dependency Type

**Telemetry availability:**
- High-Frequency ToolShell Exploit Path Requests from Single Source IP: Environment-specific telemetry or field mapping must be resolved for Microsoft Sentinel: W3CIISLog before scheduling.

**Schema / correlation keys:**
- ToolShell Exploit Probe Detected via Network Firewall Logs: CommonSecurityLog RequestURL field is not populated by all firewall or WAF vendors. Vendors that do not log HTTP request URLs at the perimeter will produce no results regardless of traffic volume.

**Shared-table notes:**
- DeviceProcessEvents: shared by RMM Tool First Execution on Endpoint Without Prior RMM History; Suspicious Child Process Spawned by RMM Agent

### Sequenced Deployment Plan

1. Start with production candidates that have no gate-level blockers: RMM Tool First Execution on Endpoint Without Prior RMM History; Suspicious Child Process Spawned by RMM Agent.
2. Resolve environment-mapping detections next: High-Frequency ToolShell Exploit Path Requests from Single Source IP; ToolShell Exploit Probe Detected via Network Firewall Logs.

### Hunting Agenda and Promotion Criteria

- High-Frequency ToolShell Exploit Path Requests from Single Source IP: Environment-specific telemetry or field mapping must be resolved for Microsoft Sentinel: W3CIISLog before scheduling.; baseline expected benign activity and define an alert-volume threshold.
- ToolShell Exploit Probe Detected via Network Firewall Logs: CommonSecurityLog RequestURL field is not populated by all firewall or WAF vendors. Vendors that do not log HTTP request URLs at the perimeter will produce no results regardless of traffic volume.; baseline expected benign activity and define an alert-volume threshold.

### Unique Blind Spot Callout

No unique blind spot was isolated beyond the detection-specific gates above.

<br/>
---
<br/>

_Generated by DevSecOpsDadAttack threat intelligence and detection engineering. Validate detections before deployment._
