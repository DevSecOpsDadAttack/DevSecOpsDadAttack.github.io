---
layout: post
title: "Detection Engineering Brief - Tuesday, December 29, 2026"
subtitle: "Threat intelligence translated into detection engineering action."
date: 2026-12-29
author: DevSecOpsDad
tags:
  - detection-engineering
  - kql
  - ScreenConnect
  - AnyDesk
  - Windows
  - KATA
  - endpoint
  - network
  - T1190
  - web applications
  - T1133
  - T1071
  - T1071.001
  - T1095
---

## Detection Engineering Summary

This brief produced 5 detection candidates.

2 production candidates, 2 hunting-only, 1 require environment mapping, and 0 rejected.

5 detections include KQL. 5 include ATT&CK mappings. 5 include triage guidance.

Search metadata extracted for this run includes: ScreenConnect, AnyDesk, Windows, KATA, endpoint, network, T1190, web applications, T1133, T1071, T1071.001, T1095.

No explicit IOCs were preserved for this run.

Deployment blockers or scheduling gates were identified for: RMM Session Activity Correlated with Non-Admin Account Logon Outside Business Hours; Non-Browser Process Making Repeated Outbound Connections to Same External IP at Regular Intervals; High-Frequency HTTP Error Spike from Single Source IP Against Web Application Paths.

Detection candidates were derived from recent cybersecurity reporting, operational threat research, RSS intelligence feeds, and related detection engineering sources.

<br/>
---
<br/>

## Detection 1: RMM Tool Installer Spawned from Suspicious Parent Process

### Detection Opportunity

ScreenConnect or AnyDesk installer executed from a browser, email client, or other non-IT-management parent process, indicating unauthorized RMM deployment.

### Intelligence Context

- Unit 42: Abuse With RMMs: The Needle in a Haystack — [https://unit42.paloaltonetworks.com/rmm-abuse-threat-hunting/](https://unit42.paloaltonetworks.com/rmm-abuse-threat-hunting/)
  - Context: Unit 42 reporting describes attackers deploying RMM tools like ScreenConnect and AnyDesk outside normal software management paths, often initiated from browsers or email clients rather than legitimate IT deployment tooling.

### Search Metadata

- CVEs: Not specified
- Threat actors: Not specified
- ATT&CK tags: T1133
- Products: ScreenConnect, AnyDesk
- Platforms: Windows
- Malware: Not specified
- Tools: ScreenConnect, AnyDesk
- Search tags: ScreenConnect, AnyDesk, Windows, T1133

### Relevant IOCs

No explicit IOCs were preserved for this detection.

### Metadata

- Readiness: production candidate
- Platform: Defender XDR
- Analytic type: hunting
- Severity recommendation: high
- MITRE ATT&CK: Initial Access: T1133 External Remote Services (medium); Persistence: T1133 External Remote Services (low)

### Deployment Gates

- No gate-level deployment blockers identified.

**Required telemetry:**
- DeviceProcessEvents

### KQL

```kql
DeviceProcessEvents
| where Timestamp > ago(7d)
| where tolower(FileName) has_any ("screenconnect", "anydesk", "connectwisecontrol")
    and FileName endswith ".exe"
| where InitiatingProcessFileName in~ (
    "chrome.exe", "msedge.exe", "firefox.exe", "iexplore.exe",
    "outlook.exe", "thunderbird.exe", "winword.exe", "excel.exe",
    "powerpnt.exe", "mshta.exe", "wscript.exe", "cscript.exe"
  )
| project
    Timestamp,
    DeviceName,
    DeviceId,
    AccountName,
    AccountDomain,
    FileName,
    FolderPath,
    ProcessCommandLine,
    InitiatingProcessFileName,
    InitiatingProcessFolderPath,
    InitiatingProcessCommandLine
| order by Timestamp desc
```

### False Positives / Tuning / Risks / Caveats

**Expected false positives:**
- IT staff who manually download and run RMM installers from a browser on their own workstation during a sanctioned deployment.
- Security testing or red team exercises that simulate phishing-delivered RMM installation.
- Custom-branded ScreenConnect deployments whose installer filename does not contain 'ScreenConnect' or 'connectwisecontrol'.

**Tuning notes:**
- Add known IT admin AccountName values to a not-in exclusion to suppress sanctioned deployments.
- Add FolderPath exclusions for known managed deployment staging directories such as SCCM or Intune cache paths.
- Expand the FileName has_any list if the environment uses additional RMM products or custom-branded variants.

**Risks / caveats:**
- Custom-branded ScreenConnect deployments use partner-defined executable names that will not match the current substring list.
- The 7-day lookback window may produce high result volumes in large environments; consider narrowing to 1-2 days for initial runs.
- Legitimate IT staff downloading and running RMM installers from a browser will generate false positives until an allowlist by AccountName or DeviceName is applied.

### Triage Runbook

**First 15 minutes:**
- Confirm the parent process and user context: identify whether the installer was launched from a browser, email client, Office app, or script host, and note the AccountName/AccountDomain.
- Check the installer path and command line for download locations, temp folders, user profile paths, or silent-install switches that suggest hands-on attacker activity.
- Review nearby process activity on the same host for follow-on actions such as PowerShell, cmd.exe, script engines, archive tools, or credential access utilities.
- Validate whether the device is a managed IT workstation or a normal user endpoint; if it is not an IT admin device, treat as suspicious until proven otherwise.

**Evidence to collect:**
- DeviceName, DeviceId, Timestamp, FileName, FolderPath, ProcessCommandLine, InitiatingProcessFileName, InitiatingProcessFolderPath, InitiatingProcessCommandLine, AccountName, AccountDomain.
- Any preceding browser/email activity that downloaded or opened the installer, including the source URL or attachment name if available.
- Subsequent process tree on the host for the next 30-60 minutes, especially shell, scripting, archive, or remote access processes.
- Any related logon events, new services, scheduled tasks, or persistence artifacts created around the same time.

**Pivot points:**
- DeviceProcessEvents for parent-child process tree and follow-on execution on the same DeviceId.
- DeviceFileEvents for installer origin, dropped files, and staging directories.
- DeviceLogonEvents for unusual logons around the install time, especially remote or interactive logons.
- DeviceNetworkEvents for outbound connections from the installer or newly launched RMM components.

**Benign explanations:**
- A sanctioned IT administrator manually installing RMM software on a managed support workstation.
- A helpdesk or deployment engineer testing a new RMM rollout in a lab or pilot group.
- A custom-branded ScreenConnect installer whose filename does not clearly match the product name.

**Escalation criteria:**
- The installer was launched by a non-IT user from email, browser, or Office on a normal endpoint.
- The command line shows silent install, unattended setup, or execution from a user-writable or temporary directory.
- There is evidence of follow-on shell execution, persistence creation, or remote logon activity after the install.
- The host is a server, privileged workstation, or other asset where RMM installation is unexpected.

**Containment actions:**
- If unauthorized installation is confirmed or strongly suspected, isolate the host from the network.
- Disable or reset the involved user account if there is evidence of compromise or unauthorized access.
- Block the installer hash, path, or source if available, and remove the unauthorized RMM software after preserving evidence.
- Preserve volatile evidence and collect the process tree before remediation if the host is still active.

**Closure criteria:**
- The installer is confirmed as part of an approved IT deployment or sanctioned support activity.
- The parent process, user, and device are validated against an allowlist of known admin workstations or deployment tooling.
- No suspicious follow-on activity, persistence, or unauthorized remote access is found on the host.
- The alert is documented with the approved change, ticket, or maintenance window that explains the activity.

<br/>
---
<br/>

## Detection 2: RMM Process Spawning Shell or Scripting Engine Child Process

### Detection Opportunity

ScreenConnect or AnyDesk spawning cmd, PowerShell, or scripting engine child processes, indicating attacker-controlled remote command execution through an abused RMM session.

### Intelligence Context

- Unit 42: Abuse With RMMs: The Needle in a Haystack — [https://unit42.paloaltonetworks.com/rmm-abuse-threat-hunting/](https://unit42.paloaltonetworks.com/rmm-abuse-threat-hunting/)
  - Context: Unit 42 reporting highlights that attackers controlling RMM sessions use them to execute malware by spawning shells and scripting engines, a behavior not typical of legitimate RMM administrative use.

### Search Metadata

- CVEs: Not specified
- Threat actors: Not specified
- ATT&CK tags: T1133
- Products: ScreenConnect, AnyDesk
- Platforms: Windows
- Malware: Not specified
- Tools: ScreenConnect, AnyDesk
- Search tags: ScreenConnect, AnyDesk, Windows, T1133

### Relevant IOCs

No explicit IOCs were preserved for this detection.

### Metadata

- Readiness: production candidate
- Platform: Defender XDR
- Analytic type: scheduled_rule
- Severity recommendation: high
- MITRE ATT&CK: Initial Access: T1133 External Remote Services (medium); Persistence: T1133 External Remote Services (low)

### Deployment Gates

- No gate-level deployment blockers identified.

**Required telemetry:**
- DeviceProcessEvents

### KQL

```kql
DeviceProcessEvents
| where Timestamp > ago(1d)
| where InitiatingProcessFileName in~ (
    "ScreenConnect.ClientService.exe",
    "ScreenConnect.WindowsClient.exe",
    "AnyDesk.exe"
  )
| where FileName in~ (
    "cmd.exe", "powershell.exe", "pwsh.exe",
    "wscript.exe", "cscript.exe", "mshta.exe",
    "rundll32.exe", "regsvr32.exe"
  )
| project
    Timestamp,
    DeviceName,
    DeviceId,
    AccountName,
    AccountDomain,
    InitiatingProcessFileName,
    InitiatingProcessFolderPath,
    InitiatingProcessCommandLine,
    InitiatingProcessAccountName,
    InitiatingProcessAccountDomain,
    FileName,
    FolderPath,
    ProcessCommandLine
| order by Timestamp desc
```

### False Positives / Tuning / Risks / Caveats

**Expected false positives:**
- IT administrators using ScreenConnect or AnyDesk to open a remote shell for sanctioned troubleshooting will trigger this rule.
- Automated IT scripts that invoke cmd.exe or PowerShell through an RMM agent as part of a managed task will match.
- Security tooling that uses RMM agents to run scripted health checks may generate matches.

**Tuning notes:**
- Add known IT admin AccountName values to a not-in exclusion to suppress sanctioned shell activity.
- Add any custom-branded ScreenConnect executable names used in the environment to the InitiatingProcessFileName filter.
- Consider adding a FolderPath filter on the child process to prioritize spawns from user-writable directories over system32.

**Risks / caveats:**
- Custom-branded ScreenConnect deployments use partner-defined service executable names. If the environment uses a non-standard ScreenConnect branding, the InitiatingProcessFileName filter will not match and the query will produce no results for those agents.
- Custom-branded ScreenConnect deployments will not be detected unless their executable names are added to the InitiatingProcessFileName filter.
- IT administrators who legitimately use RMM shells for troubleshooting will generate alerts until their AccountName values are excluded.
- The 1-day lookback is appropriate for a scheduled rule but should be extended during initial hunting runs to establish a baseline.

### Triage Runbook

**First 15 minutes:**
- Identify the exact RMM parent process, the child process name, and the account context used to launch it.
- Review the child process command line for encoded commands, download-and-execute behavior, script execution, or suspicious file paths.
- Check whether the child process spawned additional processes or network connections that indicate post-exploitation activity.
- Confirm whether the RMM session belongs to a known IT admin or support workflow; if not, treat as likely malicious.

**Evidence to collect:**
- DeviceName, DeviceId, Timestamp, InitiatingProcessFileName, InitiatingProcessFolderPath, InitiatingProcessCommandLine, InitiatingProcessAccountName, InitiatingProcessAccountDomain, FileName, FolderPath, ProcessCommandLine, AccountName, AccountDomain.
- Full process tree for the RMM agent and the spawned shell or scripting engine.
- Any network destinations contacted by the child process or subsequent descendants.
- Any file writes, scheduled tasks, services, or registry changes created during the same session.

**Pivot points:**
- DeviceProcessEvents for descendant processes and command-line reconstruction.
- DeviceNetworkEvents for outbound connections from the child process or its descendants.
- DeviceFileEvents for dropped payloads, scripts, or staging artifacts.
- DeviceLogonEvents for the session context and any unusual remote logons tied to the same account.

**Benign explanations:**
- A helpdesk technician using RMM to run a legitimate troubleshooting command or script.
- An automated IT maintenance job that uses cmd.exe or PowerShell through the RMM platform.
- A security or endpoint management workflow that intentionally executes scripts remotely.

**Escalation criteria:**
- The child command line is obfuscated, encoded, or downloads content from the internet.
- The RMM session is associated with an unrecognized account, off-hours activity, or an unexpected device.
- The shell or script launches credential access, defense evasion, persistence, or lateral movement activity.
- Multiple hosts show the same RMM-driven shell execution pattern, suggesting broader compromise.

**Containment actions:**
- Suspend or disable the suspicious RMM session if the platform allows immediate control revocation.
- Isolate the affected host if the session is executing suspicious commands or payloads.
- Disable the involved account if it is not a known admin account or if compromise is suspected.
- Preserve the process tree and command lines before remediation.

**Closure criteria:**
- The activity is confirmed as a sanctioned support action by a known IT administrator.
- The command line and resulting behavior are consistent with documented maintenance or automation.
- No suspicious network, file, persistence, or credential activity is observed.
- The account and device are added to an allowlist if this is recurring approved behavior.

<br/>
---
<br/>

## Detection 3: RMM Session Activity Correlated with Non-Admin Account Logon Outside Business Hours

### Detection Opportunity

RMM tool process activity on a device correlated with an interactive or remote logon from a non-administrative account outside expected business hours, suggesting unauthorized attacker-controlled remote access.

### Intelligence Context

- Unit 42: Abuse With RMMs: The Needle in a Haystack — [https://unit42.paloaltonetworks.com/rmm-abuse-threat-hunting/](https://unit42.paloaltonetworks.com/rmm-abuse-threat-hunting/)
  - Context: Unit 42 reporting identifies suspicious remote session activity via RMM tools as a key hunting opportunity, particularly sessions initiated outside business hours or from accounts not expected to use RMM tooling.

### Search Metadata

- CVEs: Not specified
- Threat actors: Not specified
- ATT&CK tags: T1133
- Products: ScreenConnect, AnyDesk
- Platforms: Windows
- Malware: Not specified
- Tools: ScreenConnect, AnyDesk
- Search tags: ScreenConnect, AnyDesk, Windows, T1133

### Relevant IOCs

No explicit IOCs were preserved for this detection.

### Metadata

- Readiness: hunting-only
- Platform: Defender XDR
- Analytic type: hunting
- Severity recommendation: high
- MITRE ATT&CK: Initial Access: T1133 External Remote Services (medium); Persistence: T1133 External Remote Services (low)

### Deployment Gates

- Do not schedule yet; validate as an analyst-led hunt first.

**Required telemetry:**
- DeviceProcessEvents, DeviceLogonEvents

### KQL

```kql
let RMMActivity = DeviceProcessEvents
| where Timestamp > ago(7d)
| where InitiatingProcessFileName in~ (
    "ScreenConnect.ClientService.exe",
    "ScreenConnect.WindowsClient.exe",
    "AnyDesk.exe"
  )
    or tolower(FileName) has_any ("screenconnect", "anydesk")
| project DeviceName, RMMTime = Timestamp, AccountName, AccountDomain, RMMFileName = FileName;
let OffHoursLogons = DeviceLogonEvents
| where Timestamp > ago(7d)
| where hourofday(Timestamp) < 6 or hourofday(Timestamp) >= 20
| where LogonType in~ ("Interactive", "RemoteInteractive", "Network")
| project DeviceName, LogonTime = Timestamp, AccountName, AccountDomain, LogonType, RemoteIP;
RMMActivity
| join kind=inner OffHoursLogons on DeviceName, AccountName, AccountDomain
| extend TimeDeltaMinutes = datetime_diff('minute', RMMTime, LogonTime)
| where TimeDeltaMinutes between (-10 .. 10)
| project
    RMMTime,
    LogonTime,
    TimeDeltaMinutes,
    DeviceName,
    AccountName,
    AccountDomain,
    RMMFileName,
    LogonType,
    RemoteIP
| order by RMMTime desc
```

### False Positives / Tuning / Risks / Caveats

**Expected false positives:**
- IT administrators working outside business hours who use RMM tools for legitimate maintenance will match.
- Automated service accounts that log on overnight and happen to share a device with RMM agent activity will generate matches.
- Global organizations where business hours vary by region will see high false positive rates if the 06:00-20:00 window does not reflect actual working hours.

**Tuning notes:**
- Adjust the hourofday boundary values to match the organization's actual business hours.
- Add known IT admin AccountName values to a not-in exclusion to suppress sanctioned off-hours RMM use.
- Consider narrowing the temporal join window from 10 minutes to 5 minutes to reduce coincidental matches.
- For environments with global operations, consider adding a timezone offset or a per-device business hours lookup before scheduling.

**Risks / caveats:**
- DeviceLogonEvents RemoteIP field is only populated for network and remote interactive logon types; it will be empty for interactive console logons, which may reduce triage value for some result rows.
- The 06:00-20:00 business hours boundary is hardcoded and must be adjusted to reflect the organization's actual operational schedule before results are meaningful.
- The join on AccountName and AccountDomain will miss cases where the RMM agent runs as SYSTEM or a service account while the attacker logon uses a different account on the same device.
- High result volumes are expected in environments with global operations or frequent off-hours IT activity until an IT admin allowlist is applied.

### Triage Runbook

**First 15 minutes:**
- Verify the account identity, privilege level, and whether it is expected to use RMM on this device.
- Check the logon type and RemoteIP to determine whether the access was interactive, remote interactive, or network-based.
- Compare the RMM activity time and logon time to see if they align with a plausible support session or suspicious access window.
- Look for concurrent signs of compromise such as shell execution, new services, persistence, or unusual outbound connections.

**Evidence to collect:**
- RMMTime, LogonTime, TimeDeltaMinutes, DeviceName, AccountName, AccountDomain, RMMFileName, LogonType, RemoteIP.
- Any related DeviceProcessEvents showing what the RMM session executed on the host.
- Any DeviceNetworkEvents from the same device and time window, especially to unfamiliar external IPs.
- Any ticket, change record, or on-call record that explains the off-hours access.

**Pivot points:**
- DeviceLogonEvents for additional logon context and source IP history.
- DeviceProcessEvents for RMM child processes and post-logon execution.
- DeviceNetworkEvents for external connections during the session window.
- Identity or audit logs for account usage patterns and privilege changes.

**Benign explanations:**
- Planned after-hours maintenance by a legitimate IT administrator.
- Emergency support for a user or server outside normal business hours.
- A service account or shared support account used by operations staff in a global environment.

**Escalation criteria:**
- The account is non-admin and not expected to use RMM, especially on a sensitive host.
- The RemoteIP is unfamiliar, geolocated unexpectedly, or associated with a VPN/proxy not used by the organization.
- The session occurs outside business hours with no corresponding ticket or maintenance record.
- There is evidence of follow-on malicious activity from the same device or account.

**Containment actions:**
- If the access is unauthorized or cannot be explained quickly, disable the account and isolate the host.
- Terminate the remote session or revoke RMM access if the platform supports it.
- Block the source IP if it is clearly malicious and not part of a corporate VPN or support path.
- Preserve session and logon evidence before making disruptive changes.

**Closure criteria:**
- A valid ticket, on-call record, or change request explains the off-hours access.
- The account is confirmed as an approved support or service account with expected RMM use.
- No suspicious commands, persistence, or lateral movement are observed during the session.
- The source IP and timing are consistent with normal operations for that team or region.

<br/>
---
<br/>

## Detection 4: Non-Browser Process Making Repeated Outbound Connections to Same External IP at Regular Intervals

### Detection Opportunity

A non-browser process making high-frequency repeated outbound network connections to the same external IP address, consistent with malware beaconing to C2 infrastructure.

### Intelligence Context

- Securelist: What happens after infection? A look at common C2 communication methods — [https://securelist.com/tr/how-malware-communicates-with-c2-servers/122579/](https://securelist.com/tr/how-malware-communicates-with-c2-servers/122579/)
  - Context: Kaspersky Securelist analysis identifies periodic beaconing as a primary C2 communication method, where malware makes regular-interval outbound connections to C2 infrastructure from non-browser processes.

### Search Metadata

- CVEs: Not specified
- Threat actors: Not specified
- ATT&CK tags: T1071, T1071.001, T1095
- Products: KATA
- Platforms: endpoint, network
- Malware: Not specified
- Tools: Not specified
- Search tags: KATA, endpoint, network, T1071, T1071.001, T1095

### Relevant IOCs

No explicit IOCs were preserved for this detection.

### Metadata

- Readiness: hunting-only
- Platform: Defender XDR
- Analytic type: hunting
- Severity recommendation: high
- MITRE ATT&CK: Command and Control: T1071 Application Layer Protocol/ T1071.001 Web Protocols (medium); Command and Control: T1095 Non-Application Layer Protocol (low)

### Deployment Gates

- Do not schedule yet; validate as an analyst-led hunt first.

**Required telemetry:**
- DeviceNetworkEvents

### KQL

```kql
DeviceNetworkEvents
| where Timestamp > ago(1d)
| where ActionType == "ConnectionSuccess"
| where RemoteIPType == "Public"
| where InitiatingProcessFileName !in~ (
    "chrome.exe", "msedge.exe", "firefox.exe", "iexplore.exe",
    "MsMpEng.exe", "svchost.exe", "OneDrive.exe", "Teams.exe",
    "SearchApp.exe", "backgroundTaskHost.exe", "WaAppAgent.exe",
    "WindowsAzureGuestAgent.exe", "MicrosoftEdgeUpdate.exe",
    "GoogleUpdate.exe", "OfficeClickToRun.exe", "SpeechRuntime.exe",
    "Widgets.exe", "msedgewebview2.exe"
  )
| summarize
    ConnectionCount = count(),
    FirstSeen = min(Timestamp),
    LastSeen = max(Timestamp),
    Ports = make_set(RemotePort, 20),
    SampleUrls = make_set(RemoteUrl, 5)
    by DeviceName, DeviceId, InitiatingProcessFileName, InitiatingProcessFolderPath,
       InitiatingProcessCommandLine, InitiatingProcessAccountName,
       InitiatingProcessAccountDomain, RemoteIP
| where ConnectionCount >= 20
| extend DurationMinutes = datetime_diff('minute', LastSeen, FirstSeen)
| where DurationMinutes >= 30
| extend AvgIntervalMinutes = round(toreal(DurationMinutes) / toreal(ConnectionCount), 2)
| project
    DeviceName,
    DeviceId,
    InitiatingProcessFileName,
    InitiatingProcessFolderPath,
    InitiatingProcessCommandLine,
    InitiatingProcessAccountName,
    InitiatingProcessAccountDomain,
    RemoteIP,
    ConnectionCount,
    DurationMinutes,
    AvgIntervalMinutes,
    FirstSeen,
    LastSeen,
    Ports,
    SampleUrls
| order by ConnectionCount desc
```

### False Positives / Tuning / Risks / Caveats

**Expected false positives:**
- Endpoint management agents such as SCCM, Tanium, CrowdStrike, or Carbon Black that poll management infrastructure at regular intervals.
- Application telemetry and licensing check processes that make periodic outbound connections.
- Custom internal monitoring or heartbeat agents that connect to external SaaS endpoints.
- Video conferencing and collaboration tools not included in the exclusion list.

**Tuning notes:**
- Run the query without the ConnectionCount and DurationMinutes filters first to establish a baseline distribution before applying thresholds.
- Add environment-specific endpoint management, telemetry, and update agent process names to the exclusion list.
- Consider adding a RemoteIP not-in filter for known CDN and cloud provider IP ranges if those generate significant noise.
- Increase ConnectionCount threshold to 50 or higher if legitimate polling applications cannot be excluded by process name.

**Risks / caveats:**
- RemoteIPType is a standard DeviceNetworkEvents field in Defender XDR but its population depends on Defender for Endpoint sensor version and network inspection capability. If RemoteIPType is not consistently populated, the Public filter will silently drop events.
- DeviceNetworkEvents only captures connections observed by the Defender for Endpoint sensor. Processes that communicate through a system proxy or VPN tunnel may not appear with the correct RemoteIP.
- The ConnectionCount and DurationMinutes thresholds are starting points and will require adjustment based on the observed baseline for the specific environment.
- The process exclusion list is not exhaustive; additional legitimate polling processes specific to the environment's software inventory will need to be added.

### Triage Runbook

**First 15 minutes:**
- Identify the initiating process, its full path, and the account context to determine whether it is a known agent or an unusual executable.
- Check whether the destination IP is a known corporate service, SaaS endpoint, or management infrastructure before treating it as malicious.
- Review the connection pattern for regularity, duration, and port usage to assess whether it resembles beaconing.
- Look for additional suspicious activity on the host such as script execution, persistence, or credential access around the same time.

**Evidence to collect:**
- DeviceName, DeviceId, InitiatingProcessFileName, InitiatingProcessFolderPath, InitiatingProcessCommandLine, InitiatingProcessAccountName, InitiatingProcessAccountDomain, RemoteIP, ConnectionCount, DurationMinutes, AvgIntervalMinutes, FirstSeen, LastSeen, Ports, SampleUrls.
- Any related DeviceProcessEvents showing process ancestry and child processes.
- Any DeviceFileEvents for dropped payloads or recently modified binaries.
- Any threat intel or asset inventory evidence that identifies the process as a known management, telemetry, or update agent.

**Pivot points:**
- DeviceNetworkEvents for the same process and RemoteIP over a longer time window.
- DeviceProcessEvents for parent-child relationships and suspicious descendants.
- DeviceFileEvents for file origin, recent writes, and persistence artifacts.
- Asset inventory or software management records to validate whether the process is approved.

**Benign explanations:**
- Endpoint management, telemetry, or update software that polls a management server at regular intervals.
- A legitimate internal monitoring agent or SaaS client with periodic heartbeat traffic.
- A collaboration or conferencing application not included in the exclusion list.

**Escalation criteria:**
- The process is unknown, user-writable, or running from an unusual path such as a temp or profile directory.
- The destination IP is not a known corporate or vendor endpoint and the traffic is highly regular over time.
- The host also shows suspicious execution, persistence, or lateral movement activity.
- Multiple hosts exhibit the same process-to-IP beaconing pattern with no approved software explanation.

**Containment actions:**
- If the process is unapproved and the host shows additional malicious behavior, isolate the endpoint.
- Block the destination IP only after confirming it is not a legitimate vendor or corporate service.
- Terminate the suspicious process if it is clearly malicious and not required for business operations.
- Preserve the process and network evidence before remediation.

**Closure criteria:**
- The process is identified as an approved management, telemetry, or update agent.
- The destination IP is validated as a legitimate vendor or internal service endpoint.
- No additional malicious behavior is found on the host.
- The detection is documented and, if needed, the process is added to an environment-specific allowlist.

<br/>
---
<br/>

## Detection 5: High-Frequency HTTP Error Spike from Single Source IP Against Web Application Paths

### Detection Opportunity

Rapid sequential HTTP 4xx and 5xx error responses from a single source IP against varied web application paths, consistent with automated scanning or ToolShell exploit probing against exposed web services.

### Intelligence Context

- SANS ISC: Scan or Attack? 51 ToolShell Requests Hit My Honeypot [Guest Diary], (Tue, Dec 29th) — [https://isc.sans.edu/diary/rss/33658](https://isc.sans.edu/diary/rss/33658)
  - Context: SANS ISC honeypot data recorded 51 ToolShell-related HTTP exploit requests from external sources, representing automated exploit probing against exposed web services consistent with T1190 exploitation attempts.

### Search Metadata

- CVEs: Not specified
- Threat actors: Not specified
- ATT&CK tags: T1190
- Products: Not specified
- Platforms: web applications
- Malware: Not specified
- Tools: Not specified
- Search tags: T1190, web applications

### Relevant IOCs

No explicit IOCs were preserved for this detection.

### Metadata

- Readiness: requires environment mapping
- Platform: Microsoft Sentinel
- Analytic type: scheduled_rule
- Severity recommendation: medium
- MITRE ATT&CK: Initial Access: T1190 Exploit Public-Facing Application (high)

### Deployment Gates

- CommonSecurityLog must be actively populated by a WAF, reverse proxy, or IDS connector that emits HTTP access log data with ResponseCode and RequestURL fields. If no such connector is configured, the query returns no results.

**Required telemetry:**
- CommonSecurityLog

### KQL

```kql
CommonSecurityLog
| where TimeGenerated > ago(1d)
| where toint(ResponseCode) between (400 .. 599)
| where isnotempty(RequestURL)
| summarize
    RequestCount = count(),
    DistinctPaths = dcount(RequestURL),
    SamplePaths = make_set(RequestURL, 5),
    Ports = make_set(DestinationPort, 10),
    DeviceVendors = make_set(DeviceVendor, 5),
    DeviceProducts = make_set(DeviceProduct, 5)
    by SourceIP, bin(TimeGenerated, 10m)
| where RequestCount >= 20 and DistinctPaths >= 5
| project
    TimeGenerated,
    SourceIP,
    RequestCount,
    DistinctPaths,
    SamplePaths,
    Ports,
    DeviceVendors,
    DeviceProducts
| order by RequestCount desc
```

### False Positives / Tuning / Risks / Caveats

**Expected false positives:**
- Legitimate vulnerability scanners or penetration testing tools authorized by the organization will match this pattern.
- Web crawlers and search engine bots that encounter multiple 404 errors across varied paths may match at lower thresholds.
- Load balancer health checks that probe multiple paths and receive error responses during maintenance windows may match.

**Tuning notes:**
- Before scheduling, run a distinct DeviceVendor and DeviceProduct query against CommonSecurityLog to confirm which values are present in the environment, then add a where DeviceVendor in~ (...) filter using the confirmed values.
- Validate that ResponseCode is populated and numeric in the CommonSecurityLog events from the active connector before relying on the between filter.
- Increase RequestCount threshold if authorized vulnerability scanners generate false positives.
- Add a SourceIP not-in filter for known authorized scanner IP ranges used by the security team.

**Risks / caveats:**
- CommonSecurityLog must be actively populated by a WAF, reverse proxy, or IDS connector that emits HTTP access log data with ResponseCode and RequestURL fields. If no such connector is configured, the query returns no results.
- The DeviceVendor filter values ('Apache', 'nginx', 'Microsoft', 'F5', 'Palo Alto') are illustrative and may not match the actual DeviceVendor strings emitted by the connector in the environment. Mismatched DeviceVendor values will silently exclude all relevant events.
- ResponseCode in CommonSecurityLog is typed as string in some connector implementations and as integer in others. The between (400 .. 599) operator requires an integer type; a string-typed field will cause a type mismatch error or return no results.
- RequestURL population in CommonSecurityLog depends on the source device and connector configuration. Some WAF or IDS connectors do not populate RequestURL, which would make the DistinctPaths filter ineffective.

### Triage Runbook

**First 15 minutes:**
- Identify the source IP, affected application, and whether the requests target multiple distinct paths or a single endpoint.
- Check whether the source IP belongs to an approved vulnerability scanner, proxy, monitoring system, or internal tester.
- Review the sample paths and response codes to see whether the activity resembles exploit probing, enumeration, or broken client behavior.
- Assess whether the target application is internet-facing and whether the error spike aligns with a known maintenance window or incident.

**Evidence to collect:**
- TimeGenerated, SourceIP, RequestCount, DistinctPaths, SamplePaths, Ports, DeviceVendors, DeviceProducts.
- Any WAF, reverse proxy, or IDS context that identifies the target application and request headers if available.
- Historical activity from the same SourceIP to determine whether this is a recurring scanner or a new source.
- Any application logs showing whether the requests reached the backend or were blocked at the edge.

**Pivot points:**
- CommonSecurityLog for additional requests from the same SourceIP and related response patterns.
- Web server or WAF logs for request details, user agents, and blocked versus allowed status.
- Threat intelligence or asset inventory to validate whether the SourceIP is owned by the organization or a trusted vendor.
- Incident records for recent vulnerability scans, patching, or maintenance on the target application.

**Benign explanations:**
- An authorized vulnerability scanner or penetration test.
- A search engine crawler or web monitoring service encountering multiple errors.
- A load balancer, health check, or misconfigured client repeatedly requesting invalid paths.

**Escalation criteria:**
- The source IP is external, unrecognized, and not part of an approved scanning program.
- The request paths and timing suggest exploit probing against a public-facing application.
- The target application is critical or exposed and the error spike is accompanied by other suspicious activity.
- There is evidence of successful exploitation, unusual backend behavior, or follow-on requests consistent with ToolShell-style probing.

**Containment actions:**
- If the source is clearly malicious and not a trusted scanner, block or rate-limit the IP at the WAF or edge device.
- Increase monitoring on the targeted application and preserve relevant logs for incident response.
- If exploitation is suspected, isolate the affected web server or application tier only after confirming service impact and business risk.
- Coordinate with application owners before making disruptive changes to production traffic.

**Closure criteria:**
- The source IP is confirmed as an authorized scanner, tester, or internal monitoring system.
- The error spike is explained by maintenance, misconfiguration, or expected client behavior.
- No evidence of successful exploitation or post-exploitation activity is found.
- The event is documented with the approved source, purpose, and time window.

<br/>
---
<br/>

## Recommended Next Actions

### Pre-Deployment Checklist by Dependency Type

**Schema / correlation keys:**
- RMM Session Activity Correlated with Non-Admin Account Logon Outside Business Hours: Do not schedule yet; validate as an analyst-led hunt first.
- Non-Browser Process Making Repeated Outbound Connections to Same External IP at Regular Intervals: Do not schedule yet; validate as an analyst-led hunt first.

**Telemetry availability:**
- High-Frequency HTTP Error Spike from Single Source IP Against Web Application Paths: CommonSecurityLog must be actively populated by a WAF, reverse proxy, or IDS connector that emits HTTP access log data with ResponseCode and RequestURL fields. If no such connector is configured, the query returns no results.

**Shared-table notes:**
- DeviceProcessEvents: shared by RMM Tool Installer Spawned from Suspicious Parent Process; RMM Process Spawning Shell or Scripting Engine Child Process; RMM Session Activity Correlated with Non-Admin Account Logon Outside Business Hours

### Sequenced Deployment Plan

1. Start with production candidates that have no gate-level blockers: RMM Tool Installer Spawned from Suspicious Parent Process; RMM Process Spawning Shell or Scripting Engine Child Process.
2. Resolve environment-mapping detections next: High-Frequency HTTP Error Spike from Single Source IP Against Web Application Paths.
3. Keep hunting-only detections in analyst-led mode until their promotion criteria are met: RMM Session Activity Correlated with Non-Admin Account Logon Outside Business Hours; Non-Browser Process Making Repeated Outbound Connections to Same External IP at Regular Intervals.

### Hunting Agenda and Promotion Criteria

- RMM Session Activity Correlated with Non-Admin Account Logon Outside Business Hours: Do not schedule yet; validate as an analyst-led hunt first.; prove correlation keys join correctly on real tenant telemetry.
- Non-Browser Process Making Repeated Outbound Connections to Same External IP at Regular Intervals: Do not schedule yet; validate as an analyst-led hunt first.; baseline expected benign activity and define an alert-volume threshold.
- High-Frequency HTTP Error Spike from Single Source IP Against Web Application Paths: CommonSecurityLog must be actively populated by a WAF, reverse proxy, or IDS connector that emits HTTP access log data with ResponseCode and RequestURL fields. If no such connector is configured, the query returns no results.; baseline expected benign activity and define an alert-volume threshold.

### Unique Blind Spot Callout

No unique blind spot was isolated beyond the detection-specific gates above.

<br/>
---
<br/>

_Generated by DevSecOpsDadAttack threat intelligence and detection engineering. Validate detections before deployment._
