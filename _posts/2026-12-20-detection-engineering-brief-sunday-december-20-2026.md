---
layout: post
title: "Detection Engineering Brief - Sunday, December 20, 2026"
subtitle: "Threat intelligence translated into detection engineering action."
date: 2026-12-20
author: DevSecOpsDad
tags:
  - detection-engineering
  - kql
  - The Com
  - cloud services
  - cloud
  - T1190
  - Microsoft IIS
  - Windows
  - Rekoobe
  - Linux
  - T1078
  - T1021
  - T1059
  - T1071
---

## Detection Engineering Summary

This brief produced 5 detection candidates.

3 production candidates, 2 hunting-only, 0 require environment mapping, and 0 rejected.

5 detections include KQL. 5 include ATT&CK mappings. 5 include triage guidance.

Search metadata extracted for this run includes: The Com, cloud services, cloud, T1190, Microsoft IIS, Windows, Rekoobe, Linux, T1078, T1021, T1059, T1071.

No explicit IOCs were preserved for this run.

Deployment blockers or scheduling gates were identified for: NemesIIS - Anomalous HTTP Requests to IIS Resulting in Server Errors or Process Spawn; Rekoobe Variant - Unknown ELF Binary Executing from Temp or Home Directory with Outbound Network Connection.

Detection candidates were derived from recent cybersecurity reporting, operational threat research, RSS intelligence feeds, and related detection engineering sources.

<br/>
---
<br/>

## Detection 1: Cloud Identity Hijack - New Location Sign-In Followed by Cross-Resource Access

### Detection Opportunity

Enterprise identity hijacked for cloud lateral movement: sign-in from new location followed by rapid cross-resource access

### Intelligence Context

- Unit 42: The Com's Identity-Centric Extortion Operations Are Using Cloud-Enabled Lateral Movement — [https://unit42.paloaltonetworks.com/unit42.paloaltonetworks.com/identity-extortion-cloud-lateral-movement/](https://unit42.paloaltonetworks.com/unit42.paloaltonetworks.com/identity-extortion-cloud-lateral-movement/)
  - Context: Unit 42 reported The Com hijacking enterprise identities to perform cloud lateral movement across resources, using compromised credentials to pivot between cloud services as part of extortion operations.

### Search Metadata

- CVEs: Not specified
- Threat actors: The Com
- ATT&CK tags: T1078, T1021
- Products: cloud services
- Platforms: cloud
- Malware: Not specified
- Tools: Not specified
- Search tags: The Com, cloud services, cloud, T1078, T1021

### Relevant IOCs

No explicit IOCs were preserved for this detection.

### Metadata

- Readiness: production candidate
- Platform: Microsoft Sentinel
- Analytic type: correlation
- Severity recommendation: high
- MITRE ATT&CK: Initial Access: T1078 Valid Accounts (high); Lateral Movement: T1021 Remote Services (medium)

### Deployment Gates

- AuditLogs.Result uses string values ('success', 'failure') while SigninLogs.ResultType uses integer codes; both are standard but must be confirmed populated by the Entra ID Diagnostic Settings connector.

**Required telemetry:**
- SigninLogs, AuditLogs

### KQL

```kql
let lookback = 14d;
let ruleWindow = 2h;
let lateralWindow = 30m;
let known_locations =
    SigninLogs
    | where TimeGenerated between (ago(lookback) .. ago(1h))
    | where ResultType == 0
    | where isnotempty(UserPrincipalName)
    | summarize KnownLocations = make_set(tolower(Location)) by tolower(UserPrincipalName);
let new_location_signins =
    SigninLogs
    | where TimeGenerated > ago(ruleWindow)
    | where ResultType == 0
    | where isnotempty(UserPrincipalName)
    | extend UPN = tolower(UserPrincipalName)
    | join kind=leftouter (
        known_locations
        | project UPN = tolower(UserPrincipalName), KnownLocations
    ) on UPN
    | where not(tolower(Location) in (KnownLocations))
    | project UPN, SigninTime = TimeGenerated, IPAddress, Location;
new_location_signins
| join kind=inner (
    AuditLogs
    | where TimeGenerated > ago(ruleWindow)
    | where Result == "success"
    | extend AuditUPN = tolower(tostring(InitiatedBy.user.userPrincipalName))
    | where isnotempty(AuditUPN)
    | project AuditUPN, AuditTime = TimeGenerated, OperationName,
              TargetResource = tostring(TargetResources[0].displayName)
) on $left.UPN == $right.AuditUPN
| where AuditTime between (SigninTime .. (SigninTime + lateralWindow))
| summarize
    ResourcesAccessed = dcount(TargetResource),
    ResourceList = make_set(TargetResource),
    Operations = make_set(OperationName),
    SigninLocation = any(Location),
    SigninIP = any(IPAddress)
    by UPN, bin(SigninTime, 1m)
| where ResourcesAccessed >= 3
| extend
    UserPrincipalName = UPN,
    ThreatActor = "The Com"
| project-reorder UserPrincipalName, SigninTime, SigninLocation, SigninIP, ResourcesAccessed, ResourceList, Operations, ThreatActor
```

### False Positives / Tuning / Risks / Caveats

**Expected false positives:**
- Legitimate users signing in from a new city or VPN exit node and then accessing multiple cloud resources in a short session.
- Shared service accounts used from multiple geographic locations by automation.
- Users returning from leave whose home location has aged out of the 14-day baseline.

**Tuning notes:**
- Raise ResourcesAccessed threshold to 5 in environments where users routinely open many cloud resources immediately after sign-in.
- Add a tolower(UPN) exclusion list of known automation accounts or shared mailboxes that legitimately access many resources from variable locations.
- Consider adding AppDisplayName from SigninLogs to the projection to distinguish browser sessions from OAuth token reuse.

**Risks / caveats:**
- InitiatedBy.user.userPrincipalName may be null in AuditLogs for service-principal-initiated operations; rows where this field is empty will be silently dropped by the join, potentially missing some lateral movement paths.
- AuditLogs.Result uses string values ('success', 'failure') while SigninLogs.ResultType uses integer codes; both are standard but must be confirmed populated by the Entra ID Diagnostic Settings connector.
- Location field sparsity in SigninLogs will reduce detection coverage; if Location is frequently empty, supplement with IPAddress-based geolocation grouping.
- The 14-day baseline window may be insufficient for users who sign in less than once per two weeks; consider extending to 30 days for service accounts.

### Triage Runbook

**First 15 minutes:**
- Confirm the sign-in was successful and review the exact location, IP, device, and authentication method used.
- Check whether the same account accessed multiple resources within the alert window and whether those resources are unusual for the user.
- Validate whether the location is explainable by travel, VPN, corporate egress, or a known shared service account pattern.
- Look for concurrent risky identity signals such as impossible travel, MFA fatigue, unfamiliar sign-in properties, or consent changes.

**Evidence to collect:**
- SigninLogs entries for the user covering at least 24 hours before and after the alert.
- AuditLogs entries for the correlated resource access operations and target resources.
- User's normal sign-in locations, typical IP ranges, and recent travel or VPN usage.
- Any identity protection or MFA events tied to the same account and time window.

**Pivot points:**
- SigninLogs for the same UserPrincipalName across the last 14-30 days to establish baseline locations and devices.
- AuditLogs for the same InitiatedBy.user.userPrincipalName to enumerate all accessed resources and operations.
- IdentityProtectionRiskEvents or equivalent identity risk telemetry if available in the tenant.
- Entra ID sign-in history for the account to identify repeated new-location sign-ins or token reuse patterns.

**Benign explanations:**
- User legitimately traveled or used a new VPN exit node and then accessed several cloud resources in a normal work session.
- Shared service account or automation account accessed multiple resources from different locations by design.
- The user's historical location baseline aged out and the alert reflects a normal return after a long absence.

**Escalation criteria:**
- The user denies the sign-in or cannot explain the location and resource access.
- Multiple sensitive resources were accessed, especially admin, mailbox, storage, or identity-related resources.
- There are additional identity risk indicators, MFA anomalies, or evidence of token/session abuse.
- The account has privileged roles or access to high-value cloud resources.

**Containment actions:**
- If compromise is likely, disable the account or revoke active sessions and refresh tokens.
- Force password reset and require MFA re-registration if identity compromise is confirmed or strongly suspected.
- Block the source IP or conditional access path only if it is clearly malicious and not a shared corporate egress point.

**Closure criteria:**
- The sign-in is confirmed as legitimate travel, VPN use, or approved automation.
- Resource access matches the user's normal role and no additional suspicious identity signals are present.
- No evidence of unauthorized access, token abuse, or privilege escalation is found after reviewing the correlated logs.

<br/>
---
<br/>

## Detection 2: NemesIIS RCE - Unexpected Child Process Spawned by IIS Worker Process

### Detection Opportunity

Remote code execution achieved via IIS: w3wp.exe spawning shell or reconnaissance processes

### Intelligence Context

- Rapid7: Outpacing a Zero-Day Outbreak: How Continuous Red Teaming Contained the NemesIIS Threat — [https://www.rapid7.com/blog/post/so-outpacing-zero-day-outbreaks-continuous-red-teaming-contained-nemesiis-threat](https://www.rapid7.com/blog/post/so-outpacing-zero-day-outbreaks-continuous-red-teaming-contained-nemesiis-threat)
  - Context: Rapid7 reported that a single specially crafted HTTP request to a public-facing IIS server gave attackers trivial remote code execution, with threat actors using AI to weaponize the exploit at scale. RCE via IIS reliably produces w3wp.exe spawning shell processes.

### Search Metadata

- CVEs: Not specified
- Threat actors: Not specified
- ATT&CK tags: T1190
- Products: Microsoft IIS
- Platforms: Windows
- Malware: Not specified
- Tools: Not specified
- Search tags: T1190, Microsoft IIS, Windows

### Relevant IOCs

No explicit IOCs were preserved for this detection.

### Metadata

- Readiness: production candidate
- Platform: Defender XDR
- Analytic type: scheduled_rule
- Severity recommendation: high
- MITRE ATT&CK: Initial Access: T1190 Exploit Public-Facing Application (high)

### Deployment Gates

- No gate-level deployment blockers identified.

**Required telemetry:**
- DeviceProcessEvents

### KQL

```kql
DeviceProcessEvents
| where Timestamp > ago(1d)
| where InitiatingProcessFileName =~ "w3wp.exe"
| where InitiatingProcessFolderPath has_any (@"\Windows\System32\inetsrv", @"\inetpub")
| where FileName in~ (
    "cmd.exe", "powershell.exe", "pwsh.exe",
    "wscript.exe", "cscript.exe",
    "net.exe", "net1.exe",
    "whoami.exe", "certutil.exe", "bitsadmin.exe",
    "mshta.exe", "rundll32.exe", "regsvr32.exe",
    "curl.exe", "wget.exe"
  )
| project
    Timestamp,
    DeviceName,
    AccountName,
    AccountDomain,
    ParentProcess = InitiatingProcessFileName,
    ParentProcessPath = InitiatingProcessFolderPath,
    ParentProcessId = InitiatingProcessId,
    ChildProcess = FileName,
    ChildProcessId = ProcessId,
    CommandLine = ProcessCommandLine,
    ThreatContext = "NemesIIS RCE - T1190"
```

### False Positives / Tuning / Risks / Caveats

**Expected false positives:**
- Legitimate IIS-hosted applications that invoke cmd.exe or powershell.exe as part of build pipelines, health checks, or deployment scripts.
- certutil.exe or rundll32.exe used by IIS-hosted applications for certificate operations or COM activation.
- Development or staging IIS servers where scripting engines are invoked intentionally.

**Tuning notes:**
- Scope DeviceName to a device group tag representing internet-facing IIS servers to reduce noise from internal application servers.
- Remove certutil.exe and rundll32.exe from the child process list if those are demonstrably used by legitimate IIS-hosted applications in the environment.
- Consider adding SHA256 hash logging via InitiatingProcessSHA256 to the projection to support retrospective hash-based hunting.

**Risks / caveats:**
- Microsoft Defender for Endpoint agent must be deployed on Windows IIS servers; if MDE is not licensed or deployed on those hosts, DeviceProcessEvents will contain no records for them.
- IIS application pools running under custom identities or using non-standard w3wp.exe paths will not be caught by the InitiatingProcessFolderPath filter; validate the filter against the environment's IIS installation paths.
- Legitimate deployment pipelines invoking shells from IIS worker processes will generate alerts until exclusions are tuned.
- The 1-day lookback is appropriate for a scheduled rule but should be aligned to the rule execution frequency to avoid gaps or duplicate alerts.

### Triage Runbook

**First 15 minutes:**
- Confirm the host is an internet-facing IIS server and identify the application pool or site associated with the alert.
- Review the child process name, command line, parent process path, and account context for signs of shell or reconnaissance activity.
- Check whether the child process is expected for that IIS application or deployment workflow.
- Look for nearby web requests, service restarts, or additional suspicious processes on the same host.

**Evidence to collect:**
- DeviceProcessEvents for the host around the alert time, including parent and child process trees.
- IIS application pool identity, site configuration, and recent deployment or maintenance activity.
- Command line arguments for the spawned process and any related script or download activity.
- Any web server logs or reverse proxy logs available for the same time window.

**Pivot points:**
- DeviceProcessEvents on the same DeviceName for 24 hours before and after the alert.
- DeviceNetworkEvents from the same host to identify outbound connections from w3wp.exe or the spawned child process.
- IIS logs or web access logs if available to identify the triggering request path and source IP.
- DeviceFileEvents or related telemetry for dropped files, script creation, or web shell artifacts.

**Benign explanations:**
- A legitimate IIS-hosted application invoked a shell or scripting engine as part of deployment, health checks, or maintenance.
- Administrative automation or monitoring tooling executed through the IIS worker process.
- A development or staging server intentionally runs scripts from IIS during testing.

**Escalation criteria:**
- The child process is a shell, scripting engine, or recon tool with no approved business justification.
- There is evidence of web shell behavior, command execution, file drop, or outbound beaconing.
- The host is production-facing and the process tree suggests attacker-controlled execution.
- Multiple suspicious child processes or repeated w3wp.exe spawns occur on the same server.

**Containment actions:**
- Isolate the IIS server if active exploitation or post-exploitation is confirmed.
- Disable or restrict the affected site or application pool if business impact can be managed safely.
- Preserve volatile evidence before rebooting or remediating the host.

**Closure criteria:**
- The process spawn is tied to a documented and approved IIS application behavior.
- No suspicious command line, file drop, or network activity is found in the surrounding telemetry.
- The server is confirmed to be a non-production or lab system where the behavior is expected.

<br/>
---
<br/>

## Detection 3: NemesIIS - Anomalous HTTP Requests to IIS Resulting in Server Errors or Process Spawn

### Detection Opportunity

Specially crafted HTTP requests sent to public-facing IIS servers producing 5xx errors or triggering process execution

### Intelligence Context

- Rapid7: Outpacing a Zero-Day Outbreak: How Continuous Red Teaming Contained the NemesIIS Threat — [https://www.rapid7.com/blog/post/so-outpacing-zero-day-outbreaks-continuous-red-teaming-contained-nemesiis-threat](https://www.rapid7.com/blog/post/so-outpacing-zero-day-outbreaks-continuous-red-teaming-contained-nemesiis-threat)
  - Context: Rapid7 reported that a single specially crafted request to a public-facing IIS server was sufficient for RCE. This detection correlates inbound HTTP 5xx error spikes from a single source IP with subsequent process creation under w3wp.exe as a compound exploitation signal.

### Search Metadata

- CVEs: Not specified
- Threat actors: Not specified
- ATT&CK tags: T1190
- Products: Microsoft IIS
- Platforms: Windows
- Malware: Not specified
- Tools: Not specified
- Search tags: T1190, Microsoft IIS, Windows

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
- DeviceNetworkEvents, DeviceProcessEvents

### KQL

```kql
let huntWindow = 1d;
let correlationWindow = 5m;
let connectionThreshold = 10;
let inbound_spikes =
    DeviceNetworkEvents
    | where Timestamp > ago(huntWindow)
    | where InitiatingProcessFileName =~ "w3wp.exe"
    | where ActionType == "InboundConnectionAccepted"
    | where LocalPort in (80, 443, 8080, 8443)
    | summarize ConnectionCount = count() by RemoteIP, DeviceName, bin(Timestamp, correlationWindow)
    | where ConnectionCount >= connectionThreshold
    | project DeviceName, AttackerIP = RemoteIP, WindowStart = Timestamp, ConnectionCount;
inbound_spikes
| join kind=inner (
    DeviceProcessEvents
    | where Timestamp > ago(huntWindow)
    | where InitiatingProcessFileName =~ "w3wp.exe"
    | where InitiatingProcessFolderPath has_any (@"\Windows\System32\inetsrv", @"\inetpub")
    | where FileName in~ (
        "cmd.exe", "powershell.exe", "pwsh.exe",
        "net.exe", "whoami.exe", "certutil.exe",
        "wscript.exe", "cscript.exe", "mshta.exe"
      )
    | project DeviceName, SpawnTime = Timestamp,
              ChildProcess = FileName,
              CommandLine = ProcessCommandLine,
              ProcessId
) on DeviceName
| where SpawnTime between (WindowStart .. (WindowStart + correlationWindow))
| project
    DeviceName,
    AttackerIP,
    WindowStart,
    ConnectionCount,
    SpawnTime,
    ChildProcess,
    CommandLine,
    ProcessId,
    ThreatContext = "NemesIIS crafted request + RCE - T1190"
```

### False Positives / Tuning / Risks / Caveats

**Expected false positives:**
- High-traffic IIS servers receiving legitimate burst traffic from load balancers or scanners may exceed the connection threshold without exploitation.
- Legitimate IIS-hosted applications spawning cmd.exe or powershell.exe during normal operation will correlate with any connection spike.
- Security scanners or vulnerability assessment tools targeting IIS servers will generate connection spikes.

**Tuning notes:**
- Lower the connectionThreshold to 3 if the environment's IIS servers are low-traffic and single-shot exploitation is the primary concern.
- Scope DeviceName to internet-facing IIS server hostnames or a device group tag to reduce noise from internal application servers.
- If IIS W3C logs are ingested into Sentinel or a custom table, a companion detection using actual HTTP status codes would provide a higher-fidelity inbound signal than connection counts.

**Risks / caveats:**
- DeviceNetworkEvents does not capture inbound HTTP status codes; the connection-count proxy cannot distinguish 5xx error responses from normal high-volume traffic, making the inbound exploitation signal unreliable.
- MDE must be deployed on IIS-hosting Windows servers for either table to contain relevant records.
- RemoteIPType field used in the Rekoobe detection is not referenced here, but ActionType filtering may be needed to distinguish inbound from outbound connections in DeviceNetworkEvents; without ActionType scoping, the query may mix connection directions.
- ActionType 'InboundConnectionAccepted' availability depends on MDE sensor version and OS configuration; validate this ActionType exists in the environment's DeviceNetworkEvents before relying on it.

### Triage Runbook

**First 15 minutes:**
- Confirm the server is internet-facing and identify the source IPs generating the spike.
- Check whether the alert coincides with suspicious child processes from w3wp.exe or other abnormal server behavior.
- Review whether the traffic pattern is consistent with a scanner, load balancer, or vulnerability assessment activity.
- Assess whether the affected server is showing service instability, crashes, or repeated 5xx responses.

**Evidence to collect:**
- DeviceNetworkEvents for the server and source IPs during the alert window.
- DeviceProcessEvents showing any child processes spawned by w3wp.exe around the same time.
- IIS or reverse proxy logs if available to confirm request paths, response codes, and user agents.
- Server health indicators such as service restarts, crashes, or application pool recycling.

**Pivot points:**
- DeviceNetworkEvents on the same DeviceName to identify repeated inbound connections from the same RemoteIP.
- DeviceProcessEvents on the same DeviceName to look for shells, scripting engines, or recon binaries spawned by w3wp.exe.
- IIS logs or WAF logs to validate whether the traffic produced 5xx responses or unusual request patterns.
- Threat intelligence or vulnerability management data to see whether the server is exposed to known IIS exploitation attempts.

**Benign explanations:**
- A vulnerability scanner, load test, or monitoring system generated burst traffic and server errors.
- A reverse proxy or load balancer caused the connection pattern to appear concentrated from one IP.
- Legitimate application errors caused 5xx responses without exploitation.

**Escalation criteria:**
- The traffic is followed by suspicious process execution from w3wp.exe.
- The source IP is external and the request pattern is consistent with exploitation rather than normal traffic.
- The server shows signs of compromise such as web shell activity, file changes, or outbound connections.
- Multiple IIS servers show the same pattern, suggesting active campaign activity.

**Containment actions:**
- If exploitation is likely, isolate the server or remove it from the load balancer pool.
- Block the source IPs only if they are clearly malicious and not shared infrastructure.
- Preserve IIS logs and process telemetry before remediation.

**Closure criteria:**
- The traffic is attributed to approved scanning, testing, or normal load behavior.
- No suspicious process spawn, file modification, or outbound activity is found.
- The server remains stable and no additional exploitation indicators are present.

<br/>
---
<br/>

## Detection 4: Rekoobe Variant - SELinux Context Modification by Non-Administrative Process

### Detection Opportunity

Rekoobe Linux backdoor modifying SELinux context using chcon or semanage to evade security controls

### Intelligence Context

- Securelist: A new Rekoobe variant seen in the wild — [https://securelist.com/new-rekoobe-variant-linux-backdoor/122374/](https://securelist.com/new-rekoobe-variant-linux-backdoor/122374/)
  - Context: Securelist reported that the new Rekoobe variant explicitly changes the SELinux context on compromised Linux hosts, a behavior used to reduce detection and persistence friction. This is a high-fidelity indicator when observed outside of legitimate administrative operations.

### Search Metadata

- CVEs: Not specified
- Threat actors: Not specified
- ATT&CK tags: T1059, T1071
- Products: Not specified
- Platforms: Linux
- Malware: Rekoobe
- Tools: Not specified
- Search tags: Rekoobe, Linux, T1059, T1071

### Relevant IOCs

No explicit IOCs were preserved for this detection.

### Metadata

- Readiness: production candidate
- Platform: Both
- Analytic type: scheduled_rule
- Severity recommendation: high
- MITRE ATT&CK: Execution: T1059 Command and Scripting Interpreter (low); Command and Control: T1071 Application Layer Protocol (low)

### Deployment Gates

- No gate-level deployment blockers identified.

**Required telemetry:**
- DeviceProcessEvents

### KQL

```kql
DeviceProcessEvents
| where Timestamp > ago(1d)
| where (FileName in~ ("chcon", "semanage"))
    or (ProcessCommandLine has_any ("chcon ", "semanage "))
| extend IsRootAdmin = AccountName =~ "root"
| extend SuspiciousParent = InitiatingProcessFileName in~ (
    "python", "python3", "perl", "ruby", "php", "node",
    "nginx", "apache2", "httpd", "w3wp"
  )
| extend ShellParent = InitiatingProcessFileName in~ ("bash", "sh", "dash", "zsh")
| where SuspiciousParent
    or (ShellParent and not(IsRootAdmin))
    or (not(IsRootAdmin) and not(ShellParent) and not(SuspiciousParent))
| project
    Timestamp,
    DeviceName,
    AccountName,
    IsRootAdmin,
    ParentProcess = InitiatingProcessFileName,
    ParentProcessId = InitiatingProcessId,
    SELinuxTool = FileName,
    ProcessId,
    CommandLine = ProcessCommandLine,
    BinaryPath = FolderPath,
    ThreatContext = "Rekoobe variant SELinux evasion - Linux backdoor"
```

### False Positives / Tuning / Risks / Caveats

**Expected false positives:**
- System administrators running chcon or semanage from a root shell during maintenance will be excluded by the revised logic.
- Configuration management tools such as Ansible or Puppet running as root may invoke chcon; these should be added to an exclusion list by InitiatingProcessFileName.
- Container orchestration agents running SELinux relabeling operations may trigger this rule.

**Tuning notes:**
- Add known legitimate configuration management process names (ansible, puppet, chef) to a SuspiciousParent exclusion list if they invoke chcon as non-root.
- Extend the SuspiciousParent list to include any application-specific interpreter or server process names present in the environment.
- Consider adding a FolderPath not startswith '/usr/sbin' filter to flag chcon/semanage executed from non-standard installation paths as an additional signal.

**Risks / caveats:**
- Microsoft Defender for Endpoint Linux agent must be deployed on Linux hosts; if not deployed, DeviceProcessEvents will contain no Linux process records.
- FileName in DeviceProcessEvents on Linux may include the full path rather than just the binary name depending on MDE agent version; if chcon and semanage are not matched, the query should fall back to ProcessCommandLine has_any ('chcon', 'semanage').
- FileName field format (basename vs full path) varies by MDE Linux agent version; validate against a known chcon execution before scheduling.
- Configuration management tools running as root that invoke chcon will be excluded by the IsRootAdmin filter; if those tools run as non-root service accounts, they will generate false positives until excluded by InitiatingProcessFileName.

### Triage Runbook

**First 15 minutes:**
- Identify the parent process, user account, and command line that launched chcon or semanage.
- Confirm whether the action was performed by root or by an approved configuration management tool.
- Check for nearby suspicious shell activity, web server parents, or interpreter-based execution.
- Review whether the host has other signs of compromise such as unexpected outbound connections or new binaries in non-standard paths.

**Evidence to collect:**
- DeviceProcessEvents for the host around the alert time, including parent and child process trees.
- User and privilege context for the account that executed the SELinux tool.
- Recent changes to SELinux policies, file labels, and relevant system configuration.
- Any network telemetry or additional process activity that suggests backdoor communication.

**Pivot points:**
- DeviceProcessEvents for chcon, semanage, and related shell or interpreter activity on the same host.
- DeviceNetworkEvents for outbound connections from the same host around the alert time.
- Linux audit or syslog data if available to confirm SELinux policy changes and command execution context.
- File or integrity telemetry for modified binaries, scripts, or startup artifacts on the host.

**Benign explanations:**
- A root administrator performed a legitimate SELinux relabeling or policy update.
- Configuration management tooling such as Ansible, Puppet, or Chef made an approved SELinux change.
- A container or platform management workflow adjusted SELinux labels during maintenance.

**Escalation criteria:**
- The command was run by a non-root account with no approved administrative justification.
- The parent process is a web server, interpreter, or other suspicious non-admin process.
- There is evidence of outbound C2, persistence, or additional malware behavior on the host.
- The host is a production system and the SELinux change appears intended to weaken defenses.

**Containment actions:**
- If malicious activity is likely, isolate the Linux host from the network.
- Terminate the suspicious process chain only after preserving evidence if possible.
- Revert unauthorized SELinux policy or context changes and review for persistence mechanisms.

**Closure criteria:**
- The activity is confirmed as a legitimate root-admin or approved automation action.
- No suspicious parent process, network activity, or persistence indicators are found.
- The SELinux change matches a documented maintenance or configuration task.

<br/>
---
<br/>

## Detection 5: Rekoobe Variant - Unknown ELF Binary Executing from Temp or Home Directory with Outbound Network Connection

### Detection Opportunity

Rekoobe Linux backdoor deployed as unknown ELF binary executing from non-standard path and establishing outbound C2 connection

### Intelligence Context

- Securelist: A new Rekoobe variant seen in the wild — [https://securelist.com/new-rekoobe-variant-linux-backdoor/122374/](https://securelist.com/new-rekoobe-variant-linux-backdoor/122374/)
  - Context: Securelist reported a new Rekoobe variant targeting Linux systems as a backdoor. With no hashes available, behavioral detection anchored on execution from non-standard paths combined with outbound network connections provides a durable detection approach for this malware family.

### Search Metadata

- CVEs: Not specified
- Threat actors: Not specified
- ATT&CK tags: T1059, T1071
- Products: Not specified
- Platforms: Linux
- Malware: Rekoobe
- Tools: Not specified
- Search tags: Rekoobe, Linux, T1059, T1071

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
- Defender for Endpoint file-event coverage must be confirmed on the target host population.

**Required telemetry:**
- DeviceProcessEvents, DeviceNetworkEvents

### KQL

```kql
let huntWindow = 7d;
let c2Window = 2m;
let suspicious_procs =
    DeviceProcessEvents
    | where Timestamp > ago(huntWindow)
    | where FolderPath matches regex @"^(/tmp|/var/tmp|/home/[^/]+/[^/]*)$"
    | where FileName !in~ (
        "bash", "sh", "dash", "zsh", "fish",
        "python", "python3", "perl", "ruby", "node",
        "ssh", "scp", "rsync", "git", "curl", "wget",
        "pip", "pip3", "npm", "yarn", "cargo", "go"
      )
    | project
        DeviceName,
        AccountName,
        ProcName = FileName,
        ProcPath = FolderPath,
        CommandLine = ProcessCommandLine,
        ProcessId,
        SHA256 = InitiatingProcessSHA256,
        ProcStart = Timestamp;
suspicious_procs
| join kind=inner (
    DeviceNetworkEvents
    | where Timestamp > ago(huntWindow)
    | where ActionType in ("ConnectionSuccess", "ConnectionAttempt")
    | where (RemoteIPType == "Public")
        or (isempty(RemoteIPType) and not(ipv4_is_private(RemoteIP)))
    | project
        DeviceName,
        NetInitProc = InitiatingProcessFileName,
        NetTime = Timestamp,
        RemoteIP,
        RemotePort
) on DeviceName, $left.ProcName == $right.NetInitProc
| where NetTime between (ProcStart .. (ProcStart + c2Window))
| summarize
    OutboundConnections = count(),
    RemoteIPs = make_set(RemoteIP),
    RemotePorts = make_set(RemotePort),
    FirstSeen = min(ProcStart)
    by DeviceName, AccountName, ProcName, ProcPath, CommandLine, ProcessId, SHA256
| extend ThreatContext = "Rekoobe variant - ELF from temp/home with C2 beacon"
```

### False Positives / Tuning / Risks / Caveats

**Expected false positives:**
- Developer tools, language runtimes, and package managers installed in home directories that make outbound connections during normal operation.
- CI/CD agents or build tools executing from /tmp and connecting to external artifact repositories.
- SSH, curl, wget, and similar tools invoked from scripts stored in home directories.
- Legitimate user-installed software in home directories on developer workstations.

**Tuning notes:**
- Run over 7 days and review ProcName and ProcPath combinations to build an environment-specific exclusion list before converting to a scheduled rule.
- Reduce the c2Window from 2 minutes to 30 seconds to increase specificity if the environment shows high legitimate outbound connections from home-directory processes.
- Add a minimum RemotePort filter excluding ports 80 and 443 if legitimate software in home directories makes frequent HTTP/HTTPS connections, to focus on non-standard C2 ports.
- Consider adding a SHA256 lookup against a threat intelligence watchlist if one is available to pivot from behavioral to hash-based confirmation.

**Risks / caveats:**
- RemoteIPType field availability in DeviceNetworkEvents depends on MDE agent version and enrichment pipeline; if not populated, the public IP filter will silently pass all connections including private ones, significantly increasing noise.
- FolderPath regex matching behavior in KQL uses RE2 syntax; the matches regex operator must be validated against the actual FolderPath format produced by the MDE Linux agent, which may include or omit trailing slashes.
- MDE Linux agent must be deployed on Linux hosts for DeviceProcessEvents and DeviceNetworkEvents to contain Linux records.
- RemoteIPType field may not be populated in all MDE Linux agent versions; the ipv4_is_private() fallback handles IPv4 but will not correctly classify IPv6 public addresses.

### Triage Runbook

**First 15 minutes:**
- Identify the binary path, command line, user account, and parent process that launched the executable.
- Confirm whether the binary is expected software, a developer tool, or a one-off script artifact.
- Check the outbound destination IPs, ports, and timing relative to process start.
- Look for additional suspicious processes, persistence artifacts, or file drops on the same host.

**Evidence to collect:**
- DeviceProcessEvents for the suspicious binary, including hash, path, parent, and process tree.
- DeviceNetworkEvents showing outbound connections from the same process or host.
- File metadata or hash reputation for the binary if available.
- System logs or shell history that may explain how the binary was introduced and executed.

**Pivot points:**
- DeviceProcessEvents on the same DeviceName for other executions from /tmp, /var/tmp, or home directories.
- DeviceNetworkEvents for the same host to enumerate all outbound destinations and ports.
- File hash reputation or threat intelligence lookups for the binary hash if available.
- Linux auth and shell logs to identify the user session that launched the process.

**Benign explanations:**
- A developer tool, package manager, or user-installed application executed from a home directory.
- A CI/CD or build process used /tmp for temporary execution and made legitimate outbound connections.
- A script or runtime in a user directory connected to an external service as part of normal work.

**Escalation criteria:**
- The binary is unknown, unsigned, or has no legitimate business purpose.
- The process connects to a public IP or unusual port shortly after execution.
- There are signs of persistence, privilege escalation, or additional malicious processes.
- The host is a server or critical system where execution from temp/home is not expected.

**Containment actions:**
- If compromise is likely, isolate the host from the network.
- Terminate the suspicious process and preserve the binary for analysis if feasible.
- Block the destination IPs only if they are clearly malicious and not shared infrastructure.

**Closure criteria:**
- The binary is identified as approved software or a known internal tool.
- The outbound connection is explained by normal application behavior and no other suspicious activity is present.
- Hash, path, and parent process are consistent with a documented benign workflow.

<br/>
---
<br/>

## Recommended Next Actions

### Pre-Deployment Checklist by Dependency Type

**Telemetry availability:**
- Cloud Identity Hijack - New Location Sign-In Followed by Cross-Resource Access: AuditLogs.Result uses string values ('success', 'failure') while SigninLogs.ResultType uses integer codes; both are standard but must be confirmed populated by the Entra ID Diagnostic Settings connector.

**Schema / correlation keys:**
- NemesIIS - Anomalous HTTP Requests to IIS Resulting in Server Errors or Process Spawn: Do not schedule yet; validate as an analyst-led hunt first.
- Rekoobe Variant - Unknown ELF Binary Executing from Temp or Home Directory with Outbound Network Connection: Do not schedule yet; validate as an analyst-led hunt first.

**Other deployment dependency:**
- Rekoobe Variant - Unknown ELF Binary Executing from Temp or Home Directory with Outbound Network Connection: Defender for Endpoint file-event coverage must be confirmed on the target host population.

**Shared-table notes:**
- DeviceProcessEvents: shared by NemesIIS RCE - Unexpected Child Process Spawned by IIS Worker Process; NemesIIS - Anomalous HTTP Requests to IIS Resulting in Server Errors or Process Spawn; Rekoobe Variant - SELinux Context Modification by Non-Administrative Process; Rekoobe Variant - Unknown ELF Binary Executing from Temp or Home Directory with Outbound Network Connection
- DeviceNetworkEvents: shared by NemesIIS - Anomalous HTTP Requests to IIS Resulting in Server Errors or Process Spawn; Rekoobe Variant - Unknown ELF Binary Executing from Temp or Home Directory with Outbound Network Connection

### Sequenced Deployment Plan

1. Start with production candidates that have no gate-level blockers: Cloud Identity Hijack - New Location Sign-In Followed by Cross-Resource Access; NemesIIS RCE - Unexpected Child Process Spawned by IIS Worker Process; Rekoobe Variant - SELinux Context Modification by Non-Administrative Process.
2. Keep hunting-only detections in analyst-led mode until their promotion criteria are met: NemesIIS - Anomalous HTTP Requests to IIS Resulting in Server Errors or Process Spawn; Rekoobe Variant - Unknown ELF Binary Executing from Temp or Home Directory with Outbound Network Connection.

### Hunting Agenda and Promotion Criteria

- NemesIIS - Anomalous HTTP Requests to IIS Resulting in Server Errors or Process Spawn: Do not schedule yet; validate as an analyst-led hunt first.; baseline expected benign activity and define an alert-volume threshold.
- Rekoobe Variant - Unknown ELF Binary Executing from Temp or Home Directory with Outbound Network Connection: Do not schedule yet; validate as an analyst-led hunt first.; baseline expected benign activity and define an alert-volume threshold; prove correlation keys join correctly on real tenant telemetry.

### Unique Blind Spot Callout

No unique blind spot was isolated beyond the detection-specific gates above.

<br/>
---
<br/>

_Generated by DevSecOpsDadAttack threat intelligence and detection engineering. Validate detections before deployment._
