---
layout: post
title: "Detection Engineering Brief - Thursday, December 31, 2026"
subtitle: "Threat intelligence translated into detection engineering action."
date: 2026-12-31
author: DevSecOpsDad
tags:
  - detection-engineering
  - kql
  - ScreenConnect
  - AnyDesk
  - Windows
  - Linux
  - T1219
  - T1095
  - T1071
---

## Detection Engineering Summary

This brief produced 4 detection candidates.

1 production candidate, 3 hunting-only, 0 require environment mapping, and 0 rejected.

4 detections include KQL. 4 include ATT&CK mappings. 4 include triage guidance.

Search metadata extracted for this run includes: ScreenConnect, AnyDesk, Windows, Linux, T1219, T1095, T1071.

No explicit IOCs were preserved for this run.

Deployment blockers or scheduling gates were identified for: First-Seen RMM Tool Execution on Endpoint; RMM Tool Outbound Connection to Unexpected Destination; Periodic Beaconing Pattern from Non-Browser Process.

Detection candidates were derived from recent cybersecurity reporting, operational threat research, RSS intelligence feeds, and related detection engineering sources.

<br/>
---
<br/>

## Detection 1: RMM Tool Spawning Suspicious Child Process

### Detection Opportunity

ScreenConnect or AnyDesk spawning command interpreters or scripting engines as child processes, indicating abuse for malware deployment.

### Intelligence Context

- Unit 42: Abuse With RMMs: The Needle in a Haystack — [https://unit42.paloaltonetworks.com/rmm-abuse-threat-hunting/](https://unit42.paloaltonetworks.com/rmm-abuse-threat-hunting/)
  - Context: Unit 42 reporting identified attackers exploiting legitimate RMM tools including ScreenConnect and AnyDesk to deploy malware, with a key hunt signal being RMM processes spawning shells or scripting engines as child processes.

### Search Metadata

- CVEs: Not specified
- Threat actors: Not specified
- ATT&CK tags: T1219, T1095
- Products: ScreenConnect, AnyDesk
- Platforms: Windows
- Malware: Not specified
- Tools: ScreenConnect, AnyDesk
- Search tags: ScreenConnect, AnyDesk, Windows, T1219, T1095

### Relevant IOCs

No explicit IOCs were preserved for this detection.

### Metadata

- Readiness: production candidate
- Platform: Defender XDR
- Analytic type: scheduled_rule
- Severity recommendation: high
- MITRE ATT&CK: Command and Control: T1219 Remote Access Software (high); Command and Control: T1095 Non-Application Layer Protocol (low)

### Deployment Gates

- No gate-level deployment blockers identified.

**Required telemetry:**
- DeviceProcessEvents

### KQL

```kql
DeviceProcessEvents
| where Timestamp > ago(7d)
| where InitiatingProcessFileName has_any (
    "ScreenConnect.ClientService.exe",
    "ScreenConnect.WindowsClient.exe",
    "AnyDesk.exe"
)
| where FileName has_any (
    "cmd.exe",
    "powershell.exe",
    "pwsh.exe",
    "wscript.exe",
    "cscript.exe",
    "mshta.exe",
    "rundll32.exe",
    "regsvr32.exe"
)
| project
    Timestamp,
    DeviceName,
    AccountName,
    AccountDomain,
    InitiatingProcessFileName,
    InitiatingProcessFolderPath,
    InitiatingProcessCommandLine,
    FileName,
    FolderPath,
    ProcessCommandLine,
    SHA256
| sort by Timestamp desc
```

### False Positives / Tuning / Risks / Caveats

**Expected false positives:**
- IT helpdesk sessions using ScreenConnect or AnyDesk to run cmd.exe or powershell.exe for legitimate support tasks.
- Automated patch management or configuration scripts executed through RMM tooling.

**Tuning notes:**
- Add a DeviceName exclusion list for endpoints where RMM-spawned shells are expected as part of managed IT workflows.
- Narrow the lookback window from 7d to 1d for higher-frequency scheduled execution after initial baselining.
- Consider adding InitiatingProcessFolderPath filters to exclude known legitimate RMM installation directories if attacker-renamed binaries in those paths are a concern.

**Risks / caveats:**
- Custom-renamed RMM binaries will not be detected; coverage is limited to default binary names.
- Environments with high RMM usage by IT staff will require DeviceName or AccountName allowlisting to reduce alert volume.
- A 7-day lookback window may produce high initial volume; consider reducing to 1d after baselining.

### Triage Runbook

**First 15 minutes:**
- Confirm the parent process is a known RMM binary and review the full parent and child command lines for signs of scripted execution, encoded commands, downloaders, or LOLBin abuse.
- Check whether the initiating account and device are owned by IT/helpdesk or are expected to use RMM tools; compare against change tickets, support windows, and known admin activity.
- Review the child process folder path and SHA256 to see whether the spawned binary is running from an unusual directory or matches known-good hashes.
- Look for additional process activity on the same host around the same timestamp, especially PowerShell, cmd, wscript/cscript, mshta, rundll32, regsvr32, archive tools, or credential access tools.

**Evidence to collect:**
- Timestamp, DeviceName, AccountName, AccountDomain, InitiatingProcessFileName, InitiatingProcessFolderPath, InitiatingProcessCommandLine, FileName, FolderPath, ProcessCommandLine, SHA256.
- Any related process tree entries before and after the alert to identify the original launch source and subsequent payload execution.
- User and admin context for the account, including whether the account is a helpdesk technician, MSP operator, or standard user.
- Any matching detections on the same host for network connections, persistence, or lateral movement during the same time window.

**Pivot points:**
- DeviceProcessEvents for the same DeviceName and time window to reconstruct the full process tree.
- DeviceNetworkEvents for the same DeviceName to identify outbound connections made by the spawned child process.
- Identity and sign-in telemetry for AccountName and AccountDomain to validate whether the account activity is expected.
- DeviceFileEvents and DeviceRegistryEvents to look for dropped files, persistence, or configuration changes after the child process launch.

**Benign explanations:**
- Authorized IT support sessions where ScreenConnect or AnyDesk is used to run cmd.exe or PowerShell for troubleshooting or patching.
- Automated software deployment, configuration management, or scripting performed through an RMM platform.
- Known MSP-managed endpoints where RMM-spawned shells are routine and documented.
- Administrative scripts launched from the RMM console during a planned maintenance window.

**Escalation criteria:**
- The child process is a scripting engine or shell launched from an unexpected account, device, or directory with no approved support activity.
- The command line shows encoded, obfuscated, or download-and-execute behavior, or the child process immediately spawns additional suspicious processes.
- The same host shows outbound connections, persistence, credential access, or lateral movement activity near the alert time.
- The RMM binary or child process hash is unknown, unsigned, or matches threat intelligence.

**Containment actions:**
- If unauthorized activity is confirmed or strongly suspected, isolate the host from the network.
- Terminate the suspicious child process and any related spawned processes if they are still active.
- Disable or reset the involved account if it is not an approved IT/admin account or if compromise is suspected.
- Preserve volatile evidence and collect the RMM session details before remediation if possible.

**Closure criteria:**
- Confirmed legitimate IT or MSP activity with matching ticket/change record and expected command lines.
- No additional suspicious process, network, or persistence activity is found on the host.
- The RMM binary, account, and device are validated as known-good and added to allowlisting or baseline documentation as appropriate.

<br/>
---
<br/>

## Detection 2: First-Seen RMM Tool Execution on Endpoint

### Detection Opportunity

First-time execution of ScreenConnect or AnyDesk binaries on an endpoint with no prior observed history, indicating a potentially unauthorized or attacker-staged installation.

### Intelligence Context

- Unit 42: Abuse With RMMs: The Needle in a Haystack — [https://unit42.paloaltonetworks.com/rmm-abuse-threat-hunting/](https://unit42.paloaltonetworks.com/rmm-abuse-threat-hunting/)
  - Context: Unit 42 identified suspicious first-time or unexpected installations and launches of RMM tools as a high-value hunt signal for detecting attacker-staged remote access tooling.

### Search Metadata

- CVEs: Not specified
- Threat actors: Not specified
- ATT&CK tags: T1219, T1095
- Products: ScreenConnect, AnyDesk
- Platforms: Windows
- Malware: Not specified
- Tools: ScreenConnect, AnyDesk
- Search tags: ScreenConnect, AnyDesk, Windows, T1219, T1095

### Relevant IOCs

No explicit IOCs were preserved for this detection.

### Metadata

- Readiness: hunting-only
- Platform: Defender XDR
- Analytic type: hunting
- Severity recommendation: high
- MITRE ATT&CK: Command and Control: T1219 Remote Access Software (high); Command and Control: T1095 Non-Application Layer Protocol (low)

### Deployment Gates

- Do not schedule yet; validate as an analyst-led hunt first.

**Required telemetry:**
- DeviceProcessEvents

### KQL

```kql
let lookback = 30d;
let recent = 1d;
let historical_rmm =
    DeviceProcessEvents
    | where Timestamp between (ago(lookback) .. ago(recent))
    | where FileName has_any (
        "ScreenConnect.ClientService.exe",
        "ScreenConnect.WindowsClient.exe",
        "AnyDesk.exe"
    )
    | summarize by DeviceName;
DeviceProcessEvents
| where Timestamp > ago(recent)
| where FileName has_any (
    "ScreenConnect.ClientService.exe",
    "ScreenConnect.WindowsClient.exe",
    "AnyDesk.exe"
)
| where DeviceName !in (historical_rmm)
| project
    Timestamp,
    DeviceName,
    AccountName,
    AccountDomain,
    FileName,
    FolderPath,
    ProcessCommandLine,
    InitiatingProcessFileName,
    InitiatingProcessCommandLine,
    SHA256
| sort by Timestamp desc
```

### False Positives / Tuning / Risks / Caveats

**Expected false positives:**
- Authorized IT deployment of ScreenConnect or AnyDesk to new endpoints.
- Device re-imaging or OS reinstallation events that reset process history on the endpoint.

**Tuning notes:**
- Reduce the lookback window if data retention is less than 30 days.
- Add an AccountName exclusion for known IT administrator accounts performing authorized deployments.
- Consider extending the recent window from 1d to match scheduled hunting cadence.

**Risks / caveats:**
- If DeviceProcessEvents data retention in the environment is less than 30 days, the historical baseline will be incomplete and the query will over-report first-seen events. Verify retention before running.
- Data retention shorter than 30 days will cause the historical baseline to be incomplete, increasing false positives.
- Custom-renamed RMM binaries will not be detected.
- Mass IT deployments occurring within the recent 1-day window will generate high alert volume requiring analyst triage.

### Triage Runbook

**First 15 minutes:**
- Verify whether the endpoint recently underwent imaging, onboarding, software deployment, or remote support setup that would explain first-seen RMM execution.
- Check the account, command line, and folder path to determine whether the RMM binary was installed from a standard software source or launched from a suspicious location.
- Review the SHA256 against internal allowlists and threat intelligence to confirm whether the binary is known-good.
- Look for evidence of follow-on activity from the same host, including child processes, network connections, persistence, or new services created around the same time.

**Evidence to collect:**
- Timestamp, DeviceName, AccountName, AccountDomain, FileName, FolderPath, ProcessCommandLine, InitiatingProcessFileName, InitiatingProcessCommandLine, SHA256.
- Historical process history for the host to confirm whether the binary truly has no prior presence or whether retention gaps may exist.
- Change management, deployment, or onboarding records for the device and user.
- Any related service creation, scheduled task creation, registry changes, or outbound connections tied to the new RMM binary.

**Pivot points:**
- DeviceProcessEvents for the same DeviceName over the prior 30 days to validate whether the execution is truly first-seen.
- DeviceFileEvents to identify installation artifacts, dropped files, or installer activity associated with the RMM binary.
- DeviceRegistryEvents and DeviceServiceEvents to identify persistence or service installation related to the tool.
- DeviceNetworkEvents to determine whether the new RMM binary immediately established remote connectivity.

**Benign explanations:**
- Authorized IT deployment of ScreenConnect or AnyDesk to a new endpoint.
- Device reimaging, OS reinstall, or onboarding that reset local process history.
- New employee provisioning or remote support setup performed by IT.
- A legitimate software rollout that introduced the RMM tool for managed support.

**Escalation criteria:**
- The RMM binary appears on a user workstation with no approved deployment record or support request.
- The binary is launched from an unusual directory, temporary path, or user-writable location.
- The host shows immediate remote connectivity, persistence, or suspicious child processes after first execution.
- The hash, signer, or installation source is unknown or inconsistent with the organization’s standard deployment method.

**Containment actions:**
- If unauthorized installation is suspected, isolate the endpoint to prevent further remote access.
- Remove or disable the unauthorized RMM software after preserving evidence.
- Reset credentials for any account used to install or launch the tool if compromise is suspected.
- Block the binary hash and related installer artifacts if they are confirmed malicious.

**Closure criteria:**
- A valid deployment, onboarding, or support record explains the first-seen execution.
- No suspicious follow-on activity is observed and the binary is confirmed as approved software.
- The endpoint is documented as a known baseline case for future suppression or allowlisting.

<br/>
---
<br/>

## Detection 3: RMM Tool Outbound Connection to Unexpected Destination

### Detection Opportunity

ScreenConnect or AnyDesk processes establishing outbound network connections to non-standard ports or destinations outside expected vendor infrastructure, indicating potential C2 tunneling through abused RMM tooling.

### Intelligence Context

- Unit 42: Abuse With RMMs: The Needle in a Haystack — [https://unit42.paloaltonetworks.com/rmm-abuse-threat-hunting/](https://unit42.paloaltonetworks.com/rmm-abuse-threat-hunting/)
  - Context: Unit 42 highlighted unexpected outbound connections from RMM tool processes as a key hunt signal, particularly connections to non-vendor infrastructure or unusual ports that deviate from normal RMM operational patterns.

### Search Metadata

- CVEs: Not specified
- Threat actors: Not specified
- ATT&CK tags: T1219, T1095
- Products: ScreenConnect, AnyDesk
- Platforms: Windows
- Malware: Not specified
- Tools: ScreenConnect, AnyDesk
- Search tags: ScreenConnect, AnyDesk, Windows, T1219, T1095

### Relevant IOCs

No explicit IOCs were preserved for this detection.

### Metadata

- Readiness: hunting-only
- Platform: Defender XDR
- Analytic type: hunting
- Severity recommendation: high
- MITRE ATT&CK: Command and Control: T1219 Remote Access Software (high); Command and Control: T1095 Non-Application Layer Protocol (low)

### Deployment Gates

- Do not schedule yet; validate as an analyst-led hunt first.

**Required telemetry:**
- DeviceNetworkEvents

### KQL

```kql
DeviceNetworkEvents
| where Timestamp > ago(7d)
| where ActionType == "ConnectionSuccess"
| where InitiatingProcessFileName has_any (
    "ScreenConnect.ClientService.exe",
    "ScreenConnect.WindowsClient.exe",
    "AnyDesk.exe"
)
| where isnotempty(RemoteIP)
| where RemotePort !in (80, 443, 8040, 8041)
| project
    Timestamp,
    DeviceName,
    InitiatingProcessFileName,
    InitiatingProcessFolderPath,
    RemoteIP,
    RemotePort,
    RemoteUrl,
    LocalPort
| sort by Timestamp desc
```

### False Positives / Tuning / Risks / Caveats

**Expected false positives:**
- Self-hosted ScreenConnect instances using non-default relay ports.
- AnyDesk connections routed through non-standard network paths or proxies.
- Legitimate RMM connections to vendor infrastructure on ports not included in the exclusion list.

**Tuning notes:**
- After baselining, add RemoteIP exclusions for confirmed ScreenConnect and AnyDesk vendor relay infrastructure.
- Adjust the RemotePort exclusion list to match the specific RMM relay port configuration used in the environment, particularly for self-hosted ScreenConnect deployments.
- Consider reducing the lookback window from 7d to 1d after baselining to reduce result volume.

**Risks / caveats:**
- RemoteUrl may be empty for direct IP connections in DeviceNetworkEvents; queries relying on RemoteUrl for domain-based triage may return null values for IP-only connections.
- ActionType value 'ConnectionSuccess' must be present in the environment's DeviceNetworkEvents telemetry; verify this value is populated before relying on the filter.
- Port exclusion list does not account for self-hosted ScreenConnect deployments using custom relay ports; these will generate false positives until environment-specific ports are added.
- No RemoteIP allowlist for confirmed vendor relay infrastructure is applied; analyst must baseline observed IPs before scheduling.

### Triage Runbook

**First 15 minutes:**
- Validate whether the remote IP, port, and URL are expected for your ScreenConnect or AnyDesk deployment, including self-hosted relay infrastructure.
- Check whether the initiating process path and binary name match the approved RMM installation location or appear renamed or staged.
- Review the connection timing and frequency to see whether the traffic aligns with an active support session or looks like persistent beaconing.
- Correlate the network event with process activity on the same host to identify any suspicious child processes or post-connection execution.

**Evidence to collect:**
- Timestamp, DeviceName, InitiatingProcessFileName, InitiatingProcessFolderPath, RemoteIP, RemotePort, RemoteUrl, LocalPort, ActionType.
- Known-good vendor relay IPs, domains, and ports for ScreenConnect and AnyDesk in your environment.
- Process tree and command line context for the initiating RMM process.
- Any concurrent alerts for the same host involving suspicious child processes, persistence, or lateral movement.

**Pivot points:**
- DeviceNetworkEvents for the same DeviceName and initiating process to identify all remote destinations and ports used during the session.
- DeviceProcessEvents to determine whether the RMM process spawned shells, scripting engines, or other suspicious children.
- Proxy, firewall, or DNS telemetry to confirm whether the destination is vendor infrastructure or an unknown external host.
- DeviceFileEvents and DeviceRegistryEvents to look for installation or persistence artifacts associated with the RMM process.

**Benign explanations:**
- Self-hosted ScreenConnect deployments using customer-defined relay ports or infrastructure.
- AnyDesk sessions routed through approved proxies or non-standard network paths.
- Legitimate remote support sessions to vendor infrastructure on ports not included in the default exclusion list.
- Temporary network changes during maintenance that alter the observed destination or port.

**Escalation criteria:**
- The destination is not a known vendor relay, approved self-hosted instance, or documented support endpoint.
- The RMM process is running from an unexpected directory or appears renamed/staged.
- The same host shows suspicious child processes, persistence, or repeated outbound connections outside normal support hours.
- The remote destination is associated with other compromised hosts or threat intelligence indicators.

**Containment actions:**
- If the destination is unauthorized or suspicious, isolate the host from the network.
- Block the remote IP/domain/port at the network edge if it is confirmed malicious or unauthorized.
- Terminate the RMM process and revoke any active remote session if possible.
- Reset credentials for the account associated with the session if compromise is suspected.

**Closure criteria:**
- The destination is confirmed as approved vendor or self-hosted infrastructure and matches expected support activity.
- No additional suspicious process or persistence behavior is found on the host.
- The observed IPs/ports are documented for future allowlisting or tuning.

<br/>
---
<br/>

## Detection 4: Periodic Beaconing Pattern from Non-Browser Process

### Detection Opportunity

A non-browser process making highly regular outbound network connections to a single remote IP at consistent intervals, consistent with malware beaconing behavior for C2 communication.

### Intelligence Context

- Securelist: What happens after infection? A look at common C2 communication methods — [https://securelist.com/tr/how-malware-communicates-with-c2-servers/122579/](https://securelist.com/tr/how-malware-communicates-with-c2-servers/122579/)
  - Context: Securelist reporting described beaconing as a common C2 communication method used by malware post-infection, producing detectable periodic network patterns that can be identified through time-series aggregation of connection frequency per process and remote IP.

### Search Metadata

- CVEs: Not specified
- Threat actors: Not specified
- ATT&CK tags: T1071, T1095
- Products: Not specified
- Platforms: Windows, Linux
- Malware: Not specified
- Tools: Not specified
- Search tags: Windows, Linux, T1071, T1095

### Relevant IOCs

No explicit IOCs were preserved for this detection.

### Metadata

- Readiness: hunting-only
- Platform: Defender XDR
- Analytic type: hunting
- Severity recommendation: medium
- MITRE ATT&CK: Command and Control: T1071 Application Layer Protocol (low); Command and Control: T1095 Non-Application Layer Protocol (low)

### Deployment Gates

- Do not schedule yet; validate as an analyst-led hunt first.

**Required telemetry:**
- DeviceNetworkEvents

### KQL

```kql
DeviceNetworkEvents
| where Timestamp > ago(24h)
| where ActionType == "ConnectionSuccess"
| where isnotempty(RemoteIP)
| where isnotempty(InitiatingProcessFileName)
| where InitiatingProcessFileName !in~ (
    "chrome.exe",
    "firefox.exe",
    "msedge.exe",
    "iexplore.exe",
    "opera.exe",
    "brave.exe"
)
| summarize
    ConnectionCount = count(),
    HoursActive = dcount(bin(Timestamp, 1h)),
    FirstSeen = min(Timestamp),
    LastSeen = max(Timestamp),
    RemoteUrl = take_any(RemoteUrl)
    by DeviceName, InitiatingProcessFileName, InitiatingProcessFolderPath, RemoteIP, RemotePort
| where ConnectionCount >= 10
| where HoursActive >= 4
| extend ConnectionsPerHour = toreal(ConnectionCount) / toreal(HoursActive)
| where ConnectionsPerHour between (1.0 .. 20.0)
| project
    DeviceName,
    InitiatingProcessFileName,
    InitiatingProcessFolderPath,
    RemoteIP,
    RemotePort,
    RemoteUrl,
    ConnectionCount,
    HoursActive,
    ConnectionsPerHour,
    FirstSeen,
    LastSeen
| sort by ConnectionsPerHour asc
```

### False Positives / Tuning / Risks / Caveats

**Expected false positives:**
- Windows Update, Microsoft Defender telemetry, and other OS-level periodic network activity.
- Endpoint monitoring agents and SIEM forwarders with regular heartbeat connections.
- Cloud storage sync clients with periodic polling behavior.
- Corporate VPN or proxy health-check processes.

**Tuning notes:**
- Increase ConnectionCount minimum threshold to reduce noise from infrequent legitimate check-ins after reviewing initial results.
- Add InitiatingProcessFileName exclusions for known legitimate software with periodic network activity such as update agents, endpoint security tools, and cloud sync clients identified during initial hunting runs.
- Consider adding a RemoteIP exclusion for known CDN and cloud provider IP ranges to reduce noise from legitimate cloud-connected software.
- Adjust ConnectionsPerHour upper bound if legitimate high-frequency processes are generating noise at the top of the range.

**Risks / caveats:**
- ActionType value 'ConnectionSuccess' must be present in the environment's DeviceNetworkEvents telemetry; verify this value is populated before relying on the filter.
- Linux endpoint coverage in DeviceNetworkEvents depends on Microsoft Defender for Endpoint being deployed and onboarded on Linux hosts; verify agent coverage before assuming Linux telemetry is present.
- Thresholds (ConnectionCount >= 10, HoursActive >= 4, ConnectionsPerHour between 1.0 and 20.0) are heuristic starting points and will require environment-specific tuning to reduce noise.
- Browser exclusion list is not exhaustive; additional browsers or Electron-based applications may need to be added.

### Triage Runbook

**First 15 minutes:**
- Identify the process owner, binary path, and parent process to determine whether the beaconing process is expected software or an unusual executable.
- Check whether the remote IP is a known cloud, update, monitoring, or vendor endpoint used by the organization.
- Review the connection pattern for regularity, duration, and timing to distinguish scheduled check-ins from suspicious beaconing.
- Look for related host activity such as new services, scheduled tasks, registry changes, or suspicious child processes around the same period.

**Evidence to collect:**
- DeviceName, InitiatingProcessFileName, InitiatingProcessFolderPath, RemoteIP, RemotePort, RemoteUrl, ConnectionCount, HoursActive, ConnectionsPerHour, FirstSeen, LastSeen.
- Binary hash and signer information for the initiating process if available through related telemetry.
- User context and logon history for the host to determine whether the process is tied to a user session or a service account.
- Any concurrent alerts or telemetry showing persistence, credential access, or lateral movement from the same host.

**Pivot points:**
- DeviceNetworkEvents for the same process and remote IP over a longer window to see whether the pattern persists daily or only during business hours.
- DeviceProcessEvents to identify the parent process and any child processes spawned by the beaconing executable.
- DeviceFileEvents and DeviceRegistryEvents to check for installation, persistence, or configuration changes.
- DNS, proxy, or firewall logs to determine whether the remote IP resolves to a known service or suspicious infrastructure.

**Benign explanations:**
- Endpoint management, monitoring, EDR, or SIEM agents that check in on a fixed schedule.
- Cloud sync clients, backup tools, or software update services with regular polling behavior.
- Corporate VPN, proxy, or health-check processes that generate periodic connections.
- Legitimate internal applications that communicate with a fixed service endpoint at regular intervals.

**Escalation criteria:**
- The process is unsigned, runs from a user-writable or unusual directory, or has no clear business owner.
- The remote IP is unknown, newly registered, or associated with other suspicious activity.
- The beaconing coincides with other signs of compromise such as persistence, credential theft, or lateral movement.
- The process is not on the approved list of monitoring, update, sync, or business application agents.

**Containment actions:**
- If the process is confirmed suspicious, isolate the host from the network.
- Terminate the beaconing process and remove any persistence mechanisms associated with it.
- Block the remote IP/domain at the network edge if it is malicious or unauthorized.
- Reset affected credentials if the process is tied to a compromised user or service account.

**Closure criteria:**
- The process is identified as approved software with a documented owner and expected check-in pattern.
- The remote destination is validated as legitimate infrastructure and no other suspicious behavior is present.
- The alert is tuned or suppressed for the known-good process after validation.

<br/>
---
<br/>

## Recommended Next Actions

### Pre-Deployment Checklist by Dependency Type

**Schema / correlation keys:**
- First-Seen RMM Tool Execution on Endpoint: Do not schedule yet; validate as an analyst-led hunt first.
- RMM Tool Outbound Connection to Unexpected Destination: Do not schedule yet; validate as an analyst-led hunt first.
- Periodic Beaconing Pattern from Non-Browser Process: Do not schedule yet; validate as an analyst-led hunt first.

**Shared-table notes:**
- DeviceProcessEvents: shared by RMM Tool Spawning Suspicious Child Process; First-Seen RMM Tool Execution on Endpoint
- DeviceNetworkEvents: shared by RMM Tool Outbound Connection to Unexpected Destination; Periodic Beaconing Pattern from Non-Browser Process

### Sequenced Deployment Plan

1. Start with production candidates that have no gate-level blockers: RMM Tool Spawning Suspicious Child Process.
2. Keep hunting-only detections in analyst-led mode until their promotion criteria are met: First-Seen RMM Tool Execution on Endpoint; RMM Tool Outbound Connection to Unexpected Destination; Periodic Beaconing Pattern from Non-Browser Process.

### Hunting Agenda and Promotion Criteria

- First-Seen RMM Tool Execution on Endpoint: Do not schedule yet; validate as an analyst-led hunt first.; baseline expected benign activity and define an alert-volume threshold.
- RMM Tool Outbound Connection to Unexpected Destination: Do not schedule yet; validate as an analyst-led hunt first.; baseline expected benign activity and define an alert-volume threshold.
- Periodic Beaconing Pattern from Non-Browser Process: Do not schedule yet; validate as an analyst-led hunt first.; baseline expected benign activity and define an alert-volume threshold.

### Unique Blind Spot Callout

No unique blind spot was isolated beyond the detection-specific gates above.

<br/>
---
<br/>

_Generated by DevSecOpsDadAttack threat intelligence and detection engineering. Validate detections before deployment._
