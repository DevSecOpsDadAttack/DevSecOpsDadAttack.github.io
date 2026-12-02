---
layout: post
title: "Detection Engineering Brief - Wednesday, December 2, 2026"
subtitle: "Threat intelligence translated into detection engineering action."
date: 2026-12-02
author: DevSecOpsDad
tags:
  - detection-engineering
  - kql
  - Windows
  - PPLhost
  - CyberAv3ngers
  - ICS
  - T1562.001
  - T1489
  - T1562
  - T0886
  - T0842
---

## Detection Engineering Summary

This brief produced 4 detection candidates.

0 production candidates, 3 hunting-only, 1 require environment mapping, and 0 rejected.

4 detections include KQL. 4 include ATT&CK mappings. 4 include triage guidance.

Search metadata extracted for this run includes: Windows, PPLhost, CyberAv3ngers, ICS, T1562.001, T1489, T1562, T0886, T0842.

No explicit IOCs were preserved for this run.

Deployment blockers or scheduling gates were identified for: PPLhost - Service Installation Followed by DLL Load into Protected Process Space; PPLhost - Unsigned or Non-System DLL Written then Loaded by Protected Process; PPLhost - Process Open or Terminate Action Targeting EDR Processes from Unexpected Parent; CyberAv3ngers - Inbound Connections to ICS Protocol Ports from External IPs.

Detection candidates were derived from recent cybersecurity reporting, operational threat research, RSS intelligence feeds, and related detection engineering sources.

<br/>
---
<br/>

## Detection 1: PPLhost - Service Installation Followed by DLL Load into Protected Process Space

### Detection Opportunity

PPLhost BYOVSDLL technique: a service is installed by a non-system account followed by an anomalous DLL load, consistent with PPL bypass to tamper with EDR.

### Intelligence Context

- Unit 42: Pushing the Boundaries of PPL: EDR Tampering via PPLhost — [https://unit42.paloaltonetworks.com/bypassing-windows-ppl-pplhost/](https://unit42.paloaltonetworks.com/bypassing-windows-ppl-pplhost/)
  - Context: PPLhost uses BYOVSDLL and a Custom Service Routine to bypass Windows Protected Process Light after admin compromise, enabling EDR tampering. The technique involves installing a service and loading a vulnerable or custom DLL into protected process space.

### Search Metadata

- CVEs: Not specified
- Threat actors: Not specified
- ATT&CK tags: T1562.001, T1489, T1562
- Products: Not specified
- Platforms: Windows
- Malware: Not specified
- Tools: PPLhost
- Search tags: Windows, PPLhost, T1562.001, T1489, T1562

### Relevant IOCs

No explicit IOCs were preserved for this detection.

### Metadata

- Readiness: hunting-only
- Platform: Defender XDR
- Analytic type: hunting
- Severity recommendation: high
- MITRE ATT&CK: Defense Evasion: T1562 Impair Defenses/ T1562.001 Disable or Modify Tools (high); Impact: T1489 Service Stop (medium)

### Deployment Gates

- Do not schedule yet; validate as an analyst-led hunt first.

**Required telemetry:**
- DeviceEvents, DeviceImageLoadEvents

### KQL

```kql
let ServiceInstalls = DeviceEvents
| where ActionType == "ServiceInstalled"
| where AccountName !in ("SYSTEM", "LOCAL SERVICE", "NETWORK SERVICE") and isnotempty(AccountName)
| project ServiceInstallTime = Timestamp, DeviceId, DeviceName, AccountName, ServiceFileName = FileName, InitiatingProcess = InitiatingProcessFileName;
let SuspectDllLoads = DeviceImageLoadEvents
| where InitiatingProcessFileName in~(
    "MsMpEng.exe", "SenseCnfg.exe", "SenseIR.exe", "SenseNdr.exe",
    "CSFalconService.exe", "CSFalconContainer.exe",
    "cb.exe", "CylanceSvc.exe", "xagt.exe", "bdservicehost.exe",
    "savservice.exe", "SophosHealth.exe"
  )
| where not(ImageLoaded startswith @"C:\Windows\System32\")
| where not(ImageLoaded startswith @"C:\Windows\SysWOW64\")
| project DllLoadTime = Timestamp, DeviceId, ImageLoaded, FolderPath = tostring(split(ImageLoaded, "\\", 0)), LoadingProcessFileName = InitiatingProcessFileName, InitiatingProcessId, SHA256;
ServiceInstalls
| join kind=inner SuspectDllLoads on DeviceId
| where DllLoadTime between (ServiceInstallTime .. (ServiceInstallTime + 5m))
| project DeviceName, AccountName, ServiceFileName, InitiatingProcess, ImageLoaded, LoadingProcessFileName, SHA256, ServiceInstallTime, DllLoadTime
| order by ServiceInstallTime desc
```

### False Positives / Tuning / Risks / Caveats

**Expected false positives:**
- Legitimate software deployment tools that install services and load DLLs from non-standard paths within the correlation window.
- Security tool updates that reinstall services and reload DLLs as part of normal upgrade procedures.
- Third-party software installers running under interactive admin accounts that load DLLs from temp or staging directories.

**Tuning notes:**
- Expand the InitiatingProcessFileName list to include all security tool processes deployed in the environment.
- Adjust the 5-minute correlation window based on observed service-then-DLL timing in the environment.
- Consider adding a SHA256 join against a known-good hash list to suppress signed Microsoft or vendor DLLs.

**Risks / caveats:**
- ServiceInstalled ActionType in DeviceEvents requires Microsoft Defender for Endpoint with kernel sensor enabled; tenants without MDE P2 or with sensor gaps may see no results.
- DeviceImageLoadEvents DLL load telemetry for PPL-protected processes may be suppressed by some EDR vendors or require specific MDE sensor configuration.
- The EDR process name list is representative but not exhaustive; processes not listed will not be detected.
- Signed but anomalous BYOVSDLL variants will appear in results and require SHA256 reputation lookup to prioritize.

### Triage Runbook

**First 15 minutes:**
- Identify the host, account, service name, and DLL path from the alert; verify whether the account is a local admin, helpdesk account, or unexpected interactive user.
- Check whether the service installation and DLL load occurred within the expected 5-minute window and whether the loading process is one of the listed security tool processes.
- Review recent process tree and logon activity on the host for signs of privilege escalation, remote admin use, or prior suspicious tooling.
- Look up the DLL SHA256 and file path reputation; treat unsigned, newly seen, or temp/staging-path DLLs as suspicious until proven otherwise.

**Evidence to collect:**
- Service install event details: DeviceName, AccountName, ServiceFileName, InitiatingProcess, ServiceInstallTime.
- DLL load details: ImageLoaded, LoadingProcessFileName, SHA256, DllLoadTime, InitiatingProcessId.
- Related process lineage for the service installer and the loading process, including parent process and command line if available.
- Any nearby security alerts on the same host indicating tampering, defense evasion, or service disruption.

**Pivot points:**
- DeviceEvents for ServiceInstalled, ProcessCreated, and any termination-related actions on the same DeviceId.
- DeviceImageLoadEvents for the same DeviceId and LoadingProcessFileName around the alert time.
- DeviceFileEvents for the DLL hash or path to determine whether the file was written locally before load.
- Advanced hunting or host timeline pivots on DeviceName and InitiatingProcessSHA256 to find earlier staging activity.

**Benign explanations:**
- Legitimate software deployment or upgrade tools may install services and load DLLs during installation windows.
- Security vendor updates can reinstall services and reload components from non-standard paths.
- Interactive admin-driven application installs or repairs may create similar service-and-DLL patterns, especially in test or staging environments.

**Escalation criteria:**
- The DLL is unsigned, unknown, or matches a suspicious staging path outside Windows and Program Files.
- The initiating account is a non-admin user, a recently created account, or an account not normally used for software deployment.
- There are additional signs of EDR tampering, such as security service stoppage, disabled protection, or repeated protected-process access attempts.
- The same host shows lateral movement, credential abuse, or multiple suspicious service/DLL events in a short period.

**Containment actions:**
- Isolate the host from the network if the DLL reputation is suspicious or if there are signs of active EDR tampering.
- Disable or reset the involved account if it is not a trusted deployment/admin account and compromise is plausible.
- Preserve volatile evidence and collect the suspicious DLL and related service artifacts before remediation.
- Coordinate with endpoint security owners before restarting or repairing security services to avoid destroying evidence.

**Closure criteria:**
- The service installation is confirmed as a legitimate software deployment or vendor update and the DLL hash/path matches approved software.
- No additional suspicious activity is found on the host, and the initiating account is validated as authorized for the action.
- The DLL reputation, file origin, and process lineage are consistent with normal administrative activity.
- Any required allowlisting or tuning has been documented for the specific service, process, or path.

<br/>
---
<br/>

## Detection 2: PPLhost - Unsigned or Non-System DLL Written then Loaded by Protected Process

### Detection Opportunity

BYOVSDLL artifact pattern: a DLL file is written to disk and subsequently loaded by a process running at PPL integrity level, consistent with PPLhost dropping a custom DLL to manipulate protected process behavior.

### Intelligence Context

- Unit 42: Pushing the Boundaries of PPL: EDR Tampering via PPLhost — [https://unit42.paloaltonetworks.com/bypassing-windows-ppl-pplhost/](https://unit42.paloaltonetworks.com/bypassing-windows-ppl-pplhost/)
  - Context: PPLhost drops a vulnerable or custom DLL (BYOVSDLL) to disk before loading it into a protected process. The file write followed by image load into a PPL process is a detectable artifact of this technique.

### Search Metadata

- CVEs: Not specified
- Threat actors: Not specified
- ATT&CK tags: T1562.001, T1489, T1562
- Products: Not specified
- Platforms: Windows
- Malware: Not specified
- Tools: PPLhost
- Search tags: Windows, PPLhost, T1562.001, T1489, T1562

### Relevant IOCs

No explicit IOCs were preserved for this detection.

### Metadata

- Readiness: hunting-only
- Platform: Defender XDR
- Analytic type: hunting
- Severity recommendation: high
- MITRE ATT&CK: Defense Evasion: T1562 Impair Defenses/ T1562.001 Disable or Modify Tools (high); Impact: T1489 Service Stop (medium)

### Deployment Gates

- Do not schedule yet; validate as an analyst-led hunt first.

**Required telemetry:**
- DeviceFileEvents, DeviceImageLoadEvents

### KQL

```kql
let DllWrites = DeviceFileEvents
| where ActionType in ("FileCreated", "FileModified")
| where FileName endswith ".dll"
| where not(FolderPath startswith @"C:\Windows\System32")
| where not(FolderPath startswith @"C:\Windows\SysWOW64")
| where not(FolderPath startswith @"C:\Program Files\")
| where not(FolderPath startswith @"C:\Program Files (x86)\")
| where InitiatingProcessFileName !in~ ("TrustedInstaller.exe", "msiexec.exe", "svchost.exe")
| extend FullWrittenPath = tolower(strcat(FolderPath, "\\", FileName))
| project WriteTime = Timestamp, DeviceId, DeviceName, WrittenDll = FileName, FolderPath, FullWrittenPath, SHA256, WriterProcess = InitiatingProcessFileName, InitiatingProcessAccountName;
let DllLoads = DeviceImageLoadEvents
| where InitiatingProcessFileName in~(
    "MsMpEng.exe", "SenseCnfg.exe", "SenseIR.exe", "SenseNdr.exe",
    "CSFalconService.exe", "CSFalconContainer.exe",
    "cb.exe", "CylanceSvc.exe", "xagt.exe", "bdservicehost.exe",
    "savservice.exe", "SophosHealth.exe"
  )
| where not(ImageLoaded startswith @"C:\Windows\System32\")
| where not(ImageLoaded startswith @"C:\Windows\SysWOW64\")
| where not(ImageLoaded startswith @"C:\Program Files\")
| extend NormalizedImageLoaded = tolower(ImageLoaded)
| project LoadTime = Timestamp, DeviceId, ImageLoaded, NormalizedImageLoaded, LoadingProcess = InitiatingProcessFileName;
DllWrites
| join kind=inner DllLoads on DeviceId
| where NormalizedImageLoaded == FullWrittenPath
| where LoadTime between (WriteTime .. (WriteTime + 10m))
| project DeviceName, WriterProcess, InitiatingProcessAccountName, WrittenDll, FolderPath, SHA256, LoadingProcess, ImageLoaded, WriteTime, LoadTime
| order by WriteTime desc
```

### False Positives / Tuning / Risks / Caveats

**Expected false positives:**
- Software installers that write DLLs to staging directories and then load them during installation.
- Application self-update mechanisms that write and reload DLLs from non-standard paths.
- Development or testing environments where DLLs are frequently written and loaded from working directories.

**Tuning notes:**
- Expand the LoadingProcess EDR list to include all security tool processes in the environment.
- Add known software deployment tool process names to the WriterProcess exclusion list to reduce installer noise.
- Consider joining SHA256 against a threat intelligence watchlist to auto-prioritize known-bad DLL hashes.

**Risks / caveats:**
- DeviceFileEvents SHA256 field may be empty for FileModified events depending on MDE sensor version and file size thresholds.
- DeviceImageLoadEvents coverage for PPL-protected process image loads depends on MDE kernel sensor depth and may not surface all loads.
- Path normalization using tolower may still miss matches if FolderPath in DeviceFileEvents uses short path notation or symlinks.
- Signed BYOVSDLL variants will appear in results and require SHA256 reputation lookup to distinguish from malicious drops.

### Triage Runbook

**First 15 minutes:**
- Validate the write-to-load sequence on the same host and confirm the load occurred within the expected 10-minute window.
- Inspect the writer process, initiating account, and folder path; prioritize DLLs written outside Windows, Program Files, and known installer locations.
- Check whether the loading process is a security tool process and whether the DLL path exactly matches the written file path.
- Assess the DLL hash and file metadata for novelty, unsigned status, and any known malicious reputation.

**Evidence to collect:**
- DeviceFileEvents details: WrittenDll, FolderPath, FullWrittenPath, SHA256, WriterProcess, InitiatingProcessAccountName, WriteTime.
- DeviceImageLoadEvents details: ImageLoaded, LoadingProcess, LoadTime, and the protected process name.
- File origin and creation context, including whether the DLL was created or modified by a script, installer, or unusual parent process.
- Any related alerts or telemetry showing service creation, privilege escalation, or security tool interference on the same host.

**Pivot points:**
- DeviceFileEvents for the same DeviceId and SHA256 to find other copies or earlier writes of the DLL.
- DeviceImageLoadEvents for the same ImageLoaded path or SHA256 across other hosts to determine spread or reuse.
- DeviceEvents for service installation, process creation, or termination activity around the write/load window.
- Host timeline pivots on DeviceName and WriterProcess to identify the parent process and any preceding staging activity.

**Benign explanations:**
- Software installers may write DLLs to staging directories and load them during installation or repair workflows.
- Application self-update mechanisms can drop and reload DLLs from temporary paths.
- Development, testing, or packaging environments may legitimately create and load DLLs outside standard system directories.

**Escalation criteria:**
- The DLL is unsigned, newly observed, or has a suspicious hash/path combination.
- The writer process or account is not associated with approved software deployment or endpoint management.
- The protected process is a security product and there are concurrent signs of tampering, service disruption, or defense evasion.
- The same DLL or hash appears on multiple hosts or is associated with other suspicious activity.

**Containment actions:**
- Isolate the host if the DLL is suspicious or if the protected process is an EDR/security tool being manipulated.
- Quarantine or preserve the DLL and related artifacts for analysis before remediation.
- Disable or reset the account used to write the DLL if it is not an approved deployment account and compromise is likely.
- Engage endpoint security owners to verify whether the protected process was impacted and whether protection needs restoration.

**Closure criteria:**
- The DLL is verified as a legitimate component from an approved vendor or deployment process.
- The file hash, path, and writer process match known-good software behavior and no other suspicious activity is present.
- The protected process load is explained by a documented update, repair, or maintenance workflow.
- Any necessary tuning or allowlisting has been recorded for the specific writer process, path, or hash.

<br/>
---
<br/>

## Detection 3: PPLhost - Process Open or Terminate Action Targeting EDR Processes from Unexpected Parent

### Detection Opportunity

EDR tampering via PPL manipulation: a non-system or unexpected process attempts to open or terminate a known EDR security tool process, consistent with PPLhost-style protected process abuse.

### Intelligence Context

- Unit 42: Pushing the Boundaries of PPL: EDR Tampering via PPLhost — [https://unit42.paloaltonetworks.com/bypassing-windows-ppl-pplhost/](https://unit42.paloaltonetworks.com/bypassing-windows-ppl-pplhost/)
  - Context: PPLhost tampers with EDR by manipulating protected processes. EDR tampering is high-fidelity when targeting known security tool process names from non-system or unexpected parent processes, with low false positive risk given the specificity of target processes.

### Search Metadata

- CVEs: Not specified
- Threat actors: Not specified
- ATT&CK tags: T1562.001, T1489, T1562
- Products: Not specified
- Platforms: Windows
- Malware: Not specified
- Tools: PPLhost
- Search tags: Windows, PPLhost, T1562.001, T1489, T1562

### Relevant IOCs

No explicit IOCs were preserved for this detection.

### Metadata

- Readiness: hunting-only
- Platform: Defender XDR
- Analytic type: scheduled_rule
- Severity recommendation: high
- MITRE ATT&CK: Defense Evasion: T1562 Impair Defenses/ T1562.001 Disable or Modify Tools (high); Impact: T1489 Service Stop (medium)

### Deployment Gates

- Do not schedule yet; validate as an analyst-led hunt first.
- Defender for Endpoint file-event coverage must be confirmed on the target host population.

**Required telemetry:**
- DeviceEvents

### KQL

```kql
let EDRProcesses = dynamic([
    "MsMpEng.exe", "SenseCnfg.exe", "SenseIR.exe", "SenseNdr.exe",
    "CSFalconService.exe", "CSFalconContainer.exe",
    "cb.exe", "CylanceSvc.exe", "xagt.exe", "bdservicehost.exe",
    "savservice.exe", "SophosHealth.exe"
]);
let SystemProcesses = dynamic([
    "services.exe", "wininit.exe", "smss.exe", "lsass.exe",
    "svchost.exe", "csrss.exe"
]);
DeviceEvents
| where ActionType in ("OpenProcess", "ProcessTerminated", "TerminateProcess")
| where FileName in~(EDRProcesses)
| where InitiatingProcessFileName !in~(EDRProcesses)
| where InitiatingProcessFileName !in~(SystemProcesses)
| where AccountName !in ("SYSTEM", "LOCAL SERVICE", "NETWORK SERVICE") or InitiatingProcessFileName !in~(SystemProcesses)
| project Timestamp, DeviceId, DeviceName, ActionType, TargetProcess = FileName, InitiatingProcess = InitiatingProcessFileName, InitiatingProcessId, InitiatingProcessSHA256, AccountName, ProcessId
| order by Timestamp desc
```

### False Positives / Tuning / Risks / Caveats

**Expected false positives:**
- EDR self-update or watchdog processes that open or restart their own service processes.
- Legitimate IT administration tools (e.g., Process Explorer, Sysinternals) used by administrators that open handles to security processes.
- Antivirus or EDR orchestration services that monitor peer security tool health.

**Tuning notes:**
- Run as a hunting query first and review InitiatingProcessFileName values to build an allowlist of legitimate orchestration processes before scheduling.
- Add EDR vendor update and watchdog process names to the SystemProcesses exclusion list after baselining.
- If OpenProcess events are absent in the tenant, remove that ActionType from the filter and rely on ProcessTerminated and TerminateProcess only.

**Risks / caveats:**
- OpenProcess ActionType in DeviceEvents is not universally available in MDE tenants; it requires advanced kernel sensor telemetry that may not be enabled or licensed.
- ProcessTerminated ActionType reflects the process exiting, not an external termination attempt; TerminateProcess is the correct ActionType for external kill attempts but availability varies by MDE sensor version.
- OpenProcess ActionType availability must be confirmed in the tenant before relying on this detection for that action class.
- The EDRProcesses list must be updated to reflect all security tools deployed in the environment; unlisted EDR processes will not be protected by this detection.

### Triage Runbook

**First 15 minutes:**
- Identify the target EDR process, the initiating process, and the account involved; confirm the initiator is not a known system or EDR maintenance process.
- Check whether the action was OpenProcess, ProcessTerminated, or TerminateProcess and whether it occurred repeatedly or across multiple security processes.
- Review the process tree and recent logons to determine how the initiating process was launched and whether it came from an unusual parent or remote session.
- Look for concurrent signs of endpoint protection disruption, service failures, or suspicious administrative activity on the same host.

**Evidence to collect:**
- Alert fields: TargetProcess, InitiatingProcess, InitiatingProcessId, InitiatingProcessSHA256, AccountName, ProcessId, Timestamp.
- Process lineage for the initiating process, including parent process and command line if available.
- Any related security service stop, crash, or disable events on the same host.
- Host timeline evidence showing whether the target process was actually terminated or only opened.

**Pivot points:**
- DeviceEvents for OpenProcess, ProcessTerminated, TerminateProcess, and related process creation on the same DeviceId.
- DeviceEvents or DeviceProcessEvents equivalents, if available, to reconstruct the full process tree around the alert time.
- DeviceImageLoadEvents and DeviceFileEvents for the initiating process hash to identify dropped tooling or staged components.
- Cross-host pivots on InitiatingProcessSHA256 to see whether the same binary is used elsewhere.

**Benign explanations:**
- Legitimate EDR self-update, watchdog, or orchestration activity may open or restart security processes.
- Authorized administrative tools such as Sysinternals utilities may interact with security processes during troubleshooting.
- Security products may monitor peer processes for health checks, causing benign handle-open activity.

**Escalation criteria:**
- The initiating process is unknown, unsigned, or launched from a user-writable or temporary directory.
- The account is non-system and not an approved admin or endpoint management account.
- The target process is a core security product and there is evidence of repeated access attempts or successful termination.
- There are additional indicators of compromise such as persistence, credential theft, or disabled security controls.

**Containment actions:**
- Isolate the host if the action appears malicious or if the security process was terminated or disabled.
- Suspend or disable the initiating account if it is not authorized and compromise is plausible.
- Preserve the initiating binary and process artifacts for forensic review before cleanup.
- Coordinate with endpoint security operations to restore protection only after evidence is captured.

**Closure criteria:**
- The initiating process is confirmed as an approved EDR, IT admin, or maintenance tool.
- The action is determined to be benign monitoring or self-update behavior with no evidence of tampering.
- No security process was actually terminated, or the termination was part of a documented maintenance event.
- The alert has been tuned with an allowlist or exception for the verified legitimate initiator.

<br/>
---
<br/>

## Detection 4: CyberAv3ngers - Inbound Connections to ICS Protocol Ports from External IPs

### Detection Opportunity

Internet-exposed ICS devices in water and wastewater sectors receiving inbound connections on industrial control protocol ports from external IP addresses, consistent with CyberAv3ngers targeting patterns.

### Intelligence Context

- Unit 42: The Evolution of CyberAv3ngers Water and Wastewater Systems Targeting — [https://unit42.paloaltonetworks.com/cyberav3ngers-ics-attacks/](https://unit42.paloaltonetworks.com/cyberav3ngers-ics-attacks/)
  - Context: CyberAv3ngers conducts campaigns targeting internet-exposed industrial control systems in water and wastewater sectors. Detection is anchored on inbound connections to known ICS protocol ports from external sources as the most observable artifact available without OT-native tooling.

### Search Metadata

- CVEs: Not specified
- Threat actors: CyberAv3ngers
- ATT&CK tags: T0886, T0842
- Products: Not specified
- Platforms: ICS
- Malware: Not specified
- Tools: Not specified
- Search tags: CyberAv3ngers, ICS, T0886, T0842

### Relevant IOCs

No explicit IOCs were preserved for this detection.

### Metadata

- Readiness: requires environment mapping
- Platform: Microsoft Sentinel
- Analytic type: watchlist
- Severity recommendation: high
- MITRE ATT&CK: Initial Access: T0886 Internet Accessible Device (high); Reconnaissance: T0842 Network Service Scanning (medium)

### Deployment Gates

- Environment-specific telemetry or field mapping must be resolved for Microsoft Sentinel: CommonSecurityLog before scheduling.

**Required telemetry:**
- CommonSecurityLog

### KQL

```kql
let ICSPorts = dynamic([502, 102, 44818, 20000, 2404]);
let RFC1918Prefixes = dynamic([
    "10.", "172.16.", "172.17.", "172.18.", "172.19.",
    "172.20.", "172.21.", "172.22.", "172.23.", "172.24.",
    "172.25.", "172.26.", "172.27.", "172.28.", "172.29.",
    "172.30.", "172.31.", "192.168.", "100.64."
]);
CommonSecurityLog
| where DestinationPort in (ICSPorts)
| where not(SourceIP has_any (RFC1918Prefixes))
| where not(SourceIP startswith "127.")
| where not(SourceIP startswith "169.254.")
| where isnotempty(SourceIP)
| summarize ConnectionCount = count(), FirstSeen = min(TimeGenerated), LastSeen = max(TimeGenerated)
    by SourceIP, DestinationIP, DestinationPort, DeviceName, DeviceVendor, DeviceProduct, Protocol, Action
| order by ConnectionCount desc
```

### False Positives / Tuning / Risks / Caveats

**Expected false positives:**
- Legitimate vendor remote access sessions to ICS devices over standard ICS ports if vendor IPs are not excluded.
- Security researchers or authorized penetration testers scanning ICS port ranges.
- Misconfigured internal devices with public IP assignments that appear as external sources.

**Tuning notes:**
- Confirm DestinationPort is populated in CommonSecurityLog by running a count of records with non-null DestinationPort before relying on this query.
- Add known vendor maintenance source IPs to an exclusion list using a Sentinel watchlist joined on SourceIP.
- Extend the ICSPorts list with environment-specific OT protocol ports such as BACnet (47808), EtherNet/IP UDP (2222), or OPC-UA (4840) if relevant to the OT environment.

**Risks / caveats:**
- CommonSecurityLog requires a CEF-compatible firewall or network appliance connector configured to forward logs from OT network segments; without this connector the table will be empty or will not contain OT-adjacent traffic.
- DestinationPort field population depends on the firewall vendor and CEF mapping; some appliances map port data to DeviceCustomNumber fields instead of DestinationPort.
- SourceIP and DestinationIP field names are standard CEF but may be remapped in some connector configurations to SourceAddress and DestinationAddress.
- Without an OT asset inventory, DestinationIP values cannot be automatically confirmed as ICS devices; analyst cross-reference is required.

### Triage Runbook

**First 15 minutes:**
- Identify the destination asset, destination port, source IP, protocol, and firewall device that generated the log.
- Confirm whether the destination is an OT/ICS device and whether the source IP is external, vendor-owned, or a known maintenance endpoint.
- Check whether the connection pattern is a single session, repeated attempts, or a burst across multiple ICS ports.
- Notify OT/network stakeholders immediately if the destination is a production control asset and the source is not recognized.

**Evidence to collect:**
- Connection summary: SourceIP, DestinationIP, DestinationPort, Protocol, Action, DeviceName, DeviceVendor, DeviceProduct, FirstSeen, LastSeen, ConnectionCount.
- Asset context for the destination, including whether it is internet-exposed, production, test, or vendor-managed.
- Any firewall or IDS logs showing payload, session duration, or repeated attempts from the same source.
- Change windows, vendor maintenance schedules, or approved remote access records for the affected asset.

**Pivot points:**
- CommonSecurityLog for the same SourceIP, DestinationIP, and DestinationPort over a wider time range.
- CommonSecurityLog for other destination ports from the same SourceIP to determine whether this is broad scanning.
- OT asset inventory or CMDB to validate whether the destination IP is an ICS device and what service should be listening.
- Firewall or IDS logs from the same DeviceName to see whether the source was blocked, allowed, or retried.

**Benign explanations:**
- Authorized vendor remote support may connect to ICS services during maintenance windows.
- Internal testing or security assessments may generate similar traffic if the source IP is not yet allowlisted.
- Misconfigured devices or NAT scenarios can make internal or partner traffic appear external if address translation is not documented.

**Escalation criteria:**
- The source IP is unknown, foreign, or associated with repeated probing across multiple ICS ports or assets.
- The destination is a production OT asset with no approved remote access window or vendor ticket.
- There are signs of exploitation attempts, repeated connection failures, or follow-on traffic to additional OT hosts.
- The activity affects a critical water/wastewater control system or coincides with operational anomalies.

**Containment actions:**
- Block the source IP at the perimeter or OT boundary if the traffic is unauthorized or clearly malicious.
- Disable or restrict exposed ICS services on the destination asset if operationally safe and approved by OT owners.
- Engage OT operations immediately to validate process impact and determine whether the asset should be segmented or taken offline.
- Preserve firewall and IDS logs for incident response and potential law enforcement or regulatory reporting.

**Closure criteria:**
- The source is confirmed as an approved vendor, maintenance endpoint, or authorized security test.
- The destination asset is verified as non-production or intentionally exposed for a documented reason.
- No suspicious follow-on activity is observed and the traffic pattern matches expected maintenance behavior.
- Any required allowlist entries or OT exposure remediation steps have been completed and documented.

<br/>
---
<br/>

## Recommended Next Actions

### Pre-Deployment Checklist by Dependency Type

**Schema / correlation keys:**
- PPLhost - Service Installation Followed by DLL Load into Protected Process Space: Do not schedule yet; validate as an analyst-led hunt first.
- PPLhost - Unsigned or Non-System DLL Written then Loaded by Protected Process: Do not schedule yet; validate as an analyst-led hunt first.
- PPLhost - Process Open or Terminate Action Targeting EDR Processes from Unexpected Parent: Do not schedule yet; validate as an analyst-led hunt first.

**Other deployment dependency:**
- PPLhost - Process Open or Terminate Action Targeting EDR Processes from Unexpected Parent: Defender for Endpoint file-event coverage must be confirmed on the target host population.

**Telemetry availability:**
- CyberAv3ngers - Inbound Connections to ICS Protocol Ports from External IPs: Environment-specific telemetry or field mapping must be resolved for Microsoft Sentinel: CommonSecurityLog before scheduling.

**Shared-table notes:**
- DeviceEvents: shared by PPLhost - Service Installation Followed by DLL Load into Protected Process Space; PPLhost - Process Open or Terminate Action Targeting EDR Processes from Unexpected Parent
- DeviceImageLoadEvents: shared by PPLhost - Service Installation Followed by DLL Load into Protected Process Space; PPLhost - Unsigned or Non-System DLL Written then Loaded by Protected Process

### Sequenced Deployment Plan

1. Resolve environment-mapping detections next: CyberAv3ngers - Inbound Connections to ICS Protocol Ports from External IPs.
2. Keep hunting-only detections in analyst-led mode until their promotion criteria are met: PPLhost - Service Installation Followed by DLL Load into Protected Process Space; PPLhost - Unsigned or Non-System DLL Written then Loaded by Protected Process; PPLhost - Process Open or Terminate Action Targeting EDR Processes from Unexpected Parent.

### Hunting Agenda and Promotion Criteria

- PPLhost - Service Installation Followed by DLL Load into Protected Process Space: Do not schedule yet; validate as an analyst-led hunt first.; prove correlation keys join correctly on real tenant telemetry.
- PPLhost - Unsigned or Non-System DLL Written then Loaded by Protected Process: Do not schedule yet; validate as an analyst-led hunt first.; baseline expected benign activity and define an alert-volume threshold; prove correlation keys join correctly on real tenant telemetry.
- PPLhost - Process Open or Terminate Action Targeting EDR Processes from Unexpected Parent: Do not schedule yet; validate as an analyst-led hunt first..
- CyberAv3ngers - Inbound Connections to ICS Protocol Ports from External IPs: Environment-specific telemetry or field mapping must be resolved for Microsoft Sentinel: CommonSecurityLog before scheduling.; baseline expected benign activity and define an alert-volume threshold; prove correlation keys join correctly on real tenant telemetry.

### Unique Blind Spot Callout

No unique blind spot was isolated beyond the detection-specific gates above.

<br/>
---
<br/>

_Generated by DevSecOpsDadAttack threat intelligence and detection engineering. Validate detections before deployment._
