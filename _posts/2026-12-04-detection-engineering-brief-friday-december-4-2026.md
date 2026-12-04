---
layout: post
title: "Detection Engineering Brief - Friday, December 4, 2026"
subtitle: "Threat intelligence translated into detection engineering action."
date: 2026-12-04
author: DevSecOpsDad
tags:
  - detection-engineering
  - kql
  - Q-Dir
  - DesktopOK
  - Windows
  - Python
  - T1059
  - email security gateways
  - corporate email
  - T1071
  - T1547.001
  - T1053.005
  - T1547
  - T1053
---

## Detection Engineering Summary

This brief produced 3 detection candidates.

2 production candidates, 1 hunting-only, 0 require environment mapping, and 0 rejected.

3 detections include KQL. 2 include ATT&CK mappings. 3 include triage guidance.

Search metadata extracted for this run includes: Q-Dir, DesktopOK, Windows, Python, T1059, email security gateways, corporate email, T1071, T1547.001, T1053.005, T1547, T1053.

No explicit IOCs were preserved for this run.

Deployment blockers or scheduling gates were identified for: Python Backdoor Establishing Outbound Connection with Concurrent Persistence Artifact.

Detection candidates were derived from recent cybersecurity reporting, operational threat research, RSS intelligence feeds, and related detection engineering sources.

<br/>
---
<br/>

## Detection 1: SoftwareOK Installer Spawning Python Interpreter

### Detection Opportunity

Tampered Q-Dir or DesktopOK installer process spawning a Python interpreter child process

### Intelligence Context

- Microsoft Security Blog: Unpacking the SoftwareOK attack chain: A Python RAT and native backdoor — [https://www.microsoft.com/en-us/security/blog/2026/12/02/unpacking-the-softwareok-attack-chain-a-python-rat-and-native-backdoor/](https://www.microsoft.com/en-us/security/blog/2026/12/02/unpacking-the-softwareok-attack-chain-a-python-rat-and-native-backdoor/)
  - Context: Microsoft investigated tampered Q-Dir and DesktopOK installers that deployed Python-based backdoors. The attack chain involved installer processes spawning Python interpreters to establish persistent remote access on Windows devices.

### Search Metadata

- CVEs: Not specified
- Threat actors: Not specified
- ATT&CK tags: T1059, T1071, T1547.001, T1053.005, T1547, T1053
- Products: Q-Dir, DesktopOK
- Platforms: Windows, Python
- Malware: Not specified
- Tools: Not specified
- Search tags: Q-Dir, DesktopOK, Windows, Python, T1059, T1071, T1547.001, T1053.005, T1547, T1053

### Relevant IOCs

No explicit IOCs were preserved for this detection.

### Metadata

- Readiness: production candidate
- Platform: Defender XDR
- Analytic type: scheduled_rule
- Severity recommendation: high
- MITRE ATT&CK: command-and-control: T1071 Application Layer Protocol (low); persistence: T1547 Boot or Logon Autostart Execution/ T1547.001 Registry Run Keys / Startup Folder (high); persistence: T1053 Scheduled Task/Job/ T1053.005 Scheduled Task (high)

### Deployment Gates

- No gate-level deployment blockers identified.

**Required telemetry:**
- DeviceProcessEvents

### KQL

```kql
DeviceProcessEvents
| where Timestamp > ago(7d)
| where FileName in~ ("python.exe", "pythonw.exe")
| where (
    InitiatingProcessFileName contains "Q-Dir"
    or InitiatingProcessFileName contains "DesktopOK"
    or InitiatingProcessFileName contains "qdir"
    or InitiatingProcessFileName contains "desktopok"
    or InitiatingProcessCommandLine contains "Q-Dir"
    or InitiatingProcessCommandLine contains "DesktopOK"
    or InitiatingProcessCommandLine contains "qdir"
    or InitiatingProcessCommandLine contains "desktopok"
  )
| project
    Timestamp,
    DeviceName,
    DeviceId,
    ParentProcess = InitiatingProcessFileName,
    ParentFolderPath = InitiatingProcessFolderPath,
    ParentCommandLine = InitiatingProcessCommandLine,
    GrandparentProcess = InitiatingProcessParentFileName,
    ChildProcess = FileName,
    ChildFolderPath = FolderPath,
    ChildCommandLine = ProcessCommandLine
| order by Timestamp desc
```

### False Positives / Tuning / Risks / Caveats

**Expected false positives:**
- Developer or QA machines where SoftwareOK tools are tested alongside Python tooling in the same session.
- Automated software packaging pipelines that invoke SoftwareOK installers and Python scripts in sequence.
- Renamed or versioned installer filenames that do not contain the expected substrings and therefore do not match.

**Tuning notes:**
- Expand FileName filter to include python3.exe or other interpreter variants if observed in the environment.
- Add an exclusion for known developer or packaging hosts using a DeviceName not in (...) clause after baselining.
- Reduce lookback to 1d for high-volume environments to limit result set size.

**Risks / caveats:**
- Embedded or renamed Python interpreters (e.g., python3.exe, _python.exe) will not be caught by the FileName filter.
- Versioned installer filenames that do not contain the expected substrings will be missed; review actual installer naming conventions in the environment.
- A 7-day lookback may miss detections on devices with infrequent log ingestion; adjust based on ingestion latency.

### Triage Runbook

**First 15 minutes:**
- Confirm the parent process is a SoftwareOK installer or updater and not a known software deployment tool or packaging workflow.
- Check the child python.exe/pythonw.exe path; treat execution from temp, downloads, user profile, or other non-standard locations as suspicious.
- Review the grandparent process and command line to see whether the installer was launched from a browser, email attachment, or script rather than an approved software source.
- Look for immediate follow-on activity from the same host such as registry run key creation, scheduled task creation, or outbound connections from Python.
- If the host is a developer or QA machine, verify whether this exact installer/Python sequence is expected in that environment before closing.

**Evidence to collect:**
- Parent process name, folder path, and full command line for the SoftwareOK installer.
- Child python.exe/pythonw.exe folder path and command line, including any script path or encoded arguments.
- Grandparent process name and command line to identify the original execution source.
- Any registry or scheduled task activity from the same host within the same time window.
- Any network connections initiated by the Python process, including remote IP, domain, and port if available.

**Pivot points:**
- DeviceProcessEvents for the same DeviceId around the alert time to find additional child processes spawned by the installer or Python.
- DeviceRegistryEvents for the same DeviceId to check for Run/RunOnce or service-related persistence writes.
- DeviceNetworkEvents for the same DeviceId to identify outbound connections from python.exe/pythonw.exe.
- DeviceFileEvents if available to look for dropped scripts, archives, or installer artifacts in user-writable paths.

**Benign explanations:**
- A legitimate SoftwareOK installer was used on a test or packaging machine that also runs Python tooling.
- An IT deployment or software packaging workflow launched the installer and then invoked Python as part of automation.
- A renamed or versioned installer matched the substring logic even though it was a benign installer build.

**Escalation criteria:**
- Python is running from a user-writable, temp, or otherwise non-standard directory.
- The same host shows registry run key creation, scheduled task creation, or other persistence shortly after the installer launch.
- The Python process makes outbound connections to unfamiliar infrastructure or the host shows additional suspicious child processes.
- The installer source is untrusted, came from a browser/download path, or the file hash/signature cannot be validated.

**Containment actions:**
- Isolate the host from the network if Python is executing from an unexpected path and there is any sign of persistence or outbound C2.
- Terminate the suspicious python.exe/pythonw.exe process if it is confirmed to be attacker-launched and not required for business operations.
- Quarantine the installer file and preserve it for malware analysis before removal if possible.
- Reset credentials used on the host if there is evidence of interactive compromise or follow-on remote access.

**Closure criteria:**
- The installer source is validated as legitimate and the Python child process is expected for that workflow.
- No suspicious persistence, network activity, or additional malicious child processes are found on the host.
- The Python executable path and command line match an approved software deployment or QA process.
- Any suspicious installer artifact has been reviewed and ruled benign by endpoint and software distribution owners.

<br/>
---
<br/>

## Detection 2: Python Backdoor Establishing Outbound Connection with Concurrent Persistence Artifact

### Detection Opportunity

Python interpreter making outbound network connections while simultaneously creating registry run keys or scheduled tasks for persistence

### Intelligence Context

- Microsoft Security Blog: Unpacking the SoftwareOK attack chain: A Python RAT and native backdoor — [https://www.microsoft.com/en-us/security/blog/2026/12/02/unpacking-the-softwareok-attack-chain-a-python-rat-and-native-backdoor/](https://www.microsoft.com/en-us/security/blog/2026/12/02/unpacking-the-softwareok-attack-chain-a-python-rat-and-native-backdoor/)
  - Context: The Python-based backdoor deployed via tampered SoftwareOK installers enabled persistent remote access on Windows devices. This implies the Python process both communicated outbound to attacker infrastructure and established a persistence mechanism such as a registry run key or scheduled task.

### Search Metadata

- CVEs: Not specified
- Threat actors: Not specified
- ATT&CK tags: T1059, T1071, T1547.001, T1053.005, T1547, T1053
- Products: Q-Dir, DesktopOK
- Platforms: Windows, Python
- Malware: Not specified
- Tools: Not specified
- Search tags: Q-Dir, DesktopOK, Windows, Python, T1059, T1071, T1547.001, T1053.005, T1547, T1053

### Relevant IOCs

No explicit IOCs were preserved for this detection.

### Metadata

- Readiness: hunting-only
- Platform: Defender XDR
- Analytic type: hunting
- Severity recommendation: high
- MITRE ATT&CK: command-and-control: T1071 Application Layer Protocol (low); persistence: T1547 Boot or Logon Autostart Execution/ T1547.001 Registry Run Keys / Startup Folder (high); persistence: T1053 Scheduled Task/Job/ T1053.005 Scheduled Task (high)

### Deployment Gates

- Do not schedule yet; validate as an analyst-led hunt first.

**Required telemetry:**
- DeviceNetworkEvents, DeviceRegistryEvents, DeviceProcessEvents

### KQL

```kql
let LookbackWindow = 7d;
let CorrelationWindowMinutes = 30;
let PrivateIPPattern = dynamic(["10.", "172.16.", "172.17.", "172.18.", "172.19.", "172.20.", "172.21.", "172.22.", "172.23.", "172.24.", "172.25.", "172.26.", "172.27.", "172.28.", "172.29.", "172.30.", "172.31.", "192.168.", "127.", "169.254."]);
let PythonNetworkEvents =
    DeviceNetworkEvents
    | where Timestamp > ago(LookbackWindow)
    | where InitiatingProcessFileName in~ ("python.exe", "pythonw.exe")
    | where ActionType == "ConnectionSuccess"
    | where not(RemoteIP has_any (PrivateIPPattern))
    | project
        DeviceId,
        DeviceName,
        NetworkTimestamp = Timestamp,
        RemoteIP,
        RemotePort,
        RemoteUrl,
        PythonFolderPath = InitiatingProcessFolderPath,
        PythonCommandLine = InitiatingProcessCommandLine;
let PythonRegistryPersistence =
    DeviceRegistryEvents
    | where Timestamp > ago(LookbackWindow)
    | where InitiatingProcessFileName in~ ("python.exe", "pythonw.exe")
    | where RegistryKey has_any (
        "\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run",
        "\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\RunOnce",
        "\\SYSTEM\\CurrentControlSet\\Services"
      )
    | where ActionType in ("RegistryValueSet", "RegistryKeyCreated")
    | project
        DeviceId,
        DeviceName,
        PersistenceTimestamp = Timestamp,
        PersistenceType = "RegistryRunKey",
        PersistenceDetail = RegistryKey,
        RegistryValueName,
        RegistryValueData,
        PersistenceCommandLine = InitiatingProcessCommandLine;
let PythonSchedTaskPersistence =
    DeviceProcessEvents
    | where Timestamp > ago(LookbackWindow)
    | where InitiatingProcessFileName in~ ("python.exe", "pythonw.exe")
    | where FileName =~ "schtasks.exe"
    | where ProcessCommandLine has_any ("/create", "-create")
    | project
        DeviceId,
        DeviceName,
        PersistenceTimestamp = Timestamp,
        PersistenceType = "ScheduledTask",
        PersistenceDetail = ProcessCommandLine,
        RegistryValueName = "",
        RegistryValueData = "",
        PersistenceCommandLine = InitiatingProcessCommandLine;
let AllPersistence = union PythonRegistryPersistence, PythonSchedTaskPersistence;
PythonNetworkEvents
| join kind=inner AllPersistence on DeviceId
| where abs(datetime_diff('minute', NetworkTimestamp, PersistenceTimestamp)) <= CorrelationWindowMinutes
| extend TimeDeltaMinutes = abs(datetime_diff('minute', NetworkTimestamp, PersistenceTimestamp))
| project
    DeviceId,
    DeviceName,
    NetworkTimestamp,
    PersistenceTimestamp,
    TimeDeltaMinutes,
    RemoteIP,
    RemotePort,
    RemoteUrl,
    PersistenceType,
    PersistenceDetail,
    RegistryValueName,
    RegistryValueData,
    PythonFolderPath,
    PythonCommandLine,
    PersistenceCommandLine
| order by NetworkTimestamp desc
```

### False Positives / Tuning / Risks / Caveats

**Expected false positives:**
- Developer machines where Python scripts legitimately make outbound API calls and also write to registry for configuration.
- CI/CD agents running Python-based deployment scripts that touch registry and make outbound calls in the same window.
- Python package managers (pip) that connect to PyPI and write registry entries during installation.

**Tuning notes:**
- Add InitiatingProcessId correlation between the network and registry arms if the environment surfaces consistent process IDs to eliminate cross-instance false correlations.
- Narrow RegistryKey paths to specific subkeys confirmed from malware analysis to reduce noise from legitimate Python registry writes.
- Add a DeviceName exclusion list for known developer or CI/CD hosts after baselining.
- Consider reducing LookbackWindow to 1d when running as a recurring hunt to limit result volume.

**Risks / caveats:**
- DeviceRegistryEvents ActionType values 'RegistryValueSet' and 'RegistryKeyCreated' must be confirmed as available in the tenant's Defender XDR schema; some tenants on older sensor versions may not emit RegistryKeyCreated.
- The cross-join on DeviceId without a process ID constraint means network events from one python.exe instance may correlate with persistence events from a different python.exe instance on the same device.
- The 30-minute correlation window is arbitrary; if the malware staggers C2 and persistence by more than 30 minutes the detection will miss it.
- The private IP exclusion list covers common RFC1918 ranges but does not cover all IANA-reserved blocks such as 100.64.0.0/10.

### Triage Runbook

**First 15 minutes:**
- Validate that the Python process is not a sanctioned automation, packaging, or developer workload on this host.
- Review the Python folder path and command line; prioritize cases where python.exe/pythonw.exe runs from temp, downloads, user profile, or other non-standard locations.
- Inspect the correlated network event for remote IP, domain, and port; treat unknown external destinations as suspicious.
- Inspect the persistence artifact details to determine whether the host wrote a Run/RunOnce key, service entry, or created a scheduled task.
- Check whether the same host has additional suspicious process activity, especially browser-launched installers, script interpreters, or credential access behavior.

**Evidence to collect:**
- Python process path, command line, and parent process lineage.
- Remote IP, remote URL, and port for the outbound connection, plus any repeated destinations.
- Registry key path, value name, and value data for the persistence artifact.
- Scheduled task name or command line if the persistence arm is task-based.
- Timestamps for both the network and persistence events to confirm the correlation window and sequence.

**Pivot points:**
- DeviceNetworkEvents for the same DeviceId to find other outbound connections from python.exe/pythonw.exe.
- DeviceRegistryEvents for the same DeviceId to enumerate all Run/RunOnce/service-related writes by Python.
- DeviceProcessEvents for the same DeviceId to identify task creation, script execution, or installer lineage.
- DeviceFileEvents to look for dropped scripts, payloads, or modified startup artifacts on the host.

**Benign explanations:**
- A developer or CI/CD host ran Python scripts that legitimately contacted external services and wrote configuration to the registry.
- A Python-based installer or updater performed normal outbound checks and created a legitimate startup entry.
- A package manager or automation script connected to the internet and wrote registry settings in the same time window without malicious intent.

**Escalation criteria:**
- The Python process is running from a suspicious path and the remote destination is not a known business service.
- The persistence artifact is in a Run/RunOnce key, service path, or scheduled task that is not approved for the host.
- The host shows repeated outbound connections, additional payload execution, or evidence of lateral movement.
- The same user or device has multiple alerts indicating installer abuse, script execution, or persistence creation.

**Containment actions:**
- Isolate the host if the Python process is untrusted and persistence is confirmed or strongly suspected.
- Block the remote IP/domain at network controls if it is clearly malicious and not business-related.
- Terminate the Python process and remove the persistence artifact after preserving evidence.
- Reset affected user credentials and review any tokens or sessions used on the host if compromise is likely.

**Closure criteria:**
- The Python process is confirmed as a legitimate business or developer workflow and the persistence artifact is approved.
- The remote destination is validated as a sanctioned service and no other suspicious activity is present.
- No additional malicious processes, persistence mechanisms, or suspicious file drops are found on the host.
- The alert correlation is explained by benign automation and documented by the system owner.

<br/>
---
<br/>

## Detection 3: Inbox Forwarding Rule Created to Route External Consumer Email to Corporate Mailbox

### Detection Opportunity

Automated inbox forwarding rule created to re-send personal or external consumer email into a corporate mailbox, enabling phishing bypass of secure email gateways

### Intelligence Context

- Unit 42: The Risk of Consumer-to-Corporate Re-Sent Emails — [https://unit42.paloaltonetworks.com/resent-email-phishing-bypass/](https://unit42.paloaltonetworks.com/resent-email-phishing-bypass/)
  - Context: Unit 42 reported that automated inbox forwarding rules re-sending personal email to corporate inboxes allow phishing messages to bypass secure email gateways. The forwarding rule causes the corporate mailbox to receive mail that inherits trust from the forwarding relationship, bypassing SEG inspection.

### Search Metadata

- CVEs: Not specified
- Threat actors: Not specified
- ATT&CK tags: Not specified
- Products: Not specified
- Platforms: email security gateways, corporate email
- Malware: Not specified
- Tools: Not specified
- Search tags: email security gateways, corporate email

### Relevant IOCs

No explicit IOCs were preserved for this detection.

### Metadata

- Readiness: production candidate
- Platform: Microsoft Sentinel
- Analytic type: scheduled_rule
- Severity recommendation: medium
- MITRE ATT&CK: Not mapped

### Deployment Gates

- No gate-level deployment blockers identified.

**Required telemetry:**
- OfficeActivity

### KQL

```kql
OfficeActivity
| where TimeGenerated > ago(14d)
| where Operation in ("New-InboxRule", "Set-InboxRule")
| where ResultStatus == "True"
| extend ParamString = tostring(Parameters)
| where ParamString has_any ("ForwardTo", "ForwardAsAttachmentTo", "RedirectTo")
| extend MailboxDomain = tolower(tostring(split(UserId, "@")[1]))
| extend ForwardTarget = extract(@"(?:ForwardTo|ForwardAsAttachmentTo|RedirectTo)[^;\]]*?([a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,})", 1, ParamString)
| extend ForwardDomain = tolower(tostring(split(ForwardTarget, "@")[1]))
| where isnotempty(ForwardDomain)
| where ForwardDomain != MailboxDomain
| project
    TimeGenerated,
    UserId,
    MailboxDomain,
    ForwardTarget,
    ForwardDomain,
    ClientIP,
    Operation,
    OfficeObjectId,
    ParamString
| order by TimeGenerated desc
```

### False Positives / Tuning / Risks / Caveats

**Expected false positives:**
- Users who legitimately forward corporate email to a personal account for approved remote work scenarios.
- Shared service accounts that route mail to external ticketing or CRM systems via forwarding rules.
- Automated provisioning scripts that create forwarding rules as part of onboarding workflows.

**Tuning notes:**
- Add a ForwardDomain not in (...) exclusion clause listing sanctioned external forwarding domains after baselining to reduce noise from approved personal-to-work forwarding.
- Restrict Operation to New-InboxRule only if Set-InboxRule modifications on existing rules generate excessive noise.
- Add a UserId exclusion for known service accounts that legitimately create forwarding rules as part of automated workflows.

**Risks / caveats:**
- OfficeActivity requires the Microsoft Sentinel Office 365 data connector to be enabled and Exchange workload audit logging to be active; if the connector is not configured, this query returns no results.
- The Parameters field format for New-InboxRule and Set-InboxRule is a serialized string whose structure may vary across Exchange Online versions; the regex extraction may silently fail to parse ForwardTarget in some cases, causing those rows to be dropped by the isnotempty(ForwardDomain) filter.
- The regex may not extract ForwardTarget when the Parameters field uses a non-standard serialization format; rows with failed extraction are silently dropped due to the isnotempty(ForwardDomain) filter.
- The detection does not distinguish between rules created by the mailbox owner and rules created by a delegated administrator or compromised session; ClientIP correlation is required for that determination.

### Triage Runbook

**First 15 minutes:**
- Confirm the mailbox owner and whether the rule was created by the user, a delegated admin, or an automated provisioning process.
- Review the forwarding target domain and compare it to the mailbox domain; treat cross-domain forwarding as suspicious unless explicitly approved.
- Check the client IP and sign-in context for the rule creation to see whether it came from a normal user location, VPN, or an unusual source.
- Inspect the raw Parameters string to verify the exact forwarding action and whether the rule redirects, forwards, or forwards as attachment.
- Look for other mailbox changes around the same time, such as new inbox rules, delegate additions, or suspicious sign-ins.

**Evidence to collect:**
- Mailbox owner identity and mailbox domain.
- Forward target address and target domain from the raw rule parameters.
- Client IP and any associated sign-in or session context for the rule creation.
- Operation type and timestamp for the rule change.
- Raw Parameters string and OfficeObjectId for manual verification and mailbox tracking.

**Pivot points:**
- OfficeActivity for the same UserId to find other inbox rule changes, delegate changes, or mailbox modifications.
- Entra ID sign-in logs or equivalent identity logs to validate the source IP and session context.
- Exchange audit or mailbox audit logs to identify whether the rule was created interactively or by automation.
- Mail flow or message trace data to determine whether external mail is being re-routed into the corporate mailbox.

**Benign explanations:**
- An approved remote-work or personal-to-work forwarding arrangement exists for the user.
- A shared service account or mailbox automation legitimately forwards mail to an external ticketing or CRM system.
- An onboarding or provisioning script created the rule as part of a documented workflow.

**Escalation criteria:**
- The forwarding target is external and not on an approved allowlist.
- The rule was created from an unusual IP, impossible travel context, or a session inconsistent with the user.
- The mailbox also shows suspicious sign-in activity, delegate changes, or additional inbox rules.
- The user denies creating the rule and no approved automation explains the change.

**Containment actions:**
- Remove or disable the unauthorized forwarding rule if it is confirmed malicious or unapproved.
- Force password reset and revoke active sessions for the mailbox owner if compromise is suspected.
- Review and remove any additional inbox rules or delegates added during the same period.
- Notify email security operations to monitor for bypassed phishing or malicious message delivery into the mailbox.

**Closure criteria:**
- The forwarding rule is verified as approved and documented by the mailbox owner or service owner.
- The target domain is on an approved allowlist and the creation source is expected.
- No suspicious sign-in activity, additional rules, or mailbox tampering is found.
- Any unauthorized rule has been removed and the mailbox is no longer forwarding externally without approval.

<br/>
---
<br/>

## Recommended Next Actions

### Pre-Deployment Checklist by Dependency Type

**Schema / correlation keys:**
- Python Backdoor Establishing Outbound Connection with Concurrent Persistence Artifact: Do not schedule yet; validate as an analyst-led hunt first.

**Shared-table notes:**
- DeviceProcessEvents: shared by SoftwareOK Installer Spawning Python Interpreter; Python Backdoor Establishing Outbound Connection with Concurrent Persistence Artifact

### Sequenced Deployment Plan

1. Start with production candidates that have no gate-level blockers: SoftwareOK Installer Spawning Python Interpreter; Inbox Forwarding Rule Created to Route External Consumer Email to Corporate Mailbox.
2. Keep hunting-only detections in analyst-led mode until their promotion criteria are met: Python Backdoor Establishing Outbound Connection with Concurrent Persistence Artifact.

### Hunting Agenda and Promotion Criteria

- Python Backdoor Establishing Outbound Connection with Concurrent Persistence Artifact: Do not schedule yet; validate as an analyst-led hunt first.; prove correlation keys join correctly on real tenant telemetry.

### Unique Blind Spot Callout

No unique blind spot was isolated beyond the detection-specific gates above.

<br/>
---
<br/>

_Generated by DevSecOpsDadAttack threat intelligence and detection engineering. Validate detections before deployment._
