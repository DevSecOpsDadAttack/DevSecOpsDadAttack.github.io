---
layout: post
title: "Detection Engineering Brief - Wednesday, December 23, 2026"
subtitle: "Threat intelligence translated into detection engineering action."
date: 2026-12-23
author: DevSecOpsDad
tags:
  - detection-engineering
  - kql
  - CVE-2026-113805
  - CVE-2026-113806
  - CVE-2026-113807
  - T1190
  - ScanWorkX
  - Storm-3429
  - Ivanti
  - Microsoft Entra ID
  - Microsoft Graph
  - Microsoft 365
  - T1552
  - T1552.001
  - T1098
  - T1098.001
---

## Detection Engineering Summary

This brief produced 5 detection candidates.

2 production candidates, 1 hunting-only, 2 require environment mapping, and 0 rejected.

5 detections include KQL. 5 include ATT&CK mappings. 5 include triage guidance.

Search metadata extracted for this run includes: CVE-2026-113805, CVE-2026-113806, CVE-2026-113807, T1190, ScanWorkX, Storm-3429, Ivanti, Microsoft Entra ID, Microsoft Graph, Microsoft 365, T1552, T1552.001, T1098, T1098.001.

No explicit IOCs were preserved for this run.

Deployment blockers or scheduling gates were identified for: ScanWorkX Arbitrary File Write by Service Account to Sensitive Paths; Storm-3429 - Entra Audit Log Credential Access on Ivanti App Registration; ScanWorkX Exploitation Precursor - Inbound Connection to Port 20001 from External IP.

Detection candidates were derived from recent cybersecurity reporting, operational threat research, RSS intelligence feeds, and related detection engineering sources.

<br/>
---
<br/>

## Detection 1: ScanWorkX RCE - Unexpected Child Process Spawned by Service Account

### Detection Opportunity

Exploitation of ScanWorkX vulnerability triggers remote code execution as the service account, resulting in unexpected child processes.

### Intelligence Context

- Rapid7: CVE-2026-113805, CVE-2026-113806, CVE-2026-113807: Cloud Inventory / ScanWorkX / Multiple CVEs — [https://www.rapid7.com/blog/post/ve-cve-2026-113805-cve-2026-113806-cve-2026-113807-cloud-inventory-scanworkx](https://www.rapid7.com/blog/post/ve-cve-2026-113805-cve-2026-113806-cve-2026-113807-cloud-inventory-scanworkx)
  - Context: Rapid7 reported that exploitation of ScanWorkX CVEs allows unauthenticated attackers to trigger code execution in the context of the service account running the ScanWorkX service, making unexpected child processes spawned by that service account a direct RCE indicator.

### Search Metadata

- CVEs: CVE-2026-113805, CVE-2026-113806, CVE-2026-113807
- Threat actors: Not specified
- ATT&CK tags: T1190
- Products: ScanWorkX
- Platforms: Not specified
- Malware: Not specified
- Tools: Not specified
- Search tags: CVE-2026-113805, CVE-2026-113806, CVE-2026-113807, T1190, ScanWorkX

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
- DeviceProcessEvents, DeviceNetworkEvents

### KQL

```kql
let lookback = 5m;
let suspiciousChildren = dynamic(["cmd.exe", "powershell.exe", "pwsh.exe", "wscript.exe", "cscript.exe", "mshta.exe", "rundll32.exe", "certutil.exe", "bash", "sh", "python", "python3", "perl"]);
let scanworkxSpawns = DeviceProcessEvents
| where InitiatingProcessFileName =~ "scanworkx.exe"
| where FileName in~ (suspiciousChildren)
| project SpawnTime = Timestamp, DeviceName, InitiatingProcessFileName, InitiatingProcessAccountName,
    InitiatingProcessCommandLine, InitiatingProcessId, FileName, ProcessCommandLine, ProcessId;
let inboundConnections = DeviceNetworkEvents
| where LocalPort == 20001
| where ActionType in~ ("InboundConnectionAccepted", "ConnectionSuccess")
| project ConnTime = Timestamp, DeviceName, RemoteIP;
scanworkxSpawns
| join kind=inner (
    inboundConnections
) on DeviceName
| where SpawnTime between (ConnTime .. (ConnTime + lookback))
| summarize
    arg_min(SpawnTime, *),
    ConnTime = min(ConnTime),
    RemoteIPs = make_set(RemoteIP, 10)
    by DeviceName, InitiatingProcessFileName, InitiatingProcessAccountName,
       InitiatingProcessCommandLine, InitiatingProcessId, FileName, ProcessCommandLine, ProcessId
| project SpawnTime, ConnTime, DeviceName, InitiatingProcessFileName, InitiatingProcessAccountName,
    InitiatingProcessCommandLine, InitiatingProcessId, FileName, ProcessCommandLine, ProcessId, RemoteIPs
```

### False Positives / Tuning / Risks / Caveats

**Expected false positives:**
- Legitimate ScanWorkX diagnostic or update routines that invoke cmd.exe or powershell.exe and coincide with an inbound connection on port 20001 from an internal management system.
- Automated health-check scripts that connect to port 20001 and trigger a scripted response from the service.

**Tuning notes:**
- Expand suspiciousChildren to include Linux shell names if ScanWorkX runs on Linux hosts monitored by Defender for Endpoint.
- If the ScanWorkX service runs under a named service account, add an InitiatingProcessAccountName filter to further reduce false positives.
- Increase the lookback window variable if network telemetry ingestion lag causes missed join matches.

**Risks / caveats:**
- ActionType value 'InboundConnectionAccepted' must be verified as present in the tenant's DeviceNetworkEvents data; some Defender for Endpoint sensor configurations or OS versions may not emit this specific ActionType for inbound connections, which would cause the network join to return zero rows.
- The 5-minute lookback window may miss correlations if DeviceNetworkEvents ingestion is delayed relative to DeviceProcessEvents; increase lookback if telemetry latency is observed.
- The scanworkx.exe process name assumption must be confirmed in the environment before scheduling; if the service binary has a different name the query will produce no results.
- Internal management tools that legitimately connect to port 20001 should be added as exclusions on RemoteIP to reduce alert volume.

### Triage Runbook

**First 15 minutes:**
- Confirm the parent process is scanworkx.exe and verify the child process name, command line, and parent/child process IDs.
- Check whether the child process was spawned by the expected ScanWorkX service account or by an unusual account context.
- Correlate the spawn time with inbound connections to port 20001 from the same host and identify the source IPs.
- Look for follow-on activity from the child process such as network connections, script execution, file writes, or additional process creation.

**Evidence to collect:**
- DeviceName, SpawnTime, ConnTime, InitiatingProcessAccountName, InitiatingProcessCommandLine, FileName, ProcessCommandLine, InitiatingProcessId, ProcessId, RemoteIPs.
- Full process tree for scanworkx.exe and the spawned child process, including any grandchildren.
- Network telemetry around the alert window showing inbound port 20001 connections and any outbound connections from the child process.
- Any recent changes, patching, or maintenance activity on the ScanWorkX host that could explain the execution.

**Pivot points:**
- DeviceProcessEvents for the host and time window to build the process tree.
- DeviceNetworkEvents for inbound port 20001 and outbound connections from the child process.
- DeviceFileEvents for file drops or script creation by the same account or process.
- If available, endpoint alert history and recent logon activity for the ScanWorkX service account.

**Benign explanations:**
- Legitimate ScanWorkX diagnostic or update routines that invoke a shell or scripting engine during maintenance.
- Automated health-check or management scripts that connect to port 20001 and trigger a scripted response.
- Known internal management systems that legitimately interact with ScanWorkX and spawn approved helper processes.

**Escalation criteria:**
- The child process is a shell, scripting engine, or LOLBin with suspicious command-line arguments or network activity.
- The inbound connection source is external or unrecognized and aligns with the alert timing.
- You observe additional post-exploitation behavior such as credential access, persistence, lateral movement, or webshell-like file activity.
- The host is internet-facing or contains sensitive inventory data and there is no approved maintenance explanation.

**Containment actions:**
- Isolate the affected host from the network if the child process is clearly malicious or there is evidence of active exploitation.
- Disable or rotate the ScanWorkX service account credentials if compromise of the service context is suspected.
- Block the source IPs at the perimeter if they are confirmed malicious and still active.
- Preserve volatile evidence before rebooting or reimaging the host.

**Closure criteria:**
- You confirm the child process was generated by an approved ScanWorkX maintenance or diagnostic workflow.
- The inbound connection is from a known management system and the process tree matches documented behavior.
- No additional suspicious process, network, or file activity is found in the alert window.
- The host is patched or otherwise no longer exposed to the vulnerable condition and the event is documented as benign.

<br/>
---
<br/>

## Detection 2: ScanWorkX Arbitrary File Write by Service Account to Sensitive Paths

### Detection Opportunity

Unauthenticated attacker writes arbitrary files via ScanWorkX vulnerability, with the service account creating files in unexpected or web-accessible directories.

### Intelligence Context

- Rapid7: CVE-2026-113805, CVE-2026-113806, CVE-2026-113807: Cloud Inventory / ScanWorkX / Multiple CVEs — [https://www.rapid7.com/blog/post/ve-cve-2026-113805-cve-2026-113806-cve-2026-113807-cloud-inventory-scanworkx](https://www.rapid7.com/blog/post/ve-cve-2026-113805-cve-2026-113806-cve-2026-113807-cloud-inventory-scanworkx)
  - Context: Rapid7 reported that CVE-2026-113806 allows an unauthenticated attacker to write any arbitrary file type via the ScanWorkX service, enabling webshell placement or persistence through file drops outside expected application directories.

### Search Metadata

- CVEs: CVE-2026-113805, CVE-2026-113806, CVE-2026-113807
- Threat actors: Not specified
- ATT&CK tags: T1190
- Products: ScanWorkX
- Platforms: Not specified
- Malware: Not specified
- Tools: Not specified
- Search tags: CVE-2026-113805, CVE-2026-113806, CVE-2026-113807, T1190, ScanWorkX

### Relevant IOCs

No explicit IOCs were preserved for this detection.

### Metadata

- Readiness: requires environment mapping
- Platform: Defender XDR
- Analytic type: hunting
- Severity recommendation: high
- MITRE ATT&CK: Initial Access: T1190 Exploit Public-Facing Application (high)

### Deployment Gates

- Defender for Endpoint file-event coverage must be confirmed on the target host population.

**Required telemetry:**
- DeviceFileEvents

### KQL

```kql
let suspiciousExtensions = dynamic([".exe", ".dll", ".ps1", ".bat", ".cmd", ".vbs", ".js", ".aspx", ".asp", ".php", ".jsp", ".war", ".sh"]);
let sensitivePathFragments = dynamic([@"\inetpub", @"\wwwroot", @"\Temp", @"\Windows\System32", @"\Startup", @"\AppData\Roaming\Microsoft\Windows\Start Menu"]);
DeviceFileEvents
| where InitiatingProcessFileName =~ "scanworkx.exe"
| where ActionType in ("FileCreated", "FileModified")
| where FolderPath !startswith @"C:\Program Files\ScanWorkX"
| extend FileExtension = tolower(extract(@"\.([^.]+)$", 1, FileName))
| where strcat(".", FileExtension) in~ (suspiciousExtensions)
    or FolderPath has_any (sensitivePathFragments)
| project Timestamp, DeviceName, InitiatingProcessFileName, InitiatingProcessAccountName,
    InitiatingProcessCommandLine, FileName, FolderPath, ActionType, SHA256, MD5
```

### False Positives / Tuning / Risks / Caveats

**Expected false positives:**
- ScanWorkX scan output files written to temp directories as part of normal scan result storage.
- Legitimate ScanWorkX log rotation or report generation that writes files with .bat or .cmd extensions to temp paths.
- Software update processes that write new binaries to paths outside the default installation directory during an in-place upgrade.

**Tuning notes:**
- After confirming the actual ScanWorkX installation path, update the FolderPath exclusion prefix to match and reclassify to production_candidate.
- Consider adding a second exclusion for any dedicated ScanWorkX output or report directories if they are outside the installation path.
- Restrict suspiciousExtensions to the subset most relevant to the OS platform running ScanWorkX to reduce volume.

**Risks / caveats:**
- DeviceFileEvents ActionType values 'FileCreated' and 'FileModified' must be confirmed as emitted by the Defender for Endpoint sensor version deployed on ScanWorkX hosts; older sensor versions may use different ActionType strings.
- The FolderPath exclusion prefix must be updated to the actual ScanWorkX installation directory in the environment before this query produces reliable results; the default path C:\Program Files\ScanWorkX is an assumption.
- DeviceFileEvents does not capture all file write operations on all OS versions; confirm file telemetry coverage on ScanWorkX hosts before relying on absence of results as a clean signal.
- Legitimate scan output written to temp directories will generate results that require analyst review to distinguish from malicious drops.

### Triage Runbook

**First 15 minutes:**
- Verify the destination FolderPath and file extension to determine whether the write is consistent with a webshell, script, or executable drop.
- Check the initiating process command line and account to confirm the write came from scanworkx.exe under the service context.
- Review the file hash, size, and modification time to assess whether the file is new, suspicious, or part of a known update routine.
- Look for nearby inbound connections to port 20001 and any subsequent execution of the written file.

**Evidence to collect:**
- Timestamp, DeviceName, InitiatingProcessFileName, InitiatingProcessAccountName, InitiatingProcessCommandLine, FileName, FolderPath, ActionType, SHA256, MD5.
- Any related DeviceProcessEvents showing execution of the written file or a parent process chain from scanworkx.exe.
- Any DeviceNetworkEvents showing inbound exploitation traffic or outbound callbacks from the host.
- File reputation, file contents, and whether the path is web-accessible or persistence-relevant.

**Pivot points:**
- DeviceFileEvents for the same host and time window to find additional writes by scanworkx.exe.
- DeviceProcessEvents to see whether the dropped file was executed or spawned children.
- DeviceNetworkEvents for inbound port 20001 traffic and outbound connections after the write.
- If available, web server logs or IIS logs for access to the destination path.

**Benign explanations:**
- Legitimate ScanWorkX report generation or temporary output written to a temp directory.
- Approved software update or in-place upgrade that writes binaries outside the default installation path.
- Normal log rotation or export activity that creates files with suspicious-looking extensions in a staging directory.

**Escalation criteria:**
- The file is written to a web root, startup location, system directory, or another persistence-sensitive path.
- The file hash is unknown or the file contents indicate a script, webshell, or executable payload.
- The write coincides with inbound exploitation traffic or is followed by execution of the dropped file.
- Multiple suspicious files are created in a short period or the same host also shows child-process spawning from scanworkx.exe.

**Containment actions:**
- Quarantine or remove the suspicious file only after preserving a copy for analysis.
- Isolate the host if the file appears to be a webshell, persistence mechanism, or active payload.
- Block external access to the affected web path if the file is web-accessible.
- Rotate credentials for the ScanWorkX service account if the write appears to be attacker-driven.

**Closure criteria:**
- The file is confirmed to be a legitimate ScanWorkX artifact, update component, or approved report output.
- The destination path is expected in your environment and the file hash matches a known-good baseline.
- No execution, web access, or follow-on malicious activity is observed.
- The event is documented with the approved path and file type for future tuning.

<br/>
---
<br/>

## Detection 3: Storm-3429 - Ivanti Service Principal Mailbox Search via Microsoft Graph

### Detection Opportunity

Compromised Ivanti-linked service principal authenticates to Microsoft Entra and performs mailbox search operations through Microsoft Graph API.

### Intelligence Context

- Microsoft Security Blog: Storm-3429 uses AOFs and targets Ivanti integration credentials for Microsoft Graph reconnaissance and mailbox access — [https://www.microsoft.com/en-us/security/blog/2026/12/22/storm-3429-aofs-targets-ivanti-integration-credentials-microsoft-graph-reconnaissance-mailbox-access/](https://www.microsoft.com/en-us/security/blog/2026/12/22/storm-3429-aofs-targets-ivanti-integration-credentials-microsoft-graph-reconnaissance-mailbox-access/)
  - Context: Microsoft reported that Storm-3429 used valid Ivanti-linked app secrets to authenticate to Microsoft Entra tenants and then performed mailbox searches through Microsoft Graph, combining credential abuse with direct mailbox reconnaissance in a single kill chain.

### Search Metadata

- CVEs: Not specified
- Threat actors: Storm-3429
- ATT&CK tags: T1552, T1552.001, T1098, T1098.001
- Products: Ivanti, Microsoft Entra ID, Microsoft Graph, Microsoft 365
- Platforms: Not specified
- Malware: Not specified
- Tools: Not specified
- Search tags: Storm-3429, Ivanti, Microsoft Entra ID, Microsoft Graph, Microsoft 365, T1552, T1552.001, T1098, T1098.001

### Relevant IOCs

No explicit IOCs were preserved for this detection.

### Metadata

- Readiness: production candidate
- Platform: Microsoft Sentinel
- Analytic type: scheduled_rule
- Severity recommendation: high
- MITRE ATT&CK: Credential Access: T1552 Unsecured Credentials/ T1552.001 Credentials In Files (low); Persistence: T1098 Account Manipulation/ T1098.001 Additional Cloud Credentials (medium)

### Deployment Gates

- Entra ID P2 is required for RiskLevelDuringSignIn-based identity-risk detections.

**Required telemetry:**
- AADServicePrincipalSignInLogs, OfficeActivity

### KQL

```kql
let timeWindow = 30m;
let ivantSPSignIns = AADServicePrincipalSignInLogs
| where ResultType == 0
| where AppDisplayName has_any ("Ivanti", "ivanti")
    or ServicePrincipalName has_any ("Ivanti", "ivanti")
| project SignInTime = TimeGenerated, AppDisplayName, ServicePrincipalName,
    ClientAppId = AppId, SignInIP = IPAddress, UserAgent, CorrelationId;
let mailboxSearches = OfficeActivity
| where Operation in ("SearchQueryInitiatedExchange", "MailItemsAccessed", "SearchQueryInitiated")
| where OfficeWorkload == "Exchange"
| where isnotempty(ClientAppId)
| project SearchTime = TimeGenerated, Operation, UserId, ClientAppId,
    ResultStatus, ExternalAccess, OfficeObjectId;
ivantSPSignIns
| join kind=inner (
    mailboxSearches
) on ClientAppId
| where SearchTime between (SignInTime .. (SignInTime + timeWindow))
| project SignInTime, SearchTime, AppDisplayName, ServicePrincipalName, ClientAppId,
    SignInIP, UserAgent, CorrelationId, Operation, UserId, OfficeObjectId, ResultStatus, ExternalAccess
```

### False Positives / Tuning / Risks / Caveats

**Expected false positives:**
- Legitimate Ivanti service principal performing scheduled mailbox synchronisation or compliance scanning that coincides with a routine sign-in event.
- Ivanti integration accounts used by IT administrators for Exchange management that perform search operations as part of normal workflow.

**Tuning notes:**
- Replace AppDisplayName and ServicePrincipalName string filters with the specific AppId GUID values of known Ivanti service principals in the tenant to eliminate string-match false positives and false negatives.
- If Ivanti service principals legitimately perform mailbox searches beyond 30 minutes after sign-in, increase the timeWindow variable.
- Add an exclusion list of known Ivanti automation account UserId values to suppress expected scheduled synchronisation activity.

**Risks / caveats:**
- AADServicePrincipalSignInLogs requires Microsoft Entra ID P1 or P2 licensing and the Microsoft Entra ID diagnostic settings must be configured to stream this log category to the Sentinel workspace; absence of this connector will cause the query to return no results.
- OfficeActivity Operation 'SearchQueryInitiatedExchange' requires the Microsoft Purview Audit (Premium) plan to be enabled for the tenant; without it this operation will not appear in OfficeActivity and the join will produce no results for that operation type.
- The ClientAppId field in OfficeActivity may not be populated for all Exchange operations depending on the client type; if it is null the join on ClientAppId will silently drop those rows.
- String-based filtering on AppDisplayName and ServicePrincipalName containing 'Ivanti' will miss Ivanti service principals registered under non-Ivanti display names and will match unrelated apps that happen to include the string.

### Triage Runbook

**First 15 minutes:**
- Confirm the sign-in was successful and identify the service principal, AppId, source IP, and user agent.
- Verify the mailbox search operation, target mailbox or object, and whether the timing aligns with the sign-in event.
- Check whether the service principal is a known Ivanti integration used for legitimate automation or whether it is unexpected.
- Look for additional Graph activity from the same AppId, including mailbox access, enumeration, or unusual volume.

**Evidence to collect:**
- SignInTime, SearchTime, AppDisplayName, ServicePrincipalName, ClientAppId, SignInIP, UserAgent, CorrelationId, Operation, UserId, OfficeObjectId, ResultStatus, ExternalAccess.
- AAD service principal sign-in details including conditional access outcome, location, and any other sign-ins by the same AppId.
- OfficeActivity records for the same AppId and time window to identify broader mailbox access patterns.
- Tenant configuration details for the Ivanti integration and any recent secret rotation or app registration changes.

**Pivot points:**
- AADServicePrincipalSignInLogs for the AppId and surrounding time window.
- OfficeActivity for the same ClientAppId, mailbox owner, and related operations such as MailItemsAccessed.
- AuditLogs for app registration changes, secret additions, or credential updates tied to the same service principal.
- If available, Microsoft Entra sign-in risk and conditional access logs for the service principal.

**Benign explanations:**
- Legitimate Ivanti synchronization or compliance activity that searches mailboxes as part of normal workflow.
- An IT administrator using the Ivanti integration for approved Exchange management or discovery tasks.
- A scheduled automation job that performs mailbox searches shortly after a routine service principal sign-in.

**Escalation criteria:**
- The service principal is not a known approved Ivanti integration or the source IP is unfamiliar or external.
- Mailbox search activity is broader than expected, repeated, or followed by additional mailbox access operations.
- There are signs of secret abuse, new credential creation, or other app registration changes tied to the same tenant.
- The activity occurs outside normal maintenance windows or from a tenant with no documented Ivanti mailbox integration.

**Containment actions:**
- Disable or restrict the service principal if it is confirmed or strongly suspected to be abused.
- Rotate or revoke the app secret or certificate associated with the Ivanti integration.
- Block or investigate the source IP if it is not expected for the integration.
- Review and tighten conditional access or app consent controls for the affected application.

**Closure criteria:**
- The activity is confirmed to be a documented Ivanti automation workflow with an approved source IP and expected mailbox scope.
- No additional suspicious Graph or mailbox access is observed for the same AppId.
- The service principal credentials and permissions are validated as current and expected.
- The event is documented and the AppId is added to an allowlist or baseline if appropriate.

<br/>
---
<br/>

## Detection 4: Storm-3429 - Entra Audit Log Credential Access on Ivanti App Registration

### Detection Opportunity

Attacker reads or exports credentials from Ivanti-linked app registrations in Microsoft Entra ID as part of integration credential harvesting for Graph reconnaissance.

### Intelligence Context

- Microsoft Security Blog: Storm-3429 uses AOFs and targets Ivanti integration credentials for Microsoft Graph reconnaissance and mailbox access — [https://www.microsoft.com/en-us/security/blog/2026/12/22/storm-3429-aofs-targets-ivanti-integration-credentials-microsoft-graph-reconnaissance-mailbox-access/](https://www.microsoft.com/en-us/security/blog/2026/12/22/storm-3429-aofs-targets-ivanti-integration-credentials-microsoft-graph-reconnaissance-mailbox-access/)
  - Context: Microsoft reported that Storm-3429 targeted Ivanti integration credentials, implying credential access operations against Ivanti-linked app registrations in Entra ID. Audit log events for secret reads, additions, or exports on these app registrations represent the credential harvesting precursor to the Graph mailbox access phase.

### Search Metadata

- CVEs: Not specified
- Threat actors: Storm-3429
- ATT&CK tags: T1552, T1552.001, T1098, T1098.001
- Products: Ivanti, Microsoft Entra ID, Microsoft Graph, Microsoft 365
- Platforms: Not specified
- Malware: Not specified
- Tools: Not specified
- Search tags: Storm-3429, Ivanti, Microsoft Entra ID, Microsoft Graph, Microsoft 365, T1552, T1552.001, T1098, T1098.001

### Relevant IOCs

No explicit IOCs were preserved for this detection.

### Metadata

- Readiness: hunting-only
- Platform: Microsoft Sentinel
- Analytic type: hunting
- Severity recommendation: high
- MITRE ATT&CK: Credential Access: T1552 Unsecured Credentials/ T1552.001 Credentials In Files (low); Persistence: T1098 Account Manipulation/ T1098.001 Additional Cloud Credentials (medium)

### Deployment Gates

- Do not schedule yet; validate as an analyst-led hunt first.
- AuditLogs must be streamed to the Sentinel workspace via the Microsoft Entra ID diagnostic settings connector with the AuditLogs category enabled; if this connector is absent the table will be empty.

**Required telemetry:**
- AuditLogs

### KQL

```kql
let credentialOps = dynamic([
    "Add application",
    "Update application - Certificates and secrets management",
    "Update application \u2013 Certificates and secrets management",
    "Add service principal credentials",
    "Update service principal",
    "Remove service principal credentials"
]);
AuditLogs
| where OperationName in (credentialOps)
| where Result == "success"
| mv-expand TargetResources
| extend TargetDisplayName = tostring(TargetResources.displayName)
| where TargetDisplayName has_any ("Ivanti", "ivanti")
| extend InitiatedByUser = tostring(InitiatedBy.user.userPrincipalName)
| extend InitiatedByApp = tostring(InitiatedBy.app.displayName)
| extend InitiatedByIP = tostring(InitiatedBy.user.ipAddress)
| mv-expand ModifiedProperties = TargetResources.modifiedProperties
| extend ModifiedProperty = tostring(ModifiedProperties.displayName)
| summarize
    Operations = make_set(OperationName, 10),
    ModifiedProperties = make_set(ModifiedProperty, 20),
    FirstSeen = min(TimeGenerated),
    LastSeen = max(TimeGenerated),
    EventCount = count()
    by TargetDisplayName, InitiatedByUser, InitiatedByApp, InitiatedByIP, Result, CorrelationId, Category
| project FirstSeen, LastSeen, EventCount, TargetDisplayName, InitiatedByUser, InitiatedByApp,
    InitiatedByIP, Operations, ModifiedProperties, Result, CorrelationId, Category
```

### False Positives / Tuning / Risks / Caveats

**Expected false positives:**
- Ivanti administrators performing routine secret rotation on Ivanti app registrations.
- Automated credential rotation pipelines that add or remove secrets on a schedule.
- Ivanti product upgrades that re-register or update service principal credentials as part of the installation process.

**Tuning notes:**
- Before scheduling as a rule, establish a 30-day baseline of expected InitiatedByUser and InitiatedByApp values for Ivanti credential operations and add known automation accounts as exclusions.
- Replace TargetDisplayName string filtering with specific ObjectId values of Ivanti app registrations to eliminate string-match ambiguity.
- Consider promoting to production_candidate after exclusion lists for known Ivanti automation accounts are implemented.

**Risks / caveats:**
- AuditLogs must be streamed to the Sentinel workspace via the Microsoft Entra ID diagnostic settings connector with the AuditLogs category enabled; if this connector is absent the table will be empty.
- The OperationName value 'Update application – Certificates and secrets management' contains an em dash character; if the AuditLogs schema in the tenant uses a standard hyphen instead, this filter will not match and those events will be silently excluded.
- String-based filtering on TargetDisplayName containing 'Ivanti' will miss Ivanti app registrations with non-Ivanti display names and will match unrelated apps sharing the string.
- The em dash versus hyphen variant in the OperationName for certificate and secrets management operations must be verified against the actual AuditLogs data in the tenant; both variants are included in the improved query but should be confirmed.

### Triage Runbook

**First 15 minutes:**
- Identify the exact operation performed, the target app registration, and the actor who initiated it.
- Confirm whether the change was a routine secret rotation, certificate update, or an unexpected credential management action.
- Check whether the actor is a known Ivanti automation account or an administrator with a valid change ticket.
- Look for subsequent sign-ins or Graph activity from the same app registration after the credential event.

**Evidence to collect:**
- TimeGenerated, ActivityDateTime, OperationName, TargetDisplayName, InitiatedByUser, InitiatedByApp, InitiatedByIP, ModifiedProperty, Result, CorrelationId, Category.
- Audit log details showing the before/after state of the credential-related property.
- Any related sign-ins by the same app registration before and after the change.
- Change management records, maintenance windows, and approved automation account details.

**Pivot points:**
- AuditLogs for the same app registration and actor to find related credential or permission changes.
- AADServicePrincipalSignInLogs for the app registration after the audit event.
- OfficeActivity for mailbox searches or other Graph activity tied to the same AppId.
- Entra admin activity or change tickets to validate whether the operation was approved.

**Benign explanations:**
- Routine secret rotation or certificate renewal for an Ivanti integration.
- An administrator updating the app registration as part of planned maintenance or upgrade.
- Automated credential management pipelines that add, remove, or replace secrets on a schedule.

**Escalation criteria:**
- The actor is unknown, unauthorized, or not associated with a documented Ivanti automation workflow.
- The operation added a new secret or certificate without a corresponding approved change.
- The app registration is followed by suspicious sign-ins, mailbox searches, or other Graph reconnaissance.
- Multiple credential-related operations occur in a short period or from an unusual IP address.

**Containment actions:**
- Revoke the newly added secret or certificate if the change is unauthorized.
- Disable the app registration or block sign-in for the service principal if abuse is confirmed.
- Reset related credentials and review all permissions granted to the app registration.
- Preserve audit evidence before making destructive changes where possible.

**Closure criteria:**
- The operation is verified as approved maintenance or automated rotation by a known account.
- The modified property and resulting credential state match the documented change request.
- No suspicious sign-ins or mailbox activity follow the audit event.
- The app registration is added to a baseline of expected Ivanti credential operations.

<br/>
---
<br/>

## Detection 5: ScanWorkX Exploitation Precursor - Inbound Connection to Port 20001 from External IP

### Detection Opportunity

Unauthenticated external attacker submits crafted packet to ScanWorkX service listening on port 20001 as the initial exploitation step.

### Intelligence Context

- Rapid7: CVE-2026-113805, CVE-2026-113806, CVE-2026-113807: Cloud Inventory / ScanWorkX / Multiple CVEs — [https://www.rapid7.com/blog/post/ve-cve-2026-113805-cve-2026-113806-cve-2026-113807-cloud-inventory-scanworkx](https://www.rapid7.com/blog/post/ve-cve-2026-113805-cve-2026-113806-cve-2026-113807-cloud-inventory-scanworkx)
  - Context: Rapid7 explicitly identified that exploitation of the ScanWorkX CVEs begins with a crafted packet sent to the ScanWorkX service on port 20001, making inbound connections to this non-standard port from external IPs a direct exploitation precursor signal.

### Search Metadata

- CVEs: CVE-2026-113805, CVE-2026-113806, CVE-2026-113807
- Threat actors: Not specified
- ATT&CK tags: T1190
- Products: ScanWorkX
- Platforms: Not specified
- Malware: Not specified
- Tools: Not specified
- Search tags: CVE-2026-113805, CVE-2026-113806, CVE-2026-113807, T1190, ScanWorkX

### Relevant IOCs

No explicit IOCs were preserved for this detection.

### Metadata

- Readiness: requires environment mapping
- Platform: Microsoft Sentinel
- Analytic type: hunting
- Severity recommendation: medium
- MITRE ATT&CK: Initial Access: T1190 Exploit Public-Facing Application (high)

### Deployment Gates

- CommonSecurityLog must be populated from a firewall or network security appliance connector in Sentinel; if no such connector is configured the table will be empty and the query will return no results.

**Required telemetry:**
- CommonSecurityLog

### KQL

```kql
let scanworkxPort = 20001;
CommonSecurityLog
| where DestinationPort == scanworkxPort
| where DeviceAction in~ ("allow", "accept", "permitted")
| where not(ipv4_is_private(SourceIP))
| where isnotempty(SourceIP)
| summarize
    ConnectionCount = count(),
    FirstSeen = min(TimeGenerated),
    LastSeen = max(TimeGenerated),
    SourcePorts = make_set(SourcePort, 20),
    DeviceVendors = make_set(DeviceVendor, 5),
    DeviceProducts = make_set(DeviceProduct, 5)
    by SourceIP, DestinationIP, DestinationPort, DeviceName
| order by ConnectionCount desc
```

### False Positives / Tuning / Risks / Caveats

**Expected false positives:**
- Legitimate external integrations or partner systems that connect to port 20001 on ScanWorkX hosts as part of authorised workflows.
- Internet-wide port scanners and vulnerability scanners that probe port 20001 without exploitation intent.
- Cloud provider health check probes if ScanWorkX is hosted in a cloud environment with load balancer health checks on port 20001.

**Tuning notes:**
- Add a DestinationIP filter using a list of known ScanWorkX host IP addresses to scope results to relevant hosts; after adding this filter the query can be promoted to production_candidate.
- Raise the ConnectionCount threshold above 1 if legitimate external integrations connect to port 20001 in the environment.
- Add known internet scanner IP ranges or a threat intelligence watchlist exclusion to reduce noise from benign probes.

**Risks / caveats:**
- CommonSecurityLog must be populated from a firewall or network security appliance connector in Sentinel; if no such connector is configured the table will be empty and the query will return no results.
- The private IP range exclusion uses string prefix matching via has_any, which does not correctly exclude all RFC 1918 172.16.0.0/12 addresses because it only checks the second octet values 16-31 individually; a source IP of 172.160.x.x would incorrectly be treated as private. The improved query uses ipv4_is_private() to resolve this.
- Without a DestinationIP filter scoped to known ScanWorkX host addresses, results will include any host reachable on port 20001 visible in firewall logs; a ScanWorkX host IP list must be added as a filter to make results actionable.
- CommonSecurityLog field population varies by firewall vendor; SourcePort, BytesIn, and BytesOut may be null for some appliances.

### Triage Runbook

**First 15 minutes:**
- Identify the source IP, destination IP, and whether the destination host is a known ScanWorkX server.
- Check whether the source IP is external, a known scanner, a partner system, or an internal management host.
- Review connection volume and timing to see if this is a single probe or repeated activity.
- Correlate the connection with any process spawn or file-write alerts on the same host.

**Evidence to collect:**
- FirstSeen, LastSeen, ConnectionCount, SourceIP, DestinationIP, DestinationPort, SourcePort, DeviceName, DeviceVendor, DeviceProduct.
- Firewall or network appliance logs showing the full 5-tuple and allow/deny decision.
- Host inventory confirming whether the destination IP runs ScanWorkX and whether port 20001 should be exposed.
- Any related endpoint telemetry showing process creation or file writes shortly after the connection.

**Pivot points:**
- CommonSecurityLog for additional connections to the same destination or from the same source IP.
- DeviceProcessEvents and DeviceFileEvents on the destination host for the alert window.
- Threat intelligence or scanner allowlists for the source IP.
- If available, web or application logs on the ScanWorkX host to confirm request handling.

**Benign explanations:**
- An authorized external integration or partner system connecting to the service.
- Internet-wide vulnerability scanning or routine port probing with no exploitation intent.
- Cloud or network health checks if the service is hosted behind a load balancer or monitoring system.

**Escalation criteria:**
- The destination host is confirmed to run ScanWorkX and the source IP is unrecognized or malicious.
- The connection is followed by child process creation, file writes, or other exploitation indicators.
- There are repeated connections from the same source or a broader scan pattern across multiple hosts.
- The host is internet-facing and no approved external integration exists for port 20001.

**Containment actions:**
- Block the source IP at the perimeter if it is confirmed malicious or part of an active exploit attempt.
- Restrict exposure of port 20001 to trusted management networks only if operationally feasible.
- Isolate the host if follow-on exploitation indicators appear.
- Coordinate with the application owner before making service-impacting changes.

**Closure criteria:**
- The source IP is confirmed as an approved integration, scanner, or health-check system.
- The destination host is not a ScanWorkX system or the traffic is otherwise explained by documented operations.
- No follow-on endpoint activity is observed in the alert window.
- The event is documented and, if appropriate, the source is added to an allowlist or scanner baseline.

<br/>
---
<br/>

## Recommended Next Actions

### Pre-Deployment Checklist by Dependency Type

**Other deployment dependency:**
- ScanWorkX Arbitrary File Write by Service Account to Sensitive Paths: Defender for Endpoint file-event coverage must be confirmed on the target host population.

**Licensing / identity risk fields:**
- Entra ID P2 is required for RiskLevelDuringSignIn-based identity-risk detections.

**Schema / correlation keys:**
- Storm-3429 - Entra Audit Log Credential Access on Ivanti App Registration: Do not schedule yet; validate as an analyst-led hunt first.

**Telemetry availability:**
- Storm-3429 - Entra Audit Log Credential Access on Ivanti App Registration: AuditLogs must be streamed to the Sentinel workspace via the Microsoft Entra ID diagnostic settings connector with the AuditLogs category enabled; if this connector is absent the table will be empty.
- ScanWorkX Exploitation Precursor - Inbound Connection to Port 20001 from External IP: CommonSecurityLog must be populated from a firewall or network security appliance connector in Sentinel; if no such connector is configured the table will be empty and the query will return no results.

**Shared-table notes:**
- No major shared table dependency identified across this run.

### Sequenced Deployment Plan

1. Start with production candidates that have no gate-level blockers: ScanWorkX RCE - Unexpected Child Process Spawned by Service Account; Storm-3429 - Ivanti Service Principal Mailbox Search via Microsoft Graph.
2. Resolve environment-mapping detections next: ScanWorkX Arbitrary File Write by Service Account to Sensitive Paths; ScanWorkX Exploitation Precursor - Inbound Connection to Port 20001 from External IP.
3. Keep hunting-only detections in analyst-led mode until their promotion criteria are met: Storm-3429 - Entra Audit Log Credential Access on Ivanti App Registration.

### Hunting Agenda and Promotion Criteria

- Storm-3429 - Entra Audit Log Credential Access on Ivanti App Registration: Do not schedule yet; validate as an analyst-led hunt first.; baseline expected benign activity and define an alert-volume threshold.
- ScanWorkX Arbitrary File Write by Service Account to Sensitive Paths: Defender for Endpoint file-event coverage must be confirmed on the target host population..
- ScanWorkX Exploitation Precursor - Inbound Connection to Port 20001 from External IP: CommonSecurityLog must be populated from a firewall or network security appliance connector in Sentinel; if no such connector is configured the table will be empty and the query will return no results.; baseline expected benign activity and define an alert-volume threshold.

### Unique Blind Spot Callout

No unique blind spot was isolated beyond the detection-specific gates above.

<br/>
---
<br/>

_Generated by DevSecOpsDadAttack threat intelligence and detection engineering. Validate detections before deployment._
