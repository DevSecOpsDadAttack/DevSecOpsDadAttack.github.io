---
layout: post
title: "Detection Engineering Brief - Thursday, December 24, 2026"
subtitle: "Threat intelligence translated into detection engineering action."
date: 2026-12-24
author: DevSecOpsDad
tags:
  - detection-engineering
  - kql
  - Storm-3429
  - Ivanti
  - Microsoft Entra
  - Microsoft Graph
  - Microsoft 365
  - CVE-2026-113805
  - CVE-2026-113806
  - CVE-2026-113807
  - ScanWorkX
  - T1217
  - T1114
  - T1114.001
  - T1078
  - T1078.004
  - T1547
  - T1547.001
  - T1190
---

## Detection Engineering Summary

This brief produced 4 detection candidates.

4 production candidates, 0 hunting-only, 0 require environment mapping, and 0 rejected.

4 detections include KQL. 4 include ATT&CK mappings. 3 include triage guidance.

Search metadata extracted for this run includes: Storm-3429, Ivanti, Microsoft Entra, Microsoft Graph, Microsoft 365, CVE-2026-113805, CVE-2026-113806, CVE-2026-113807, ScanWorkX, T1217, T1114, T1114.001, T1078, T1078.004, T1547, T1547.001, T1190.

No explicit IOCs were preserved for this run.

No gate-level deployment blockers were identified.

Detection candidates were derived from recent cybersecurity reporting, operational threat research, RSS intelligence feeds, and related detection engineering sources.

<br/>
---
<br/>

## Detection 1: Storm-3429: Ivanti Service Principal Sign-In Followed by Mailbox Access via Microsoft Graph

### Detection Opportunity

Ivanti-linked service principal authenticates to Microsoft Entra and subsequently accesses mailboxes via Microsoft Graph API

### Intelligence Context

- Microsoft Security Blog: Storm-3429 uses AOFs and targets Ivanti integration credentials for Microsoft Graph reconnaissance and mailbox access — [https://www.microsoft.com/en-us/security/blog/2026/12/22/storm-3429-aofs-targets-ivanti-integration-credentials-microsoft-graph-reconnaissance-mailbox-access/](https://www.microsoft.com/en-us/security/blog/2026/12/22/storm-3429-aofs-targets-ivanti-integration-credentials-microsoft-graph-reconnaissance-mailbox-access/)
  - Context: Storm-3429 used stolen Ivanti application secrets to authenticate as service principals into Microsoft Entra tenants, then performed Microsoft Graph API calls to search and access mailboxes. The attack chain links a non-interactive service principal sign-in directly to downstream mailbox access operations.

### Search Metadata

- CVEs: Not specified
- Threat actors: Storm-3429
- ATT&CK tags: T1217, T1114, T1114.001, T1078, T1078.004
- Products: Ivanti, Microsoft Entra, Microsoft Graph, Microsoft 365
- Platforms: Not specified
- Malware: Not specified
- Tools: Not specified
- Search tags: Storm-3429, Ivanti, Microsoft Entra, Microsoft Graph, Microsoft 365, T1217, T1114, T1114.001, T1078, T1078.004

### Relevant IOCs

No explicit IOCs were preserved for this detection.

### Metadata

- Readiness: production candidate
- Platform: Microsoft Sentinel
- Analytic type: correlation
- Severity recommendation: high
- MITRE ATT&CK: Discovery: T1217 Browser Session Discovery (low); Collection: T1114 Email Collection/ T1114.001 Local Email Collection (medium); Initial Access: T1078 Valid Accounts/ T1078.004 Cloud Accounts (high)

### Deployment Gates

- OfficeActivity MailItemsAccessed and SearchQueryInitiated operations require Microsoft 365 E5 or Microsoft 365 Advanced Audit licensing; tenants without this license will produce no results for those operations.

**Required telemetry:**
- AADServicePrincipalSignInLogs, OfficeActivity

### KQL

```kql
let IvantiSPSignIns = AADServicePrincipalSignInLogs
| where TimeGenerated > ago(1d)
| where ServicePrincipalName has_any ("Ivanti", "ivanti")
| where ResultType == 0
| project SignInTime = TimeGenerated, AppId, ServicePrincipalName, SignInIP = IPAddress;
let MailboxOps = OfficeActivity
| where TimeGenerated > ago(1d)
| where OfficeWorkload == "Exchange"
| where Operation in ("MailItemsAccessed", "SearchQueryInitiated", "MessageBind")
| where isnotempty(ClientAppId)
| project MailOpTime = TimeGenerated, ClientAppId, UserId, Operation, ResultStatus;
IvantiSPSignIns
| join kind=inner MailboxOps on $left.AppId == $right.ClientAppId
| where MailOpTime between (SignInTime .. (SignInTime + 30m))
| project
    SignInTime,
    MailOpTime,
    ServicePrincipalName,
    AppId,
    SignInIP,
    UserId,
    Operation,
    ResultStatus
| order by SignInTime desc
```

### False Positives / Tuning / Risks / Caveats

**Expected false positives:**
- Legitimate Ivanti ITSM integrations that routinely access mailboxes as part of ticket creation or notification workflows will trigger this rule.
- Automated Ivanti workflows that poll Exchange for service desk email processing will match if they run within 30 minutes of a service principal sign-in.
- Ivanti integrations with multiple tenants may produce correlated events that appear suspicious but reflect normal cross-tenant automation.

**Tuning notes:**
- Baseline normal Ivanti service principal mailbox access patterns before enabling as a scheduled alert to establish expected operation types and volumes.
- Consider maintaining a watchlist of known Ivanti integration source IPs and excluding them from SignInIP to reduce false positives from legitimate automation.
- If the environment has multiple Ivanti-registered service principals with distinct AppIds, confirm all are captured by the ServicePrincipalName has_any filter.
- Adjust the temporal join window (currently 30 minutes) based on observed latency between Ivanti sign-in events and downstream Exchange operations in your tenant.

**Risks / caveats:**
- OfficeActivity MailItemsAccessed and SearchQueryInitiated operations require Microsoft 365 E5 or Microsoft 365 Advanced Audit licensing; tenants without this license will produce no results for those operations.
- AADServicePrincipalSignInLogs requires the Microsoft Entra ID (Azure AD) diagnostic settings connector to be enabled and streaming to the Sentinel workspace; absence of this connector means the IvantiSPSignIns subquery returns no rows.
- ClientAppId in OfficeActivity is not guaranteed to be populated for all Exchange audit events; if the field is null or empty for service-principal-initiated operations in a given tenant, the join will produce no results.
- The 30-minute join window may need adjustment if legitimate Ivanti automation introduces longer delays between token acquisition and mailbox access.

### Triage Runbook

**First 15 minutes:**
- Confirm the service principal AppId and ServicePrincipalName belong to a known Ivanti integration in your tenant.
- Check whether the sign-in source IP matches approved Ivanti infrastructure or a known integration host.
- Review the mailbox operation timing and target UserId values to see whether access was limited to expected service mailboxes or spread across multiple users.
- Validate whether the OfficeActivity operations were part of a documented ticketing, notification, or mailbox-processing workflow.
- Look for any concurrent Entra sign-ins, consent changes, credential resets, or other activity from the same AppId around the alert time.

**Evidence to collect:**
- AADServicePrincipalSignInLogs for the AppId, SignInIP, ResultType, and sign-in frequency before and after the alert.
- OfficeActivity records for the same AppId/ClientAppId, including Operation, UserId, ResultStatus, and timestamps.
- Any Entra audit events related to application credential changes, consent grants, or service principal modifications.
- Baseline documentation for the Ivanti integration: expected source IPs, mailbox scope, and normal operation cadence.
- Affected mailbox owners and whether they reported unusual mailbox access, forwarding, or missing mail.

**Pivot points:**
- AADServicePrincipalSignInLogs filtered on the AppId and surrounding 24 hours.
- OfficeActivity filtered on ClientAppId, UserId, and Exchange operations such as MailItemsAccessed, SearchQueryInitiated, and MessageBind.
- Entra audit logs for application credential additions, service principal updates, and consent events.
- Microsoft 365 mailbox audit and message trace data for the affected UserId values.
- If available, Ivanti application logs or integration audit logs for the same time window.

**Benign explanations:**
- Known Ivanti ITSM or workflow automation that legitimately searches or accesses mailboxes for ticketing and notification processing.
- A newly deployed or reconfigured Ivanti integration that is still being validated and therefore generates unusual mailbox access patterns.
- Cross-tenant or shared-service automation that uses the same service principal across multiple environments and appears broad in Sentinel.
- Mailbox access by the integration after a scheduled maintenance window or configuration change.

**Escalation criteria:**
- The source IP is not a known Ivanti address or approved integration host.
- Mailbox access spans many users or includes mailboxes outside the documented Ivanti scope.
- There are signs of credential theft, such as new secrets, unexpected consent, or other suspicious service principal activity.
- The activity is not explainable by a documented business workflow or the owning team cannot validate it quickly.
- You observe follow-on actions such as forwarding rule creation, mass search, or repeated access from multiple locations.

**Containment actions:**
- Disable or restrict the service principal credentials if the activity is not immediately validated as legitimate.
- Revoke active sessions/tokens for the application and rotate the Ivanti application secret or certificate.
- Temporarily block the suspicious source IPs at the network or cloud access layer if they are not approved integration addresses.
- Coordinate with the application owner to pause the Ivanti integration until scope and legitimacy are confirmed.

**Closure criteria:**
- The application owner confirms the sign-in and mailbox access were expected and match documented behavior.
- Source IPs, AppId, and mailbox scope align with approved Ivanti integration records.
- No evidence of credential compromise, unauthorized consent, or unauthorized mailbox access is found.
- Any tuning actions needed to suppress known-good Ivanti behavior are documented and approved.

<br/>
---
<br/>

## Detection 2: Storm-3429: Microsoft Graph Mailbox Search by Ivanti-Linked Service Principal

### Detection Opportunity

Ivanti-associated service principal performs high-volume or broad mailbox search operations via Microsoft Graph after authenticating with stolen app credentials

### Intelligence Context

- Microsoft Security Blog: Storm-3429 uses AOFs and targets Ivanti integration credentials for Microsoft Graph reconnaissance and mailbox access — [https://www.microsoft.com/en-us/security/blog/2026/12/22/storm-3429-aofs-targets-ivanti-integration-credentials-microsoft-graph-reconnaissance-mailbox-access/](https://www.microsoft.com/en-us/security/blog/2026/12/22/storm-3429-aofs-targets-ivanti-integration-credentials-microsoft-graph-reconnaissance-mailbox-access/)
  - Context: After authenticating using stolen Ivanti app secrets, Storm-3429 used Microsoft Graph to perform mailbox reconnaissance including searching mailboxes across the tenant. The actor operated as a service principal, not a human user, making volume-based and identity-type-based detection viable.

### Search Metadata

- CVEs: Not specified
- Threat actors: Storm-3429
- ATT&CK tags: T1217, T1114, T1114.001, T1078, T1078.004
- Products: Ivanti, Microsoft Entra, Microsoft Graph, Microsoft 365
- Platforms: Not specified
- Malware: Not specified
- Tools: Not specified
- Search tags: Storm-3429, Ivanti, Microsoft Entra, Microsoft Graph, Microsoft 365, T1217, T1114, T1114.001, T1078, T1078.004

### Relevant IOCs

No explicit IOCs were preserved for this detection.

### Metadata

- Readiness: production candidate
- Platform: Microsoft Sentinel
- Analytic type: scheduled_rule
- Severity recommendation: high
- MITRE ATT&CK: Discovery: T1217 Browser Session Discovery (low); Collection: T1114 Email Collection/ T1114.001 Local Email Collection (medium); Initial Access: T1078 Valid Accounts/ T1078.004 Cloud Accounts (high)

### Deployment Gates

- OfficeActivity MailItemsAccessed and SearchQueryInitiated operations require Microsoft 365 E5 or Microsoft 365 Advanced Audit licensing; tenants without this license will produce no results for those operations.
- AADServicePrincipalSignInLogs requires the Microsoft Entra ID diagnostic settings connector to be enabled; absence of this connector means the IvantiAppIds lookup returns an empty set and the query produces no results.

**Required telemetry:**
- OfficeActivity, AADServicePrincipalSignInLogs

### KQL

```kql
let IvantiAppIds = AADServicePrincipalSignInLogs
| where TimeGenerated > ago(7d)
| where ServicePrincipalName has_any ("Ivanti", "ivanti")
| summarize by AppId, ServicePrincipalName;
OfficeActivity
| where TimeGenerated > ago(1d)
| where OfficeWorkload == "Exchange"
| where Operation in ("MailItemsAccessed", "SearchQueryInitiated", "MessageBind")
| where isnotempty(ClientAppId)
| join kind=inner IvantiAppIds on $left.ClientAppId == $right.AppId
| summarize
    DistinctMailboxes = dcount(UserId),
    OperationCount = count(),
    Operations = make_set(Operation),
    AffectedMailboxes = make_set(UserId, 20)
    by ClientAppId, ServicePrincipalName, bin(TimeGenerated, 1h)
| where DistinctMailboxes > 5 or OperationCount > 50
| order by TimeGenerated desc
```

### False Positives / Tuning / Risks / Caveats

**Expected false positives:**
- Ivanti ITSM integrations that process shared mailboxes or distribution lists may legitimately access more than 5 distinct mailboxes per hour.
- Ivanti notification or ticketing workflows that generate high volumes of Exchange audit events during business hours may exceed the OperationCount threshold.
- Bulk email processing or archival tasks initiated by Ivanti service principals may trigger both thresholds simultaneously.

**Tuning notes:**
- Baseline normal Ivanti service principal Exchange operation volumes before enabling as a scheduled alert; the DistinctMailboxes and OperationCount thresholds should reflect observed legitimate peaks plus a margin.
- Consider reducing the IvantiAppIds lookback from 7 days to 1 day if the environment has frequent service principal re-registration, or extending it if sign-ins are infrequent.
- The AffectedMailboxes make_set output is capped at 20 entries to avoid oversized alert payloads; adjust this cap based on your SIEM alert size limits.
- If the environment has Ivanti integrations that legitimately access shared mailboxes at high volume, consider adding a UserId exclusion list for known service accounts.

**Risks / caveats:**
- OfficeActivity MailItemsAccessed and SearchQueryInitiated operations require Microsoft 365 E5 or Microsoft 365 Advanced Audit licensing; tenants without this license will produce no results for those operations.
- ClientAppId in OfficeActivity may not be populated for all Exchange audit events in all tenants; if the field is consistently null for service-principal-initiated operations, the in() filter will match nothing.
- AADServicePrincipalSignInLogs requires the Microsoft Entra ID diagnostic settings connector to be enabled; absence of this connector means the IvantiAppIds lookup returns an empty set and the query produces no results.
- Thresholds of 5 distinct mailboxes and 50 operations per hour are arbitrary starting points; environments with active Ivanti integrations may require significantly higher thresholds to avoid alert fatigue.

### Triage Runbook

**First 15 minutes:**
- Identify the service principal and confirm it is a sanctioned Ivanti integration.
- Review the number of distinct mailboxes and total operations to determine whether the activity is unusually broad for this integration.
- Check whether the search activity occurred during normal business automation windows or at an odd time for the tenant.
- Compare the source IP and AppId against known Ivanti infrastructure and prior baseline activity.
- Look for follow-on mailbox access, export, or repeated search bursts from the same service principal.

**Evidence to collect:**
- OfficeActivity entries showing Operation, UserId, ResultStatus, and the count of affected mailboxes.
- AADServicePrincipalSignInLogs for the AppId, including SignInIP and sign-in success history.
- Baseline metrics for normal mailbox search volume and mailbox count for this integration.
- Any related Exchange audit events indicating message reads, binds, exports, or mailbox enumeration.
- Application owner confirmation of expected mailbox search scope and purpose.

**Pivot points:**
- OfficeActivity grouped by ClientAppId and UserId over the last 24 hours.
- AADServicePrincipalSignInLogs for the same AppId over the last 7 days.
- Exchange audit logs for additional operations by the same service principal, especially MessageBind and MailItemsAccessed.
- Entra audit logs for service principal credential or permission changes.
- If available, Ivanti integration logs showing the intended mailbox search workflow.

**Benign explanations:**
- Legitimate Ivanti ticketing or notification workflows that search multiple mailboxes to route or process messages.
- Bulk mailbox processing by a service desk integration during a backlog or maintenance event.
- A newly enabled feature or configuration change that increases mailbox search volume temporarily.
- Cross-tenant or multi-mailbox automation that is normal for the integration but not yet baselined in Sentinel.

**Escalation criteria:**
- The service principal searches many mailboxes without a documented business need.
- The source IP is unknown, unapproved, or inconsistent with normal Ivanti infrastructure.
- Search volume is paired with other suspicious actions such as message access, export, or credential changes.
- The application owner cannot validate the activity promptly or denies the behavior.
- There is evidence the service principal was used outside its expected tenant, scope, or schedule.

**Containment actions:**
- Suspend or disable the service principal if the activity cannot be validated as legitimate.
- Rotate the Ivanti application secret or certificate and revoke active tokens.
- Block the suspicious source IPs if they are not part of approved integration infrastructure.
- Temporarily reduce the application permissions or mailbox scope until the investigation is complete.

**Closure criteria:**
- The activity is confirmed as expected Ivanti automation and matches documented mailbox scope.
- The mailbox count and operation volume are consistent with established baseline behavior.
- No evidence of unauthorized access, credential theft, or abnormal follow-on actions is found.
- Any required allowlisting or threshold tuning is documented for future alerts.

<br/>
---
<br/>

## Detection 3: CVE-2026-113805/113806: Suspicious Child Process Spawned by ScanWorkX Service on Port 20001

### Detection Opportunity

ScanWorkX service process spawns unexpected child processes following inbound network connection on port 20001, consistent with unauthenticated deserialization RCE exploitation

### Intelligence Context

- Rapid7: CVE-2026-113805, CVE-2026-113806, CVE-2026-113807: Cloud Inventory / ScanWorkX / Multiple CVEs — [https://www.rapid7.com/blog/post/ve-cve-2026-113805-cve-2026-113806-cve-2026-113807-cloud-inventory-scanworkx](https://www.rapid7.com/blog/post/ve-cve-2026-113805-cve-2026-113806-cve-2026-113807-cloud-inventory-scanworkx)
  - Context: Rapid7 disclosed that unauthenticated attackers can submit a crafted packet to the ScanWorkX service on port 20001 to trigger deserialization leading to remote code execution. Exploitation would manifest as the ScanWorkX service process spawning unexpected child processes on the host.

### Search Metadata

- CVEs: CVE-2026-113805, CVE-2026-113806, CVE-2026-113807
- Threat actors: Not specified
- ATT&CK tags: T1547, T1547.001, T1190
- Products: ScanWorkX
- Platforms: Not specified
- Malware: Not specified
- Tools: Not specified
- Search tags: CVE-2026-113805, CVE-2026-113806, CVE-2026-113807, ScanWorkX, T1547, T1547.001, T1190

### Relevant IOCs

No explicit IOCs were preserved for this detection.

### Metadata

- Readiness: production candidate
- Platform: Defender XDR
- Analytic type: correlation
- Severity recommendation: Not specified
- MITRE ATT&CK: Persistence: T1547 Boot or Logon Autostart Execution/ T1547.001 Registry Run Keys / Startup Folder (medium); Initial Access: T1190 Exploit Public-Facing Application (high)

### Deployment Gates

- Defender for Endpoint file-event coverage must be confirmed on the target host population.

**Required telemetry:**
- DeviceNetworkEvents, DeviceProcessEvents

### KQL

```kql
let ScanWorkXConnections = DeviceNetworkEvents
| where Timestamp > ago(1d)
| where LocalPort == 20001
| where ActionType == "InboundConnectionAccepted"
| where InitiatingProcessFileName has_any ("scanworkx", "ScanWorkX")
| project ConnectTime = Timestamp, DeviceName, RemoteIP, InitiatingProcessFileName;
let SuspiciousChildren = DeviceProcessEvents
| where Timestamp > ago(1d)
| where InitiatingProcessFileName has_any ("scanworkx", "ScanWorkX")
| where FileName in~ (
    "cmd.exe",
    "powershell.exe",
    "pwsh.exe",
    "sh",
    "bash",
    "dash",
    "zsh",
    "python.exe",
    "python3",
    "python",
    "wscript.exe",
    "cscript.exe",
    "mshta.exe",
    "curl",
    "curl.exe",
    "wget",
    "certutil.exe",
    "bitsadmin.exe"
  )
| project
    ProcTime = Timestamp,
    DeviceName,
    FileName,
    ProcessCommandLine,
    InitiatingProcessFileName,
    InitiatingProcessCommandLine;
ScanWorkXConnections
| join kind=inner SuspiciousChildren on DeviceName
| where ProcTime between (ConnectTime .. (ConnectTime + 5m))
| project
    ConnectTime,
    ProcTime,
    DeviceName,
    RemoteIP,
    SpawnedProcess = FileName,
    ProcessCommandLine,
    InitiatingProcessFileName,
    InitiatingProcessCommandLine
| order by ConnectTime desc
```

### False Positives / Tuning / Risks / Caveats

**Expected false positives:**
- Legitimate ScanWorkX diagnostic or update routines that invoke scripting engines as part of normal operation would trigger this rule.
- Security tooling or EDR agents that inject into or monitor the ScanWorkX process and spawn child processes for inspection may appear as false positives.
- Penetration testing or vulnerability scanning activity targeting port 20001 in the environment may trigger the network connection component without actual exploitation.

**Tuning notes:**
- Confirm the exact value of InitiatingProcessFileName for the ScanWorkX service on monitored hosts by querying DeviceProcessEvents for known ScanWorkX hosts before enabling as a scheduled rule.
- Extend the spawned process list to include any additional scripting engines or download utilities present in the target OS environment.
- Consider scoping DeviceName to a device group or tag representing hosts confirmed to run ScanWorkX to reduce noise from unrelated processes with similar names on other hosts.
- If the environment uses ScanWorkX on Linux hosts, confirm that DeviceNetworkEvents and DeviceProcessEvents are collected from Linux endpoints via MDE for Linux.

**Risks / caveats:**
- ActionType value 'InboundConnectionAccepted' must be verified as a valid ActionType in DeviceNetworkEvents for the specific MDE sensor version deployed; some sensor versions or OS types may use different ActionType labels for inbound connections.
- DeviceNetworkEvents may not capture inbound connections on all port ranges depending on MDE sensor configuration and OS; if port 20001 traffic is not logged, the ScanWorkXConnections subquery returns no rows and the correlation produces no results.
- InitiatingProcessFileName in DeviceProcessEvents reflects only the filename component, not the full path; if multiple unrelated processes share the filename 'scanworkx.exe', false positives may occur.
- The ScanWorkX process filename as it appears in InitiatingProcessFileName must be confirmed in the target environment before deployment; if the service runs under a different executable name, the query will produce no results.

### Triage Runbook

**First 15 minutes:**
- Review alert entities and projected fields.
- Confirm whether the account, host, IP, process, file, or URL is expected.
- Check recent activity for the same entity in Sentinel or Defender XDR.

**Evidence to collect:**
- Alert evidence.
- Related sign-in, process, file, network, or audit events.

**Pivot points:**
- Relevant identity, endpoint, file, network, and audit tables.

**Benign explanations:**
- Authorized administrative activity.
- Known automation, deployment, backup, sync, or security tooling.

**Escalation criteria:**
- Unauthorized, repeated, externally sourced, privileged, or critical-asset activity.

**Containment actions:**
- Do not contain automatically. Contain only after analyst validation.

**Closure criteria:**
- Close only when the behavior is confirmed benign and documented.

<br/>
---
<br/>

## Detection 4: CVE-2026-113806/113807: ScanWorkX Service Writing Files to Sensitive Directories

### Detection Opportunity

ScanWorkX service process performs file write operations to sensitive filesystem paths, consistent with unauthenticated arbitrary file write exploitation

### Intelligence Context

- Rapid7: CVE-2026-113805, CVE-2026-113806, CVE-2026-113807: Cloud Inventory / ScanWorkX / Multiple CVEs — [https://www.rapid7.com/blog/post/ve-cve-2026-113805-cve-2026-113806-cve-2026-113807-cloud-inventory-scanworkx](https://www.rapid7.com/blog/post/ve-cve-2026-113805-cve-2026-113806-cve-2026-113807-cloud-inventory-scanworkx)
  - Context: Rapid7 disclosed an unauthenticated arbitrary file write vulnerability in ScanWorkX. An attacker exploiting this vulnerability would cause the ScanWorkX service process to write attacker-controlled content to arbitrary filesystem locations, including web roots or startup paths that could enable persistence or further exploitation.

### Search Metadata

- CVEs: CVE-2026-113805, CVE-2026-113806, CVE-2026-113807
- Threat actors: Not specified
- ATT&CK tags: T1547, T1547.001, T1190
- Products: ScanWorkX
- Platforms: Not specified
- Malware: Not specified
- Tools: Not specified
- Search tags: CVE-2026-113805, CVE-2026-113806, CVE-2026-113807, ScanWorkX, T1547, T1547.001, T1190

### Relevant IOCs

No explicit IOCs were preserved for this detection.

### Metadata

- Readiness: production candidate
- Platform: Defender XDR
- Analytic type: scheduled_rule
- Severity recommendation: high
- MITRE ATT&CK: Persistence: T1547 Boot or Logon Autostart Execution/ T1547.001 Registry Run Keys / Startup Folder (medium); Initial Access: T1190 Exploit Public-Facing Application (high)

### Deployment Gates

- No gate-level deployment blockers identified.

**Required telemetry:**
- DeviceFileEvents

### KQL

```kql
DeviceFileEvents
| where Timestamp > ago(1d)
| where InitiatingProcessFileName has_any ("scanworkx", "ScanWorkX")
| where ActionType in ("FileCreated", "FileModified")
| where FolderPath has_any (
    "\\inetpub\\wwwroot",
    "\\wwwroot",
    "\\startup",
    "\\Start Menu\\Programs\\Startup",
    "\\System32\\Tasks",
    "\\SysWOW64\\Tasks",
    "\\Windows\\Temp",
    "\\Temp\\",
    "/var/www",
    "/etc/cron",
    "/tmp",
    "/etc/init.d",
    "/etc/rc",
    "/etc/profile.d",
    "/usr/local/bin"
  )
| project
    Timestamp,
    DeviceName,
    FolderPath,
    FileName,
    ActionType,
    InitiatingProcessFileName,
    InitiatingProcessCommandLine,
    SHA256
| order by Timestamp desc
```

### False Positives / Tuning / Risks / Caveats

**Expected false positives:**
- ScanWorkX update or installation routines that write to system directories as part of legitimate software maintenance may trigger this rule.
- ScanWorkX log rotation or temporary file creation in /tmp or Windows Temp directories during normal scanning operations may trigger the Temp path filters.
- Security tooling that monitors or shadows ScanWorkX file writes for audit purposes may appear as false positives if the monitoring process inherits the ScanWorkX process context.

**Tuning notes:**
- Confirm the exact value of InitiatingProcessFileName for the ScanWorkX service on monitored hosts by querying DeviceFileEvents for known ScanWorkX hosts before enabling as a scheduled rule.
- Add known ScanWorkX operational data directories and log paths to a FolderPath exclusion list to reduce false positives from legitimate service writes.
- Consider adding a file extension filter for high-confidence web shell extensions (.aspx, .php, .jsp, .jspx) when the FolderPath matches web root directories to increase precision.
- Scope DeviceName to a device group or tag representing hosts confirmed to run ScanWorkX to reduce noise from unrelated processes with similar names on other hosts.

**Risks / caveats:**
- DeviceFileEvents may not capture file write events for all filesystem paths on all OS types depending on MDE sensor configuration; writes to network shares or mapped drives may not be logged.
- InitiatingProcessFileName in DeviceFileEvents reflects only the filename component; if multiple unrelated services share the filename 'scanworkx.exe', false positives may occur.
- ActionType values 'FileCreated' and 'FileModified' must be valid for the MDE sensor version deployed; confirm these ActionType values are present in DeviceFileEvents for the target environment.
- The ScanWorkX process filename as it appears in InitiatingProcessFileName must be confirmed in the target environment before deployment; if the service runs under a different executable name, the query will produce no results.

### Triage Runbook

**First 15 minutes:**
- Confirm the file path is sensitive and whether the written file type is consistent with a web shell, startup item, or other malicious payload.
- Verify the ScanWorkX process name and command line to ensure the write originated from the expected service process.
- Check whether the file was created or modified in a web root, startup directory, cron path, or other persistence location.
- Look for related network activity, child processes, or repeated writes from the same host around the alert time.
- Determine whether the host is internet-facing or otherwise exposed to untrusted traffic.

**Evidence to collect:**
- DeviceFileEvents for the file path, filename, action type, and SHA256.
- DeviceProcessEvents for the ScanWorkX process tree and command line at the time of the write.
- DeviceNetworkEvents for inbound connections to the host around the same time, especially on service ports.
- File reputation or hash intelligence for the SHA256 if present.
- Host configuration details showing whether the path is expected for legitimate ScanWorkX operations.

**Pivot points:**
- DeviceFileEvents filtered on the same DeviceName and FolderPath over the last 24 hours.
- DeviceProcessEvents for the ScanWorkX parent process and any spawned children.
- DeviceNetworkEvents for inbound and outbound traffic around the file write time.
- If available, web server logs or scheduled task/cron logs for the affected path.
- Threat intelligence or file reputation lookups for the SHA256 and filename.

**Benign explanations:**
- Legitimate ScanWorkX updates, installers, or maintenance routines writing to system directories.
- Normal temporary file creation in temp directories during scanning or patching operations.
- Administrative deployment scripts that place files in startup or application directories as part of approved change management.
- Security or backup tooling that mirrors or stages files in monitored directories.

**Escalation criteria:**
- The written file is a script, executable, web shell, or startup artifact with no approved business purpose.
- The file path is a web root, cron path, or startup location and the content is suspicious or unknown.
- The host also shows suspicious network activity, child processes, or additional file writes consistent with exploitation.
- The ScanWorkX service is internet-facing and unpatched, or multiple hosts show similar writes.
- The file hash or content matches known malicious tooling or payload staging behavior.

**Containment actions:**
- Isolate the host if the file appears malicious or if exploitation is strongly suspected.
- Quarantine or remove the suspicious file after preserving evidence, following your incident handling process.
- Stop or disable the ScanWorkX service until the vulnerability is patched and the system is validated.
- Block the source IPs or network segment if they are associated with the suspicious activity.

**Closure criteria:**
- The file is confirmed to be a legitimate ScanWorkX artifact or approved administrative output.
- No malicious content, persistence mechanism, or follow-on execution is found.
- The host is patched or otherwise remediated if the write is attributable to exploitation.
- The alert is documented with the file path, hash, and business justification if benign.

<br/>
---
<br/>

## Recommended Next Actions

### Pre-Deployment Checklist by Dependency Type

**Licensing / identity risk fields:**
- Storm-3429: Ivanti Service Principal Sign-In Followed by Mailbox Access via Microsoft Graph: OfficeActivity MailItemsAccessed and SearchQueryInitiated operations require Microsoft 365 E5 or Microsoft 365 Advanced Audit licensing; tenants without this license will produce no results for those operations.
- Storm-3429: Microsoft Graph Mailbox Search by Ivanti-Linked Service Principal: OfficeActivity MailItemsAccessed and SearchQueryInitiated operations require Microsoft 365 E5 or Microsoft 365 Advanced Audit licensing; tenants without this license will produce no results for those operations.

**Telemetry availability:**
- Storm-3429: Microsoft Graph Mailbox Search by Ivanti-Linked Service Principal: AADServicePrincipalSignInLogs requires the Microsoft Entra ID diagnostic settings connector to be enabled; absence of this connector means the IvantiAppIds lookup returns an empty set and the query produces no results.

**Other deployment dependency:**
- CVE-2026-113805/113806: Suspicious Child Process Spawned by ScanWorkX Service on Port 20001: Defender for Endpoint file-event coverage must be confirmed on the target host population.

**Shared-table notes:**
- AADServicePrincipalSignInLogs: shared by Storm-3429: Ivanti Service Principal Sign-In Followed by Mailbox Access via Microsoft Graph; Storm-3429: Microsoft Graph Mailbox Search by Ivanti-Linked Service Principal
- OfficeActivity: shared by Storm-3429: Ivanti Service Principal Sign-In Followed by Mailbox Access via Microsoft Graph; Storm-3429: Microsoft Graph Mailbox Search by Ivanti-Linked Service Principal

### Sequenced Deployment Plan

1. Start with production candidates that have no gate-level blockers: Storm-3429: Ivanti Service Principal Sign-In Followed by Mailbox Access via Microsoft Graph; Storm-3429: Microsoft Graph Mailbox Search by Ivanti-Linked Service Principal; CVE-2026-113805/113806: Suspicious Child Process Spawned by ScanWorkX Service on Port 20001; CVE-2026-113806/113807: ScanWorkX Service Writing Files to Sensitive Directories.

### Hunting Agenda and Promotion Criteria

- No hunting-only or environment-mapping detections require a separate hunting agenda in this run.

### Unique Blind Spot Callout

No unique blind spot was isolated beyond the detection-specific gates above.

<br/>
---
<br/>

_Generated by DevSecOpsDadAttack threat intelligence and detection engineering. Validate detections before deployment._
