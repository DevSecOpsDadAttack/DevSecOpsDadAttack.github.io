---
layout: post
title: "Detection Engineering Brief - Friday, December 25, 2026"
subtitle: "Threat intelligence translated into detection engineering action."
date: 2026-12-25
author: DevSecOpsDad
tags:
  - detection-engineering
  - kql
  - Storm-3429
  - Microsoft Entra
  - Microsoft Graph
  - Ivanti
  - Microsoft 365
  - T1114.001
  - T1114
---

## Detection Engineering Summary

This brief produced 2 detection candidates.

0 production candidates, 0 hunting-only, 2 require environment mapping, and 0 rejected.

2 detections include KQL. 2 include ATT&CK mappings. 2 include triage guidance.

Search metadata extracted for this run includes: Storm-3429, Microsoft Entra, Microsoft Graph, Ivanti, Microsoft 365, T1114.001, T1114.

No explicit IOCs were preserved for this run.

Deployment blockers or scheduling gates were identified for: Storm-3429 - Ivanti Service Principal Sign-In Followed by Graph Directory Enumeration; Storm-3429 - Service Principal Mailbox Search Operations in Microsoft 365.

Detection candidates were derived from recent cybersecurity reporting, operational threat research, RSS intelligence feeds, and related detection engineering sources.

<br/>
---
<br/>

## Detection 1: Storm-3429 - Ivanti Service Principal Sign-In Followed by Graph Directory Enumeration

### Detection Opportunity

Ivanti-linked service principal authenticates to Microsoft Entra and immediately performs Microsoft Graph reconnaissance operations against directory resources

### Intelligence Context

- Microsoft Security Blog: Storm-3429 uses AOFs and targets Ivanti integration credentials for Microsoft Graph reconnaissance and mailbox access — [https://www.microsoft.com/en-us/security/blog/2026/12/22/storm-3429-aofs-targets-ivanti-integration-credentials-microsoft-graph-reconnaissance-mailbox-access/](https://www.microsoft.com/en-us/security/blog/2026/12/22/storm-3429-aofs-targets-ivanti-integration-credentials-microsoft-graph-reconnaissance-mailbox-access/)
  - Context: Storm-3429 used valid Ivanti-linked application secrets to sign in to Microsoft Entra tenants and subsequently performed Microsoft Graph reconnaissance, including mailbox searches, using the compromised service principal identity.

### Search Metadata

- CVEs: Not specified
- Threat actors: Storm-3429
- ATT&CK tags: T1114.001, T1114
- Products: Microsoft Entra, Microsoft Graph, Ivanti
- Platforms: Not specified
- Malware: Not specified
- Tools: Not specified
- Search tags: Storm-3429, Microsoft Entra, Microsoft Graph, Ivanti, T1114.001, T1114

### Relevant IOCs

No explicit IOCs were preserved for this detection.

### Metadata

- Readiness: requires environment mapping
- Platform: Microsoft Sentinel
- Analytic type: correlation
- Severity recommendation: high
- MITRE ATT&CK: Collection: T1114 Email Collection/ T1114.001 Local Email Collection (medium)

### Deployment Gates

- Environment-specific telemetry or field mapping must be resolved for Microsoft Sentinel: AADServicePrincipalSignInLogs, AuditLogs before scheduling.

**Required telemetry:**
- AADServicePrincipalSignInLogs, AuditLogs

### KQL

```kql
let ReconWindowMinutes = 30;
let LookbackPeriod = 1d;
let IvantiSPSignIns =
    AADServicePrincipalSignInLogs
    | where TimeGenerated > ago(LookbackPeriod)
    | where tolower(ServicePrincipalName) has "ivanti"
    | where ResultType == 0
    | where ResourceDisplayName == "Microsoft Graph"
    | summarize
        SignInTime = min(TimeGenerated),
        IPAddresses = make_set(IPAddress, 50)
        by AppId, ServicePrincipalName, ResourceDisplayName;
let GraphRecon =
    AuditLogs
    | where TimeGenerated > ago(LookbackPeriod)
    | where OperationName in (
        "Get members",
        "List users",
        "Get group",
        "List groups",
        "List servicePrincipals",
        "List applications",
        "Get user"
    )
    | extend InitiatorAppId = tostring(InitiatedBy.app.appId)
    | extend InitiatorSPN = tostring(InitiatedBy.app.servicePrincipalName)
    | where isnotempty(InitiatorAppId)
    | extend FirstTargetResource = tostring(parse_json(tostring(TargetResources))[0].displayName)
    | project
        ReconTime = TimeGenerated,
        OperationName,
        InitiatorAppId,
        InitiatorSPN,
        FirstTargetResource,
        ReconCorrelationId = CorrelationId;
IvantiSPSignIns
| join kind=inner GraphRecon on $left.AppId == $right.InitiatorAppId
| where ReconTime between (SignInTime .. (SignInTime + totimespan(strcat(tostring(ReconWindowMinutes), 'm'))))
| extend TimeDeltaMinutes = datetime_diff('minute', ReconTime, SignInTime)
| project
    SignInTime,
    ReconTime,
    TimeDeltaMinutes,
    ServicePrincipalName,
    AppId,
    IPAddresses,
    ResourceDisplayName,
    OperationName,
    FirstTargetResource,
    SignInCorrelationId = ReconCorrelationId
```

### False Positives / Tuning / Risks / Caveats

**Expected false positives:**
- Legitimate Ivanti integrations that perform scheduled directory reads immediately after token refresh will match this pattern; the 30-minute window and Graph-scoped filter reduce but do not eliminate this.
- Automated IT operations workflows using Ivanti-registered service principals for user provisioning or group management will generate true-positive-looking alerts.
- Environments with multiple Ivanti-linked service principals performing concurrent operations may produce correlated alerts that are entirely legitimate.

**Tuning notes:**
- Replace the tolower() has 'ivanti' filter with a join against a watchlist containing known Ivanti AppIds for higher-precision matching once AppIds are inventoried.
- Adjust ReconWindowMinutes from 30 to a tighter value such as 10 if legitimate Ivanti integrations consistently perform directory reads within seconds of authentication.
- Add an exclusion for known-good Ivanti service principal AppIds that perform scheduled directory synchronization to suppress recurring benign alerts.
- Consider adding a minimum recon operation count threshold using summarize count() before alerting to suppress single-operation noise.

**Risks / caveats:**
- AADServicePrincipalSignInLogs requires the Microsoft Entra diagnostic settings connector to be configured and streaming to the Sentinel workspace; this table is absent without that connector.
- AuditLogs requires the Microsoft Entra audit diagnostic setting to be enabled and streaming to the workspace.
- InitiatedBy.app.appId is a dynamic nested field within AuditLogs; if the audit event was initiated by a user rather than an application, this field will be null and the join will produce no match.
- The OperationName values used for Graph reconnaissance filtering ('Get members', 'List users', 'Get group', 'List groups', 'List servicePrincipals', 'List applications', 'Get user') reflect Entra audit log operation names; these must be validated against actual log content in the target workspace as naming conventions can vary.

### Triage Runbook

**First 15 minutes:**
- Confirm the AppId and ServicePrincipalName belong to a sanctioned Ivanti integration in the tenant; check whether the identity is documented in application inventory or change records.
- Review the sign-in context for the service principal: source IPs, sign-in time, result type, and whether the IPs are expected for the integration or originate from unusual geographies/networks.
- Inspect the correlated AuditLogs operations and target resources to determine what directory objects were enumerated and whether the activity is broader than normal sync or provisioning behavior.
- Check whether the reconnaissance occurred immediately after sign-in and whether the same AppId has repeated sign-in-to-enumeration patterns in the last 24 hours.
- Look for follow-on activity from the same AppId such as additional Graph reads, mailbox-related operations, role changes, or consent-related events.

**Evidence to collect:**
- ServicePrincipalName, AppId, and any known owner or business function for the Ivanti integration.
- AADServicePrincipalSignInLogs details: SignInTime, IPAddresses, ResultType, CorrelationId, and any conditional access or risk indicators if available.
- AuditLogs details: ReconTime, OperationName, FirstTargetResource, InitiatedBy.app.appId, and CorrelationId for the matched directory enumeration events.
- A short timeline of all activity by the same AppId for at least 24 hours before and after the alert.
- Any tenant documentation showing expected Ivanti-to-Graph behavior, scheduled sync windows, or approved provisioning workflows.

**Pivot points:**
- AADServicePrincipalSignInLogs filtered on the same AppId to review historical sign-ins, source IPs, and frequency.
- AuditLogs filtered on InitiatedBy.app.appId equal to the AppId to enumerate all directory operations performed by the service principal.
- AADServicePrincipalSignInLogs and AuditLogs joined on AppId and CorrelationId to build a precise activity timeline.
- If available, application inventory or watchlist data for known Ivanti AppIds and expected source IP ranges.
- Related Microsoft Entra audit events for consent grants, credential additions, role assignments, or service principal modifications.

**Benign explanations:**
- A legitimate Ivanti integration may perform directory reads immediately after authentication as part of provisioning, synchronization, or user/group lookup workflows.
- An approved automation job may use the service principal to enumerate users, groups, or applications during scheduled maintenance windows.
- The service principal may be a shared enterprise integration whose display name contains 'Ivanti' but is operating normally under a documented process.

**Escalation criteria:**
- The AppId is not a known or approved Ivanti integration.
- The source IPs, tenant, or timing are inconsistent with expected integration behavior.
- The service principal performs enumeration beyond normal sync scope, especially repeated or broad listing of users, groups, applications, or service principals.
- There is evidence of credential abuse, new credentials, consent changes, or additional suspicious activity from the same AppId.

**Containment actions:**
- If the AppId is unapproved or clearly abused, disable or revoke the service principal credentials and remove active sessions/tokens.
- Block or restrict the source IPs if they are clearly malicious and not required for business operations.
- Temporarily suspend the Ivanti integration until the owner validates the activity and credentials are rotated.
- Preserve logs and evidence before making changes, especially if the service principal is used by multiple workflows.

**Closure criteria:**
- The service principal is confirmed as a legitimate Ivanti integration with documented expected behavior.
- The directory enumeration matches normal provisioning or synchronization scope and no additional suspicious activity is found.
- No credential abuse, privilege changes, or follow-on malicious actions are identified after timeline review.
- Any required tuning or allowlisting decision is documented with the AppId and expected source IPs.

<br/>
---
<br/>

## Detection 2: Storm-3429 - Service Principal Mailbox Search Operations in Microsoft 365

### Detection Opportunity

Non-human service principal identity performs mailbox search operations in Microsoft 365 following Ivanti credential compromise

### Intelligence Context

- Microsoft Security Blog: Storm-3429 uses AOFs and targets Ivanti integration credentials for Microsoft Graph reconnaissance and mailbox access — [https://www.microsoft.com/en-us/security/blog/2026/12/22/storm-3429-aofs-targets-ivanti-integration-credentials-microsoft-graph-reconnaissance-mailbox-access/](https://www.microsoft.com/en-us/security/blog/2026/12/22/storm-3429-aofs-targets-ivanti-integration-credentials-microsoft-graph-reconnaissance-mailbox-access/)
  - Context: After gaining access via compromised Ivanti-linked application secrets, Storm-3429 searched mailboxes in Microsoft 365 using the service principal identity, representing post-compromise data access behavior.

### Search Metadata

- CVEs: Not specified
- Threat actors: Storm-3429
- ATT&CK tags: T1114.001, T1114
- Products: Microsoft 365, Microsoft Entra, Ivanti
- Platforms: Not specified
- Malware: Not specified
- Tools: Not specified
- Search tags: Storm-3429, Microsoft 365, Microsoft Entra, Ivanti, T1114.001, T1114

### Relevant IOCs

No explicit IOCs were preserved for this detection.

### Metadata

- Readiness: requires environment mapping
- Platform: Microsoft Sentinel
- Analytic type: scheduled_rule
- Severity recommendation: high
- MITRE ATT&CK: Collection: T1114 Email Collection/ T1114.001 Local Email Collection (medium)

### Deployment Gates

- MailItemsAccessed and SearchQueryInitiated operations in OfficeActivity require Exchange Online mailbox auditing to be enabled per mailbox; these events are absent without explicit enablement and are only available for E3/E5 licensed mailboxes.
- The Office 365 Management Activity connector or Microsoft 365 Defender connector must be configured to populate OfficeActivity in the Sentinel workspace.

**Required telemetry:**
- OfficeActivity, AADServicePrincipalSignInLogs

### KQL

```kql
let LookbackPeriod = 1d;
let IvantiSPs =
    AADServicePrincipalSignInLogs
    | where TimeGenerated > ago(LookbackPeriod)
    | where tolower(ServicePrincipalName) has "ivanti"
    | where ResultType == 0
    | summarize
        SignInIPs = make_set(IPAddress, 50),
        LastSignIn = max(TimeGenerated)
        by AppId, ServicePrincipalName;
OfficeActivity
| where TimeGenerated > ago(LookbackPeriod)
| where RecordType in ("ExchangeItem", "ExchangeItemGroup")
| where Operation in ("SearchQueryInitiated", "MailItemsAccessed", "Search", "MessageBind")
| where isnotempty(ClientAppId)
| join kind=inner IvantiSPs on $left.ClientAppId == $right.AppId
| summarize
    OperationCount = count(),
    MailboxesAccessed = make_set(MailboxOwnerUPN, 100),
    Operations = make_set(Operation, 20),
    SignInIPs = any(SignInIPs),
    ServicePrincipalName = any(ServicePrincipalName),
    LastSignIn = any(LastSignIn),
    ClientIPs = make_set(ClientIP, 20),
    ResultStatuses = make_set(ResultStatus, 10)
    by ClientAppId, bin(TimeGenerated, 1h)
| project
    TimeGenerated,
    ClientAppId,
    ServicePrincipalName,
    OperationCount,
    MailboxesAccessed,
    Operations,
    ClientIPs,
    SignInIPs,
    LastSignIn,
    ResultStatuses
```

### False Positives / Tuning / Risks / Caveats

**Expected false positives:**
- Legitimate Ivanti ITSM integrations that perform mailbox searches as part of ticket creation or email-to-ticket workflows will match this detection.
- Ivanti service principals used for compliance or eDiscovery automation that access mailboxes on a scheduled basis will generate recurring alerts.
- Shared service accounts or automation pipelines that use Ivanti-registered application identities for mail processing will appear as positives.

**Tuning notes:**
- Replace the tolower() has 'ivanti' filter with a join against a watchlist of known Ivanti AppIds once the application inventory is available.
- Add a minimum OperationCount threshold such as OperationCount > 5 to suppress single-access noise and focus on bulk mailbox access patterns.
- Scope MailboxesAccessed to high-value accounts such as executives or privileged users by adding a filter on MailboxOwnerUPN against a watchlist before the summarize.
- Remove MessageBind from the Operation filter during initial deployment and add it back only after baselining SearchQueryInitiated and MailItemsAccessed volume.

**Risks / caveats:**
- MailItemsAccessed and SearchQueryInitiated operations in OfficeActivity require Exchange Online mailbox auditing to be enabled per mailbox; these events are absent without explicit enablement and are only available for E3/E5 licensed mailboxes.
- The ClientAppId field in OfficeActivity is not guaranteed to be populated for all Exchange Online audit record types; it is populated for app-only and OAuth delegated access but may be empty for legacy protocol access.
- AADServicePrincipalSignInLogs requires the Microsoft Entra diagnostic settings connector to be streaming to the Sentinel workspace.
- The Office 365 Management Activity connector or Microsoft 365 Defender connector must be configured to populate OfficeActivity in the Sentinel workspace.

### Triage Runbook

**First 15 minutes:**
- Validate that the ClientAppId and ServicePrincipalName correspond to a known Ivanti application used for mail processing, ticketing, compliance, or eDiscovery.
- Review the mailbox operations performed, including SearchQueryInitiated, MailItemsAccessed, Search, or MessageBind, and identify which mailboxes were touched.
- Check whether the mailbox owners are high-value targets such as executives, finance, HR, legal, or privileged administrators.
- Review the sign-in context for the service principal, including source IPs, last sign-in time, and whether the access pattern is consistent with the integration's normal schedule.
- Look for bulk or repeated mailbox access, unusual result statuses, or activity outside the expected business window.

**Evidence to collect:**
- OfficeActivity records for the alert window, including Operation, MailboxOwnerUPN, ResultStatus, ClientAppId, ClientIP, and TimeGenerated.
- AADServicePrincipalSignInLogs for the same AppId, including SignInTime, IPAddress, ResultType, and CorrelationId.
- A list of all mailboxes accessed and the count of operations per mailbox during the alert period.
- Any tenant documentation or service owner confirmation describing the expected mailbox search behavior for this Ivanti integration.
- A timeline of mailbox access before and after the alert to determine whether the activity is isolated or ongoing.

**Pivot points:**
- OfficeActivity filtered on the same ClientAppId to enumerate all mailbox operations and affected users.
- AADServicePrincipalSignInLogs filtered on the same AppId to review authentication history and source IPs.
- OfficeActivity grouped by MailboxOwnerUPN and Operation to identify bulk access or repeated searches.
- If available, Exchange Online audit or mailbox audit settings to confirm whether the observed operations are expected and fully logged.
- Related Microsoft Entra audit events for service principal changes, consent grants, or credential updates.

**Benign explanations:**
- A legitimate Ivanti workflow may search mailboxes to create tickets, route messages, or process automated email intake.
- Compliance, archiving, or eDiscovery automation may use a service principal to search and access mailboxes on a schedule.
- The service principal may be part of a known integration that accesses a limited set of mailboxes as designed.

**Escalation criteria:**
- The service principal is not a known approved integration or the AppId is unfamiliar.
- Mailbox access is broad, repeated, or targets sensitive users without a documented business need.
- The activity includes unusual search volume, many distinct mailboxes, or access outside normal operating hours.
- There are signs of compromise such as unexpected source IPs, credential changes, or additional suspicious Microsoft 365 activity.

**Containment actions:**
- If abuse is suspected, disable or revoke the service principal credentials and invalidate active tokens.
- Suspend the integration temporarily if it is not required for immediate business operations.
- Restrict or block suspicious source IPs if they are not part of the approved integration path.
- Preserve OfficeActivity and sign-in logs before making changes to avoid losing evidence.

**Closure criteria:**
- The mailbox searches are confirmed as expected behavior for a documented Ivanti integration.
- The accessed mailboxes and operations align with approved business workflows and no sensitive misuse is identified.
- No additional suspicious activity is found in the service principal's sign-in or mailbox access history.
- Any tuning, allowlisting, or owner validation is completed and recorded for future triage.

<br/>
---
<br/>

## Recommended Next Actions

### Pre-Deployment Checklist by Dependency Type

**Telemetry availability:**
- Storm-3429 - Ivanti Service Principal Sign-In Followed by Graph Directory Enumeration: Environment-specific telemetry or field mapping must be resolved for Microsoft Sentinel: AADServicePrincipalSignInLogs, AuditLogs before scheduling.
- Storm-3429 - Service Principal Mailbox Search Operations in Microsoft 365: The Office 365 Management Activity connector or Microsoft 365 Defender connector must be configured to populate OfficeActivity in the Sentinel workspace.

**Licensing / identity risk fields:**
- Storm-3429 - Service Principal Mailbox Search Operations in Microsoft 365: MailItemsAccessed and SearchQueryInitiated operations in OfficeActivity require Exchange Online mailbox auditing to be enabled per mailbox; these events are absent without explicit enablement and are only available for E3/E5 licensed mailboxes.

**Shared-table notes:**
- AADServicePrincipalSignInLogs: shared by Storm-3429 - Ivanti Service Principal Sign-In Followed by Graph Directory Enumeration; Storm-3429 - Service Principal Mailbox Search Operations in Microsoft 365

### Sequenced Deployment Plan

1. Resolve environment-mapping detections next: Storm-3429 - Ivanti Service Principal Sign-In Followed by Graph Directory Enumeration; Storm-3429 - Service Principal Mailbox Search Operations in Microsoft 365.

### Hunting Agenda and Promotion Criteria

- Storm-3429 - Ivanti Service Principal Sign-In Followed by Graph Directory Enumeration: Environment-specific telemetry or field mapping must be resolved for Microsoft Sentinel: AADServicePrincipalSignInLogs, AuditLogs before scheduling.; baseline expected benign activity and define an alert-volume threshold; prove correlation keys join correctly on real tenant telemetry.
- Storm-3429 - Service Principal Mailbox Search Operations in Microsoft 365: MailItemsAccessed and SearchQueryInitiated operations in OfficeActivity require Exchange Online mailbox auditing to be enabled per mailbox; these events are absent without explicit enablement and are only available for E3/E5 licensed mailboxes.; baseline expected benign activity and define an alert-volume threshold; prove correlation keys join correctly on real tenant telemetry.

### Unique Blind Spot Callout

No unique blind spot was isolated beyond the detection-specific gates above.

<br/>
---
<br/>

_Generated by DevSecOpsDadAttack threat intelligence and detection engineering. Validate detections before deployment._
