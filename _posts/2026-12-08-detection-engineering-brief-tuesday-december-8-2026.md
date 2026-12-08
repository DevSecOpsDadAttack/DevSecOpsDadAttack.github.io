---
layout: post
title: "Detection Engineering Brief - Tuesday, December 8, 2026"
subtitle: "Threat intelligence translated into detection engineering action."
date: 2026-12-08
author: DevSecOpsDad
tags:
  - detection-engineering
  - kql
  - email
  - identity
  - T1114
  - T1114.003
---

## Detection Engineering Summary

This brief produced 2 detection candidates.

1 production candidate, 0 hunting-only, 1 require environment mapping, and 0 rejected.

2 detections include KQL. 2 include ATT&CK mappings. 2 include triage guidance.

Search metadata extracted for this run includes: email, identity, T1114, T1114.003.

No explicit IOCs were preserved for this run.

Deployment blockers or scheduling gates were identified for: Corporate Inbox Receiving Mail Re-Sent from Personal Email Domains via Forwarding Rules.

Detection candidates were derived from recent cybersecurity reporting, operational threat research, RSS intelligence feeds, and related detection engineering sources.

<br/>
---
<br/>

## Detection 1: Inbox Forwarding Rule Created Targeting External or Personal Email Domains

### Detection Opportunity

Automated inbox rules created to re-send personal emails into corporate inboxes, enabling phishing bypass of secure email gateways.

### Intelligence Context

- Unit 42: The Risk of Consumer-to-Corporate Re-Sent Emails — [https://unit42.paloaltonetworks.com/resent-email-phishing-bypass/](https://unit42.paloaltonetworks.com/resent-email-phishing-bypass/)
  - Context: Unit 42 reporting describes automated inbox forwarding rules that re-send personal email into corporate inboxes, allowing phishing messages to bypass secure email gateways by inheriting trusted forwarding reputation.

### Search Metadata

- CVEs: Not specified
- Threat actors: Not specified
- ATT&CK tags: T1114, T1114.003
- Products: Not specified
- Platforms: email, identity
- Malware: Not specified
- Tools: Not specified
- Search tags: email, identity, T1114, T1114.003

### Relevant IOCs

No explicit IOCs were preserved for this detection.

### Metadata

- Readiness: production candidate
- Platform: Microsoft Sentinel
- Analytic type: scheduled_rule
- Severity recommendation: high
- MITRE ATT&CK: Collection: T1114 Email Collection/ T1114.003 Email Forwarding Rule (medium)

### Deployment Gates

- No gate-level deployment blockers identified.

**Required telemetry:**
- OfficeActivity

### KQL

```kql
let PersonalDomains = dynamic(["gmail.com", "yahoo.com", "hotmail.com", "outlook.com", "icloud.com", "protonmail.com", "live.com", "aol.com", "mail.com", "yandex.com", "zoho.com"]);
OfficeActivity
| where TimeGenerated >= ago(7d)
| where OfficeWorkload =~ "Exchange"
| where Operation in ("New-InboxRule", "Set-InboxRule")
| where ResultStatus =~ "True"
| extend ParamsStr = tostring(Parameters)
| where ParamsStr has_any ("ForwardTo", "RedirectTo", "ForwardAsAttachmentTo")
| extend ParamsParsed = todynamic(Parameters)
| extend
    ForwardTarget_mv = "",
    RuleName = ""
| mv-apply param = ParamsParsed on (
    where param.Name in ("ForwardTo", "RedirectTo", "ForwardAsAttachmentTo")
    | extend ForwardTarget_mv = tostring(param.Value)
)
| mv-apply param = ParamsParsed on (
    where param.Name =~ "Name"
    | extend RuleName = tostring(param.Value)
)
| extend ForwardTarget_regex = extract(@"(?:ForwardTo|RedirectTo|ForwardAsAttachmentTo)[^;]*?([\w.+%-]+@[\w.-]+\.[a-z]{2,})", 1, ParamsStr)
| extend ForwardTarget = iff(isnotempty(ForwardTarget_mv), ForwardTarget_mv, ForwardTarget_regex)
| where isnotempty(ForwardTarget)
| extend TargetDomain = tolower(tostring(split(ForwardTarget, "@")[1]))
| where TargetDomain in~ (PersonalDomains)
| project
    TimeGenerated,
    UserId,
    MailboxOwnerUPN,
    Operation,
    RuleName,
    ForwardTarget,
    TargetDomain,
    ClientInfoString,
    ResultStatus,
    ParamsStr
```

### False Positives / Tuning / Risks / Caveats

**Expected false positives:**
- Legitimate users who intentionally forward corporate mail to a personal account for approved remote-work or accessibility purposes.
- IT administrators or helpdesk accounts that configure forwarding rules on behalf of users.
- Shared mailboxes or distribution group owners with documented consumer-domain forwarding requirements.

**Tuning notes:**
- Add an exclusion set for known-legitimate service account UPNs or shared mailbox addresses: extend ExcludedAccounts = dynamic([]) → where UserId !in (ExcludedAccounts).
- Consider adding a second condition to flag forwarding to any external domain (not just personal domains) if the organization's policy prohibits all external auto-forwarding.
- Pair this detection with an Azure AD Conditional Access or Exchange transport rule audit to correlate whether the forwarding rule bypasses existing transport-layer block policies.

**Risks / caveats:**
- OfficeActivity requires the Microsoft 365 (Office 365) connector to be enabled in Sentinel and Exchange mailbox audit logging to be turned on for the tenant. If either is absent, the table will be empty or missing New-InboxRule and Set-InboxRule records.
- The Parameters field in OfficeActivity is a serialized JSON array of name-value pairs. Its exact string representation can vary by tenant configuration and connector version; the regex extraction may return empty results if the serialization format differs from the assumed layout.
- The PersonalDomains list is not exhaustive; regional consumer providers (e.g., gmx.com, web.de, qq.com) are not included by default and should be added based on the organization's user geography.
- The 7-day lookback window may miss rules created before the window; consider extending to 14 or 30 days for initial baselining.

### Triage Runbook

**First 15 minutes:**
- Confirm the alert is for a successful rule creation or modification and note the mailbox owner, rule name, forwarding target, and client context.
- Check whether the forwarding target is a known approved address, shared mailbox, or helpdesk-managed destination.
- Review recent sign-in activity for the mailbox owner around the rule creation time for impossible travel, unfamiliar device, legacy auth, or suspicious IPs.
- Look for other mailbox changes in the same time window, such as password reset, MFA changes, new OAuth consent, or additional inbox rules.

**Evidence to collect:**
- OfficeActivity record details: TimeGenerated, UserId, MailboxOwnerUPN, Operation, RuleName, ForwardTarget, TargetDomain, ClientInfoString, ResultStatus.
- Mailbox audit history showing whether the rule was created, edited, or removed and whether multiple forwarding actions exist.
- Identity telemetry for the mailbox owner: sign-in logs, MFA events, device and IP context, and any recent account recovery or password reset activity.
- Any business justification or ticket approving forwarding to the personal domain, including the approver and effective dates.

**Pivot points:**
- OfficeActivity for additional New-InboxRule and Set-InboxRule events by the same UserId or MailboxOwnerUPN.
- Entra ID sign-in logs for the mailbox owner around the alert timestamp to identify suspicious access patterns.
- Mailbox audit or Exchange admin activity to see whether an administrator or delegated account created the rule.
- EmailEvents or message trace data to identify whether messages were subsequently forwarded or re-sent to the target domain.

**Benign explanations:**
- The user has an approved remote-work or accessibility exception allowing forwarding to a personal account.
- A helpdesk or mail administrator created the rule on behalf of the user during support activity.
- The mailbox is a shared mailbox or service mailbox with documented consumer-domain forwarding requirements.

**Escalation criteria:**
- The forwarding target is not approved and the user cannot explain the rule creation.
- The rule was created shortly after a suspicious sign-in, password reset, or MFA change.
- Multiple forwarding or redirect rules were created, or the rule was created from an unusual client or IP.
- The mailbox contains sensitive business data or is used by executives, finance, HR, or legal staff.

**Containment actions:**
- Disable or remove the unauthorized inbox forwarding rule after confirming it is not business-approved.
- Reset the mailbox owner password and revoke active sessions if account compromise is suspected.
- Review and remove any additional suspicious inbox rules or mail flow changes on the mailbox.
- If policy allows, temporarily block external auto-forwarding for the affected mailbox until investigation is complete.

**Closure criteria:**
- The forwarding rule is verified as approved and documented, or it has been removed as unauthorized.
- No additional suspicious mailbox changes, sign-in anomalies, or related compromise indicators are found.
- The mailbox owner has been notified and any required remediation, such as password reset or session revocation, is complete.
- The alert is linked to a known administrative action or approved exception and recorded in the case notes.

<br/>
---
<br/>

## Detection 2: Corporate Inbox Receiving Mail Re-Sent from Personal Email Domains via Forwarding Rules

### Detection Opportunity

Phishing messages delivered to corporate inboxes through re-sent mail flow originating from personal email accounts, bypassing secure email gateway inspection.

### Intelligence Context

- Unit 42: The Risk of Consumer-to-Corporate Re-Sent Emails — [https://unit42.paloaltonetworks.com/resent-email-phishing-bypass/](https://unit42.paloaltonetworks.com/resent-email-phishing-bypass/)
  - Context: Unit 42 reporting identifies that phishing messages re-sent from personal inboxes into corporate inboxes via automated forwarding rules can bypass secure email gateways because the forwarding path inherits trusted sender reputation, masking the original malicious sender.

### Search Metadata

- CVEs: Not specified
- Threat actors: Not specified
- ATT&CK tags: T1114, T1114.003
- Products: Not specified
- Platforms: email, identity
- Malware: Not specified
- Tools: Not specified
- Search tags: email, identity, T1114, T1114.003

### Relevant IOCs

No explicit IOCs were preserved for this detection.

### Metadata

- Readiness: requires environment mapping
- Platform: Microsoft Sentinel
- Analytic type: hunting
- Severity recommendation: medium
- MITRE ATT&CK: Collection: T1114 Email Collection/ T1114.003 Email Forwarding Rule (medium)

### Deployment Gates

- The EmailEvents table (Defender XDR) is required to reliably detect inbound delivery from personal domains with sender, recipient, and delivery action fields. This table is only available if Microsoft Defender for Office 365 Plan 1 or Plan 2 is licensed and the Advanced Hunting connector or Sentinel integration is configured.
- Subject field availability in EmailEvents depends on Defender for Office 365 licensing tier; it may be null in some configurations.

**Required telemetry:**
- OfficeActivity, EmailEvents

### KQL

```kql
let PersonalDomains = dynamic(["gmail.com", "yahoo.com", "hotmail.com", "outlook.com", "icloud.com", "protonmail.com", "live.com", "aol.com", "mail.com", "yandex.com", "zoho.com"]);
let RuleCreators =
    OfficeActivity
    | where TimeGenerated >= ago(14d)
    | where OfficeWorkload =~ "Exchange"
    | where Operation in ("New-InboxRule", "Set-InboxRule")
    | where ResultStatus =~ "True"
    | extend ParamsStr = tostring(Parameters)
    | where ParamsStr has_any ("ForwardTo", "RedirectTo", "ForwardAsAttachmentTo")
    | summarize RuleCreatedAt = max(TimeGenerated) by MailboxOwnerUPN;
EmailEvents
| where TimeGenerated >= ago(7d)
| where DeliveryAction =~ "Delivered"
| extend SenderFromDomain = tolower(tostring(split(SenderFromAddress, "@")[1]))
| where SenderFromDomain in~ (PersonalDomains)
| join kind=inner RuleCreators on $left.RecipientEmailAddress == $right.MailboxOwnerUPN
| where TimeGenerated >= RuleCreatedAt
| project
    TimeGenerated,
    RecipientEmailAddress,
    SenderFromAddress,
    SenderFromDomain,
    Subject,
    DeliveryAction,
    NetworkMessageId,
    RuleCreatedAt
```

### False Positives / Tuning / Risks / Caveats

**Expected false positives:**
- Users who legitimately forward newsletters or personal correspondence from consumer accounts to their corporate inbox for convenience.
- Shared project mailboxes that receive updates from external collaborators using personal email accounts.
- Automated notification services that send from consumer-domain addresses to corporate recipients.

**Tuning notes:**
- To reduce noise, add a minimum message volume threshold per recipient: summarize DeliveryCount = count() by RecipientEmailAddress, SenderFromDomain → where DeliveryCount > 1.
- Consider extending the correlation to check whether the SenderFromAddress matches the ForwardTarget extracted in the companion inbox rule detection for a higher-confidence causal link.
- Add exclusions for known bulk notification senders or internal service accounts that use consumer-domain addresses.
- If EmailEvents is not available, an alternative is to ingest Microsoft 365 Message Trace logs via a custom connector or Logic App and query that custom table instead.

**Risks / caveats:**
- OfficeActivity does not emit a 'MessageDelivered' operation in standard Microsoft 365 Exchange audit configurations. Querying for this operation will return zero results in most tenants, making the original query non-functional as written.
- The EmailEvents table (Defender XDR) is required to reliably detect inbound delivery from personal domains with sender, recipient, and delivery action fields. This table is only available if Microsoft Defender for Office 365 Plan 1 or Plan 2 is licensed and the Advanced Hunting connector or Sentinel integration is configured.
- The join between OfficeActivity inbox rule records and EmailEvents delivery records requires that MailboxOwnerUPN in OfficeActivity matches RecipientEmailAddress in EmailEvents, which depends on consistent UPN-to-email-address mapping in the tenant's identity configuration.
- EmailEvents is a Defender XDR table. In Microsoft Sentinel, it is available only if the Microsoft Defender XDR connector is enabled and the EmailEvents table is being ingested. Confirm table availability before scheduling.

### Triage Runbook

**First 15 minutes:**
- Confirm the recipient mailbox, sender address, subject, delivery action, and the correlated rule creation time.
- Check whether the sender domain is a common consumer provider and whether the message was delivered after the forwarding rule was created.
- Review the message content and headers for phishing indicators, credential prompts, payment requests, or links to external sites.
- Validate whether the recipient mailbox owner recognizes the sender and whether the message was expected or business-related.

**Evidence to collect:**
- EmailEvents details: SenderFromAddress, SenderFromDomain, RecipientEmailAddress, DeliveryAction, NetworkMessageId, Subject, and timestamp.
- The correlated inbox rule creation record, including RuleCreatedAt and any forwarding target associated with the mailbox.
- Message body, attachments, URLs, and header information for the delivered email if available.
- User confirmation or business context explaining why a personal-domain sender would legitimately deliver to the corporate mailbox.

**Pivot points:**
- EmailEvents for additional messages from the same SenderFromDomain or SenderFromAddress to the same recipient or other recipients.
- OfficeActivity for inbox rule creation or modification on the recipient mailbox around the RuleCreatedAt timestamp.
- EmailEvents or Defender email investigation views using NetworkMessageId to trace the full delivery path and related messages.
- Entra ID sign-in logs for the recipient mailbox owner if the message appears to be part of a broader account compromise.

**Benign explanations:**
- The recipient intentionally forwards personal mail into the corporate mailbox for convenience or remote-work reasons.
- The sender is a legitimate personal account used by a known customer, partner, or contractor.
- The message is a normal newsletter, notification, or personal correspondence that is not malicious.

**Escalation criteria:**
- The delivered message contains phishing content, credential harvesting, malicious links, or payment fraud indicators.
- The recipient denies knowledge of the sender or the message and the delivery aligns with a newly created forwarding rule.
- Multiple delivered messages from personal domains are observed, especially if they are high-value targets or repeated attempts.
- The mailbox owner shows signs of compromise or the message is associated with other suspicious account activity.

**Containment actions:**
- Quarantine or remove the suspicious message if it is confirmed malicious and still present in the mailbox.
- Disable or remove the forwarding rule if it is unauthorized or being used to bypass email security controls.
- Reset credentials and revoke sessions if the mailbox owner is suspected to be compromised.
- Block or monitor the sender domain or specific sender if the campaign is active and policy permits.

**Closure criteria:**
- The message is confirmed benign, expected, and consistent with an approved forwarding workflow.
- Any malicious message has been contained and the forwarding path has been removed or approved by policy.
- No additional suspicious messages or related account anomalies are found during the review window.
- The case includes the NetworkMessageId, sender context, and justification for the final disposition.

<br/>
---
<br/>

## Recommended Next Actions

### Pre-Deployment Checklist by Dependency Type

**Licensing / identity risk fields:**
- Corporate Inbox Receiving Mail Re-Sent from Personal Email Domains via Forwarding Rules: The EmailEvents table (Defender XDR) is required to reliably detect inbound delivery from personal domains with sender, recipient, and delivery action fields. This table is only available if Microsoft Defender for Office 365 Plan 1 or Plan 2 is licensed and the Advanced Hunting connector or Sentinel integration is configured.
- Corporate Inbox Receiving Mail Re-Sent from Personal Email Domains via Forwarding Rules: Subject field availability in EmailEvents depends on Defender for Office 365 licensing tier; it may be null in some configurations.

**Shared-table notes:**
- OfficeActivity: shared by Inbox Forwarding Rule Created Targeting External or Personal Email Domains; Corporate Inbox Receiving Mail Re-Sent from Personal Email Domains via Forwarding Rules

### Sequenced Deployment Plan

1. Start with production candidates that have no gate-level blockers: Inbox Forwarding Rule Created Targeting External or Personal Email Domains.
2. Resolve environment-mapping detections next: Corporate Inbox Receiving Mail Re-Sent from Personal Email Domains via Forwarding Rules.

### Hunting Agenda and Promotion Criteria

- Corporate Inbox Receiving Mail Re-Sent from Personal Email Domains via Forwarding Rules: The EmailEvents table (Defender XDR) is required to reliably detect inbound delivery from personal domains with sender, recipient, and delivery action fields. This table is only available if Microsoft Defender for Office 365 Plan 1 or Plan 2 is licensed and the Advanced Hunting connector or Sentinel integration is configured.; baseline expected benign activity and define an alert-volume threshold; prove correlation keys join correctly on real tenant telemetry.

### Unique Blind Spot Callout

No unique blind spot was isolated beyond the detection-specific gates above.

<br/>
---
<br/>

_Generated by DevSecOpsDadAttack threat intelligence and detection engineering. Validate detections before deployment._
