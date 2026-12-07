---
layout: post
title: "Detection Engineering Brief - Monday, December 7, 2026"
subtitle: "Threat intelligence translated into detection engineering action."
date: 2026-12-07
author: DevSecOpsDad
tags:
  - detection-engineering
  - kql
  - CVE-2026-114938
  - T1190
  - Keycloak
  - Java
  - email security gateways
---

## Detection Engineering Summary

This brief produced 3 detection candidates.

0 production candidates, 0 hunting-only, 3 require environment mapping, and 0 rejected.

3 detections include KQL. 2 include ATT&CK mappings. 3 include triage guidance.

Search metadata extracted for this run includes: CVE-2026-114938, T1190, Keycloak, Java, email security gateways.

No explicit IOCs were preserved for this run.

Deployment blockers or scheduling gates were identified for: Keycloak Exploitation Attempt - Repeated Inbound Connections to Auth Ports from External IPs; Keycloak CVE-2026-114938 - Anomalous BASE64 Payload in Authentication Endpoint Requests; Phishing Email Re-Sent from Consumer Mail Provider to Corporate Inbox.

Detection candidates were derived from recent cybersecurity reporting, operational threat research, RSS intelligence feeds, and related detection engineering sources.

<br/>
---
<br/>

## Detection 1: Keycloak Exploitation Attempt - Repeated Inbound Connections to Auth Ports from External IPs

### Detection Opportunity

Exploitation attempts targeting an internet-exposed Keycloak instance via repeated inbound connections to Keycloak default ports from external IP addresses.

### Intelligence Context

- SANS ISC: Exposing a Vulnerable Keycloak Server to the Internet, (Fri, Dec 4th) — [https://isc.sans.edu/diary/rss/33576](https://isc.sans.edu/diary/rss/33576)
  - Context: The article describes deliberately exposing a vulnerable Keycloak instance to the internet and observing exploitation attempts, including specially crafted BASE64 strings sent to trigger memory corruption via CVE-2026-114938.

### Search Metadata

- CVEs: CVE-2026-114938
- Threat actors: Not specified
- ATT&CK tags: T1190
- Products: Keycloak
- Platforms: Java
- Malware: Not specified
- Tools: Not specified
- Search tags: CVE-2026-114938, T1190, Keycloak, Java

### Relevant IOCs

No explicit IOCs were preserved for this detection.

### Metadata

- Readiness: requires environment mapping
- Platform: Microsoft Sentinel
- Analytic type: hunting
- Severity recommendation: high
- MITRE ATT&CK: Initial Access: T1190 Exploit Public-Facing Application (high)

### Deployment Gates

- Environment-specific telemetry or field mapping must be resolved for Microsoft Sentinel: CommonSecurityLog, Syslog before scheduling.

**Required telemetry:**
- CommonSecurityLog, Syslog

### KQL

```kql
let KeycloakPorts = dynamic([8080, 8443]);
let LookbackWindow = 1h;
let MinRequestThreshold = 20;
let CorrelationWindowSec = 300;
let NetworkHits =
    CommonSecurityLog
    | where TimeGenerated >= ago(LookbackWindow)
    | where DestinationPort in (KeycloakPorts)
    | where isnotempty(SourceIP)
    | where ipv4_is_private(SourceIP) == false
    | summarize
        RequestCount = count(),
        RequestURLs = make_set(RequestURL, 30),
        FirstSeen = min(TimeGenerated),
        LastSeen = max(TimeGenerated),
        DeviceVendor = any(DeviceVendor),
        DeviceProduct = any(DeviceProduct)
        by SourceIP, DestinationPort, Computer
    | where RequestCount >= MinRequestThreshold;
let KeycloakErrors =
    Syslog
    | where TimeGenerated >= ago(LookbackWindow)
    | where ProcessName has_any ("keycloak", "standalone", "wildfly", "quarkus")
    | where SeverityLevel in ("err", "crit", "alert", "emerg")
        or Message has_any ("Exception", "OutOfMemory", "StackOverflow", "corrupt", "invalid base64", "decode error")
    | summarize
        ErrorCount = count(),
        SampleMessages = make_set(Message, 5),
        ErrorFirstSeen = min(TimeGenerated),
        ErrorLastSeen = max(TimeGenerated)
        by Computer;
NetworkHits
| join kind=inner (KeycloakErrors) on Computer
| where abs(datetime_diff('second', LastSeen, ErrorFirstSeen)) <= CorrelationWindowSec
    or abs(datetime_diff('second', FirstSeen, ErrorFirstSeen)) <= CorrelationWindowSec
| project
    SourceIP,
    DestinationPort,
    RequestCount,
    FirstSeen,
    LastSeen,
    Computer,
    ErrorCount,
    ErrorFirstSeen,
    ErrorLastSeen,
    SampleMessages,
    RequestURLs,
    DeviceVendor,
    DeviceProduct
```

### False Positives / Tuning / Risks / Caveats

**Expected false positives:**
- Legitimate load testing or health-check tools running from external IPs against Keycloak may exceed the request threshold.
- Keycloak application errors unrelated to exploitation (e.g., misconfigured clients, expired tokens) may coincide with external traffic and produce correlated alerts.
- Security scanners such as Qualys or Tenable running authenticated scans from external IPs may trigger both the network threshold and application errors.

**Tuning notes:**
- Increase MinRequestThreshold if legitimate external clients (e.g., federated identity providers, API consumers) regularly exceed 20 requests per hour.
- Expand ProcessName has_any list if the Keycloak deployment uses a custom wrapper script or container entrypoint that changes the reported process name.
- Widen CorrelationWindowSec from 300 to 600 or more if log ingestion latency between the firewall and Syslog sources is consistently above 2 minutes.
- Consider adding a DeviceVendor or DeviceProduct filter to CommonSecurityLog if multiple CEF sources are ingested and only the perimeter firewall is relevant.

**Risks / caveats:**
- CommonSecurityLog.DestinationPort is only populated when the upstream firewall or WAF connector logs layer-4 destination port per flow; many CEF sources omit this field for HTTP/HTTPS traffic.
- Syslog.ProcessName matching Keycloak runtime names (keycloak, standalone, wildfly, quarkus) requires that the Keycloak host forwards syslog to the Sentinel Syslog connector and that the process name is preserved in the CEF/syslog header.
- CommonSecurityLog does not contain a reliable host-to-IP mapping that can be joined to Syslog.Computer without additional enrichment; the join on Computer is only valid if the firewall logs the destination hostname in a field mapped to Computer, which is connector-dependent.
- The 1-hour lookback window may miss slow-and-low scanning campaigns that spread requests across multiple hours.

### Triage Runbook

**First 15 minutes:**
- Confirm the destination host is an internet-facing Keycloak server and identify the exposed port(s) and service owner.
- Review the source IP reputation, geolocation, ASN, and whether the IP is associated with scanners, proxies, or known business partners.
- Check whether the correlated Keycloak errors line up with the request burst and whether the errors include Base64 decode failures, memory corruption indicators, or crashes.
- Determine if there is any user impact: failed logins, elevated latency, service restarts, or authentication outages during the alert window.

**Evidence to collect:**
- Firewall/WAF logs for the source IP, destination port, request rate, and request URLs during the alert window.
- Keycloak application/syslog messages around the first and last seen times, including stack traces and exception text.
- Host telemetry for process restarts, JVM crashes, OOM events, or unusual CPU/memory spikes on the Keycloak server.
- Any reverse proxy or load balancer logs that show the exact HTTP paths and whether requests were blocked, allowed, or challenged.

**Pivot points:**
- CommonSecurityLog filtered on SourceIP, DestinationPort, RequestURL, DeviceVendor, and DeviceProduct for the same host and time range.
- Syslog filtered on the Keycloak host for ProcessName values matching keycloak/standalone/wildfly/quarkus and error keywords.
- Host or VM telemetry for the Keycloak server to check service restarts, resource exhaustion, and authentication failures.
- If available, proxy/WAF logs to pivot on the same SourceIP and correlate request patterns across multiple endpoints.

**Benign explanations:**
- Legitimate vulnerability scanning or external health checks may generate repeated requests and application errors.
- A misconfigured client, load test, or integration test may exceed the request threshold without malicious intent.
- Security tools such as authenticated scanners can trigger both network volume and application exceptions on exposed services.

**Escalation criteria:**
- Escalate immediately if the Keycloak host shows crashes, repeated restarts, memory corruption indicators, or authentication outage.
- Escalate if the source IP is making targeted requests to Keycloak auth endpoints with payloads that resemble exploit attempts rather than generic scanning.
- Escalate if multiple hosts or multiple source IPs are involved, suggesting coordinated exploitation or broad internet scanning.
- Escalate if there is evidence of post-exploitation activity on the Keycloak host or adjacent systems after the alert window.

**Containment actions:**
- Temporarily restrict access to Keycloak auth ports at the perimeter if the service is internet-exposed and exploitation appears active.
- Block or rate-limit the offending source IPs at the WAF/firewall if they are clearly malicious and not business-critical.
- If exploitation is suspected, isolate the Keycloak host from the internet-facing path and preserve logs and memory/process evidence before remediation.
- Coordinate with the application owner to validate whether a patch, configuration change, or emergency rollback is required.

**Closure criteria:**
- The source IP is confirmed as a benign scanner, test system, or approved partner activity.
- Keycloak logs show no exploit-specific errors, no crashes, and no service degradation during the alert window.
- The traffic pattern is consistent with normal operational testing and has an approved change ticket or owner confirmation.
- Any required patching, hardening, or blocking has been completed and the alert is documented with supporting evidence.

<br/>
---
<br/>

## Detection 2: Keycloak CVE-2026-114938 - Anomalous BASE64 Payload in Authentication Endpoint Requests

### Detection Opportunity

Attackers send specially crafted BASE64 strings to Keycloak authentication endpoints to trigger memory corruption as part of CVE-2026-114938 exploitation.

### Intelligence Context

- SANS ISC: Exposing a Vulnerable Keycloak Server to the Internet, (Fri, Dec 4th) — [https://isc.sans.edu/diary/rss/33576](https://isc.sans.edu/diary/rss/33576)
  - Context: The article explicitly states the vulnerability is exploited by passing specially crafted BASE64 strings to a Java application, targeting Keycloak authentication endpoints to cause memory corruption.

### Search Metadata

- CVEs: CVE-2026-114938
- Threat actors: Not specified
- ATT&CK tags: T1190
- Products: Keycloak
- Platforms: Java
- Malware: Not specified
- Tools: Not specified
- Search tags: CVE-2026-114938, T1190, Keycloak, Java

### Relevant IOCs

No explicit IOCs were preserved for this detection.

### Metadata

- Readiness: requires environment mapping
- Platform: Microsoft Sentinel
- Analytic type: hunting
- Severity recommendation: high
- MITRE ATT&CK: Initial Access: T1190 Exploit Public-Facing Application (high)

### Deployment Gates

- Environment-specific telemetry or field mapping must be resolved for Microsoft Sentinel: Syslog, CommonSecurityLog before scheduling.

**Required telemetry:**
- Syslog, CommonSecurityLog

### KQL

```kql
let LookbackWindow = 1h;
let CorrelationWindowSec = 30;
let KeycloakDecodeErrors =
    Syslog
    | where TimeGenerated >= ago(LookbackWindow)
    | where ProcessName has_any ("keycloak", "standalone", "wildfly", "quarkus")
    | where Message has_any (
        "IllegalArgumentException",
        "Base64",
        "MalformedInputException",
        "OutOfMemoryError",
        "heap space",
        "corrupt",
        "decode"
    )
    | project ErrorTime = TimeGenerated, Computer, Message, SeverityLevel;
let KeycloakAuthRequests =
    CommonSecurityLog
    | where TimeGenerated >= ago(LookbackWindow)
    | where isnotempty(RequestURL)
    | where RequestURL has_any (
        "/auth/realms",
        "/realms",
        "/protocol/openid-connect",
        "/token",
        "/login-actions"
    )
    | where isnotempty(SourceIP)
    | where ipv4_is_private(SourceIP) == false
    | project
        RequestTime = TimeGenerated,
        SourceIP,
        RequestURL,
        Activity,
        DeviceVendor,
        DeviceProduct;
KeycloakDecodeErrors
| join kind=inner (KeycloakAuthRequests) on $left.ErrorTime between (
    (RequestTime - totimespan(CorrelationWindowSec * 1s)) ..
    (RequestTime + totimespan(CorrelationWindowSec * 1s))
)
| summarize
    ErrorCount = count(),
    SampleErrors = make_set(Message, 5),
    SourceIPs = make_set(SourceIP, 20),
    RequestURLs = make_set(RequestURL, 20),
    DeviceVendor = any(DeviceVendor),
    DeviceProduct = any(DeviceProduct)
    by Computer, bin(ErrorTime, 5m)
| order by ErrorCount desc
| project
    Computer,
    ErrorTime,
    ErrorCount,
    SampleErrors,
    SourceIPs,
    RequestURLs,
    DeviceVendor,
    DeviceProduct
```

### False Positives / Tuning / Risks / Caveats

**Expected false positives:**
- Legitimate clients sending malformed or oversized tokens to Keycloak may trigger Base64 decode exceptions without malicious intent.
- Automated token refresh flows with expired or corrupted tokens may produce IllegalArgumentException entries in Syslog.
- Security scanners probing Keycloak authentication endpoints may generate both network hits and application errors simultaneously.

**Tuning notes:**
- Widen CorrelationWindowSec to 60 or 120 if log ingestion latency between the firewall and Syslog sources is consistently above 15 seconds.
- Add a SeverityLevel filter (err, crit, alert, emerg) to KeycloakDecodeErrors if informational-level Base64 log entries produce excessive noise.
- Extend RequestURL has_any to include custom Keycloak realm paths specific to the deployment.
- If the Keycloak host hostname is known and consistent across both data sources, add a Computer == DeviceName or equivalent join key to reduce cross-host false correlations.

**Risks / caveats:**
- CommonSecurityLog.RequestURL is only populated when the upstream WAF or reverse proxy logs the full HTTP request path in the CEF RequestURL field; many firewall connectors do not populate this field for HTTPS traffic without SSL inspection.
- Syslog.Message containing Java exception text (IllegalArgumentException, OutOfMemoryError, Base64 decode errors) requires that Keycloak is configured to write application logs to syslog rather than to a local file, which is not the default Keycloak logging configuration.
- The time-window correlation between Syslog and CommonSecurityLog is approximate and depends on both sources having synchronized TimeGenerated values; clock skew between the Keycloak host and the firewall can cause missed correlations.
- The between join predicate on datetime columns across two large tables may be computationally expensive on high-volume environments; consider reducing LookbackWindow or pre-filtering both sides more aggressively if query times out.

### Triage Runbook

**First 15 minutes:**
- Confirm the affected host is the Keycloak instance referenced by the alert and identify the exact authentication endpoint being targeted.
- Inspect the sample errors and request URLs for exploit indicators such as malformed Base64, decode errors, or memory corruption symptoms.
- Check whether the alert coincides with service instability, authentication failures, JVM exceptions, or process restarts.
- Determine whether the source IPs are external and whether the requests are concentrated from one host or distributed across multiple sources.

**Evidence to collect:**
- Keycloak syslog/application errors, including stack traces, exception names, and timestamps around the alert.
- Web/proxy/WAF logs showing the request URLs, source IPs, user agents if available, and payload characteristics.
- Host telemetry for CPU, memory, JVM heap usage, crashes, restarts, and any core dumps or crash artifacts.
- Authentication logs showing failed logins, unusual token errors, or spikes in login-related failures during the same period.

**Pivot points:**
- Syslog for the Keycloak host, filtered on ProcessName and messages containing Base64, decode, IllegalArgumentException, OutOfMemoryError, or corrupt.
- CommonSecurityLog for the same time range, filtered on RequestURL paths related to /auth/realms, /protocol/openid-connect, /token, or /login-actions.
- Host telemetry or EDR data for the Keycloak server to check for process termination, abnormal memory growth, or service restarts.
- If available, reverse proxy or WAF logs to pivot on the same SourceIP and inspect the exact request body or URL patterns.

**Benign explanations:**
- A legitimate client may send malformed or oversized tokens that trigger Base64 decode errors without malicious intent.
- Automated integrations or expired/corrupted session tokens can produce similar application exceptions.
- Security scanners or QA testing against the authentication flow may generate malformed requests that resemble exploit traffic.

**Escalation criteria:**
- Escalate if the Keycloak process crashes, restarts, or shows memory corruption indicators after the suspicious requests.
- Escalate if the payload pattern is repeated, targeted, and clearly aligned with the vulnerable authentication endpoints.
- Escalate if there is evidence of successful exploitation, such as unauthorized access, new admin sessions, or post-exploitation commands.
- Escalate if multiple correlated hosts or repeated attempts from different external IPs indicate active exploitation at scale.

**Containment actions:**
- Block the offending source IPs or rate-limit the traffic at the perimeter if the activity is clearly malicious.
- If exploitation is suspected, temporarily restrict external access to the Keycloak service while preserving logs and evidence.
- Engage the application owner to validate patch status and apply the vendor fix or mitigation as soon as possible.
- If the host is unstable, isolate it from production traffic until integrity and service health are confirmed.

**Closure criteria:**
- The payloads are confirmed to be benign malformed client traffic or approved testing.
- No exploit-specific errors, crashes, or unauthorized access are observed on the Keycloak host.
- The source IPs are identified as scanners, QA systems, or known business integrations and documented accordingly.
- Mitigations or patches are in place and the alert is closed with evidence of normal service behavior.

<br/>
---
<br/>

## Detection 3: Phishing Email Re-Sent from Consumer Mail Provider to Corporate Inbox

### Detection Opportunity

Phishing emails originally sent to personal consumer mail accounts are re-sent by the recipient into corporate inboxes, bypassing email security gateway controls that would have blocked the original delivery.

### Intelligence Context

- Unit 42: The Risk of Consumer-to-Corporate Re-Sent Emails — [https://unit42.paloaltonetworks.com/resent-email-phishing-bypass/](https://unit42.paloaltonetworks.com/resent-email-phishing-bypass/)
  - Context: Unit 42 describes a technique where phishing messages sent to personal consumer email accounts are re-forwarded by the user into their corporate inbox, allowing the phishing content to bypass secure email gateways that inspect direct inbound mail.

### Search Metadata

- CVEs: Not specified
- Threat actors: Not specified
- ATT&CK tags: Not specified
- Products: email security gateways
- Platforms: Not specified
- Malware: Not specified
- Tools: Not specified
- Search tags: email security gateways

### Relevant IOCs

No explicit IOCs were preserved for this detection.

### Metadata

- Readiness: requires environment mapping
- Platform: Microsoft Sentinel
- Analytic type: hunting
- Severity recommendation: medium
- MITRE ATT&CK: Not mapped

### Deployment Gates

- EmailEvents requires Microsoft Defender for Office 365 Plan 1 or Plan 2 licensing and the Defender XDR connector enabled in Sentinel; without this, the table does not exist.

**Required telemetry:**
- EmailEvents

### KQL

```kql
let ConsumerDomains = dynamic([
    "gmail.com",
    "yahoo.com",
    "hotmail.com",
    "outlook.com",
    "icloud.com",
    "protonmail.com",
    "live.com",
    "aol.com"
]);
let LookbackWindow = 24h;
EmailEvents
| where Timestamp >= ago(LookbackWindow)
| where EmailDirection == "Inbound"
| where SenderMailFromDomain in~ (ConsumerDomains)
| where DeliveryAction == "Delivered"
| where DeliveryLocation == "Inbox"
| extend IsForwarded = Subject has_any ("Fwd:", "FW:", "Fw:")
| summarize
    MessageCount = count(),
    ForwardedCount = countif(IsForwarded == true),
    Recipients = make_set(RecipientEmailAddress, 50),
    Subjects = make_set(Subject, 20),
    NetworkMessageIds = make_set(NetworkMessageId, 20),
    WindowStart = min(Timestamp),
    WindowEnd = max(Timestamp)
    by SenderFromAddress, SenderMailFromDomain, bin(Timestamp, 1h)
| order by MessageCount desc
| project
    WindowStart,
    WindowEnd,
    SenderFromAddress,
    SenderMailFromDomain,
    MessageCount,
    ForwardedCount,
    Recipients,
    Subjects,
    NetworkMessageIds
```

### False Positives / Tuning / Risks / Caveats

**Expected false positives:**
- Employees legitimately forwarding personal emails to their corporate inbox for work-related purposes (e.g., receipts, confirmations) will appear in results.
- Automated notification services using consumer mail domains (e.g., Gmail-based alerts) that employees have subscribed to will generate hits.
- Employees who use personal Gmail or Outlook.com accounts as secondary work communication channels will produce recurring results.

**Tuning notes:**
- Expand ConsumerDomains to include regional consumer providers relevant to the organization's user geography (e.g., mail.ru, qq.com, web.de, orange.fr).
- Add a MessageCount threshold filter (e.g., MessageCount >= 3) if high volumes of legitimate consumer-to-corporate mail are expected, to focus on repeated patterns rather than isolated forwards.
- Consider adding a UrlCount > 0 or AttachmentCount > 0 filter to prioritize messages with potentially malicious content over plain-text forwards.
- If Defender for Office 365 Safe Links or Safe Attachments is enabled, cross-reference NetworkMessageId against UrlClickEvents or EmailAttachmentInfo for additional phishing signal enrichment.

**Risks / caveats:**
- EmailEvents requires Microsoft Defender for Office 365 Plan 1 or Plan 2 licensing and the Defender XDR connector enabled in Sentinel; without this, the table does not exist.
- OfficeActivity does not contain SenderFromDomain, SenderFromAddress, RecipientEmailAddress, or MailDirection as standard fields for inbound mail delivery events; using OfficeActivity for this detection would produce no results in most environments.
- EmailEvents.EmailDirection values (Inbound, Outbound, Intra-org) must be confirmed as populated by the tenant's Defender for Office 365 configuration.
- The detection relies on Subject-line forwarding prefixes (Fwd, FW, Fw) as a soft signal; re-sent messages where the user deleted the forwarding prefix or used a mail client that does not add one will not be flagged as forwarded but will still appear in results.

### Triage Runbook

**First 15 minutes:**
- Identify the sender, recipient(s), subject, and consumer mail domain involved, and confirm whether the message was delivered to the inbox.
- Check whether the subject or message pattern indicates forwarding from a personal account rather than a direct external send.
- Review whether the email contains links, attachments, credential prompts, or other phishing indicators that would justify user action.
- Determine whether any recipients opened the message, clicked links, replied, or forwarded it further inside the organization.

**Evidence to collect:**
- EmailEvents details for sender address, sender domain, recipient, subject, delivery action, delivery location, and timestamp.
- Message trace or mail flow records to confirm the original delivery path and whether the message was re-sent by a user.
- URL and attachment telemetry, if available, to inspect embedded links, file names, and any detonation or reputation results.
- User activity or endpoint telemetry for recipients who may have clicked links, entered credentials, or opened attachments.

**Pivot points:**
- EmailEvents filtered on SenderMailFromDomain, SenderFromAddress, RecipientEmailAddress, Subject, DeliveryAction, and DeliveryLocation.
- UrlClickEvents or equivalent email-click telemetry for the same recipients and NetworkMessageId values.
- EmailAttachmentInfo or attachment detonation results for messages with files attached.
- Mailbox audit or user activity logs to see whether the message was forwarded internally after receipt.

**Benign explanations:**
- Employees may legitimately forward personal emails such as receipts, travel confirmations, or notifications into corporate mailboxes.
- Consumer mail domains may be used for personal-to-work communication in some roles or small-business workflows.
- Some automated consumer services send notifications from Gmail, Outlook.com, Yahoo, or similar domains and are not malicious.

**Escalation criteria:**
- Escalate if the message contains credential-harvesting links, malicious attachments, or impersonation content.
- Escalate if any recipient clicked the link, submitted credentials, or opened a suspicious attachment.
- Escalate if the same sender or subject is being forwarded to multiple employees, indicating broader exposure.
- Escalate if the email bypassed controls and there is evidence of account compromise or internal spread.

**Containment actions:**
- Quarantine or purge the message from affected mailboxes if it is confirmed malicious and the mail platform supports removal.
- Block the sender domain, sender address, or embedded URLs if they are confirmed malicious and not business-critical.
- Reset credentials and revoke sessions for any user who interacted with the phishing content or entered credentials.
- Notify recipients to delete the message and report any interaction immediately if the campaign is active.

**Closure criteria:**
- The message is confirmed as benign personal forwarding or an approved business communication.
- No user interaction, credential submission, or malicious attachment execution occurred.
- Any malicious content has been removed from mailboxes and relevant indicators have been blocked.
- The incident is documented with sender, recipient, and delivery-path evidence, and no further related messages are observed.

<br/>
---
<br/>

## Recommended Next Actions

### Pre-Deployment Checklist by Dependency Type

**Telemetry availability:**
- Keycloak Exploitation Attempt - Repeated Inbound Connections to Auth Ports from External IPs: Environment-specific telemetry or field mapping must be resolved for Microsoft Sentinel: CommonSecurityLog, Syslog before scheduling.
- Keycloak CVE-2026-114938 - Anomalous BASE64 Payload in Authentication Endpoint Requests: Environment-specific telemetry or field mapping must be resolved for Microsoft Sentinel: Syslog, CommonSecurityLog before scheduling.

**Licensing / identity risk fields:**
- Phishing Email Re-Sent from Consumer Mail Provider to Corporate Inbox: EmailEvents requires Microsoft Defender for Office 365 Plan 1 or Plan 2 licensing and the Defender XDR connector enabled in Sentinel; without this, the table does not exist.

**Shared-table notes:**
- CommonSecurityLog: shared by Keycloak Exploitation Attempt - Repeated Inbound Connections to Auth Ports from External IPs; Keycloak CVE-2026-114938 - Anomalous BASE64 Payload in Authentication Endpoint Requests
- Syslog: shared by Keycloak Exploitation Attempt - Repeated Inbound Connections to Auth Ports from External IPs; Keycloak CVE-2026-114938 - Anomalous BASE64 Payload in Authentication Endpoint Requests

### Sequenced Deployment Plan

1. Resolve environment-mapping detections next: Keycloak Exploitation Attempt - Repeated Inbound Connections to Auth Ports from External IPs; Keycloak CVE-2026-114938 - Anomalous BASE64 Payload in Authentication Endpoint Requests; Phishing Email Re-Sent from Consumer Mail Provider to Corporate Inbox.

### Hunting Agenda and Promotion Criteria

- Keycloak Exploitation Attempt - Repeated Inbound Connections to Auth Ports from External IPs: Environment-specific telemetry or field mapping must be resolved for Microsoft Sentinel: CommonSecurityLog, Syslog before scheduling.; baseline expected benign activity and define an alert-volume threshold; prove correlation keys join correctly on real tenant telemetry.
- Keycloak CVE-2026-114938 - Anomalous BASE64 Payload in Authentication Endpoint Requests: Environment-specific telemetry or field mapping must be resolved for Microsoft Sentinel: Syslog, CommonSecurityLog before scheduling.; prove correlation keys join correctly on real tenant telemetry.
- Phishing Email Re-Sent from Consumer Mail Provider to Corporate Inbox: EmailEvents requires Microsoft Defender for Office 365 Plan 1 or Plan 2 licensing and the Defender XDR connector enabled in Sentinel; without this, the table does not exist.; baseline expected benign activity and define an alert-volume threshold.

### Unique Blind Spot Callout

No unique blind spot was isolated beyond the detection-specific gates above.

<br/>
---
<br/>

_Generated by DevSecOpsDadAttack threat intelligence and detection engineering. Validate detections before deployment._
