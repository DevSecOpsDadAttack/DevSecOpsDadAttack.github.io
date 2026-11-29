---
layout: post
title: "Detection Engineering Brief - Sunday, November 29, 2026"
subtitle: "Threat intelligence translated into detection engineering action."
date: 2026-11-29
author: DevSecOpsDad
tags:
  - detection-engineering
  - kql
  - CVE-2026-123903
  - CVE-2026-123890
  - VMware vCenter
  - VMware Directory Service
  - vmdir
  - Storm-0940
  - Storm-3358
  - Onyx Sleet
  - Pearl Sleet
  - Crystal Typhoon
  - Salt Typhoon
  - identity
  - ARTEX
  - web applications
  - T1190
---

## Detection Engineering Summary

This brief produced 3 detection candidates.

1 production candidate, 0 hunting-only, 2 require environment mapping, and 0 rejected.

3 detections include KQL. 3 include ATT&CK mappings. 3 include triage guidance.

Search metadata extracted for this run includes: CVE-2026-123903, CVE-2026-123890, VMware vCenter, VMware Directory Service, vmdir, Storm-0940, Storm-3358, Onyx Sleet, Pearl Sleet, Crystal Typhoon, Salt Typhoon, identity, ARTEX, web applications, T1190.

No explicit IOCs were preserved for this run.

Deployment blockers or scheduling gates were identified for: VMware vmdir LDAP Access from Untrusted External IP - CVE-2026-123903; ARTEX-Accelerated Web Application Exploitation - High-Rate HTTP Error Bursts from Single Source.

Detection candidates were derived from recent cybersecurity reporting, operational threat research, RSS intelligence feeds, and related detection engineering sources.

<br/>
---
<br/>

## Detection 1: VMware vmdir LDAP Access from Untrusted External IP - CVE-2026-123903

### Detection Opportunity

Network-reachable access to VMware Directory Service (vmdir) LDAP ports from external or untrusted sources, consistent with unauthenticated authentication bypass exploitation of CVE-2026-123903.

### Intelligence Context

- Rapid7: CVE-2026-123903: Critical VMware Directory Service Authentication Bypass affects vCenter — [https://www.rapid7.com/blog/post/etr-cve-2026-123903-critical-vmware-directory-service-authentication-bypass-affects-vcenter](https://www.rapid7.com/blog/post/etr-cve-2026-123903-critical-vmware-directory-service-authentication-bypass-affects-vcenter)
  - Context: Rapid7 reported that an attacker who can reach an affected vCenter's VMware Directory Service (vmdir) over the network can gain access without authenticating. The vulnerability enables authentication bypass via network-reachable LDAP ports (389, 636, 3268), making inbound connections from untrusted sources to these ports on vCenter hosts a primary detection signal.

### Search Metadata

- CVEs: CVE-2026-123903, CVE-2026-123890
- Threat actors: Not specified
- ATT&CK tags: T1190
- Products: VMware vCenter, VMware Directory Service, vmdir
- Platforms: Not specified
- Malware: Not specified
- Tools: Not specified
- Search tags: CVE-2026-123903, CVE-2026-123890, VMware vCenter, VMware Directory Service, vmdir, T1190

### Relevant IOCs

No explicit IOCs were preserved for this detection.

### Metadata

- Readiness: requires environment mapping
- Platform: Both
- Analytic type: hunting
- Severity recommendation: high
- MITRE ATT&CK: Initial Access: T1190 Exploit Public-Facing Application (high)

### Deployment Gates

- Defender for Endpoint file-event coverage must be confirmed on the target host population.

**Required telemetry:**
- DeviceNetworkEvents, CommonSecurityLog

### KQL

```kql
let vmdir_ports = dynamic([389, 636, 3268]);
let lookback = 7d;
let new_source_window = 14d;
let known_sources =
    DeviceNetworkEvents
    | where TimeGenerated between (ago(new_source_window) .. ago(lookback))
    | where LocalPort in (vmdir_ports)
    | where ActionType == "InboundConnectionAccepted"
    | where isnotempty(RemoteIP)
    | summarize KnownIPs = make_set(RemoteIP) by DeviceName;
let mde_hits =
    DeviceNetworkEvents
    | where TimeGenerated > ago(lookback)
    | where LocalPort in (vmdir_ports)
    | where ActionType == "InboundConnectionAccepted"
    | where isnotempty(RemoteIP)
    | join kind=leftouter (known_sources) on DeviceName
    | where isempty(KnownIPs) or not(set_has_element(KnownIPs, RemoteIP))
    | project
        TimeGenerated,
        DeviceName,
        RemoteIP,
        LocalPort,
        ActionType,
        SourceIP = RemoteIP,
        DestinationPort = LocalPort,
        ConnectionCount = int(1),
        FirstSeen = TimeGenerated,
        LastSeen = TimeGenerated,
        DataSource = "DeviceNetworkEvents";
let csl_hits =
    CommonSecurityLog
    | where TimeGenerated > ago(lookback)
    | where DestinationPort in (vmdir_ports)
    | where isnotempty(SourceIP)
    | where DeviceAction !in~ ("deny", "block", "drop")
    | summarize
        ConnectionCount = count(),
        FirstSeen = min(TimeGenerated),
        LastSeen = max(TimeGenerated)
        by SourceIP, DestinationPort, DeviceName
    | project
        TimeGenerated = FirstSeen,
        DeviceName,
        RemoteIP = SourceIP,
        LocalPort = DestinationPort,
        ActionType = "InboundConnectionAccepted",
        SourceIP,
        DestinationPort,
        ConnectionCount,
        FirstSeen,
        LastSeen,
        DataSource = "CommonSecurityLog";
union mde_hits, csl_hits
| sort by TimeGenerated desc
```

### False Positives / Tuning / Risks / Caveats

**Expected false positives:**
- New LDAP clients added to the environment (e.g., new AD sync agents, new monitoring tools) will appear as new sources during their first 7 days.
- Firewall log sources that do not reliably populate DeviceAction may surface blocked connections as apparent allowed connections in the CommonSecurityLog branch.
- Legitimate administrative access from new jump hosts or VPN egress IPs not previously seen will trigger the new-source logic.

**Tuning notes:**
- Add a DeviceName filter scoped to known vCenter hostnames or a naming convention prefix to prevent domain controller LDAP traffic from generating false positives.
- Adjust new_source_window and lookback to match the environment's LDAP client change frequency; a 30-day baseline with a 1-day detection window reduces noise in stable environments.
- In the CommonSecurityLog branch, add a DestinationHostName or DestinationIP filter to scope to vCenter appliance IPs if the forwarding device populates those fields.
- Consider building a watchlist of approved vCenter LDAP client IPs and joining against it as an allowlist to replace the baseline-window approach.

**Risks / caveats:**
- DeviceNetworkEvents will contain no vCenter records unless the vCenter appliance is onboarded to Microsoft Defender for Endpoint; VMware vCenter Linux appliances are not standard MDE onboarding targets.
- CommonSecurityLog requires a network perimeter device (firewall, WAF, or proxy) configured to forward logs for traffic destined to vCenter hosts; without this connector, the table will not contain relevant records.
- ActionType value 'InboundConnectionAccepted' is specific to MDE DeviceNetworkEvents and will not exist if the device is not MDE-onboarded.
- HttpStatusCode and RequestURL fields referenced in the original query's CommonSecurityLog union branch are not present in this detection's CommonSecurityLog usage; the corrected query uses DestinationPort and DeviceAction which are standard CEF fields but population depends on the forwarding device vendor.

### Triage Runbook

**First 15 minutes:**
- Confirm the destination is a vCenter/vmdir host and verify whether the source IP is expected, approved, or on any VPN/jump-host allowlist.
- Check whether the connection targeted LDAP ports 389, 636, or 3268 and whether the traffic was accepted rather than blocked or dropped.
- Identify whether the same source IP touched multiple vCenter hosts or repeated the attempt across a short period, which increases exploitation likelihood.
- Review surrounding logs for authentication events, service restarts, configuration changes, or new admin sessions on the targeted appliance after the connection.

**Evidence to collect:**
- Source IP, destination host name, destination port, first seen, last seen, and whether the connection was accepted.
- Any vCenter/vmdir authentication logs, appliance logs, or perimeter firewall/WAF logs covering the same time window.
- Recent changes to vCenter exposure, firewall rules, VPN egress IPs, jump hosts, or LDAP-integrated tools that could explain the traffic.
- Whether the source IP is internal RFC1918, a known management subnet, a cloud provider, or an external internet address.

**Pivot points:**
- Pivot on the source IP across firewall, proxy, WAF, and VPN logs to see whether it contacted other internal assets or other LDAP services.
- Pivot on the destination host in vCenter/appliance logs to look for logins, privilege changes, or service anomalies immediately after the connection.
- Review DeviceNetworkEvents and CommonSecurityLog for the same destination port and host to determine whether the traffic pattern is new or repeated.
- Check identity and admin activity logs for new sessions, failed logins, or account changes tied to the same time window.

**Benign explanations:**
- A newly introduced management tool, monitoring agent, or LDAP-integrated service may be reaching vmdir for legitimate directory queries.
- A new jump host, VPN egress IP, or administrative workstation may appear as a new source if it was not previously seen in the baseline.
- Firewall or proxy log normalization may make an allowed internal management connection appear external or untrusted if source attribution is imperfect.

**Escalation criteria:**
- Escalate immediately if the source is an untrusted external IP and the connection was accepted on an exposed vCenter/vmdir host.
- Escalate if there are multiple attempts from the same source, especially across several vCenter hosts or ports 389/636/3268.
- Escalate if you find any post-connection signs of compromise such as new admin logins, service crashes, unexpected configuration changes, or suspicious child processes.
- Escalate if the host is internet-exposed and there is no known business justification for the source IP.

**Containment actions:**
- Block the source IP at the perimeter if it is confirmed malicious or clearly unauthorized.
- Restrict external access to vCenter/vmdir LDAP ports to approved management networks only.
- If compromise is suspected, isolate the vCenter appliance from untrusted networks and preserve logs before making disruptive changes.

**Closure criteria:**
- Close as benign only after confirming the source is an approved management or monitoring system and the connection aligns with expected change activity.
- Close if the traffic was blocked or dropped and no other suspicious activity is present on the vCenter host.
- Close if the destination is not a vCenter/vmdir asset and the event is attributable to a known non-target service or misclassification.
- Document the allowlisted source, destination, and business justification for future tuning.

<br/>
---
<br/>

## Detection 2: ARTEX-Accelerated Credential Attack - High-Volume Failed Sign-ins Followed by Successful Authentication

### Detection Opportunity

High-velocity failed sign-in attempts from a single IP against multiple accounts followed by a successful authentication, consistent with ARTEX-accelerated credential attacks attributed to threat actors including Storm-0940, Storm-3358, Onyx Sleet, Pearl Sleet, Crystal Typhoon, and Salt Typhoon.

### Intelligence Context

- Microsoft Security Blog: What defenders need to know about ARTEX, the agentic AI framework threat actors abuse — [https://www.microsoft.com/en-us/security/blog/2026/11/25/what-defenders-need-to-know-artex-agentic-ai-framework-threat-actors-abuse/](https://www.microsoft.com/en-us/security/blog/2026/11/25/what-defenders-need-to-know-artex-agentic-ai-framework-threat-actors-abuse/)
  - Context: Microsoft reported that multiple named threat actor groups including Storm-0940, Storm-3358, Onyx Sleet, Pearl Sleet, Crystal Typhoon, and Salt Typhoon are abusing the ARTEX agentic AI framework to accelerate credential attacks against identity platforms. ARTEX increases the velocity of credential attack workflows, producing measurable spikes in failed sign-in volume from single source IPs followed by successful authentication events across multiple accounts.

### Search Metadata

- CVEs: Not specified
- Threat actors: Storm-0940, Storm-3358, Onyx Sleet, Pearl Sleet, Crystal Typhoon, Salt Typhoon
- ATT&CK tags: T1190
- Products: Not specified
- Platforms: identity
- Malware: Not specified
- Tools: ARTEX
- Search tags: Storm-0940, Storm-3358, Onyx Sleet, Pearl Sleet, Crystal Typhoon, Salt Typhoon, identity, ARTEX, T1190

### Relevant IOCs

No explicit IOCs were preserved for this detection.

### Metadata

- Readiness: production candidate
- Platform: Microsoft Sentinel
- Analytic type: scheduled_rule
- Severity recommendation: high
- MITRE ATT&CK: Initial Access: T1190 Exploit Public-Facing Application (high)

### Deployment Gates

- The Location field may not be populated for all sign-in events depending on the Entra ID license tier and log schema version.

**Required telemetry:**
- SigninLogs

### KQL

```kql
let failure_threshold = 20;
let account_threshold = 3;
let time_window = 1h;
let attack_window = 2h;
let failing_ips =
    SigninLogs
    | where TimeGenerated > ago(attack_window)
    | where ResultType != 0
    | summarize
        FailureCount = count(),
        DistinctAccounts = dcount(UserPrincipalName),
        TargetedAccounts = make_set(UserPrincipalName, 20),
        FirstFailure = min(TimeGenerated),
        LastFailure = max(TimeGenerated)
        by IPAddress, bin(TimeGenerated, time_window)
    | where FailureCount >= failure_threshold and DistinctAccounts >= account_threshold;
SigninLogs
| where TimeGenerated > ago(attack_window)
| where ResultType == 0
| project
    SuccessTime = TimeGenerated,
    IPAddress,
    SuccessfulUser = UserPrincipalName,
    AppDisplayName,
    RiskLevelDuringSignIn,
    ConditionalAccessStatus,
    AuthenticationRequirement,
    Location
| join kind=inner (failing_ips) on IPAddress
| where SuccessTime >= FirstFailure and SuccessTime <= datetime_add('hour', 2, LastFailure)
| summarize
    arg_min(SuccessTime, *)
    by IPAddress, SuccessfulUser
| project
    SuccessTime,
    IPAddress,
    SuccessfulUser,
    AppDisplayName,
    RiskLevelDuringSignIn,
    ConditionalAccessStatus,
    AuthenticationRequirement,
    Location,
    FailureCount,
    DistinctAccountsTargeted = DistinctAccounts,
    TargetedAccounts,
    FirstFailure,
    LastFailure
| sort by SuccessTime desc
```

### False Positives / Tuning / Risks / Caveats

**Expected false positives:**
- Shared egress IPs such as corporate NAT gateways or VPN concentrators where multiple users authenticate may generate failures from one user and a success from another unrelated user behind the same IP.
- Password reset campaigns or bulk account provisioning events may produce high failure counts from internal service IPs followed by successful authentications.
- Legacy authentication clients with misconfigured credentials that repeatedly fail before a correct credential is used will match this pattern.

**Tuning notes:**
- Increase failure_threshold to 50 or higher in environments with shared egress IPs or high legitimate failure rates from legacy authentication clients.
- Add a filter on IPAddress to exclude known internal RFC1918 ranges if internal service accounts generate high failure counts.
- Add a filter on RiskLevelDuringSignIn in ('high', 'medium') to create a higher-confidence variant that only alerts when Entra ID Identity Protection has independently flagged the sign-in.
- Consider adding a ConditionalAccessStatus filter to surface cases where MFA was not enforced, which increases the severity of a successful authentication following a credential spray.

**Risks / caveats:**
- SigninLogs requires Entra ID (Azure AD) diagnostic settings to be configured to stream sign-in logs to the Log Analytics workspace; if this connector is not enabled, the table will be empty.
- Shared NAT or VPN egress IPs will produce false positives where failures from one user and a success from a different user behind the same IP are incorrectly correlated as a credential attack.
- The 1-hour bin in the failing_ips summarize may split attack sequences that straddle a bin boundary, causing some attacks to fall below the failure_threshold within a single bin even if the total across two bins exceeds it.
- The Location field may not be populated for all sign-in events depending on the Entra ID license tier and log schema version.

### Triage Runbook

**First 15 minutes:**
- Confirm the same IP generated the failures and the success, and verify the success occurred within the alert window after the failures.
- Review the targeted accounts list to see whether the same source hit multiple users, privileged accounts, or service accounts.
- Check the successful sign-in for MFA, Conditional Access, authentication requirement, risk level, and location anomalies.
- Determine whether the source IP is a corporate NAT, VPN concentrator, cloud egress, or a known security tool before treating it as hostile.

**Evidence to collect:**
- IPAddress, SuccessfulUser, AppDisplayName, RiskLevelDuringSignIn, ConditionalAccessStatus, AuthenticationRequirement, and Location.
- FailureCount, DistinctAccountsTargeted, TargetedAccounts, FirstFailure, LastFailure, and SuccessTime.
- Any Entra ID audit events showing password resets, MFA changes, device registration, consent grants, or role assignments for the successful account.
- Historical sign-in behavior for the account and IP, including prior locations, devices, and applications used.

**Pivot points:**
- Pivot on the IPAddress in SigninLogs to review all sign-ins, failures, and successes from that source over the last 24 hours.
- Pivot on SuccessfulUser in SigninLogs and audit logs to look for MFA resets, password changes, token issuance, or privilege changes.
- Check Identity Protection and risk events for the account to see whether the sign-in was flagged as risky or required remediation.
- Review device and endpoint telemetry for the successful user if the account accessed sensitive applications after the sign-in.

**Benign explanations:**
- A shared NAT or VPN egress IP can combine unrelated users, making one user's failures and another user's success appear correlated.
- A legitimate password reset, account provisioning, or bulk onboarding event can create a burst of failures followed by a valid login.
- Legacy clients or misconfigured applications may repeatedly fail before a correct credential is used by an authorized user.

**Escalation criteria:**
- Escalate if the successful sign-in is high risk, bypassed MFA, or occurred from an unusual location or device.
- Escalate if the targeted account is privileged, has access to sensitive applications, or shows follow-on suspicious activity.
- Escalate if the source IP is external and not associated with approved corporate infrastructure.
- Escalate if there are signs of account takeover such as MFA method changes, password resets, consent grants, or unusual mailbox/app activity.

**Containment actions:**
- Force password reset and revoke active sessions for the impacted account if compromise is suspected.
- Require MFA re-registration or step-up authentication if the account's authentication methods may be compromised.
- Block or challenge the source IP if it is confirmed malicious and not a shared corporate egress point.
- Temporarily disable the account if there is evidence of active misuse or privilege abuse.

**Closure criteria:**
- Close as benign only after confirming the source IP is a known shared egress point and the success belongs to an expected user activity pattern.
- Close if the failures are attributable to a legitimate onboarding, password reset, or application migration event with documented change approval.
- Close if the successful sign-in is low risk, MFA-enforced, and no follow-on suspicious activity is observed.
- Document the approved source, affected users, and any tuning needed for shared infrastructure.

<br/>
---
<br/>

## Detection 3: ARTEX-Accelerated Web Application Exploitation - High-Rate HTTP Error Bursts from Single Source

### Detection Opportunity

High-rate HTTP 4xx/5xx error responses targeting multiple web application endpoints from a single source IP within a short time window, consistent with ARTEX-accelerated automated web application exploitation workflows used by named threat actor groups.

### Intelligence Context

- Microsoft Security Blog: What defenders need to know about ARTEX, the agentic AI framework threat actors abuse — [https://www.microsoft.com/en-us/security/blog/2026/11/25/what-defenders-need-to-know-artex-agentic-ai-framework-threat-actors-abuse/](https://www.microsoft.com/en-us/security/blog/2026/11/25/what-defenders-need-to-know-artex-agentic-ai-framework-threat-actors-abuse/)
  - Context: Microsoft reported that threat actor groups are abusing ARTEX to accelerate web application exploitation workflows. ARTEX-driven automated exploitation generates anomalous HTTP error patterns and elevated request velocity against web application endpoints, detectable in WAF or proxy logs ingested via CommonSecurityLog.

### Search Metadata

- CVEs: Not specified
- Threat actors: Storm-0940, Storm-3358, Onyx Sleet, Pearl Sleet, Crystal Typhoon, Salt Typhoon
- ATT&CK tags: T1190
- Products: Not specified
- Platforms: web applications
- Malware: Not specified
- Tools: ARTEX
- Search tags: Storm-0940, Storm-3358, Onyx Sleet, Pearl Sleet, Crystal Typhoon, Salt Typhoon, web applications, ARTEX, T1190

### Relevant IOCs

No explicit IOCs were preserved for this detection.

### Metadata

- Readiness: requires environment mapping
- Platform: Microsoft Sentinel
- Analytic type: hunting
- Severity recommendation: medium
- MITRE ATT&CK: Initial Access: T1190 Exploit Public-Facing Application (high)

### Deployment Gates

- HttpStatusCode in CommonSecurityLog is populated as a string in many CEF vendor implementations; the integer comparison 'HttpStatusCode >= 400' will return no results or a type error if the field is stored as string. The field must be cast with toint() and validated against the specific connector.
- If the CEF-forwarding device does not populate RequestURL, the isnotempty(RequestURL) guard will filter out all records, producing no results; this must be validated against the specific connector before scheduling.

**Required telemetry:**
- CommonSecurityLog

### KQL

```kql
let error_threshold = 50;
let endpoint_threshold = 5;
let scan_window = 10m;
CommonSecurityLog
| where TimeGenerated > ago(1d)
| where isnotempty(SourceIP)
| extend HttpStatusCodeInt = toint(HttpStatusCode)
| where isnotempty(HttpStatusCodeInt) and HttpStatusCodeInt >= 400
| where isnotempty(RequestURL)
| summarize
    TotalErrors = countif(HttpStatusCodeInt >= 400),
    TotalRequests = count(),
    DistinctURLs = dcount(RequestURL),
    DistinctMethods = dcount(RequestMethod),
    SampleURLs = make_set(RequestURL, 10),
    SampleUserAgents = make_set(UserAgent, 5),
    DestinationHostName = take_any(DestinationHostName),
    DeviceVendor = take_any(DeviceVendor),
    DeviceProduct = take_any(DeviceProduct),
    FirstSeen = min(TimeGenerated),
    LastSeen = max(TimeGenerated)
    by SourceIP, bin(TimeGenerated, scan_window)
| where TotalErrors >= error_threshold and DistinctURLs >= endpoint_threshold
| extend DurationSeconds = max_of(1, toint(datetime_diff('second', LastSeen, FirstSeen)))
| extend RequestsPerSecond = round(toreal(TotalErrors) / toreal(DurationSeconds), 2)
| extend ErrorRatio = round(toreal(TotalErrors) / toreal(TotalRequests), 2)
| project
    FirstSeen,
    LastSeen,
    SourceIP,
    TotalErrors,
    TotalRequests,
    ErrorRatio,
    DistinctURLs,
    DistinctMethods,
    RequestsPerSecond,
    SampleURLs,
    SampleUserAgents,
    DestinationHostName,
    DeviceVendor,
    DeviceProduct
| sort by TotalErrors desc
```

### False Positives / Tuning / Risks / Caveats

**Expected false positives:**
- API gateways with aggressive client retry logic or misconfigured clients may generate sustained 4xx bursts against multiple endpoints that match the threshold.
- Vulnerability scanners and penetration testing tools operated by the organization's security team will match this pattern.
- Load balancer health checks probing multiple endpoints with non-standard paths may generate 404 errors that match the DistinctURLs threshold.
- CDN or WAF devices that aggregate traffic from multiple clients behind a single source IP will attribute multi-client error bursts to a single SourceIP.

**Tuning notes:**
- Validate that HttpStatusCode is populated and numeric in the specific CommonSecurityLog source by running: CommonSecurityLog → where isnotempty(HttpStatusCode) → extend test = toint(HttpStatusCode) → summarize nullcount = countif(isnull(test)), validcount = countif(isnotnull(test)).
- Increase error_threshold to 200 or higher for API gateway log sources where legitimate retry logic generates sustained 4xx bursts.
- Add a UserAgent exclusion list for known monitoring agents, synthetic transaction tools, and load balancer health check strings to reduce false positives.
- Add a SourceIP exclusion for known internal scanner IPs used by the organization's vulnerability management program.

**Risks / caveats:**
- HttpStatusCode in CommonSecurityLog is populated as a string in many CEF vendor implementations; the integer comparison 'HttpStatusCode >= 400' will return no results or a type error if the field is stored as string. The field must be cast with toint() and validated against the specific connector.
- RequestURL, RequestMethod, and UserAgent are optional CEF extension fields; many firewall and network device vendors do not populate these fields in CommonSecurityLog, making the DistinctURLs and DistinctMethods aggregations return 0 or null.
- CommonSecurityLog requires a WAF, reverse proxy, or application delivery controller configured to forward HTTP-layer logs via CEF syslog to the Sentinel workspace; network-layer firewalls that do not inspect HTTP will not populate these fields.
- SourceIP is a standard CEF field but may be overloaded with NAT-translated addresses depending on the device placement relative to the client.

### Triage Runbook

**First 15 minutes:**
- Identify the source IP, targeted host, and sample URLs to determine whether the traffic is aimed at a known application or a public internet-facing service.
- Check whether the user agent, request method, and URL patterns match an approved scanner, monitoring tool, or load balancer health check.
- Review whether the errors are concentrated on one application or spread across many endpoints, which can indicate automated probing.
- Confirm whether the source IP belongs to internal security testing, a CDN, a proxy, or a known external customer network.

**Evidence to collect:**
- SourceIP, DestinationHostName, TotalErrors, TotalRequests, ErrorRatio, DistinctURLs, DistinctMethods, RequestsPerSecond, SampleURLs, and SampleUserAgents.
- DeviceVendor and DeviceProduct to identify the exact WAF, proxy, or reverse proxy source of the logs.
- Any corresponding WAF blocks, application logs, or origin server logs showing whether requests were denied, challenged, or served.
- Change records for recent application deployments, WAF rule updates, or scheduled vulnerability scans.

**Pivot points:**
- Pivot on SourceIP in CommonSecurityLog and any WAF or proxy logs to see the full request sequence and whether the pattern extends beyond the alert window.
- Pivot on DestinationHostName in application and origin server logs to identify the targeted application and any server-side errors or exceptions.
- Review security testing schedules and vulnerability management records for the same source IP or user agent.
- Check for concurrent alerts on the same host, such as SQL injection, path traversal, authentication abuse, or WAF rule hits.

**Benign explanations:**
- An approved vulnerability scanner or penetration test can generate high volumes of 4xx and 5xx responses across many endpoints.
- Load balancer health checks, synthetic monitoring, or API client retry logic can create repeated error bursts from a single source.
- A misconfigured client or application integration may repeatedly request invalid URLs and produce the same pattern without malicious intent.

**Escalation criteria:**
- Escalate if the source is external, unrecognized, and the requests target a production internet-facing application.
- Escalate if the error burst is accompanied by suspicious payloads, unusual methods, authentication attempts, or signs of successful exploitation.
- Escalate if the targeted host is critical, exposed, or shows server-side anomalies after the burst.
- Escalate if the source IP is not an approved scanner and the activity is sustained or repeated across multiple applications.

**Containment actions:**
- Block the source IP at the WAF or perimeter if the activity is confirmed malicious and not part of an approved test.
- Rate-limit or challenge the source if the application is under active probing and the traffic is impacting service availability.
- Coordinate with application owners to tighten WAF rules or temporarily restrict exposed endpoints if exploitation is suspected.

**Closure criteria:**
- Close as benign only after confirming the source is an approved scanner, monitoring system, or known client integration.
- Close if the errors are explained by a documented deployment issue, health check behavior, or known application bug.
- Close if the traffic was blocked and no evidence of exploitation or follow-on activity exists on the target application.
- Record the approved source, user agent, and application owner for future suppression or tuning.

<br/>
---
<br/>

## Recommended Next Actions

### Pre-Deployment Checklist by Dependency Type

**Other deployment dependency:**
- VMware vmdir LDAP Access from Untrusted External IP - CVE-2026-123903: Defender for Endpoint file-event coverage must be confirmed on the target host population.

**Licensing / identity risk fields:**
- ARTEX-Accelerated Credential Attack - High-Volume Failed Sign-ins Followed by Successful Authentication: The Location field may not be populated for all sign-in events depending on the Entra ID license tier and log schema version.

**Telemetry availability:**
- ARTEX-Accelerated Web Application Exploitation - High-Rate HTTP Error Bursts from Single Source: HttpStatusCode in CommonSecurityLog is populated as a string in many CEF vendor implementations; the integer comparison 'HttpStatusCode >= 400' will return no results or a type error if the field is stored as string. The field must be cast with toint() and validated against the specific connector.
- ARTEX-Accelerated Web Application Exploitation - High-Rate HTTP Error Bursts from Single Source: If the CEF-forwarding device does not populate RequestURL, the isnotempty(RequestURL) guard will filter out all records, producing no results; this must be validated against the specific connector before scheduling.

**Shared-table notes:**
- CommonSecurityLog: shared by VMware vmdir LDAP Access from Untrusted External IP - CVE-2026-123903; ARTEX-Accelerated Web Application Exploitation - High-Rate HTTP Error Bursts from Single Source

### Sequenced Deployment Plan

1. Start with production candidates that have no gate-level blockers: ARTEX-Accelerated Credential Attack - High-Volume Failed Sign-ins Followed by Successful Authentication.
2. Resolve environment-mapping detections next: VMware vmdir LDAP Access from Untrusted External IP - CVE-2026-123903; ARTEX-Accelerated Web Application Exploitation - High-Rate HTTP Error Bursts from Single Source.

### Hunting Agenda and Promotion Criteria

- VMware vmdir LDAP Access from Untrusted External IP - CVE-2026-123903: Defender for Endpoint file-event coverage must be confirmed on the target host population.; baseline expected benign activity and define an alert-volume threshold; prove correlation keys join correctly on real tenant telemetry.
- ARTEX-Accelerated Web Application Exploitation - High-Rate HTTP Error Bursts from Single Source: HttpStatusCode in CommonSecurityLog is populated as a string in many CEF vendor implementations; the integer comparison 'HttpStatusCode >= 400' will return no results or a type error if the field is stored as string. The field must be cast with toint() and validated against the specific connector.; baseline expected benign activity and define an alert-volume threshold.

### Unique Blind Spot Callout

This run exposes an identity-risk licensing blind spot: detections using RiskLevelDuringSignIn lose fidelity in tenants without Entra ID P2 risk enrichment.

<br/>
---
<br/>

_Generated by DevSecOpsDadAttack threat intelligence and detection engineering. Validate detections before deployment._
