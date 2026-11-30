---
layout: post
title: "Detection Engineering Brief - Monday, November 30, 2026"
subtitle: "Threat intelligence translated into detection engineering action."
date: 2026-11-30
author: DevSecOpsDad
tags:
  - detection-engineering
  - kql
  - Storm-0940
  - Storm-3358
  - Onyx Sleet
  - Pearl Sleet
  - Crystal Typhoon
  - Salt Typhoon
  - T1110
  - ARTEX
  - T1595
  - T1190
---

## Detection Engineering Summary

This brief produced 3 detection candidates.

1 production candidate, 1 hunting-only, 1 require environment mapping, and 0 rejected.

3 detections include KQL. 3 include ATT&CK mappings. 3 include triage guidance.

Search metadata extracted for this run includes: Storm-0940, Storm-3358, Onyx Sleet, Pearl Sleet, Crystal Typhoon, Salt Typhoon, T1110, ARTEX, T1595, T1190.

No explicit IOCs were preserved for this run.

Deployment blockers or scheduling gates were identified for: ARTEX-Driven Automated Port Sweep - High-Rate Outbound Connections to Diverse Destinations; ARTEX-Accelerated Web Exploitation - Repeated WAF Block Events from Single Source IP.

Detection candidates were derived from recent cybersecurity reporting, operational threat research, RSS intelligence feeds, and related detection engineering sources.

<br/>
---
<br/>

## Detection 1: ARTEX-Accelerated Password Spray - Multiple Account Failures from Single IP

### Detection Opportunity

Threat actors using ARTEX agentic AI framework to accelerate credential brute-force or password spray attacks against authentication endpoints

### Intelligence Context

- Microsoft Security Blog: What defenders need to know about ARTEX, the agentic AI framework threat actors abuse — [https://www.microsoft.com/en-us/security/blog/2026/11/25/what-defenders-need-to-know-artex-agentic-ai-framework-threat-actors-abuse/](https://www.microsoft.com/en-us/security/blog/2026/11/25/what-defenders-need-to-know-artex-agentic-ai-framework-threat-actors-abuse/)
  - Context: Named threat actor groups including Storm-0940, Storm-3358, Onyx Sleet, Pearl Sleet, Crystal Typhoon, and Salt Typhoon were reported abusing the ARTEX agentic AI framework to accelerate credential attacks. AI acceleration may increase spray velocity while mimicking low-and-slow patterns, making threshold-based detection across many accounts from a single source IP a viable signal.

### Search Metadata

- CVEs: Not specified
- Threat actors: Storm-0940, Storm-3358, Onyx Sleet, Pearl Sleet, Crystal Typhoon, Salt Typhoon
- ATT&CK tags: T1110, T1190
- Products: ARTEX
- Platforms: Not specified
- Malware: Not specified
- Tools: ARTEX
- Search tags: Storm-0940, Storm-3358, Onyx Sleet, Pearl Sleet, Crystal Typhoon, Salt Typhoon, T1110, ARTEX, T1190

### Relevant IOCs

No explicit IOCs were preserved for this detection.

### Metadata

- Readiness: production candidate
- Platform: Both
- Analytic type: scheduled_rule
- Severity recommendation: high
- MITRE ATT&CK: Initial Access: T1190 Exploit Public-Facing Application (high)

### Deployment Gates

- No gate-level deployment blockers identified.

**Required telemetry:**
- SigninLogs, SecurityEvent

### KQL

```kql
let lookback = 20m;
let failThreshold = 10;
let entraFailures =
    SigninLogs
    | where TimeGenerated >= ago(lookback)
    | where ResultType != 0
    | where isnotempty(IPAddress)
    | summarize
        FailedAccounts = dcount(UserPrincipalName),
        FailedAttempts = count(),
        AccountList = make_set(UserPrincipalName, 50),
        FirstSeen = min(TimeGenerated),
        LastSeen = max(TimeGenerated)
        by IPAddress
    | where FailedAccounts >= failThreshold
    | extend Source = "EntraID";
let windowsFailures =
    SecurityEvent
    | where TimeGenerated >= ago(lookback)
    | where EventID == 4625
    | where isnotempty(IpAddress)
    | summarize
        FailedAccounts = dcount(AccountName),
        FailedAttempts = count(),
        AccountList = make_set(AccountName, 50),
        FirstSeen = min(TimeGenerated),
        LastSeen = max(TimeGenerated)
        by IPAddress = IpAddress
    | where FailedAccounts >= failThreshold
    | extend Source = "WindowsAuth";
let priorSuccess =
    SigninLogs
    | where TimeGenerated >= ago(7d)
    | where ResultType == 0
    | where isnotempty(IPAddress)
    | summarize SuccessCount = count() by IPAddress
    | project IPAddress, HasPriorSuccess = true;
union entraFailures, windowsFailures
| summarize
    TotalAttempts = sum(FailedAttempts),
    Sources = make_set(Source),
    CombinedAccountList = make_set_if(AccountList, true),
    FirstSeen = min(FirstSeen),
    LastSeen = max(LastSeen)
    by IPAddress
| extend CombinedAccountList = set_union(dynamic([]), CombinedAccountList)
| extend TotalFailedAccounts = array_length(CombinedAccountList)
| where TotalFailedAccounts >= failThreshold
| join kind=leftouter priorSuccess on IPAddress
| extend HasPriorSuccess = coalesce(HasPriorSuccess, false)
| extend SprayDurationMinutes = datetime_diff('minute', LastSeen, FirstSeen)
| project-reorder IPAddress, TotalFailedAccounts, TotalAttempts, SprayDurationMinutes, Sources, HasPriorSuccess, CombinedAccountList, FirstSeen, LastSeen
| sort by TotalFailedAccounts desc
```

### False Positives / Tuning / Risks / Caveats

**Expected false positives:**
- Corporate NAT or proxy egress IPs where many users authenticate through a single external IP will exceed the account threshold legitimately.
- Internal vulnerability scanners or red-team infrastructure performing credential testing will trigger the rule.
- Password reset or account provisioning automation that touches many accounts from a single service IP may generate failures during bulk operations.
- Misconfigured applications retrying authentication against multiple accounts after a credential rotation.

**Tuning notes:**
- failThreshold default is 10 distinct accounts; lower to 5 for high-security or privileged-access environments, raise to 20 for environments with large shared NAT egress.
- lookback default is 20 minutes; reduce to 10 minutes to tighten detection against high-velocity AI-accelerated sprays at the cost of higher query frequency.
- To activate scanner suppression, create a Sentinel watchlist named AllowedScannerIPs with a column named IPAddress and add a pre-filter step: let scannerAllowlist = _GetWatchlist('AllowedScannerIPs') → project IPAddress; then add '| where IPAddress !in (scannerAllowlist)' after each source branch filter.

**Risks / caveats:**
- SigninLogs requires the Microsoft Entra ID diagnostic settings connector to be configured and streaming to the Sentinel workspace; if absent the entraFailures branch returns no results.
- SecurityEvent EventID 4625 requires Windows Security Event collection via AMA or MMA from domain controllers or member servers; if not collected the windowsFailures branch returns no results.
- SecurityEvent.IpAddress (the source IP field for 4625 events) is populated only when the logon attempt originates from a network source; local interactive logon failures will have an empty IpAddress and will be excluded from aggregation by IPAddress grouping.
- The 20-minute lookback window in a scheduled rule with a 20-minute run frequency may miss events that fall in ingestion-delay gaps; consider a 25-minute lookback with 20-minute frequency to provide overlap.

### Triage Runbook

**First 15 minutes:**
- Confirm whether the source IP is external, internal NAT/proxy, VPN egress, or a known scanner by checking the alert context and network ownership.
- Review TotalFailedAccounts, TotalAttempts, SprayDurationMinutes, and CombinedAccountList to see if the pattern is broad across many users or concentrated on a few accounts.
- Check HasPriorSuccess: if true, determine whether the IP is a known corporate service, shared infrastructure, or previously trusted source; if false, treat as higher risk.
- Look for any successful sign-ins or logons from the same IP, nearby in time, for any of the targeted accounts.
- Identify whether the affected accounts include privileged, admin, service, or high-value users and prioritize accordingly.

**Evidence to collect:**
- Source IP ownership, geolocation, ASN, and whether it is on an allowlist or scanner watchlist.
- List of targeted accounts, including whether any are privileged, service, disabled, or recently provisioned.
- Timeline of failures and any successes from the same IP across SigninLogs and SecurityEvent.
- Authentication methods, user agents, device names, and source application details associated with the attempts.
- Any concurrent alerts for impossible travel, MFA fatigue, password reset activity, or suspicious mailbox or endpoint activity tied to the same accounts.

**Pivot points:**
- SigninLogs filtered to the source IP and targeted accounts for the last 24 hours to find successes, MFA prompts, and repeated failures.
- SecurityEvent EventID 4625 for the same IP and account list to determine whether Windows authentication is also affected.
- SigninLogs for the same accounts from other IPs to identify whether the spray is broad or account-specific.
- Identity Protection, Entra audit logs, and incident timeline for password reset, MFA registration, or conditional access changes.
- Network or proxy logs to determine whether the IP is a shared egress point or a direct attacker source.

**Benign explanations:**
- Corporate NAT or proxy egress where many users legitimately authenticate through one public IP.
- Internal vulnerability scanning, red-team activity, or password audit tooling.
- Password reset, account provisioning, or bulk onboarding automation that retries authentication during normal operations.
- Misconfigured applications or scripts repeatedly attempting authentication after a credential rotation or expired secret.

**Escalation criteria:**
- Any successful authentication from the same IP to one or more targeted accounts.
- Any targeted account is privileged, service-related, or otherwise high value.
- The source IP is external, not owned by the organization, and not on an approved scanner or partner allowlist.
- Failures span many distinct accounts across a short window and there is no credible benign explanation.
- Additional alerts indicate MFA fatigue, password reset abuse, mailbox access, or endpoint activity from the same source or accounts.

**Containment actions:**
- Block or rate-limit the source IP at the edge or identity controls if it is confirmed malicious and not a shared corporate egress point.
- Force password reset and revoke sessions for any account that shows successful authentication or other compromise indicators.
- Require MFA re-registration or step-up authentication for impacted accounts if identity compromise is suspected.
- Add the IP to a temporary watchlist or suppression list only after confirming it is malicious or a sanctioned scanner.
- Coordinate with network and identity teams before blocking if the IP may be a shared NAT, VPN, or critical service endpoint.

**Closure criteria:**
- The source IP is confirmed as an approved scanner, corporate egress, or other sanctioned source and the activity matches expected behavior.
- No successful authentications occurred and the targeted accounts show no follow-on suspicious activity.
- The alert is attributable to a known automation, provisioning workflow, or misconfigured application that has been remediated.
- Any malicious source has been blocked and impacted accounts have been secured, with no further failures from the same IP during the observation window.

<br/>
---
<br/>

## Detection 2: ARTEX-Driven Automated Port Sweep - High-Rate Outbound Connections to Diverse Destinations

### Detection Opportunity

Automated network reconnaissance scanning driven by ARTEX agentic AI, producing high-rate outbound connection attempts to diverse IPs and ports from a single host

### Intelligence Context

- Microsoft Security Blog: What defenders need to know about ARTEX, the agentic AI framework threat actors abuse — [https://www.microsoft.com/en-us/security/blog/2026/11/25/what-defenders-need-to-know-artex-agentic-ai-framework-threat-actors-abuse/](https://www.microsoft.com/en-us/security/blog/2026/11/25/what-defenders-need-to-know-artex-agentic-ai-framework-threat-actors-abuse/)
  - Context: Named threat actor groups were reported abusing ARTEX to accelerate network reconnaissance workflows. AI-driven automation is expected to increase scan rate and destination diversity, producing detectable port sweep patterns in endpoint network telemetry.

### Search Metadata

- CVEs: Not specified
- Threat actors: Storm-0940, Storm-3358, Onyx Sleet, Pearl Sleet, Crystal Typhoon, Salt Typhoon
- ATT&CK tags: T1595, T1190
- Products: ARTEX
- Platforms: Not specified
- Malware: Not specified
- Tools: ARTEX
- Search tags: Storm-0940, Storm-3358, Onyx Sleet, Pearl Sleet, Crystal Typhoon, Salt Typhoon, T1595, ARTEX, T1190

### Relevant IOCs

No explicit IOCs were preserved for this detection.

### Metadata

- Readiness: hunting-only
- Platform: Defender XDR
- Analytic type: hunting
- Severity recommendation: medium
- MITRE ATT&CK: Initial Access: T1190 Exploit Public-Facing Application (high)

### Deployment Gates

- Do not schedule yet; validate as an analyst-led hunt first.

**Required telemetry:**
- DeviceNetworkEvents

### KQL

```kql
let lookback = 10m;
let distinctIPThreshold = 50;
let distinctPortThreshold = 10;
let knownScannerProcesses = dynamic(["nmap.exe", "masscan.exe", "zmap.exe", "nessus.exe", "openvas.exe"]);
DeviceNetworkEvents
| where TimeGenerated >= ago(lookback)
| where ActionType in ("ConnectionAttempted", "ConnectionSuccess", "ConnectionFailed")
| where isnotempty(RemoteIP)
| where isnotempty(InitiatingProcessFileName)
| where not(ipv4_is_private(RemoteIP))
| where InitiatingProcessFileName !in~ (knownScannerProcesses)
| summarize
    DistinctRemoteIPs = dcount(RemoteIP),
    DistinctRemotePorts = dcount(RemotePort),
    TotalConnections = count(),
    TopPorts = make_set(RemotePort, 20),
    LocalIP = take_any(LocalIP),
    InitiatingProcessCommandLine = take_any(InitiatingProcessCommandLine),
    FirstSeen = min(TimeGenerated),
    LastSeen = max(TimeGenerated)
    by DeviceName, InitiatingProcessFileName
| where DistinctRemoteIPs >= distinctIPThreshold
    and DistinctRemotePorts >= distinctPortThreshold
| extend ScanDurationMinutes = datetime_diff('minute', LastSeen, FirstSeen)
| project-reorder DeviceName, LocalIP, InitiatingProcessFileName, InitiatingProcessCommandLine, DistinctRemoteIPs, DistinctRemotePorts, TotalConnections, ScanDurationMinutes, TopPorts, FirstSeen, LastSeen
| sort by DistinctRemoteIPs desc
```

### False Positives / Tuning / Risks / Caveats

**Expected false positives:**
- Monitoring and observability agents such as Datadog, Dynatrace, or Splunk Universal Forwarder that connect to many external collector endpoints.
- CDN or streaming clients that open connections to large pools of edge IPs.
- Software update clients performing parallel download connections to diverse CDN nodes.
- Vulnerability scanners or asset discovery tools legitimately deployed in the environment.

**Tuning notes:**
- distinctIPThreshold default is 50; raise to 100 for environments with legitimate high-connection workloads, lower to 20 for targeted sweep detection during active incident response.
- distinctPortThreshold default is 10; lower to 5 to catch more targeted service enumeration sweeps against a narrower port range.
- To promote to a scheduled rule, first run as a hunting query over 7 days, identify all InitiatingProcessFileName values that generate results, add legitimate ones to knownScannerProcesses, then validate that fewer than 5 results per day remain before scheduling.
- Consider adding a LocalPort filter to exclude ephemeral port ranges if the environment generates noise from high-port outbound connections.

**Risks / caveats:**
- DeviceNetworkEvents is available only when Defender for Endpoint is onboarded on the target device; hosts without MDE coverage produce no telemetry.
- ActionType values in DeviceNetworkEvents vary by MDE sensor version and OS; ConnectionAttempted may not be present on all sensor versions. ConnectionSuccess and ConnectionFailed are more consistently populated. Validate ActionType values present in the environment before relying on ConnectionAttempted.
- The original RFC1918 exclusion for 172.x.x.x used !startswith '172.' which incorrectly excludes public IPs in the 172.0.0.0/8 range outside the RFC1918 172.16.0.0/12 block. The improved KQL corrects this with an ipv4_is_private() function.
- A 10-minute hunting lookback window is appropriate for interactive hunting but will miss sweep activity that completes in under 2 minutes; analysts should also run the query with a 1-hour lookback during investigations.

### Triage Runbook

**First 15 minutes:**
- Identify the host, initiating process, and command line to determine whether the activity came from a known scanner, admin tool, browser, updater, or suspicious binary.
- Review DistinctRemoteIPs, DistinctRemotePorts, TotalConnections, and ScanDurationMinutes to assess sweep breadth and speed.
- Check whether the initiating process is signed, expected on the host, and present in knownScannerProcesses or other local allowlists.
- Determine whether the destinations are internet-facing services, cloud assets, or a mix of unrelated external IPs and ports.
- Look for concurrent endpoint alerts on the same host such as malware execution, persistence, credential theft, or suspicious script activity.

**Evidence to collect:**
- DeviceName, LocalIP, InitiatingProcessFileName, and InitiatingProcessCommandLine from the alert.
- TopPorts and the list of remote IPs contacted to understand whether the sweep targeted common service ports or a broad range.
- Process parent/child lineage, hash, signer, and file path for the initiating process.
- User context and logon session associated with the process, if available.
- Any related network, DNS, proxy, or endpoint alerts from the same host within the same time window.

**Pivot points:**
- DeviceNetworkEvents for the same DeviceName and process over the last 1 to 24 hours to expand the destination and port set.
- DeviceProcessEvents to validate process lineage, signer, and command line history.
- DeviceFileEvents and DeviceImageLoadEvents for evidence of dropped tools or suspicious modules.
- DNS and proxy telemetry for domain resolution patterns that may accompany the sweep.
- Other alerts on the same host to determine whether the sweep is part of broader compromise activity.

**Benign explanations:**
- Authorized vulnerability scanning or asset discovery from a known security tool.
- Monitoring, observability, or backup software that opens many outbound connections to collectors or cloud endpoints.
- Software update clients or content delivery workloads that connect to many external IPs and ports.
- Developer or test activity from a workstation running network diagnostics or browser-heavy workloads.

**Escalation criteria:**
- The initiating process is unknown, unsigned, or launched from a suspicious path such as user profile temp directories or script locations.
- The host also shows malware, persistence, credential access, or lateral movement indicators.
- The sweep targets unusual ports, internal ranges, or sensitive external services not consistent with the host's role.
- The activity is not attributable to an approved scanner, monitoring agent, or update mechanism.
- Multiple hosts show the same process or command line pattern, suggesting coordinated reconnaissance.

**Containment actions:**
- Isolate the host if the process is suspicious and there are additional signs of compromise.
- Terminate the suspicious process only after preserving evidence and confirming it is not an approved scanner or critical service.
- Block the destination pattern or egress path if the sweep is clearly malicious and not business-critical.
- Collect a memory or forensic snapshot if the host is high value or the process appears to be a custom tool.
- Coordinate with IT or security operations before containment if the host is a known scanner, monitoring node, or shared admin workstation.

**Closure criteria:**
- The process is confirmed as an approved scanner, monitoring agent, or update client and the behavior matches expected baselines.
- No additional suspicious endpoint activity is found on the host and the network pattern is explained by legitimate operations.
- The alert is attributable to a known administrative or testing workflow that has been validated with the owner.
- If malicious, the host has been contained and remediated, and no further sweep activity is observed.

<br/>
---
<br/>

## Detection 3: ARTEX-Accelerated Web Exploitation - Repeated WAF Block Events from Single Source IP

### Detection Opportunity

Web application exploitation attempts accelerated by ARTEX agentic AI, producing high-volume WAF block events with repeated exploitation signatures from a single source IP targeting multiple endpoints

### Intelligence Context

- Microsoft Security Blog: What defenders need to know about ARTEX, the agentic AI framework threat actors abuse — [https://www.microsoft.com/en-us/security/blog/2026/11/25/what-defenders-need-to-know-artex-agentic-ai-framework-threat-actors-abuse/](https://www.microsoft.com/en-us/security/blog/2026/11/25/what-defenders-need-to-know-artex-agentic-ai-framework-threat-actors-abuse/)
  - Context: Named threat actor groups were reported abusing ARTEX to accelerate web application exploitation workflows. AI-driven tooling is expected to increase request volume and variety, making WAF block event correlation across multiple targeted endpoints from a single source IP a viable detection signal.

### Search Metadata

- CVEs: Not specified
- Threat actors: Storm-0940, Storm-3358, Onyx Sleet, Pearl Sleet, Crystal Typhoon, Salt Typhoon
- ATT&CK tags: T1190
- Products: ARTEX
- Platforms: Not specified
- Malware: Not specified
- Tools: ARTEX
- Search tags: Storm-0940, Storm-3358, Onyx Sleet, Pearl Sleet, Crystal Typhoon, Salt Typhoon, T1190, ARTEX

### Relevant IOCs

No explicit IOCs were preserved for this detection.

### Metadata

- Readiness: requires environment mapping
- Platform: Microsoft Sentinel
- Analytic type: scheduled_rule
- Severity recommendation: high
- MITRE ATT&CK: Initial Access: T1190 Exploit Public-Facing Application (high)

### Deployment Gates

- Environment-specific telemetry or field mapping must be resolved for Microsoft Sentinel: CommonSecurityLog before scheduling.

**Required telemetry:**
- CommonSecurityLog

### KQL

```kql
let lookback = 15m;
let blockCountThreshold = 20;
let distinctHostThreshold = 3;
CommonSecurityLog
| where TimeGenerated >= ago(lookback)
| where DeviceAction in~ ("block", "deny", "drop", "blocked", "denied")
| where isnotempty(SourceIP)
| extend EffectiveDestination = coalesce(DestinationHostName, DestinationIP)
| where isnotempty(EffectiveDestination)
| summarize
    TotalBlocks = count(),
    DistinctDestinations = dcount(EffectiveDestination),
    DistinctRules = dcount(Activity),
    RuleList = make_set(Activity, 10),
    DestinationList = make_set(EffectiveDestination, 10),
    DeviceVendor = take_any(DeviceVendor),
    DeviceProduct = take_any(DeviceProduct),
    FirstSeen = min(TimeGenerated),
    LastSeen = max(TimeGenerated)
    by SourceIP
| where TotalBlocks >= blockCountThreshold
    and DistinctDestinations >= distinctHostThreshold
| extend AttackDurationMinutes = datetime_diff('minute', LastSeen, FirstSeen)
| project-reorder SourceIP, DeviceVendor, DeviceProduct, TotalBlocks, DistinctDestinations, DistinctRules, AttackDurationMinutes, RuleList, DestinationList, FirstSeen, LastSeen
| sort by TotalBlocks desc
```

### False Positives / Tuning / Risks / Caveats

**Expected false positives:**
- Automated security scanners such as Qualys, Tenable, or Rapid7 performing authorized web application assessments will trigger WAF blocks across multiple destinations.
- Shared hosting or CDN infrastructure where a single source IP represents many clients may exceed block thresholds during legitimate traffic spikes.
- Misconfigured applications repeatedly hitting WAF rules due to encoding or header issues may generate high block counts against a single destination, but DistinctDestinations threshold of 3 limits this risk.
- Threat intelligence feeds or honeypot traffic replayed through WAF may generate synthetic block events.

**Tuning notes:**
- Before enabling, run: CommonSecurityLog → where TimeGenerated >= ago(1d) → summarize count() by DeviceAction → sort by count_ desc to confirm which DeviceAction values are present and update the in~ filter list accordingly.
- blockCountThreshold default is 20; raise to 50 in environments with high baseline WAF noise from automated scanners or aggressive bot traffic.
- distinctHostThreshold default is 3; raise to 5 to focus on broader multi-target exploitation campaigns and reduce false positives from single-application WAF noise.
- If DestinationHostName is consistently empty, replace the EffectiveDestination coalesce with DestinationIP directly and update entity mapping to IP type.

**Risks / caveats:**
- CommonSecurityLog requires a CEF-compatible WAF, IDS, or IPS to be configured to forward logs to Sentinel via the CEF/Syslog connector; if no such device is connected the table will be empty.
- DeviceAction values are vendor-specific; the in~ filter list (block, deny, drop, blocked, denied) must be validated against the actual DeviceAction values emitted by the WAF product in the environment before the rule can fire correctly.
- DestinationHostName is frequently empty in CEF logs from many WAF vendors; if empty, the DistinctDestinations dcount will be 0 or 1 for all rows and the distinctHostThreshold filter will suppress all results. The improved KQL falls back to DestinationIP when DestinationHostName is empty, but the analyst must confirm which field is populated by their WAF.
- Activity (the CEF Name field) is used as the rule name proxy; some WAF products populate this field with a generic string rather than a specific rule identifier, which would cause DistinctRules to undercount exploitation variety.

### Triage Runbook

**First 15 minutes:**
- Confirm the WAF vendor, DeviceAction values, and whether the alert reflects true blocks rather than rate limiting or generic policy enforcement.
- Review TotalBlocks, DistinctDestinations, DistinctRules, and RuleList to understand whether the source is targeting multiple applications or repeatedly hitting one app.
- Inspect DestinationList to identify the affected hosts or applications and determine whether any are internet-facing critical services.
- Check whether the source IP is known, internal, a scanner, a CDN, or an external attacker and whether it appears in threat intelligence or prior incidents.
- Look for any corresponding web server, application, or identity alerts indicating successful login, error spikes, or suspicious post-block activity.

**Evidence to collect:**
- SourceIP ownership, geolocation, ASN, and whether it is associated with a known scanner, proxy, or cloud provider.
- WAF rule names, blocked URLs or paths, HTTP methods, user agents, and request patterns tied to the source IP.
- Destination hosts or IPs and whether they map to production, staging, or administrative web services.
- Any successful requests, 200 responses, or application errors from the same source IP around the same time.
- Related web server, reverse proxy, application, and authentication logs for the targeted destinations.

**Pivot points:**
- CommonSecurityLog filtered to the source IP and the same time window to review all WAF events, not just blocks.
- Web server or application logs for the destination hosts to check for successful requests or exploitation indicators.
- Threat intelligence and historical incident data for the source IP.
- Proxy or firewall logs to determine whether the source is a shared egress point or a direct attacker.
- Other alerts on the destination hosts for web shell, suspicious file writes, or authentication anomalies.

**Benign explanations:**
- Authorized vulnerability scanning or web application testing from a security vendor or internal red team.
- Bot traffic, search engine crawlers, or CDN-related traffic that triggers WAF rules.
- Misconfigured client applications repeatedly sending malformed requests that match WAF signatures.
- Shared hosting or cloud egress where one source IP represents many legitimate users or services.

**Escalation criteria:**
- Any evidence of successful exploitation, login, file upload, or command execution on the targeted application.
- The source IP is external, not approved, and the WAF rules indicate exploit signatures rather than generic rate limiting.
- The same source IP is targeting multiple critical applications or multiple distinct WAF rules in a short period.
- The destination is a high-value internet-facing application and the activity is ongoing or increasing.
- Additional telemetry shows post-block behavior such as web shell placement, unusual admin actions, or suspicious outbound connections from the application host.

**Containment actions:**
- Block the source IP at the WAF or edge firewall if it is confirmed malicious and not a sanctioned scanner.
- Increase WAF sensitivity or enable temporary virtual patching for the targeted application if exploitation is in progress.
- Notify the application owner and web operations team to inspect the targeted endpoints for compromise.
- Preserve WAF and application logs before making configuration changes that could overwrite evidence.
- If exploitation is confirmed, isolate the affected web server or application tier according to incident response procedures.

**Closure criteria:**
- The source IP is confirmed as an approved scanner, testing service, or benign bot and the activity matches expected behavior.
- No successful exploitation or suspicious application activity is found after reviewing WAF and application logs.
- The WAF vendor field mapping issue is confirmed and the alert is attributable to a known false-positive pattern that has been documented.
- If malicious, the source has been blocked and the targeted applications show no signs of compromise or persistence.

<br/>
---
<br/>

## Recommended Next Actions

### Pre-Deployment Checklist by Dependency Type

**Schema / correlation keys:**
- ARTEX-Driven Automated Port Sweep - High-Rate Outbound Connections to Diverse Destinations: Do not schedule yet; validate as an analyst-led hunt first.

**Telemetry availability:**
- ARTEX-Accelerated Web Exploitation - Repeated WAF Block Events from Single Source IP: Environment-specific telemetry or field mapping must be resolved for Microsoft Sentinel: CommonSecurityLog before scheduling.

**Shared-table notes:**
- No major shared table dependency identified across this run.

### Sequenced Deployment Plan

1. Start with production candidates that have no gate-level blockers: ARTEX-Accelerated Password Spray - Multiple Account Failures from Single IP.
2. Resolve environment-mapping detections next: ARTEX-Accelerated Web Exploitation - Repeated WAF Block Events from Single Source IP.
3. Keep hunting-only detections in analyst-led mode until their promotion criteria are met: ARTEX-Driven Automated Port Sweep - High-Rate Outbound Connections to Diverse Destinations.

### Hunting Agenda and Promotion Criteria

- ARTEX-Driven Automated Port Sweep - High-Rate Outbound Connections to Diverse Destinations: Do not schedule yet; validate as an analyst-led hunt first.; baseline expected benign activity and define an alert-volume threshold.
- ARTEX-Accelerated Web Exploitation - Repeated WAF Block Events from Single Source IP: Environment-specific telemetry or field mapping must be resolved for Microsoft Sentinel: CommonSecurityLog before scheduling.; baseline expected benign activity and define an alert-volume threshold.

### Unique Blind Spot Callout

No unique blind spot was isolated beyond the detection-specific gates above.

<br/>
---
<br/>

_Generated by DevSecOpsDadAttack threat intelligence and detection engineering. Validate detections before deployment._
