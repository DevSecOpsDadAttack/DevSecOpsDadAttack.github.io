---
layout: post
title: "Detection Engineering Brief - Monday, December 14, 2026"
subtitle: "Threat intelligence translated into detection engineering action."
date: 2026-12-14
author: DevSecOpsDad
tags:
  - detection-engineering
  - kql
  - CVE-2026-142748
  - T1190
  - T1059
  - ASP.NET
  - .NET Framework
  - IIS
  - Windows
  - HTML attachments
  - email
  - web browsers
---

## Detection Engineering Summary

This brief produced 4 detection candidates.

2 production candidates, 1 hunting-only, 1 require environment mapping, and 0 rejected.

4 detections include KQL. 3 include ATT&CK mappings. 4 include triage guidance.

Search metadata extracted for this run includes: CVE-2026-142748, T1190, T1059, ASP.NET, .NET Framework, IIS, Windows, HTML attachments, email, web browsers.

No explicit IOCs were preserved for this run.

Deployment blockers or scheduling gates were identified for: NemesIIS - Unexpected Process Execution Chain from IIS Worker Process Post-Compromise; HTML Attachment Phishing with Salary or Bonus Themed Lure Delivering Credential-Stealing Kit.

Detection candidates were derived from recent cybersecurity reporting, operational threat research, RSS intelligence feeds, and related detection engineering sources.

<br/>
---
<br/>

## Detection 1: NemesIIS - IIS Worker Process Spawning Command Shell (CVE-2026-142748)

### Detection Opportunity

IIS worker process (w3wp.exe) spawning cmd.exe or PowerShell for reconnaissance following webshell deployment via CVE-2026-142748 exploitation.

### Intelligence Context

- Rapid7: Exploit-Agnostic WebShell Detections: How Rapid7 Caught NemesIIS (CVE-2026-142748) on Day Zero — [https://www.rapid7.com/blog/post/ra-exploit-agnostic-webshell-detections-how-rapid7-caught-nemesiis-cve-2026-142748-on-day-zero](https://www.rapid7.com/blog/post/ra-exploit-agnostic-webshell-detections-how-rapid7-caught-nemesiis-cve-2026-142748-on-day-zero)
  - Context: Rapid7 observed active exploitation of CVE-2026-142748 resulting in webshell deployment, with IIS worker processes (w3wp.exe) spawning cmd.exe for reconnaissance in customer environments.

### Search Metadata

- CVEs: CVE-2026-142748
- Threat actors: Not specified
- ATT&CK tags: T1190, T1059
- Products: ASP.NET, .NET Framework, IIS
- Platforms: Windows
- Malware: Not specified
- Tools: Not specified
- Search tags: CVE-2026-142748, T1190, T1059, ASP.NET, .NET Framework, IIS, Windows

### Relevant IOCs

No explicit IOCs were preserved for this detection.

### Metadata

- Readiness: production candidate
- Platform: Both
- Analytic type: scheduled_rule
- Severity recommendation: high
- MITRE ATT&CK: Initial Access: T1190 Exploit Public-Facing Application (high); Execution: T1059 Command and Scripting Interpreter (high)

### Deployment Gates

- No gate-level deployment blockers identified.

**Required telemetry:**
- DeviceProcessEvents

### KQL

```kql
DeviceProcessEvents
| where Timestamp > ago(1h)
| where InitiatingProcessFileName in~ ("w3wp.exe", "aspnet_wp.exe")
| where FileName in~ ("cmd.exe", "powershell.exe", "powershell_ise.exe", "pwsh.exe")
| project
    Timestamp,
    DeviceId,
    DeviceName,
    AccountName,
    InitiatingProcessFileName,
    InitiatingProcessCommandLine,
    InitiatingProcessParentFileName,
    FileName,
    ProcessCommandLine,
    FolderPath
| order by Timestamp desc
```

### False Positives / Tuning / Risks / Caveats

**Expected false positives:**
- Legitimate application health-check scripts or deployment automation that invoke cmd.exe or PowerShell from within the IIS worker process context.
- Developer workstations running IIS Express where w3wp.exe may legitimately spawn shells during debugging sessions.
- Monitoring agents or APM tools that hook into w3wp.exe and spawn diagnostic processes.

**Tuning notes:**
- Scope DeviceName to known IIS server hostnames using a watchlist or dynamic list to suppress developer workstation noise.
- Extend FileName filter to include mshta.exe, wscript.exe, cscript.exe, and certutil.exe for broader webshell execution coverage.
- Add exclusions on InitiatingProcessCommandLine for known legitimate application pool invocation patterns identified during baseline review.

**Risks / caveats:**
- DeviceProcessEvents requires Microsoft Defender for Endpoint (MDE) onboarding on IIS hosts. If IIS servers are not onboarded to MDE, this query will return no results.
- A 1-hour lookback is recommended for scheduled rule execution to minimize duplicate alerting; adjust run frequency to match lookback window.
- Environments with IIS Express on developer workstations will generate false positives unless DeviceName is scoped to known IIS server hostnames.
- Legitimate application frameworks that invoke PowerShell for configuration or telemetry from within w3wp.exe will require allowlist exclusions based on InitiatingProcessCommandLine patterns identified during baseline review.

### Triage Runbook

**First 15 minutes:**
- Confirm the host is a production IIS server and not a developer workstation or IIS Express system.
- Review the parent/child chain and command line to see whether the shell was launched with attacker-style arguments, encoded commands, or suspicious download/execute behavior.
- Check whether the same host has recent signs of web exploitation, new web content, or other suspicious child processes from w3wp.exe.
- Identify the account context and whether the process ran under an application pool identity versus an interactive admin session.
- Look for immediate follow-on activity from the spawned shell such as network connections, file writes, or additional process creation.

**Evidence to collect:**
- DeviceName, DeviceId, AccountName, InitiatingProcessFileName, InitiatingProcessParentFileName, InitiatingProcessCommandLine, FileName, ProcessCommandLine, and timestamp of the alerting event.
- Any recent IIS logs, web server access logs, and application logs around the same timestamp for suspicious requests or upload activity.
- Process tree for the affected host covering at least 1 hour before and after the alert.
- Recent file modifications in IIS web roots, temporary directories, and application directories associated with the host.
- Network telemetry showing outbound connections from the spawned shell or w3wp.exe to unusual destinations.

**Pivot points:**
- DeviceProcessEvents for additional child processes from w3wp.exe or aspnet_wp.exe on the same host.
- DeviceNetworkEvents to identify outbound connections from the shell or IIS worker process.
- DeviceFileEvents to check for webshell drops, modified ASPX/HTML files, or suspicious scripts in web directories.
- IIS access logs or web application logs to correlate suspicious requests with the process spawn.
- DeviceLogonEvents to determine whether any interactive logon occurred near the time of execution.

**Benign explanations:**
- Legitimate application pool code invoking PowerShell or cmd.exe for deployment, configuration, or health checks.
- Developer or test systems running IIS Express where shell spawning may be expected during debugging.
- Monitoring, APM, or backup agents that hook into w3wp.exe and launch diagnostic commands.
- Known administrative automation that runs under the IIS application pool identity and uses explicit, documented command lines.

**Escalation criteria:**
- The command line shows encoded, obfuscated, or download-and-execute behavior.
- The host is internet-facing and there is evidence of suspicious web requests, file uploads, or new web content near the alert time.
- The spawned shell creates additional processes, establishes outbound connections, or writes files in web-accessible locations.
- The activity is not attributable to a documented application or approved automation pattern.
- Multiple IIS hosts trigger similar alerts in a short period, suggesting active exploitation at scale.

**Containment actions:**
- Isolate the affected IIS host if the shell activity is confirmed or strongly suspected to be malicious.
- Disable or recycle the impacted application pool only if it is necessary to stop active execution and business impact is understood.
- Preserve volatile evidence and collect process, network, and web log artifacts before rebooting or cleaning the host.
- Block suspicious outbound destinations if identified and approved by incident response procedures.

**Closure criteria:**
- The process chain is confirmed as approved application behavior with matching change records or documented automation.
- No suspicious follow-on activity, file changes, or network connections are found after review.
- The host is not internet-facing or the alert maps to a known benign IIS Express/developer scenario.
- Any suspicious artifacts are removed or remediated and the host is monitored without recurrence for an agreed period.

<br/>
---
<br/>

## Detection 2: NemesIIS - Webshell Post-Exploitation Discovery Commands from IIS Worker Process

### Detection Opportunity

Webshell performing user enumeration and system discovery by spawning net.exe, whoami.exe, or nltest.exe from the IIS worker process after initial compromise via CVE-2026-142748.

### Intelligence Context

- Rapid7: Exploit-Agnostic WebShell Detections: How Rapid7 Caught NemesIIS (CVE-2026-142748) on Day Zero — [https://www.rapid7.com/blog/post/ra-exploit-agnostic-webshell-detections-how-rapid7-caught-nemesiis-cve-2026-142748-on-day-zero](https://www.rapid7.com/blog/post/ra-exploit-agnostic-webshell-detections-how-rapid7-caught-nemesiis-cve-2026-142748-on-day-zero)
  - Context: Rapid7 detections surfaced webshell-driven user enumeration and discovery activity, with commands such as net user and whoami launched from IIS worker processes in compromised customer environments.

### Search Metadata

- CVEs: CVE-2026-142748
- Threat actors: Not specified
- ATT&CK tags: T1190, T1059
- Products: ASP.NET, .NET Framework, IIS
- Platforms: Windows
- Malware: Not specified
- Tools: Not specified
- Search tags: CVE-2026-142748, T1190, T1059, ASP.NET, .NET Framework, IIS, Windows

### Relevant IOCs

No explicit IOCs were preserved for this detection.

### Metadata

- Readiness: production candidate
- Platform: Both
- Analytic type: scheduled_rule
- Severity recommendation: high
- MITRE ATT&CK: Initial Access: T1190 Exploit Public-Facing Application (high); Execution: T1059 Command and Scripting Interpreter (high)

### Deployment Gates

- No gate-level deployment blockers identified.

**Required telemetry:**
- DeviceProcessEvents

### KQL

```kql
DeviceProcessEvents
| where Timestamp > ago(1h)
| where InitiatingProcessFileName in~ ("w3wp.exe", "aspnet_wp.exe")
| where FileName in~ ("net.exe", "net1.exe", "whoami.exe", "nltest.exe", "ipconfig.exe", "systeminfo.exe", "hostname.exe")
| project
    Timestamp,
    DeviceId,
    DeviceName,
    AccountName,
    AccountSid,
    InitiatingProcessFileName,
    InitiatingProcessCommandLine,
    InitiatingProcessParentFileName,
    FileName,
    ProcessCommandLine
| order by Timestamp desc
```

### False Positives / Tuning / Risks / Caveats

**Expected false positives:**
- Application health-check or monitoring agents that invoke whoami.exe or ipconfig.exe from within the IIS worker process context.
- Deployment or configuration management tools that run net.exe commands via IIS application pool identity.
- Custom application code that shells out to system utilities for legitimate operational purposes.

**Tuning notes:**
- Run in hunting mode over 7 days before scheduling to identify legitimate w3wp.exe child process invocations of discovery binaries in the environment.
- Add exclusions on ProcessCommandLine for known legitimate invocation patterns such as monitoring agent health checks.
- Scope DeviceName to known IIS server hostnames to suppress noise from developer workstations running IIS Express.

**Risks / caveats:**
- DeviceProcessEvents requires Microsoft Defender for Endpoint (MDE) onboarding on IIS hosts. If IIS servers are not onboarded to MDE, this query will return no results.
- A 1-hour lookback is recommended for scheduled rule execution; adjust run frequency to match lookback window.
- Environments where application frameworks legitimately invoke net.exe or whoami.exe from w3wp.exe will require allowlist exclusions on ProcessCommandLine patterns identified during baseline review.
- net1.exe is a legacy alias for net.exe and may not be present on all Windows versions; its inclusion does not cause errors but may never match on modern systems.

### Triage Runbook

**First 15 minutes:**
- Validate that the host is a real IIS server and not a development or test system.
- Inspect the exact command line to see whether the discovery command was run with unusual arguments, chaining, or redirection.
- Check whether the same account or process tree has already spawned other suspicious binaries from w3wp.exe.
- Look for signs of lateral movement preparation such as domain enumeration, privilege checks, or host discovery.
- Determine whether the activity aligns with a known health-check, monitoring, or deployment workflow.

**Evidence to collect:**
- Alerting process details including DeviceName, DeviceId, AccountName, AccountSid, InitiatingProcessFileName, InitiatingProcessParentFileName, InitiatingProcessCommandLine, FileName, and ProcessCommandLine.
- Process tree and timestamps for all child processes spawned by w3wp.exe on the host during the surrounding time window.
- Recent IIS access logs and application logs to identify the request that preceded the discovery command.
- Any evidence of file writes, webshell artifacts, or suspicious uploads in the web root or temporary directories.
- Network and authentication telemetry for signs of follow-on reconnaissance or lateral movement.

**Pivot points:**
- DeviceProcessEvents for additional discovery or staging binaries launched by the same IIS worker process.
- DeviceLogonEvents to identify unusual logons or service account use around the alert time.
- DeviceNetworkEvents to detect outbound connections associated with reconnaissance or command-and-control.
- DeviceFileEvents to search for webshell files, dropped scripts, or modified ASPX/HTML content.
- Domain controller or authentication logs to check for account enumeration or domain discovery activity.

**Benign explanations:**
- Application health checks or monitoring agents that invoke whoami.exe, ipconfig.exe, or similar utilities from within the IIS context.
- Deployment or configuration automation that uses net.exe or nltest.exe under the application pool identity.
- Custom application code that shells out to system utilities for legitimate operational reasons.
- Developer or test environments where IIS child process execution is expected during debugging.

**Escalation criteria:**
- Discovery commands are followed by additional suspicious binaries, outbound connections, or file modifications.
- The command line indicates attacker tradecraft such as chained commands, redirection, or encoded payloads.
- The host is internet-facing and there is evidence of recent exploitation or webshell placement.
- The same pattern appears on multiple IIS servers or across multiple application pools.
- No approved business process explains the command execution.

**Containment actions:**
- Isolate the host if discovery activity is confirmed to be malicious or is accompanied by other compromise indicators.
- Suspend or recycle the affected application pool if needed to stop active webshell execution.
- Preserve logs and memory/process evidence before remediation.
- Block suspicious outbound traffic or disable exposed application endpoints if incident response directs it.

**Closure criteria:**
- The command execution is matched to a documented and approved operational workflow.
- No additional suspicious child processes, file changes, or network activity are found.
- Web logs and process evidence do not support exploitation or webshell activity.
- The host remains stable under monitoring with no recurrence of the behavior.

<br/>
---
<br/>

## Detection 3: NemesIIS - Unexpected Process Execution Chain from IIS Worker Process Post-Compromise

### Detection Opportunity

Broad class of commands launched by the IIS webserver process (w3wp.exe) after initial compromise, indicating active webshell execution beyond reconnaissance tooling.

### Intelligence Context

- Rapid7: Exploit-Agnostic WebShell Detections: How Rapid7 Caught NemesIIS (CVE-2026-142748) on Day Zero — [https://www.rapid7.com/blog/post/ra-exploit-agnostic-webshell-detections-how-rapid7-caught-nemesiis-cve-2026-142748-on-day-zero](https://www.rapid7.com/blog/post/ra-exploit-agnostic-webshell-detections-how-rapid7-caught-nemesiis-cve-2026-142748-on-day-zero)
  - Context: Rapid7 observed a broad pattern of commands launched by the IIS webserver process post-exploitation, surfaced as the detection category 'Webshell - Commands Launched by Webserver' across multiple customer environments.

### Search Metadata

- CVEs: CVE-2026-142748
- Threat actors: Not specified
- ATT&CK tags: T1190, T1059
- Products: ASP.NET, .NET Framework, IIS
- Platforms: Windows
- Malware: Not specified
- Tools: Not specified
- Search tags: CVE-2026-142748, T1190, T1059, ASP.NET, .NET Framework, IIS, Windows

### Relevant IOCs

No explicit IOCs were preserved for this detection.

### Metadata

- Readiness: hunting-only
- Platform: Both
- Analytic type: hunting
- Severity recommendation: high
- MITRE ATT&CK: Initial Access: T1190 Exploit Public-Facing Application (high); Execution: T1059 Command and Scripting Interpreter (high)

### Deployment Gates

- Do not schedule yet; validate as an analyst-led hunt first.

**Required telemetry:**
- DeviceProcessEvents

### KQL

```kql
let KnownIISChildren = dynamic([
    "iisreset.exe",
    "appcmd.exe",
    "wermgr.exe",
    "conhost.exe",
    "WerFault.exe",
    "aspnet_compiler.exe",
    "aspnet_state.exe",
    "w3wp.exe"
]);
DeviceProcessEvents
| where Timestamp > ago(7d)
| where InitiatingProcessFileName in~ ("w3wp.exe", "aspnet_wp.exe")
| where not(FileName in~(KnownIISChildren))
| summarize
    SpawnedProcesses = make_set(FileName, 50),
    CommandLines = make_set(ProcessCommandLine, 50),
    FirstSeen = min(Timestamp),
    LastSeen = max(Timestamp),
    EventCount = count()
    by DeviceName, DeviceId, AccountName, AccountSid, InitiatingProcessFileName
| order by EventCount desc
```

### False Positives / Tuning / Risks / Caveats

**Expected false positives:**
- Any legitimate application framework that spawns child processes from w3wp.exe not included in the KnownIISChildren list will appear in results until the allowlist is expanded.
- IIS management tools, APM agents, and deployment automation that run under the application pool identity will generate results requiring analyst review.
- Environments with diverse IIS-hosted applications will have high result volumes until per-application baselines are established.

**Tuning notes:**
- Review SpawnedProcesses output across all results to identify legitimate application child processes and add them to KnownIISChildren before scheduling.
- Once the allowlist is validated, convert to a scheduled rule with a 1-hour lookback and alert on DeviceName and AccountSid combinations that produce unexpected SpawnedProcesses entries.
- Cross-reference DeviceName values against the inventory of known IIS servers to confirm scope and suppress developer workstation results.

**Risks / caveats:**
- DeviceProcessEvents requires Microsoft Defender for Endpoint (MDE) onboarding on IIS hosts. If IIS servers are not onboarded to MDE, this query will return no results.
- The KnownIISChildren allowlist must be expanded with environment-specific legitimate child process names before this query can be promoted to a scheduled rule without generating excessive noise.
- High EventCount values may indicate either active compromise or a legitimate application framework not yet represented in the allowlist; analyst judgment is required to distinguish the two.
- The 7-day lookback is appropriate for hunting but will produce large result sets in active IIS environments; reduce to 24 hours for repeated hunting runs after initial baseline review.

### Triage Runbook

**First 15 minutes:**
- Review the spawned process names and command lines to identify anything outside normal IIS administration behavior.
- Check whether the host is a known IIS server and whether the activity occurred on a production application pool or a developer system.
- Compare the observed process set against known legitimate IIS child processes and recent baseline activity on the host.
- Look for evidence of webshell staging, file drops, or suspicious outbound connections associated with the process chain.
- Determine whether the activity is isolated or part of a broader pattern across multiple IIS hosts.

**Evidence to collect:**
- The full summarized alert output including DeviceName, DeviceId, AccountName, AccountSid, InitiatingProcessFileName, SpawnedProcesses, CommandLines, FirstSeen, LastSeen, and EventCount.
- Process tree details for each unexpected child process and the first command line observed for each.
- Recent IIS access logs, application logs, and any upload or error logs around the first seen time.
- File system changes in web roots, temporary directories, and application directories.
- Network telemetry and authentication events tied to the same host and account.

**Pivot points:**
- DeviceProcessEvents to expand the process tree and identify parent/child chains beyond the summarized results.
- DeviceFileEvents to search for dropped scripts, modified web content, or staging artifacts.
- DeviceNetworkEvents to identify outbound traffic from the spawned processes or w3wp.exe.
- IIS logs or web application logs to correlate suspicious requests with the first seen time.
- DeviceLogonEvents to determine whether the account context is expected for the host.

**Benign explanations:**
- Legitimate application frameworks that spawn helper processes from w3wp.exe and are not yet included in the allowlist.
- IIS management tools, deployment automation, or APM agents running under the application pool identity.
- Known infrastructure binaries or self-referential process events that appear unusual but are operationally normal.
- High-volume but legitimate application behavior on servers hosting diverse IIS applications.

**Escalation criteria:**
- The spawned processes include shells, scripting interpreters, downloaders, or other clearly suspicious binaries.
- The command lines show obfuscation, encoded content, or attacker-style chaining.
- The host shows concurrent evidence of webshell placement, suspicious file writes, or outbound connections.
- The activity is new for the host and cannot be explained by a documented application baseline.
- Multiple hosts show similar unexpected process chains in the same time window.

**Containment actions:**
- Isolate the host if the process chain is clearly malicious or accompanied by other compromise indicators.
- Disable or recycle the affected application pool if necessary to stop active execution.
- Preserve process, file, and web log evidence before cleanup.
- Block suspicious outbound destinations or temporarily restrict access to the vulnerable web application if directed by incident response.

**Closure criteria:**
- The process chain is confirmed as legitimate and added to the environment baseline or allowlist.
- No suspicious supporting evidence is found in logs, files, or network telemetry.
- The activity is attributable to a known application component or approved operational tool.
- The host remains free of recurrence after monitoring and any required tuning is completed.

<br/>
---
<br/>

## Detection 4: HTML Attachment Phishing with Salary or Bonus Themed Lure Delivering Credential-Stealing Kit

### Detection Opportunity

Phishing email delivering an HTML file attachment containing an embedded credential-stealing kit, themed around salary or bonus payments to increase victim engagement.

### Intelligence Context

- SANS ISC: Multiple Stages Phishing with Lure Stored in an HTML <div>, (Mon, Dec 14th) — [https://isc.sans.edu/diary/rss/33622](https://isc.sans.edu/diary/rss/33622)
  - Context: SANS ISC documented a phishing campaign using an HTML attachment themed as a December salary bonus notification. The attachment contained no binary malware but embedded a credential-stealing kit within the HTML structure, making it evasive to attachment-based scanning.

### Search Metadata

- CVEs: Not specified
- Threat actors: Not specified
- ATT&CK tags: Not specified
- Products: HTML attachments
- Platforms: email, web browsers
- Malware: Not specified
- Tools: Not specified
- Search tags: HTML attachments, email, web browsers

### Relevant IOCs

No explicit IOCs were preserved for this detection.

### Metadata

- Readiness: requires environment mapping
- Platform: Microsoft Sentinel
- Analytic type: hunting
- Severity recommendation: medium
- MITRE ATT&CK: Not mapped

### Deployment Gates

- AttachmentName is not a standard field in the OfficeActivity table for Exchange Online MessageReceived operations via the Microsoft 365 connector. If this field is not populated in the environment, the attachment filter will match no records and the query will return empty results.
- The Operation value 'MessageReceived' is not a documented standard OfficeActivity operation for Exchange Online mail flow. Standard mail-related operations in OfficeActivity are 'Send', 'SoftDelete', 'HardDelete', and mailbox audit actions. Using an unsupported Operation value will cause the query to return no results.
- EmailAttachmentInfo and EmailEvents require Microsoft Defender for Office 365 (MDO Plan 1 or Plan 2) and the Microsoft Defender XDR connector enabled in Sentinel, or direct access in Defender XDR. If MDO is not licensed or the connector is not configured, these tables will be unavailable.

**Required telemetry:**
- OfficeActivity

### KQL

```kql
EmailAttachmentInfo
| where TimeGenerated > ago(7d)
| where FileName endswith ".html" or FileName endswith ".htm"
| join kind=inner (
    EmailEvents
    | where TimeGenerated > ago(7d)
    | where EmailDirection == "Inbound"
    | where DeliveryAction != "Blocked"
    | where Subject has_any ("salary", "salaris", "bonus", "payroll", "payslip", "loonstrook")
    | project TimeGenerated, NetworkMessageId, SenderAddress, SenderDomain, RecipientEmailAddress, Subject, DeliveryAction, DeliveryLocation
) on NetworkMessageId
| summarize
    RecipientCount = dcount(RecipientEmailAddress),
    Recipients = make_set(RecipientEmailAddress, 20),
    Subjects = make_set(Subject, 10),
    Attachments = make_set(FileName, 10),
    NetworkMessageIds = make_set(NetworkMessageId, 10),
    FirstSeen = min(TimeGenerated),
    LastSeen = max(TimeGenerated)
    by SenderAddress, SenderDomain
| order by RecipientCount desc
```

### False Positives / Tuning / Risks / Caveats

**Expected false positives:**
- Legitimate HR or payroll system notifications delivered as HTML attachments with salary or bonus themed subjects.
- Internal communications from finance or HR departments referencing payroll topics with HTML-formatted attachments.
- Localized payroll notification systems using regional language terms included in the keyword list.

**Tuning notes:**
- Add a RecipientCount >= 2 filter to focus on bulk delivery campaigns if single-recipient results generate excessive analyst workload.
- Extend the Subject keyword list with additional localized salary or bonus terms relevant to the organization's operating regions.
- Consider joining to UrlClickEvents on NetworkMessageId to identify recipients who clicked links within the HTML attachment after opening it.
- DeliveryAction filter excludes blocked emails; remove the DeliveryAction filter to include blocked delivery attempts for broader campaign visibility.

**Risks / caveats:**
- AttachmentName is not a standard field in the OfficeActivity table for Exchange Online MessageReceived operations via the Microsoft 365 connector. If this field is not populated in the environment, the attachment filter will match no records and the query will return empty results.
- The Operation value 'MessageReceived' is not a documented standard OfficeActivity operation for Exchange Online mail flow. Standard mail-related operations in OfficeActivity are 'Send', 'SoftDelete', 'HardDelete', and mailbox audit actions. Using an unsupported Operation value will cause the query to return no results.
- An alternative implementation using EmailAttachmentInfo and EmailEvents tables (available in Defender XDR and Sentinel via the Microsoft Defender for Office 365 connector) would provide reliable attachment name and sender metadata, but those tables are not OfficeActivity and require a different connector.
- EmailAttachmentInfo and EmailEvents require Microsoft Defender for Office 365 (MDO Plan 1 or Plan 2) and the Microsoft Defender XDR connector enabled in Sentinel, or direct access in Defender XDR. If MDO is not licensed or the connector is not configured, these tables will be unavailable.

### Triage Runbook

**First 15 minutes:**
- Confirm whether the message was delivered to one or many recipients and whether it came from an external sender.
- Review the sender domain, display name, and reply-to behavior for impersonation or lookalike indicators.
- Inspect the HTML attachment safely in a sandbox or detonation environment to determine whether it contains credential prompts, redirects, or embedded scripts.
- Check whether any recipients clicked links, opened the attachment, or entered credentials after delivery.
- Determine whether the message aligns with known payroll, HR, or bonus communications in the organization.

**Evidence to collect:**
- SenderAddress, SenderDomain, RecipientCount, Recipients, Subjects, Attachments, FirstSeen, LastSeen, and NetworkMessageIds from the alert.
- The full email headers, including authentication results, reply-to address, and originating infrastructure.
- A copy or hash of the HTML attachment for safe analysis and comparison against known benign templates.
- User-reported symptoms such as credential prompts, browser redirects, or unusual login pages.
- Any click, sign-in, or mailbox audit telemetry tied to the same NetworkMessageId or recipients.

**Pivot points:**
- EmailEvents to review delivery status, sender reputation, and recipient scope.
- EmailAttachmentInfo to inspect attachment names and identify other messages with the same file.
- UrlClickEvents to determine whether recipients clicked links embedded in the HTML attachment.
- SigninLogs or equivalent identity logs to look for suspicious logins after message delivery.
- EmailPostDeliveryEvents or mailbox audit logs to identify forwarding, rule creation, or user interaction if available.

**Benign explanations:**
- Legitimate HR or payroll notifications sent as HTML attachments from an internal or trusted provider.
- Localized salary or bonus communications that use the same keywords but are business-approved.
- Internal finance or HR messages with HTML formatting that resemble phishing lures.
- Single-recipient operational messages that happen to contain payroll-related terms.

**Escalation criteria:**
- The attachment contains credential collection forms, redirects to suspicious domains, or obfuscated scripts.
- Multiple recipients received the same message, especially across different departments or geographies.
- Recipients report credential prompts, suspicious sign-in pages, or account compromise after opening the attachment.
- The sender is external, spoofed, or fails authentication checks and the content is not an approved business communication.
- There is evidence of successful credential use, mailbox rule creation, or downstream account abuse.

**Containment actions:**
- Quarantine or purge the message from all mailboxes if it is confirmed malicious.
- Block the sender, sender domain, and any associated URLs or domains identified during analysis.
- Reset credentials and revoke sessions for any user who entered credentials or shows suspicious sign-in activity.
- Notify recipients to delete the message and report any interaction if the campaign is active.

**Closure criteria:**
- The message is verified as a legitimate HR/payroll communication with business confirmation.
- No user interaction, credential submission, or suspicious sign-in activity is observed.
- The attachment is benign after safe analysis and matches an approved template or sender.
- Any malicious copies are removed and no additional related messages are found in the environment.

<br/>
---
<br/>

## Recommended Next Actions

### Pre-Deployment Checklist by Dependency Type

**Schema / correlation keys:**
- NemesIIS - Unexpected Process Execution Chain from IIS Worker Process Post-Compromise: Do not schedule yet; validate as an analyst-led hunt first.

**Telemetry availability:**
- HTML Attachment Phishing with Salary or Bonus Themed Lure Delivering Credential-Stealing Kit: AttachmentName is not a standard field in the OfficeActivity table for Exchange Online MessageReceived operations via the Microsoft 365 connector. If this field is not populated in the environment, the attachment filter will match no records and the query will return empty results.

**Other deployment dependency:**
- HTML Attachment Phishing with Salary or Bonus Themed Lure Delivering Credential-Stealing Kit: The Operation value 'MessageReceived' is not a documented standard OfficeActivity operation for Exchange Online mail flow. Standard mail-related operations in OfficeActivity are 'Send', 'SoftDelete', 'HardDelete', and mailbox audit actions. Using an unsupported Operation value will cause the query to return no results.

**Licensing / identity risk fields:**
- HTML Attachment Phishing with Salary or Bonus Themed Lure Delivering Credential-Stealing Kit: EmailAttachmentInfo and EmailEvents require Microsoft Defender for Office 365 (MDO Plan 1 or Plan 2) and the Microsoft Defender XDR connector enabled in Sentinel, or direct access in Defender XDR. If MDO is not licensed or the connector is not configured, these tables will be unavailable.

**Shared-table notes:**
- DeviceProcessEvents: shared by NemesIIS - IIS Worker Process Spawning Command Shell (CVE-2026-142748); NemesIIS - Webshell Post-Exploitation Discovery Commands from IIS Worker Process; NemesIIS - Unexpected Process Execution Chain from IIS Worker Process Post-Compromise

### Sequenced Deployment Plan

1. Start with production candidates that have no gate-level blockers: NemesIIS - IIS Worker Process Spawning Command Shell (CVE-2026-142748); NemesIIS - Webshell Post-Exploitation Discovery Commands from IIS Worker Process.
2. Resolve environment-mapping detections next: HTML Attachment Phishing with Salary or Bonus Themed Lure Delivering Credential-Stealing Kit.
3. Keep hunting-only detections in analyst-led mode until their promotion criteria are met: NemesIIS - Unexpected Process Execution Chain from IIS Worker Process Post-Compromise.

### Hunting Agenda and Promotion Criteria

- NemesIIS - Unexpected Process Execution Chain from IIS Worker Process Post-Compromise: Do not schedule yet; validate as an analyst-led hunt first.; baseline expected benign activity and define an alert-volume threshold.
- HTML Attachment Phishing with Salary or Bonus Themed Lure Delivering Credential-Stealing Kit: AttachmentName is not a standard field in the OfficeActivity table for Exchange Online MessageReceived operations via the Microsoft 365 connector. If this field is not populated in the environment, the attachment filter will match no records and the query will return empty results.; prove correlation keys join correctly on real tenant telemetry.

### Unique Blind Spot Callout

No unique blind spot was isolated beyond the detection-specific gates above.

<br/>
---
<br/>

_Generated by DevSecOpsDadAttack threat intelligence and detection engineering. Validate detections before deployment._
