---
layout: post
title: "Detection Engineering Brief - Friday, December 18, 2026"
subtitle: "Threat intelligence translated into detection engineering action."
date: 2026-12-18
author: DevSecOpsDad
tags:
  - detection-engineering
  - kql
  - T1190
  - T1059
  - Microsoft IIS
  - Windows
  - T1068
  - T1548
  - Zimbra Collaboration Suite
  - Postfix
  - Linux
  - Rekoobe
  - T1548.003
---

## Detection Engineering Summary

This brief produced 5 detection candidates.

1 production candidate, 0 hunting-only, 4 require environment mapping, and 0 rejected.

5 detections include KQL. 4 include ATT&CK mappings. 5 include triage guidance.

Search metadata extracted for this run includes: T1190, T1059, Microsoft IIS, Windows, T1068, T1548, Zimbra Collaboration Suite, Postfix, Linux, Rekoobe, T1548.003.

No explicit IOCs were preserved for this run.

Deployment blockers or scheduling gates were identified for: IIS Post-Exploitation Shell Execution via W3WP (NemesIIS T1059); Zimbra Service Account Privilege Escalation to Root via Sudo or Su; Root Shell Spawned from Postfix or Zimbra Service Process; SELinux Context Modification by Non-Administrative Process (Rekoobe Evasion).

Detection candidates were derived from recent cybersecurity reporting, operational threat research, RSS intelligence feeds, and related detection engineering sources.

<br/>
---
<br/>

## Detection 1: IIS Worker Process Spawning Suspicious Child Process (NemesIIS RCE)

### Detection Opportunity

Public-facing IIS server receives a specially crafted request resulting in remote code execution, evidenced by w3wp.exe spawning unexpected child processes such as cmd.exe or powershell.exe.

### Intelligence Context

- Rapid7: Outpacing a Zero-Day Outbreak: How Continuous Red Teaming Contained the NemesIIS Threat — [https://www.rapid7.com/blog/post/so-outpacing-zero-day-outbreaks-continuous-red-teaming-contained-nemesiis-threat](https://www.rapid7.com/blog/post/so-outpacing-zero-day-outbreaks-continuous-red-teaming-contained-nemesiis-threat)
  - Context: A single specially crafted HTTP request to a public-facing IIS server gave attackers trivial remote code execution. Post-exploitation activity was observed as command interpreter processes spawned from the IIS worker process w3wp.exe.

### Search Metadata

- CVEs: Not specified
- Threat actors: Not specified
- ATT&CK tags: T1190, T1059
- Products: Microsoft IIS
- Platforms: Windows
- Malware: Not specified
- Tools: Not specified
- Search tags: T1190, T1059, Microsoft IIS, Windows

### Relevant IOCs

No explicit IOCs were preserved for this detection.

### Metadata

- Readiness: production candidate
- Platform: Defender XDR
- Analytic type: scheduled_rule
- Severity recommendation: high
- MITRE ATT&CK: Execution: T1059 Command and Scripting Interpreter (high); Initial Access: T1190 Exploit Public-Facing Application (medium)

### Deployment Gates

- Defender for Endpoint must be onboarded on IIS servers for DeviceProcessEvents telemetry to be available; absence of onboarding produces no results silently.

**Required telemetry:**
- DeviceProcessEvents, DeviceNetworkEvents

### KQL

```kql
let SuspiciousChildren = dynamic(["cmd.exe", "powershell.exe", "wscript.exe", "cscript.exe", "mshta.exe", "certutil.exe", "bitsadmin.exe"]);
let RCESpawns = DeviceProcessEvents
| where InitiatingProcessFileName =~ "w3wp.exe"
| where FileName in~ (SuspiciousChildren)
| project DeviceId, DeviceName, AccountName, ChildProcessTime = Timestamp, ChildPID = ProcessId,
    FileName, ProcessCommandLine, InitiatingProcessFileName, InitiatingProcessCommandLine, ReportId;
let PostExploitNet = DeviceNetworkEvents
| where InitiatingProcessFileName in~ (SuspiciousChildren)
| project DeviceId, NetTime = Timestamp, RemoteIP, RemotePort,
    InitiatingProcessFileName, InitiatingProcessId;
RCESpawns
| join kind=leftouter (
    PostExploitNet
) on DeviceId, $left.ChildPID == $right.InitiatingProcessId
| where isempty(NetTime) or (NetTime >= ChildProcessTime and NetTime <= ChildProcessTime + 2m)
| extend NetworkCorrelated = isnotempty(NetTime)
| project ChildProcessTime, DeviceName, AccountName, FileName, ProcessCommandLine,
    InitiatingProcessFileName, InitiatingProcessCommandLine,
    RemoteIP, RemotePort, NetworkCorrelated, ReportId
| order by ChildProcessTime desc
```

### False Positives / Tuning / Risks / Caveats

**Expected false positives:**
- Application deployment or CI/CD pipelines that invoke PowerShell from IIS worker processes for legitimate build or health-check tasks.
- IIS-hosted applications that shell out to cmd.exe for file operations or legacy integrations.
- Monitoring agents or antivirus products that spawn scripting hosts from w3wp.exe context.

**Tuning notes:**
- Run over a 7-day lookback window initially to establish a baseline of legitimate w3wp.exe child process activity before scheduling at high frequency.
- Add a DeviceName exclusion list for known application servers with legitimate scripting requirements.
- Consider splitting into two severities: network-correlated events (High) vs. process-only events (Medium).

**Risks / caveats:**
- DeviceNetworkEvents.InitiatingProcessId is used in the join but the original query joins only on DeviceId without matching ProcessId to InitiatingProcessId, meaning network events from any suspicious child process on the same device will match regardless of which child process instance generated them. This is a logic gap, not a schema gap, and is corrected in improved_kql.
- Defender for Endpoint must be onboarded on IIS servers for DeviceProcessEvents telemetry to be available; absence of onboarding produces no results silently.
- The 2-minute network correlation window may miss slow-beacon C2 patterns; adjust based on observed post-exploitation timing.
- certutil.exe and bitsadmin.exe are included as suspicious children; these may generate FPs in environments that use them for legitimate package management from IIS-hosted admin portals.

### Triage Runbook

**First 15 minutes:**
- Confirm the host is a public-facing IIS server and identify the exact child process name, command line, and parent command line from the alert.
- Check whether the child process is one of the expected suspicious binaries (cmd.exe, powershell.exe, wscript.exe, cscript.exe, mshta.exe, certutil.exe, bitsadmin.exe) and whether the command line shows encoded commands, downloads, or reconnaissance.
- Review DeviceNetworkEvents for the same DeviceId and child ProcessId to see whether the process made outbound connections shortly after spawn.
- Look for additional process creation from w3wp.exe around the same time, especially multiple shells or script hosts, which would increase confidence of active exploitation.
- If the alert is on a known application server or deployment host, verify whether the activity matches a documented admin or CI/CD workflow before treating it as malicious.

**Evidence to collect:**
- DeviceName, DeviceId, ReportId, alert time, and the full child process command line.
- InitiatingProcessCommandLine for w3wp.exe and any preceding IIS worker process activity.
- Any correlated outbound RemoteIP and RemotePort from DeviceNetworkEvents for the same child ProcessId.
- Recent IIS logs for the same timestamp to identify the triggering HTTP request and source IP if available.
- Any additional child processes spawned by the same w3wp.exe instance within a short window.

**Pivot points:**
- DeviceProcessEvents filtered on DeviceId, InitiatingProcessFileName=w3wp.exe, and the child ProcessId from the alert.
- DeviceNetworkEvents filtered on DeviceId and InitiatingProcessId matching the child PID.
- IIS web server logs for the same timestamp and host to identify the request path, user agent, and source IP.
- DeviceFileEvents and DeviceRegistryEvents on the same host for post-exploitation changes if available.

**Benign explanations:**
- Legitimate IIS-hosted application code that shells out to PowerShell or cmd.exe for maintenance, health checks, or file operations.
- CI/CD or deployment automation that runs from an IIS context on a web management server.
- Security or monitoring tools that launch scripting hosts from w3wp.exe for diagnostics.

**Escalation criteria:**
- Any encoded PowerShell, download cradle, or suspicious command execution from w3wp.exe.
- Outbound network activity from the child process to an untrusted or unusual destination.
- Multiple suspicious child processes from the same IIS worker process or evidence of webshell-like behavior.
- The host is internet-facing and there is no approved administrative workflow matching the activity.

**Containment actions:**
- Isolate the IIS host from the network if there is evidence of active exploitation or outbound command-and-control activity.
- Disable or recycle the affected IIS application pool only if business impact is understood and containment is needed.
- Preserve volatile evidence and collect relevant IIS and endpoint telemetry before rebooting or reimaging.
- Block any confirmed malicious outbound IPs or domains at the network edge if identified.

**Closure criteria:**
- The child process is confirmed to be part of an approved administrative or application workflow.
- No suspicious command-line content, no follow-on network activity, and no additional malicious process behavior are found.
- IIS logs and endpoint telemetry support a benign explanation and the host shows no signs of persistence or lateral movement.
- Any required allowlist or tuning action has been documented for the specific server and process pattern.

<br/>
---
<br/>

## Detection 2: IIS Post-Exploitation Shell Execution via W3WP (NemesIIS T1059)

### Detection Opportunity

Following IIS exploitation, cmd.exe or powershell.exe is launched directly by the IIS worker process w3wp.exe with command-line arguments indicative of post-exploitation activity such as reconnaissance, download cradles, or encoded commands.

### Intelligence Context

- Rapid7: Outpacing a Zero-Day Outbreak: How Continuous Red Teaming Contained the NemesIIS Threat — [https://www.rapid7.com/blog/post/so-outpacing-zero-day-outbreaks-continuous-red-teaming-contained-nemesiis-threat](https://www.rapid7.com/blog/post/so-outpacing-zero-day-outbreaks-continuous-red-teaming-contained-nemesiis-threat)
  - Context: Threat actors exploiting the NemesIIS zero-day used AI to weaponize exploits at scale. Post-exploitation command execution via IIS worker processes is the primary observable behavior given no CVE or malware hashes were published.

### Search Metadata

- CVEs: Not specified
- Threat actors: Not specified
- ATT&CK tags: T1059, T1190
- Products: Microsoft IIS
- Platforms: Windows
- Malware: Not specified
- Tools: Not specified
- Search tags: T1059, T1190, Microsoft IIS, Windows

### Relevant IOCs

No explicit IOCs were preserved for this detection.

### Metadata

- Readiness: requires environment mapping
- Platform: Microsoft Sentinel
- Analytic type: hunting
- Severity recommendation: high
- MITRE ATT&CK: Execution: T1059 Command and Scripting Interpreter (high); Initial Access: T1190 Exploit Public-Facing Application (medium)

### Deployment Gates

- SecurityEvent ingestion from IIS hosts requires either the Log Analytics agent (MMA/AMA) or Windows Event Forwarding to a Sentinel-connected collector. If IIS servers are not onboarded to Sentinel, the query produces no results.

**Required telemetry:**
- SecurityEvent

### KQL

```kql
SecurityEvent
| where EventID == 4688
| where ParentProcessName endswith "w3wp.exe"
| where NewProcessName has_any ("cmd.exe", "powershell.exe", "wscript.exe", "cscript.exe", "mshta.exe")
| extend CmdLine = tolower(CommandLine)
| where CmdLine has_any (
    "encodedcommand",
    "-enc ",
    "iex",
    "invoke-expression",
    "downloadstring",
    "wget",
    "curl",
    "certutil",
    "whoami",
    "net user",
    "ipconfig",
    "systeminfo"
)
| project TimeGenerated, Computer, Account, SubjectUserName, SubjectDomainName,
    NewProcessName, NewProcessId, CommandLine, ParentProcessName
| order by TimeGenerated desc
```

### False Positives / Tuning / Risks / Caveats

**Expected false positives:**
- Deployment automation scripts that invoke PowerShell from IIS application pools for health checks or configuration tasks.
- Monitoring agents that run whoami or ipconfig as part of diagnostic routines.
- Web application frameworks that shell out to cmd.exe for file processing.

**Tuning notes:**
- Confirm 4688 CommandLine population by running: SecurityEvent → where EventID == 4688 → where isnotempty(CommandLine) → summarize count() by Computer → top 20 by count_
- Add a Computer filter scoped to known public-facing IIS server names to reduce cross-environment noise.
- Consider splitting high-confidence indicators (encodedcommand, -enc, iex, invoke-expression, downloadstring) into a separate scheduled rule at High severity.

**Risks / caveats:**
- SecurityEvent Event ID 4688 CommandLine field is only populated when 'Include command line in process creation events' audit policy is enabled (Computer Configuration > Policies > Administrative Templates > System > Audit Process Creation). This is not enabled by default; absence of this policy causes CommandLine to be empty for all 4688 events, making the keyword filter return zero results.
- SecurityEvent ingestion from IIS hosts requires either the Log Analytics agent (MMA/AMA) or Windows Event Forwarding to a Sentinel-connected collector. If IIS servers are not onboarded to Sentinel, the query produces no results.
- Without scoping Computer to known IIS server names, this query will match any Windows host with 4688 logging enabled, generating noise from non-IIS systems.
- The keyword list includes low-specificity terms (whoami, ipconfig) that are common in legitimate administrative scripts; these should be deprioritized relative to encoded command indicators.

### Triage Runbook

**First 15 minutes:**
- Review the exact command line for encoded commands, download strings, recon commands, or suspicious child process chaining.
- Confirm the host is a public-facing IIS server and determine whether the account context and timing align with any approved maintenance activity.
- Check whether the parent process is w3wp.exe and whether the process tree shows cmd.exe or powershell.exe spawning additional tools.
- Look for evidence of immediate post-exploitation behavior such as whoami, ipconfig, systeminfo, net user, or network downloads.
- If the command line is highly suspicious, treat the host as potentially compromised and begin broader scoping.

**Evidence to collect:**
- TimeGenerated, Computer, Account, SubjectUserName, SubjectDomainName, NewProcessName, NewProcessId, ParentProcessName, and full CommandLine.
- Any related process tree entries before and after the alert on the same host.
- IIS access logs around the alert time to identify the triggering request and source IP.
- Any network connections from the spawned process if available in endpoint telemetry.
- Any prior or subsequent 4688 events from the same host showing repeated shell execution.

**Pivot points:**
- SecurityEvent for EventID 4688 on the same Computer and time window.
- IIS logs for the same host and timestamp to identify the request that preceded shell execution.
- DeviceNetworkEvents or firewall logs for outbound connections from the host if available.
- Other SecurityEvent process creation events to reconstruct the process tree.

**Benign explanations:**
- A legitimate deployment or health-check script running from an IIS application pool.
- Administrative troubleshooting that uses PowerShell or cmd.exe from a web management context.
- Monitoring or backup tooling that invokes shell commands from the web server.

**Escalation criteria:**
- Encoded PowerShell, download cradle, or command chaining is present.
- The command line includes reconnaissance or credential-access style commands and is not tied to an approved change.
- The host is internet-facing and the activity is not explained by a known application or admin workflow.
- Multiple suspicious shell launches occur from w3wp.exe or the host shows additional compromise indicators.

**Containment actions:**
- Isolate the IIS server if the shell execution appears malicious or if follow-on activity is observed.
- Suspend or disable the affected application pool if it is the likely execution path and business impact is acceptable.
- Preserve process and web logs before remediation.
- Block any confirmed malicious outbound destinations associated with the activity.

**Closure criteria:**
- The process execution is matched to a documented and approved administrative or application task.
- No malicious command-line indicators or follow-on activity are present.
- The host is scoped and no additional suspicious IIS process execution is found.
- Tuning or allowlisting has been documented for the specific server and command pattern.

<br/>
---
<br/>

## Detection 3: Zimbra Service Account Privilege Escalation to Root via Sudo or Su

### Detection Opportunity

The zimbra service account escalates privileges to root using sudo or su, which is abnormal for a mail service context and indicative of local privilege escalation exploitation.

### Intelligence Context

- Rapid7: Four Roads to Root: Local Privilege Escalation in Zimbra (Part 4) — [https://www.rapid7.com/blog/post/ve-zimbra-privilege-escalation-and-email-to-root-part-4](https://www.rapid7.com/blog/post/ve-zimbra-privilege-escalation-and-email-to-root-part-4)
  - Context: Four local privilege escalation flaws in Zimbra allow the zimbra service account to escalate to root. The Postfix, mailbox-startup, and statistics-log components each provide arbitrary root command execution paths from the zimbra account.

### Search Metadata

- CVEs: Not specified
- Threat actors: Not specified
- ATT&CK tags: T1068, T1548, T1548.003
- Products: Zimbra Collaboration Suite, Postfix
- Platforms: Linux
- Malware: Not specified
- Tools: Not specified
- Search tags: T1068, T1548, Zimbra Collaboration Suite, Postfix, Linux, T1548.003

### Relevant IOCs

No explicit IOCs were preserved for this detection.

### Metadata

- Readiness: requires environment mapping
- Platform: Microsoft Sentinel
- Analytic type: scheduled_rule
- Severity recommendation: high
- MITRE ATT&CK: Privilege Escalation: T1068 Exploitation for Privilege Escalation (high); Privilege Escalation: T1548 Abuse Elevation Control Mechanism/ T1548.003 Sudo and Sudo Caching (low)

### Deployment Gates

- Environment-specific telemetry or field mapping must be resolved for Microsoft Sentinel: Syslog before scheduling.

**Required telemetry:**
- Syslog

### KQL

```kql
let ZimbraSudoEscalation = Syslog
| where Facility in ("auth", "authpriv")
| where SyslogMessage has "zimbra"
    and SyslogMessage has_any ("sudo", "su ", "su:")
    and SyslogMessage has_any ("root", "uid=0")
| extend DetectionBranch = "ZimbraSudoSuEscalation";
let PostfixRootShell = Syslog
| where Facility in ("daemon", "mail")
| where ProcessName in ("postfix", "master", "pickup", "smtp", "smtpd")
| where SyslogMessage has_any ("uid=0", "euid=0", "bash", "/bin/sh", "/bin/dash")
| extend DetectionBranch = "PostfixRootShellIndicator";
ZimbraSudoEscalation
| union PostfixRootShell
| project TimeGenerated, Computer, HostName, ProcessName, SyslogMessage, DetectionBranch
| order by TimeGenerated desc
```

### False Positives / Tuning / Risks / Caveats

**Expected false positives:**
- Manual administrative actions by system administrators who run commands as the zimbra user and then escalate for maintenance tasks.
- Automated patching or configuration management tools that temporarily escalate the zimbra account during upgrades.
- Postfix diagnostic commands run by administrators that match the uid=0 or euid=0 pattern.

**Tuning notes:**
- Add a HostName filter scoped to known Zimbra server hostnames to reduce cross-environment noise.
- Validate auth/authpriv facility ingestion by running: Syslog → where Facility in ('auth','authpriv') → summarize count() by Computer, bin(TimeGenerated, 1d) → top 20 by count_
- Consider adding auditd-sourced messages (ProcessName == 'audit' or SyslogMessage has 'type=USER_AUTH') as an additional detection branch if auditd is configured.

**Risks / caveats:**
- Syslog auth and authpriv facility ingestion requires explicit configuration in the AMA data collection rule or legacy Syslog connector facility list. If these facilities are not selected, sudo and su events will not appear in the Syslog table.
- The Syslog table Facility field contains the facility name as a string (e.g., 'auth', 'authpriv') in Sentinel; confirm this matches the connector output format in the environment as some connectors emit numeric facility codes instead.
- Without a HostName or Computer filter scoped to Zimbra servers, this query will match sudo/su events from any Linux host forwarding auth logs to Sentinel.
- SyslogMessage string matching is inherently fragile; log format variations across Linux distributions or rsyslog configurations may cause missed detections.

### Triage Runbook

**First 15 minutes:**
- Confirm the host is a Zimbra server and identify the exact SyslogMessage, ProcessName, and DetectionBranch that fired.
- Check whether the message shows zimbra invoking sudo or su and whether root or uid=0 is explicitly present.
- Look for nearby authentication, sudo, or shell activity from the same host and time window to determine if this was a one-off admin action or part of exploitation.
- Verify whether the event aligns with a planned Zimbra upgrade, patch, or maintenance window.
- If the event is not clearly tied to approved administration, treat it as a likely compromise and scope the host further.

**Evidence to collect:**
- TimeGenerated, Computer, HostName, ProcessName, SyslogMessage, and DetectionBranch.
- Any adjacent auth/authpriv messages showing the user, target account, and command executed.
- Recent Zimbra service logs and system logs around the same time window.
- Any shell history or auditd records if available on the host.
- Evidence of new root processes, new accounts, or unexpected service restarts after the event.

**Pivot points:**
- Syslog filtered to the same Computer or HostName and a narrow time window around the alert.
- Syslog auth/authpriv messages for sudo, su, or root-related activity.
- Zimbra application logs and system logs on the same host.
- If available, auditd logs for process execution and privilege changes.

**Benign explanations:**
- A system administrator performing legitimate Zimbra maintenance or patching.
- Automated configuration management or upgrade tooling that temporarily escalates privileges.
- A controlled troubleshooting session by an authorized admin.

**Escalation criteria:**
- The escalation is not tied to a known maintenance window or approved admin account.
- The event is followed by unexpected root shell activity, service tampering, or new persistence.
- Multiple privilege escalation attempts occur on the same host.
- There are signs of exploitation in adjacent Zimbra logs or other hosts in the same environment.

**Containment actions:**
- Restrict access to the Zimbra host if unauthorized escalation is suspected.
- Suspend remote administrative access paths used by the suspected account until validated.
- Preserve logs and memory if feasible before remediation.
- Coordinate with mail operations before restarting or patching the server.

**Closure criteria:**
- The event is confirmed as approved administrative activity and matches change records.
- No additional suspicious root activity or persistence is found.
- The host is healthy after review and no unauthorized changes are identified.
- Any necessary tuning is documented for the specific Zimbra server and admin workflow.

<br/>
---
<br/>

## Detection 4: Root Shell Spawned from Postfix or Zimbra Service Process

### Detection Opportunity

A shell or interpreter process is spawned with effective UID 0 (root) from a Postfix or Zimbra service parent process, indicating exploitation of a local privilege escalation flaw for arbitrary root command execution.

### Intelligence Context

- Rapid7: Four Roads to Root: Local Privilege Escalation in Zimbra (Part 4) — [https://www.rapid7.com/blog/post/ve-zimbra-privilege-escalation-and-email-to-root-part-4](https://www.rapid7.com/blog/post/ve-zimbra-privilege-escalation-and-email-to-root-part-4)
  - Context: The Postfix, mailbox-startup, and statistics-log components in Zimbra each provide a path to arbitrary root command execution. Root shells spawned from these service contexts are highly anomalous and directly observable via auditd execve syscall logging with euid=0.

### Search Metadata

- CVEs: Not specified
- Threat actors: Not specified
- ATT&CK tags: T1068, T1548, T1548.003
- Products: Zimbra Collaboration Suite, Postfix
- Platforms: Linux
- Malware: Not specified
- Tools: Not specified
- Search tags: T1068, T1548, Zimbra Collaboration Suite, Postfix, Linux, T1548.003

### Relevant IOCs

No explicit IOCs were preserved for this detection.

### Metadata

- Readiness: requires environment mapping
- Platform: Defender XDR
- Analytic type: hunting
- Severity recommendation: high
- MITRE ATT&CK: Privilege Escalation: T1068 Exploitation for Privilege Escalation (high); Privilege Escalation: T1548 Abuse Elevation Control Mechanism/ T1548.003 Sudo and Sudo Caching (low)

### Deployment Gates

- Environment-specific telemetry or field mapping must be resolved for Defender XDR: DeviceProcessEvents before scheduling.

**Required telemetry:**
- DeviceProcessEvents

### KQL

```kql
let ZimbraPostfixParents = dynamic(["master", "pickup", "smtp", "smtpd", "qmgr", "zmstat-proc", "zmconfigd", "zmmailboxd", "postfix"]);
let ShellBinaries = dynamic(["bash", "sh", "dash", "zsh", "ksh"]);
DeviceProcessEvents
| where InitiatingProcessFileName in~ (ZimbraPostfixParents)
| where FileName in~ (ShellBinaries)
| where AccountName =~ "root" or ProcessCommandLine has "uid=0"
| project Timestamp, DeviceName, DeviceId, AccountName, InitiatingProcessAccountName,
    InitiatingProcessFileName, InitiatingProcessCommandLine,
    FileName, ProcessCommandLine, ReportId
| order by Timestamp desc
```

### False Positives / Tuning / Risks / Caveats

**Expected false positives:**
- Zimbra statistics and monitoring scripts that legitimately invoke shell interpreters from zmstat-proc or zmconfigd under the zimbra account (not root).
- Postfix delivery agents that spawn shell scripts for local delivery in environments using procmail or similar.
- System administrators running diagnostic shells that happen to be children of Postfix processes in process tree context.

**Tuning notes:**
- Validate field population by running: DeviceProcessEvents → where DeviceName in (known_zimbra_hosts) → where InitiatingProcessFileName in~ (ZimbraPostfixParents) → summarize count() by InitiatingProcessFileName, FileName
- Extend ZimbraPostfixParents with any custom Zimbra service binary names used in the environment.
- If AccountName is not reliably root for escalated processes, consider correlating with Syslog auditd events for the same host and timeframe.

**Risks / caveats:**
- On Linux endpoints, DeviceProcessEvents.AccountName reflects the real UID of the spawned process as reported by the MDE sensor. For setuid-based privilege escalation (euid=0 with ruid != 0), AccountName may show the original user rather than root, causing the AccountName =~ 'root' filter to miss escalation events. Validate AccountName population for setuid processes in the environment before relying on this filter.
- InitiatingProcessFileName on Linux may contain only the binary name without path, or may be empty for short-lived parent processes. Validate field population for Postfix and Zimbra service binaries in DeviceProcessEvents before scheduling.
- AccountName field fidelity for Linux setuid escalation paths in MDE must be validated; euid-based escalation may not set AccountName to root in all MDE sensor versions.
- ZimbraPostfixParents list uses short binary names; on some Linux distributions, Postfix binaries may be invoked with full paths, causing InitiatingProcessFileName to not match. Validate field format in the environment.

### Triage Runbook

**First 15 minutes:**
- Review the parent process, child shell name, command line, and account context from the alert.
- Confirm the host is a Zimbra or Postfix server and determine whether the shell spawn is expected for that service.
- Check whether the child process is a shell binary and whether the command line indicates root execution or suspicious scripting.
- Look for related Zimbra/Postfix service logs and any nearby audit or syslog entries that show the same privilege change.
- Assess whether the event is isolated or followed by additional root processes, file changes, or service tampering.

**Evidence to collect:**
- Timestamp, DeviceName, AccountName, InitiatingProcessAccountName, InitiatingProcessFileName, InitiatingProcessCommandLine, FileName, ProcessCommandLine, and ReportId.
- Any additional process tree entries from the same host around the alert time.
- Zimbra/Postfix service logs and system logs for the same time window.
- Any evidence of new files, modified configs, or unexpected root-owned processes after the shell spawn.
- If available, auditd or Syslog records that corroborate the privilege escalation.

**Pivot points:**
- DeviceProcessEvents on the same DeviceId and time window to reconstruct the process tree.
- Syslog or auditd logs from the same host for privilege escalation evidence.
- Zimbra/Postfix application logs for the same timestamp.
- DeviceFileEvents and DeviceRegistryEvents if the host is Windows-based management infrastructure; otherwise Linux file telemetry if available.

**Benign explanations:**
- Legitimate Zimbra maintenance scripts or statistics jobs that invoke shell interpreters.
- Postfix-related administrative troubleshooting by an authorized administrator.
- A controlled upgrade or configuration management action that temporarily runs as root.

**Escalation criteria:**
- The shell spawn is not associated with a documented maintenance or admin action.
- The command line or process tree suggests arbitrary command execution or post-exploitation activity.
- There is evidence of persistence, unauthorized file modification, or additional root processes.
- Multiple affected hosts or repeated events suggest active exploitation rather than a one-off admin task.

**Containment actions:**
- Isolate the affected mail server if the shell spawn appears malicious or is accompanied by follow-on activity.
- Disable remote access paths used by the suspected account if unauthorized access is confirmed.
- Preserve logs and process evidence before remediation or reboot.
- Coordinate with mail service owners before service restarts or patching.

**Closure criteria:**
- The shell spawn is validated as expected behavior for a documented maintenance task.
- No suspicious root activity, persistence, or unauthorized changes are found.
- The process tree and logs support a benign explanation.
- Any tuning or allowlisting is documented for the specific service process and host.

<br/>
---
<br/>

## Detection 5: SELinux Context Modification by Non-Administrative Process (Rekoobe Evasion)

### Detection Opportunity

A non-administrative process invokes chcon or setfilecon to modify the SELinux security context of files, consistent with the Rekoobe backdoor variant's observed behavior of changing SELinux context to evade security controls.

### Intelligence Context

- Securelist: A new Rekoobe variant seen in the wild — [https://securelist.com/new-rekoobe-variant-linux-backdoor/122374/](https://securelist.com/new-rekoobe-variant-linux-backdoor/122374/)
  - Context: Kaspersky GERT identified a new Rekoobe backdoor variant based on Tiny SHell that explicitly changes the SELinux context as part of its evasion technique. This is a distinctive and anomalous behavior detectable via auditd without requiring IOCs.

### Search Metadata

- CVEs: Not specified
- Threat actors: Not specified
- ATT&CK tags: Not specified
- Products: Not specified
- Platforms: Linux
- Malware: Rekoobe
- Tools: Not specified
- Search tags: Rekoobe, Linux

### Relevant IOCs

No explicit IOCs were preserved for this detection.

### Metadata

- Readiness: requires environment mapping
- Platform: Microsoft Sentinel
- Analytic type: scheduled_rule
- Severity recommendation: medium
- MITRE ATT&CK: Not mapped

### Deployment Gates

- The network correlation branch in the original query uses SyslogMessage keywords (connect, CONNECT, outbound, established) that are not standard syslog output on Linux systems. Standard Linux syslog does not emit outbound TCP connection messages; this requires either auditd network syscall rules (connect syscall auditing) or application-level logging. This branch has been removed from improved_kql and replaced with a note.

**Required telemetry:**
- Syslog

### KQL

```kql
Syslog
| where SyslogMessage has_any ("chcon", "setfilecon")
| where ProcessName !in ("restorecon", "semanage", "ansible", "puppet", "chef-client", "rpm", "yum", "dnf", "apt")
| where ProcessName == "audit"
    or SyslogMessage has "type=EXECVE"
    or SyslogMessage has "type=SYSCALL"
| project TimeGenerated, Computer, HostName, ProcessName, SyslogMessage
| order by TimeGenerated desc
```

### False Positives / Tuning / Risks / Caveats

**Expected false positives:**
- System administrators manually running chcon or restorecon for SELinux label corrections.
- Configuration management tools (Ansible, Puppet, Chef) that apply SELinux contexts as part of system hardening playbooks.
- Package installation scripts that invoke restorecon after deploying files.

**Tuning notes:**
- Validate auditd execve logging by running: Syslog → where ProcessName == 'audit' → where SyslogMessage has 'type=EXECVE' → summarize count() by Computer, bin(TimeGenerated, 1d)
- Extend the ProcessName exclusion list with any additional configuration management or deployment tools present in the environment.
- If auditd logs include auid (audit user ID), add a filter to exclude known administrative auid values to reduce FPs from legitimate root administration.
- For network correlation, consider joining with CommonSecurityLog or DeviceNetworkEvents (if MDE is also deployed) on Computer and a 5-minute window after the chcon event.

**Risks / caveats:**
- auditd must be configured with execve syscall audit rules targeting chcon and setfilecon binaries. Without these rules, chcon invocations are not logged to Syslog and the primary detection branch returns no results.
- The network correlation branch in the original query uses SyslogMessage keywords (connect, CONNECT, outbound, established) that are not standard syslog output on Linux systems. Standard Linux syslog does not emit outbound TCP connection messages; this requires either auditd network syscall rules (connect syscall auditing) or application-level logging. This branch has been removed from improved_kql and replaced with a note.
- If auditd execve rules are not configured for chcon and setfilecon, this query returns no results. Validate auditd rule presence before scheduling.
- The network correlation branch from the original query has been removed because standard Linux syslog does not reliably emit outbound connection messages. If network correlation is required, use CommonSecurityLog or a dedicated network telemetry source joined on Computer and timeframe.

### Triage Runbook

**First 15 minutes:**
- Review the SyslogMessage to identify the exact process name, target file path if present, and whether the event came from auditd.
- Confirm whether the process is a known administrative tool, configuration management agent, or package manager that could legitimately adjust SELinux labels.
- Check whether the event occurred during a maintenance window or deployment activity on the host.
- Look for nearby suspicious process execution, new network connections, or other signs of malware activity on the same host.
- If the process is unknown or the context change is unexpected, scope the host for additional compromise indicators.

**Evidence to collect:**
- TimeGenerated, Computer, HostName, ProcessName, and full SyslogMessage.
- Any auditd EXECVE or SYSCALL details that show the exact command and target path.
- Recent package installation, configuration management, or deployment logs on the host.
- Any related process execution or network activity around the same time.
- Any additional SELinux-related changes or repeated context modifications.

**Pivot points:**
- Syslog filtered to the same host and a narrow time window around the alert.
- Auditd logs or other Syslog entries showing EXECVE/SYSCALL details for chcon or setfilecon.
- Configuration management logs such as Ansible, Puppet, or Chef if used in the environment.
- Network telemetry or endpoint process telemetry for the same host if available.

**Benign explanations:**
- A system administrator correcting SELinux labels during maintenance.
- Configuration management or hardening tooling applying expected SELinux contexts.
- Package installation or deployment scripts that run restorecon-like operations.

**Escalation criteria:**
- The context change is not tied to an approved admin or automation workflow.
- The process is unknown or associated with other suspicious behavior on the host.
- There are additional indicators of malware, persistence, or outbound connections.
- Repeated SELinux context changes occur on the same host without a clear operational reason.

**Containment actions:**
- If the activity is suspicious and accompanied by other compromise indicators, isolate the host.
- Preserve audit and system logs before remediation.
- Disable or pause the suspected automation or process only if it is confirmed malicious or unsafe.
- Coordinate with Linux operations before making SELinux or service changes.

**Closure criteria:**
- The event is attributed to a known administrative or automation workflow.
- No additional suspicious process, network, or persistence activity is found.
- The SELinux change is consistent with expected system maintenance.
- Any required tuning or exclusion is documented for the specific tool or host.

<br/>
---
<br/>

## Recommended Next Actions

### Pre-Deployment Checklist by Dependency Type

**Telemetry availability:**
- IIS Worker Process Spawning Suspicious Child Process (NemesIIS RCE): Defender for Endpoint must be onboarded on IIS servers for DeviceProcessEvents telemetry to be available; absence of onboarding produces no results silently.
- Zimbra Service Account Privilege Escalation to Root via Sudo or Su: Environment-specific telemetry or field mapping must be resolved for Microsoft Sentinel: Syslog before scheduling.
- Root Shell Spawned from Postfix or Zimbra Service Process: Environment-specific telemetry or field mapping must be resolved for Defender XDR: DeviceProcessEvents before scheduling.

**Other deployment dependency:**
- IIS Post-Exploitation Shell Execution via W3WP (NemesIIS T1059): SecurityEvent ingestion from IIS hosts requires either the Log Analytics agent (MMA/AMA) or Windows Event Forwarding to a Sentinel-connected collector. If IIS servers are not onboarded to Sentinel, the query produces no results.
- SELinux Context Modification by Non-Administrative Process (Rekoobe Evasion): The network correlation branch in the original query uses SyslogMessage keywords (connect, CONNECT, outbound, established) that are not standard syslog output on Linux systems. Standard Linux syslog does not emit outbound TCP connection messages; this requires either auditd network syscall rules (connect syscall auditing) or application-level logging. This branch has been removed from improved_kql and replaced with a note.

**Shared-table notes:**
- DeviceProcessEvents: shared by IIS Worker Process Spawning Suspicious Child Process (NemesIIS RCE); Root Shell Spawned from Postfix or Zimbra Service Process
- Syslog: shared by Zimbra Service Account Privilege Escalation to Root via Sudo or Su; SELinux Context Modification by Non-Administrative Process (Rekoobe Evasion)

### Sequenced Deployment Plan

1. Start with production candidates that have no gate-level blockers: IIS Worker Process Spawning Suspicious Child Process (NemesIIS RCE).
2. Resolve environment-mapping detections next: IIS Post-Exploitation Shell Execution via W3WP (NemesIIS T1059); Zimbra Service Account Privilege Escalation to Root via Sudo or Su; Root Shell Spawned from Postfix or Zimbra Service Process; SELinux Context Modification by Non-Administrative Process (Rekoobe Evasion).

### Hunting Agenda and Promotion Criteria

- IIS Post-Exploitation Shell Execution via W3WP (NemesIIS T1059): SecurityEvent ingestion from IIS hosts requires either the Log Analytics agent (MMA/AMA) or Windows Event Forwarding to a Sentinel-connected collector. If IIS servers are not onboarded to Sentinel, the query produces no results..
- Zimbra Service Account Privilege Escalation to Root via Sudo or Su: Environment-specific telemetry or field mapping must be resolved for Microsoft Sentinel: Syslog before scheduling.; baseline expected benign activity and define an alert-volume threshold.
- Root Shell Spawned from Postfix or Zimbra Service Process: Environment-specific telemetry or field mapping must be resolved for Defender XDR: DeviceProcessEvents before scheduling..
- SELinux Context Modification by Non-Administrative Process (Rekoobe Evasion): The network correlation branch in the original query uses SyslogMessage keywords (connect, CONNECT, outbound, established) that are not standard syslog output on Linux systems. Standard Linux syslog does not emit outbound TCP connection messages; this requires either auditd network syscall rules (connect syscall auditing) or application-level logging. This branch has been removed from improved_kql and replaced with a note.; prove correlation keys join correctly on real tenant telemetry.

### Unique Blind Spot Callout

No unique blind spot was isolated beyond the detection-specific gates above.

<br/>
---
<br/>

_Generated by DevSecOpsDadAttack threat intelligence and detection engineering. Validate detections before deployment._
