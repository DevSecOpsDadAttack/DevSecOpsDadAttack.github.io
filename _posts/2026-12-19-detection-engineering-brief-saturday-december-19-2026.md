---
layout: post
title: "Detection Engineering Brief - Saturday, December 19, 2026"
subtitle: "Threat intelligence translated into detection engineering action."
date: 2026-12-19
author: DevSecOpsDad
tags:
  - detection-engineering
  - kql
  - T1190
  - Microsoft IIS
  - PHP
  - Metasploit
  - Linux
  - Rekoobe
  - The Com
  - T1059
  - T1059.003
  - T1505
  - T1505.003
  - T1071
  - T1573
  - T1078
  - T1098
  - T1021
---

## Detection Engineering Summary

This brief produced 5 detection candidates.

3 production candidates, 2 hunting-only, 0 require environment mapping, and 0 rejected.

5 detections include KQL. 5 include ATT&CK mappings. 5 include triage guidance.

Search metadata extracted for this run includes: T1190, Microsoft IIS, PHP, Metasploit, Linux, Rekoobe, The Com, T1059, T1059.003, T1505, T1505.003, T1071, T1573, T1078, T1098, T1021.

No explicit IOCs were preserved for this run.

Deployment blockers or scheduling gates were identified for: SELinux Context Modification by Non-Administrative Process - Rekoobe Evasion Pattern; Suspicious Linux Process with Outbound Network Connection - Rekoobe Tiny SHell Backdoor Pattern.

Detection candidates were derived from recent cybersecurity reporting, operational threat research, RSS intelligence feeds, and related detection engineering sources.

<br/>
---
<br/>

## Detection 1: IIS Worker Process Spawning Shell - NemesIIS RCE Pattern

### Detection Opportunity

Specially crafted HTTP request to IIS triggers remote code execution via w3wp.exe spawning a command shell

### Intelligence Context

- Rapid7: Outpacing a Zero-Day Outbreak: How Continuous Red Teaming Contained the NemesIIS Threat — [https://www.rapid7.com/blog/post/so-outpacing-zero-day-outbreaks-continuous-red-teaming-contained-nemesiis-threat](https://www.rapid7.com/blog/post/so-outpacing-zero-day-outbreaks-continuous-red-teaming-contained-nemesiis-threat)
  - Context: A single specially crafted HTTP request to a public-facing Microsoft IIS server gave attackers trivial remote code execution. Within hours, threat actors weaponized exploits at scale using AI. RCE via IIS manifests as w3wp.exe spawning child shell processes.

### Search Metadata

- CVEs: Not specified
- Threat actors: Not specified
- ATT&CK tags: T1190, T1059, T1059.003
- Products: Microsoft IIS
- Platforms: Not specified
- Malware: Not specified
- Tools: Not specified
- Search tags: T1190, Microsoft IIS, T1059, T1059.003

### Relevant IOCs

No explicit IOCs were preserved for this detection.

### Metadata

- Readiness: production candidate
- Platform: Defender XDR
- Analytic type: scheduled_rule
- Severity recommendation: high
- MITRE ATT&CK: Initial Access: T1190 Exploit Public-Facing Application (high); Execution: T1059 Command and Scripting Interpreter/ T1059.003 Windows Command Shell (high)

### Deployment Gates

- No gate-level deployment blockers identified.

**Required telemetry:**
- DeviceProcessEvents

### KQL

```kql
DeviceProcessEvents
| where Timestamp >= ago(24h)
| where InitiatingProcessFileName in~ ("w3wp.exe", "iisexpress.exe")
| where FileName in~ ("cmd.exe", "powershell.exe", "pwsh.exe", "wscript.exe", "cscript.exe", "mshta.exe", "rundll32.exe", "regsvr32.exe")
| project
    Timestamp,
    DeviceName,
    DeviceId,
    AccountName,
    InitiatingProcessAccountName,
    InitiatingProcessFileName,
    InitiatingProcessCommandLine,
    InitiatingProcessId,
    FileName,
    ProcessCommandLine,
    ProcessId
```

### False Positives / Tuning / Risks / Caveats

**Expected false positives:**
- IIS-hosted CI/CD agents (e.g., Azure DevOps, TeamCity) that legitimately spawn PowerShell for build tasks.
- IIS-based management consoles or monitoring agents that invoke cmd.exe for health checks.
- Legitimate ASP.NET applications that shell out to cmd.exe for file operations.

**Tuning notes:**
- Add a DeviceName !in~ exclusion for known IIS servers running legitimate automation that spawns shells.
- If false positives emerge from specific application pools, filter on InitiatingProcessCommandLine to scope to the relevant pool identity.
- Consider adding a summarize count() by DeviceName, FileName over a rolling window to detect burst exploitation patterns.

**Risks / caveats:**
- Defender for Endpoint agent must be deployed on IIS-hosting Windows servers and process telemetry must be flowing to DeviceProcessEvents; servers without MDE coverage will produce no results.
- Lookback window of 24h may miss low-and-slow exploitation; consider extending to 48h for scheduled rule cadence.
- rundll32.exe and regsvr32.exe spawned by w3wp.exe may generate false positives in environments with COM-based IIS extensions; baseline before alerting.
- No network context is included; correlating with DeviceNetworkEvents on the same DeviceId and process can confirm outbound C2 activity post-exploitation.

### Triage Runbook

**First 15 minutes:**
- Confirm the alerting host is a public-facing IIS server and identify the application pool/site associated with the w3wp.exe instance.
- Review the child process command line and parent process command line to determine whether the shell was launched for legitimate automation or for attacker activity.
- Check for immediate follow-on activity from the same DeviceId, especially additional shell launches, script execution, account creation, or suspicious service/task changes.
- Correlate the alert timestamp with web access logs and recent inbound requests to identify the triggering URL, source IP, and any exploit-like request patterns.

**Evidence to collect:**
- DeviceName, DeviceId, Timestamp, AccountName, InitiatingProcessAccountName, InitiatingProcessFileName, InitiatingProcessCommandLine, FileName, ProcessCommandLine, ProcessId, InitiatingProcessId.
- IIS logs for the same time window, including client IP, URL path, query string, HTTP method, response code, and user agent.
- Any subsequent process tree from the same host showing cmd.exe, powershell.exe, pwsh.exe, wscript.exe, cscript.exe, mshta.exe, rundll32.exe, or regsvr32.exe.
- Network connections from the host after the shell spawn, including destination IPs, ports, and any DNS lookups.

**Pivot points:**
- DeviceProcessEvents for the same DeviceId and a 24-48 hour window to reconstruct the full process tree.
- DeviceNetworkEvents for the same DeviceId and ProcessId/InitiatingProcessId to identify outbound C2 or staging activity.
- IIS web server logs or reverse proxy logs to identify the inbound request that preceded the process spawn.
- If available, DeviceFileEvents and DeviceRegistryEvents on the same host to look for dropped payloads or persistence.

**Benign explanations:**
- Legitimate IIS-hosted deployment or build automation that invokes cmd.exe or PowerShell under the application pool identity.
- Management consoles or monitoring agents hosted in IIS that use shell commands for health checks or maintenance.
- ASP.NET applications that shell out for file operations or external tooling, especially on known automation servers.

**Escalation criteria:**
- The shell command line includes encoded, obfuscated, download-and-execute, or credential-dumping behavior.
- The host is internet-facing and the triggering request appears exploit-like or originates from an untrusted source IP.
- You observe post-exploitation behavior such as additional remote connections, new services, scheduled tasks, new local admins, or web shell placement.
- The activity is not attributable to a documented automation workflow or approved application pool behavior.

**Containment actions:**
- Isolate the affected IIS server from the network if there is evidence of active exploitation or post-exploitation activity.
- Disable or recycle the affected application pool only if doing so will not cause unacceptable business impact and the host is confirmed compromised.
- Block the source IPs or malicious URLs at the edge if the triggering request is identified and still relevant.
- Preserve volatile evidence before rebooting or rebuilding the server.

**Closure criteria:**
- The process tree and web logs show the shell spawn was caused by approved automation or a known benign application workflow.
- No additional suspicious processes, network connections, or persistence artifacts are found on the host.
- The triggering request is explained by a known test, deployment, or maintenance activity and matches an approved change record.
- Any necessary allowlist entries for the specific DeviceName and application pool have been documented and approved.

<br/>
---
<br/>

## Detection 2: Web Shell Drop by PHP or IIS Worker Process - PHP2Shell Pattern

### Detection Opportunity

PHP2Shell exploitation resulting in .php web shell file creation in web-accessible directories by web server worker processes

### Intelligence Context

- Rapid7: Metasploit Wrapup: NemesIIS, PHP2Shell, and a plugin to use NVIDIA's garak scanner straight from Metasploit — [https://www.rapid7.com/blog/post/pt-metasploit-wrapup-nemesiis-php2shell-nvidia-garak-plugin](https://www.rapid7.com/blog/post/pt-metasploit-wrapup-nemesiis-php2shell-nvidia-garak-plugin)
  - Context: Metasploit modules for PHP2Shell enable exploitation of PHP-enabled servers, resulting in web shell deployment. The PHP2Shell module targets PHP-cgi or similar processes to drop .php files in web-accessible directories as a persistence and access mechanism.

### Search Metadata

- CVEs: Not specified
- Threat actors: Not specified
- ATT&CK tags: T1505, T1505.003
- Products: Microsoft IIS, PHP
- Platforms: Not specified
- Malware: Not specified
- Tools: Metasploit
- Search tags: Microsoft IIS, PHP, Metasploit, T1505, T1505.003

### Relevant IOCs

No explicit IOCs were preserved for this detection.

### Metadata

- Readiness: production candidate
- Platform: Defender XDR
- Analytic type: scheduled_rule
- Severity recommendation: high
- MITRE ATT&CK: Persistence: T1505 Server Software Component/ T1505.003 Web Shell (high)

### Deployment Gates

- Defender for Endpoint file-event coverage must be confirmed on the target host population.

**Required telemetry:**
- DeviceFileEvents

### KQL

```kql
DeviceFileEvents
| where Timestamp >= ago(24h)
| where ActionType in ("FileCreated", "FileModified")
| where InitiatingProcessFileName in~ ("w3wp.exe", "php-cgi.exe", "php.exe", "httpd.exe", "nginx.exe")
| where FileName endswith ".php"
| where FolderPath has_any ("\\inetpub\\", "/var/www/", "/srv/www/", "/htdocs/", "/wwwroot/")
| project
    Timestamp,
    DeviceName,
    DeviceId,
    InitiatingProcessAccountName,
    InitiatingProcessFileName,
    InitiatingProcessCommandLine,
    FileName,
    FolderPath,
    ActionType,
    SHA256,
    FileSize
```

### False Positives / Tuning / Risks / Caveats

**Expected false positives:**
- CMS auto-update mechanisms writing .php files via php-cgi.exe or php.exe.
- Legitimate application deployments copying .php files into web roots via IIS worker processes.
- Composer or package manager operations running under a web server process context.

**Tuning notes:**
- Extend FolderPath has_any to include any custom web root paths used in the environment.
- Add InitiatingProcessCommandLine exclusions for known CMS update processes to reduce false positives.
- Consider correlating SHA256 values against MicrosoftThreatIntelligence or FileProfile() enrichment for automated triage.

**Risks / caveats:**
- Defender for Endpoint file event telemetry must be enabled on web servers; environments with file event collection disabled or scoped away from web root directories will produce no results.
- Linux web root paths such as /var/www/ require MDE Linux agent deployment; Windows-only MDE deployments will not surface Linux web shell drops.
- FolderPath has_any list covers common conventions but will miss custom web root paths; environments with non-standard web roots require path list extension.
- FileModified events on existing .php files may indicate web shell injection into legitimate files rather than new file creation; both ActionType values are intentionally included.

### Triage Runbook

**First 15 minutes:**
- Confirm the file path is within a web-accessible directory and verify whether the file is new or a modification of an existing PHP file.
- Review the initiating process and command line to determine whether the write came from a legitimate CMS update, deployment pipeline, or suspicious web server activity.
- Check the file hash and size, and compare against known-good application files or threat intelligence if available.
- Look for immediate follow-on activity from the same host such as additional file writes, shell spawns, or outbound connections.

**Evidence to collect:**
- DeviceName, DeviceId, Timestamp, InitiatingProcessAccountName, InitiatingProcessFileName, InitiatingProcessCommandLine, FileName, FolderPath, ActionType, SHA256, FileSize.
- A copy of the created or modified PHP file for offline review and hash calculation.
- Web server access logs around the file creation time to identify the triggering request and source IP.
- Any related process, network, or registry activity on the same host within the surrounding time window.

**Pivot points:**
- DeviceFileEvents on the same DeviceId for other recent FileCreated or FileModified events in web root paths.
- DeviceProcessEvents for the same host to identify the parent process chain that wrote the file.
- DeviceNetworkEvents for the same host to identify outbound connections after the file drop.
- If available, web application logs or CMS logs to determine whether the file write aligns with a legitimate update workflow.

**Benign explanations:**
- CMS auto-update or plugin/theme installation writing PHP files through php-cgi.exe or php.exe.
- Approved application deployment copying PHP files into the web root via a web server process.
- Composer or package manager activity running under a web server context during maintenance or release operations.

**Escalation criteria:**
- The file content contains web shell indicators such as command execution, base64 decoding, eval-like behavior, or remote command handling.
- The file was created in an unexpected web root path or by an unexpected parent process with no approved change record.
- You find additional suspicious files, process execution, or outbound connections from the same server.
- The file hash is unknown and the activity cannot be tied to a legitimate deployment or CMS update.

**Containment actions:**
- Quarantine or remove the suspicious PHP file only after preserving a copy for analysis.
- If the server is confirmed compromised, isolate the host from the network to prevent further web shell use.
- Disable the affected site or application pool if the web shell is actively reachable and business impact is acceptable.
- Block the triggering source IP or request pattern at the edge if identified.

**Closure criteria:**
- The file is confirmed to be part of a documented CMS update or approved deployment and matches expected hashes or release artifacts.
- No malicious content is found in the file and no related suspicious activity is present on the host.
- The file path, parent process, and timing align with a known maintenance workflow.
- Any suspicious file has been removed or replaced and the host has been validated clean.

<br/>
---
<br/>

## Detection 3: SELinux Context Modification by Non-Administrative Process - Rekoobe Evasion Pattern

### Detection Opportunity

Malware changes SELinux context on a compromised Linux host using chcon or semanage to evade security controls

### Intelligence Context

- Securelist: A new Rekoobe variant seen in the wild — [https://securelist.com/new-rekoobe-variant-linux-backdoor/122374/](https://securelist.com/new-rekoobe-variant-linux-backdoor/122374/)
  - Context: Kaspersky GERT discovered a new Rekoobe backdoor variant targeting Linux systems. The malware, based on Tiny SHell, explicitly changes the SELinux context on compromised hosts as part of its evasion and persistence behavior.

### Search Metadata

- CVEs: Not specified
- Threat actors: Not specified
- ATT&CK tags: T1071, T1573
- Products: Not specified
- Platforms: Linux
- Malware: Rekoobe
- Tools: Not specified
- Search tags: Linux, Rekoobe, T1071, T1573

### Relevant IOCs

No explicit IOCs were preserved for this detection.

### Metadata

- Readiness: hunting-only
- Platform: Microsoft Sentinel
- Analytic type: hunting
- Severity recommendation: medium
- MITRE ATT&CK: Command and Control: T1071 Application Layer Protocol (low); Command and Control: T1573 Encrypted Channel (medium)

### Deployment Gates

- Do not schedule yet; validate as an analyst-led hunt first.

**Required telemetry:**
- DeviceProcessEvents, Syslog

### KQL

```kql
// Branch 1: MDE Linux agent telemetry
DeviceProcessEvents
| where TimeGenerated >= ago(7d)
| where FileName in~ ("chcon", "semanage")
| where InitiatingProcessFileName !in~ ("bash", "sh", "zsh", "sudo", "rpm", "dpkg", "dnf", "yum", "ansible", "puppet", "chef", "salt")
| project
    TimeGenerated,
    Source = "DeviceProcessEvents",
    DeviceName,
    AccountName,
    InitiatingProcessFileName,
    FileName,
    ProcessCommandLine
| union (
    // Branch 2: Syslog telemetry
    Syslog
    | where TimeGenerated >= ago(7d)
    | where ProcessName in~ ("chcon", "semanage")
    | where SyslogMessage !has "ansible"
    | project
        TimeGenerated,
        Source = "Syslog",
        DeviceName = Computer,
        AccountName = "",
        InitiatingProcessFileName = "",
        FileName = ProcessName,
        ProcessCommandLine = SyslogMessage
)
| order by TimeGenerated desc
```

### False Positives / Tuning / Risks / Caveats

**Expected false positives:**
- System administrators running chcon or semanage interactively from bash or sudo during SELinux policy configuration.
- Configuration management tools (Ansible, Puppet, Chef) invoking chcon as part of role application.
- RPM or DNF post-install scripts invoking semanage during package installation.

**Tuning notes:**
- If MDE Linux agent coverage is comprehensive, the Syslog branch can be removed to reduce noise and improve result consistency.
- Add AccountName != "root" filter to DeviceProcessEvents branch if root-initiated SELinux changes during maintenance are a known false positive source.
- Consider correlating results with DeviceNetworkEvents on the same DeviceName within a 10-minute window to identify Rekoobe C2 establishment following SELinux evasion.

**Risks / caveats:**
- Syslog table availability depends on Linux Syslog connector configuration in Microsoft Sentinel; environments without Syslog ingestion will return no results from the Syslog branch.
- DeviceProcessEvents Linux coverage requires MDE Linux agent deployment; Linux hosts without MDE will not appear in the DeviceProcessEvents branch.
- chcon and semanage are only present on SELinux-enabled Linux distributions (RHEL, CentOS, Fedora, Rocky); Ubuntu/Debian hosts without SELinux will never generate these events.
- Syslog branch cannot filter on parent process context; all chcon/semanage syslog entries matching the process name will surface regardless of initiating process.

### Triage Runbook

**First 15 minutes:**
- Identify the host, user, and process that executed chcon or semanage and confirm whether the action was expected maintenance.
- Check whether the event occurred during package installation, configuration management, or a planned SELinux policy change.
- Review nearby process activity for suspicious parent-child chains, especially shells, downloaders, or unusual service launches.
- If the host is production-critical, assess whether SELinux changes were followed by new network connections or service behavior changes.

**Evidence to collect:**
- TimeGenerated, DeviceName or Computer, AccountName, InitiatingProcessFileName, FileName or ProcessName, ProcessCommandLine or SyslogMessage.
- Any sudo, audit, or shell history records for the same user and time window.
- Package manager logs, configuration management job logs, and change tickets covering the same period.
- Network activity from the host after the SELinux change, especially outbound connections to unusual destinations.

**Pivot points:**
- DeviceProcessEvents for Linux hosts to find related chcon or semanage executions and parent processes.
- Syslog for the same host to correlate command execution, sudo usage, and service changes.
- DeviceNetworkEvents for the same host to identify outbound connections after the SELinux modification.
- If available, auditd or EDR Linux telemetry for file, service, and policy changes around the event.

**Benign explanations:**
- A Linux administrator adjusting SELinux labels during troubleshooting or application deployment.
- Ansible, Puppet, Chef, Salt, or similar automation applying a policy or role that legitimately invokes chcon or semanage.
- RPM, DNF, or YUM post-install scripts making expected SELinux adjustments during package installation.

**Escalation criteria:**
- The process is not associated with an approved admin session, change ticket, or automation job.
- The SELinux change is followed by suspicious outbound connections, new persistence, or other malware-like behavior.
- The host is a high-value Linux server and the activity cannot be explained by normal maintenance.
- You observe additional indicators of compromise such as unusual binaries, hidden services, or tampered configuration files.

**Containment actions:**
- If compromise is likely, isolate the host from the network to prevent further C2 or lateral movement.
- Preserve logs and shell history before remediation or reboot.
- Suspend or review any automation job that appears to be making unauthorized SELinux changes.
- Escalate to Linux operations for coordinated containment if the host supports critical services.

**Closure criteria:**
- The SELinux change is matched to a valid change ticket, admin session, or approved automation run.
- No suspicious follow-on activity is found in process, syslog, or network telemetry.
- The host shows no additional compromise indicators after review.
- Any necessary tuning has been documented for known-good automation or maintenance workflows.

<br/>
---
<br/>

## Detection 4: Cloud Lateral Movement Following Identity Compromise - Privileged Resource Access After Risky Sign-In

### Detection Opportunity

Enterprise identity hijacking enabling cloud lateral movement, where a compromised account performs privileged resource access or role changes shortly after a risky or anomalous sign-in

### Intelligence Context

- Unit 42: The Com's Identity-Centric Extortion Operations Are Using Cloud-Enabled Lateral Movement — [https://unit42.paloaltonetworks.com/identity-extortion-cloud-lateral-movement/](https://unit42.paloaltonetworks.com/identity-extortion-cloud-lateral-movement/)
  - Context: Com-affiliated attackers hijack enterprise identities and use them for cloud lateral movement and extortion. The attack chain involves identity compromise followed by privileged cloud resource access, making the compound sign-in-to-cloud-action sequence the key detection opportunity.

### Search Metadata

- CVEs: Not specified
- Threat actors: The Com
- ATT&CK tags: T1078, T1098, T1021
- Products: Not specified
- Platforms: Not specified
- Malware: Not specified
- Tools: Not specified
- Search tags: The Com, T1078, T1098, T1021

### Relevant IOCs

No explicit IOCs were preserved for this detection.

### Metadata

- Readiness: production candidate
- Platform: Microsoft Sentinel
- Analytic type: correlation
- Severity recommendation: high
- MITRE ATT&CK: Initial Access: T1078 Valid Accounts (medium); Privilege Escalation: T1098 Account Manipulation (medium); Lateral Movement: T1021 Remote Services (low)

### Deployment Gates

- Entra ID P2 is required for RiskLevelDuringSignIn-based identity-risk detections.
- AzureActivity connector must be connected to Microsoft Sentinel; environments without this connector will have no AzureActivity data.
- SigninLogs connector (Entra ID Diagnostic Settings) must be streaming to the Sentinel workspace.

**Required telemetry:**
- SigninLogs, AzureActivity

### KQL

```kql
let RiskySignIns = SigninLogs
| where TimeGenerated >= ago(1d)
| where RiskLevelDuringSignIn in ("medium", "high")
| project
    SignInTime = TimeGenerated,
    UserPrincipalName = tolower(UserPrincipalName),
    IPAddress,
    RiskLevelDuringSignIn;
let RoleChanges = AzureActivity
| where TimeGenerated >= ago(1d)
| where OperationName has_any ("roleAssignments/write", "roleAssignments/delete", "roleDefinitions/write")
| where ActivityStatus == "Succeeded"
| project
    ActionTime = TimeGenerated,
    Caller = tolower(Caller),
    OperationName,
    ResourceGroup,
    ResourceId,
    CallerIpAddress;
RiskySignIns
| join kind=inner RoleChanges on $left.UserPrincipalName == $right.Caller
| where ActionTime between (SignInTime .. (SignInTime + 1h))
| project
    SignInTime,
    ActionTime,
    UserPrincipalName,
    IPAddress,
    RiskLevelDuringSignIn,
    OperationName,
    ResourceGroup,
    ResourceId,
    CallerIpAddress
```

### False Positives / Tuning / Risks / Caveats

**Expected false positives:**
- PIM just-in-time role activation by legitimate administrators following a sign-in flagged as medium risk due to travel or new location.
- Automated provisioning pipelines running under a user identity that triggers a risk event due to IP reputation.
- Break-glass account usage during incidents where the account sign-in is flagged as risky due to infrequent use.

**Tuning notes:**
- Validate Caller field format in AzureActivity by running: AzureActivity → where TimeGenerated >= ago(1d) → summarize count() by Caller → take 20 and comparing against SigninLogs UserPrincipalName format.
- Add UserPrincipalName !in~ exclusion for known service accounts and break-glass accounts to reduce false positives.
- Consider extending to include AuditLogs for Entra ID directory role assignments (OperationName == 'Add member to role') as a complementary signal for cloud lateral movement.

**Risks / caveats:**
- Entra ID Identity Protection P2 licensing is required for RiskLevelDuringSignIn to be populated in SigninLogs; without this license the risky sign-in filter will match no rows.
- AzureActivity Caller field may contain object IDs rather than UPN-format strings depending on the operation type and calling principal; a format mismatch will cause the join to return no results. Validate Caller format against UserPrincipalName in SigninLogs before deploying.
- AzureActivity connector must be connected to Microsoft Sentinel; environments without this connector will have no AzureActivity data.
- SigninLogs connector (Entra ID Diagnostic Settings) must be streaming to the Sentinel workspace.

### Triage Runbook

**First 15 minutes:**
- Validate whether the sign-in risk is credible by checking the source IP, user agent, location, and whether the account normally signs in from that context.
- Confirm the AzureActivity action was performed by the same identity and determine whether the role change or resource access was expected.
- Check whether the account is privileged, a service account, or a break-glass account, and whether the action aligns with an approved change or PIM activation.
- Look for additional suspicious sign-ins, token use, mailbox access, role assignments, or resource changes by the same account in the same time window.

**Evidence to collect:**
- SignInTime, ActionTime, UserPrincipalName, IPAddress, RiskLevelDuringSignIn, OperationName, ResourceGroup, ResourceId, CallerIpAddress.
- Sign-in details including user agent, device, conditional access result, MFA status, and risk detail.
- Azure Activity and Entra audit context for the specific role assignment or resource operation.
- Any related alerts for the same account, IP, or tenant activity in the preceding and following 24 hours.

**Pivot points:**
- SigninLogs for the same UserPrincipalName to identify other risky or anomalous sign-ins.
- AzureActivity and AuditLogs to identify additional role changes, privilege grants, or resource modifications.
- Identity Protection and Conditional Access logs to determine whether MFA or policy controls were bypassed or failed.
- If available, Defender for Cloud Apps or other SaaS audit logs for follow-on cloud activity by the same account.

**Benign explanations:**
- Privileged Identity Management just-in-time activation by an administrator after a sign-in flagged as risky due to travel or unfamiliar location.
- Automated provisioning or deployment activity running under a user identity that triggered a risk score because of IP reputation or unusual geography.
- Break-glass account use during an incident or maintenance window, especially if the account is rarely used and therefore appears risky.

**Escalation criteria:**
- The account performed role assignment, privilege escalation, or sensitive resource access that was not approved or expected.
- The sign-in originated from an untrusted or impossible-travel context and was followed by immediate privileged actions.
- The account is a high-value admin identity, and there is evidence of token theft, MFA fatigue, or session hijacking.
- Multiple cloud resources or identities were modified in a short period after the risky sign-in.

**Containment actions:**
- Disable the account or revoke sessions if unauthorized access is confirmed or strongly suspected.
- Reset credentials and revoke refresh tokens for the affected identity.
- Remove unauthorized role assignments or access grants after preserving evidence.
- Block or investigate the source IP and enforce conditional access review for the account.

**Closure criteria:**
- The activity is confirmed as approved PIM, automation, or a documented administrative action.
- No additional suspicious sign-ins or privileged actions are observed for the account.
- The role change or resource access is validated against a change record or business request.
- Any unauthorized access has been remediated and the account has been re-secured.

<br/>
---
<br/>

## Detection 5: Suspicious Linux Process with Outbound Network Connection - Rekoobe Tiny SHell Backdoor Pattern

### Detection Opportunity

Rekoobe backdoor executing on Linux systems based on Tiny SHell, establishing outbound encrypted connections from anomalous parent-child process chains

### Intelligence Context

- Securelist: A new Rekoobe variant seen in the wild — [https://securelist.com/new-rekoobe-variant-linux-backdoor/122374/](https://securelist.com/new-rekoobe-variant-linux-backdoor/122374/)
  - Context: Kaspersky GERT discovered a new Rekoobe variant based on Tiny SHell targeting Linux systems. The backdoor uses XOR and AES encryption for C2 communication. Detection opportunity lies in correlating anomalous Linux process execution with outbound network connections from the same process.

### Search Metadata

- CVEs: Not specified
- Threat actors: Not specified
- ATT&CK tags: T1071, T1573
- Products: Not specified
- Platforms: Linux
- Malware: Rekoobe
- Tools: Not specified
- Search tags: Linux, Rekoobe, T1071, T1573

### Relevant IOCs

No explicit IOCs were preserved for this detection.

### Metadata

- Readiness: hunting-only
- Platform: Both
- Analytic type: hunting
- Severity recommendation: high
- MITRE ATT&CK: Command and Control: T1071 Application Layer Protocol (low); Command and Control: T1573 Encrypted Channel (medium)

### Deployment Gates

- Do not schedule yet; validate as an analyst-led hunt first.

**Required telemetry:**
- DeviceProcessEvents, DeviceNetworkEvents

### KQL

```kql
let SuspiciousProcs = DeviceProcessEvents
| where Timestamp >= ago(7d)
| where OSPlatform == "Linux"
| where InitiatingProcessFileName in~ ("cron", "crond", "init", "systemd", "sshd", "bash", "sh")
| where FileName !in~ ("bash", "sh", "python3", "python", "perl", "grep", "awk", "sed", "ls", "cat", "ps", "top", "systemctl", "journalctl", "logger")
| project
    ProcTime = Timestamp,
    DeviceName,
    DeviceId,
    AccountName,
    FileName,
    ProcessCommandLine,
    InitiatingProcessFileName,
    ProcessId;
let OutboundConns = DeviceNetworkEvents
| where Timestamp >= ago(7d)
| where RemotePort !in (80, 443, 22, 53)
| where ActionType == "ConnectionSuccess"
| project
    NetTime = Timestamp,
    DeviceName,
    DeviceId,
    InitiatingProcessId,
    InitiatingProcessFileName,
    RemoteIP,
    RemotePort,
    RemoteIPType;
SuspiciousProcs
| join kind=inner OutboundConns
    on $left.DeviceId == $right.DeviceId,
       $left.ProcessId == $right.InitiatingProcessId
| where NetTime between (ProcTime .. (ProcTime + 5m))
| project
    ProcTime,
    NetTime,
    DeviceName,
    DeviceId,
    AccountName,
    FileName,
    ProcessCommandLine,
    InitiatingProcessFileName,
    RemoteIP,
    RemotePort,
    RemoteIPType
```

### False Positives / Tuning / Risks / Caveats

**Expected false positives:**
- Legitimate daemons spawned by cron or systemd that establish outbound connections for monitoring, backup, or update purposes.
- SSH tunneling or port forwarding initiated by sshd child processes.
- Custom application binaries spawned by init or systemd that connect to internal services on non-standard ports.

**Tuning notes:**
- Scope the query to specific high-value Linux server groups by adding a DeviceName in~ filter based on a known server inventory or watchlist.
- Add RemoteIP !startswith filters for known internal IP ranges to focus on external C2 connections.
- Consider adding a summarize to group by DeviceName, FileName, RemoteIP to identify repeated beaconing patterns characteristic of Tiny SHell C2.
- If DeviceId is not consistently populated for Linux hosts, fall back to joining on DeviceName with the understanding that hostname collisions are possible.

**Risks / caveats:**
- OSPlatform field must be populated as 'Linux' in DeviceProcessEvents; MDE Linux agent must be deployed on target hosts.
- DeviceNetworkEvents InitiatingProcessFileName refers to the process that initiated the network connection directly, not a child process; joining on FileName == InitiatingProcessFileName only matches when the suspicious process itself makes the connection, not when it spawns a child that connects.
- ProcessId values in DeviceProcessEvents and InitiatingProcessId in DeviceNetworkEvents are only reliable within a single boot cycle; PID reuse on long-running systems may cause false joins across unrelated processes.
- The 5-minute correlation window between process creation and network connection may miss backdoors that delay C2 beaconing; consider extending to 15 minutes for hunting purposes.

### Triage Runbook

**First 15 minutes:**
- Confirm the suspicious process name, command line, parent process, and whether it is expected on this host.
- Review the destination IP, port, and connection timing to determine whether the traffic is external and unusual for the server.
- Check for repeated connections from the same process or host, which may indicate beaconing or interactive C2.
- Look for related signs of compromise such as new services, cron entries, modified binaries, or additional suspicious child processes.

**Evidence to collect:**
- ProcTime, NetTime, DeviceName, DeviceId, AccountName, FileName, ProcessCommandLine, InitiatingProcessFileName, RemoteIP, RemotePort, RemoteIPType.
- Process tree details including ProcessId and InitiatingProcessId for the suspicious process and any children.
- Network metadata for the destination, including whether the IP is public, geolocated, or associated with known infrastructure.
- Any persistence artifacts on the host such as cron jobs, systemd units, startup scripts, or modified binaries.

**Pivot points:**
- DeviceProcessEvents on the same DeviceId to reconstruct the full process tree around the suspicious execution.
- DeviceNetworkEvents for the same DeviceId and ProcessId/InitiatingProcessId to identify all outbound connections from the process.
- DeviceFileEvents and DeviceRegistryEvents, if available, to look for dropped payloads or persistence mechanisms.
- Syslog or audit logs on the Linux host to identify command execution, privilege escalation, or service changes.

**Benign explanations:**
- Legitimate daemons started by cron, systemd, or sshd that make outbound connections for monitoring, backup, or update tasks.
- SSH tunneling or port forwarding initiated by an administrator or automation job.
- Custom application binaries that connect to internal services on non-standard ports as part of normal operations.

**Escalation criteria:**
- The process is unknown, unsigned, or not part of the approved software baseline and is making external connections.
- The same host shows repeated beacon-like connections, persistence artifacts, or additional suspicious processes.
- The destination is a public IP on an unusual port and there is no business justification for the connection.
- The host is a critical Linux server and the activity cannot be explained by normal administration or automation.

**Containment actions:**
- Isolate the host from the network if the process and connection are not attributable to approved activity.
- Terminate the suspicious process only after preserving evidence if the host is actively beaconing and containment is approved.
- Block the remote IP or port at the firewall if it is confirmed malicious and still active.
- Preserve memory, process, and log evidence before remediation or rebuild.

**Closure criteria:**
- The process and outbound connection are matched to a documented, approved application or admin workflow.
- No persistence, additional suspicious processes, or repeated beaconing are found on the host.
- The destination IP and port are confirmed benign or internal and consistent with normal operations.
- Any suspicious artifacts have been removed and the host has been validated clean or rebuilt.

<br/>
---
<br/>

## Recommended Next Actions

### Pre-Deployment Checklist by Dependency Type

**Other deployment dependency:**
- Web Shell Drop by PHP or IIS Worker Process - PHP2Shell Pattern: Defender for Endpoint file-event coverage must be confirmed on the target host population.

**Schema / correlation keys:**
- SELinux Context Modification by Non-Administrative Process - Rekoobe Evasion Pattern: Do not schedule yet; validate as an analyst-led hunt first.
- Suspicious Linux Process with Outbound Network Connection - Rekoobe Tiny SHell Backdoor Pattern: Do not schedule yet; validate as an analyst-led hunt first.

**Licensing / identity risk fields:**
- Entra ID P2 is required for RiskLevelDuringSignIn-based identity-risk detections.

**Telemetry availability:**
- Cloud Lateral Movement Following Identity Compromise - Privileged Resource Access After Risky Sign-In: AzureActivity connector must be connected to Microsoft Sentinel; environments without this connector will have no AzureActivity data.

**Shared-table notes:**
- DeviceProcessEvents: shared by IIS Worker Process Spawning Shell - NemesIIS RCE Pattern; SELinux Context Modification by Non-Administrative Process - Rekoobe Evasion Pattern; Suspicious Linux Process with Outbound Network Connection - Rekoobe Tiny SHell Backdoor Pattern

### Sequenced Deployment Plan

1. Start with production candidates that have no gate-level blockers: IIS Worker Process Spawning Shell - NemesIIS RCE Pattern; Web Shell Drop by PHP or IIS Worker Process - PHP2Shell Pattern; Cloud Lateral Movement Following Identity Compromise - Privileged Resource Access After Risky Sign-In.
2. Keep hunting-only detections in analyst-led mode until their promotion criteria are met: SELinux Context Modification by Non-Administrative Process - Rekoobe Evasion Pattern; Suspicious Linux Process with Outbound Network Connection - Rekoobe Tiny SHell Backdoor Pattern.

### Hunting Agenda and Promotion Criteria

- SELinux Context Modification by Non-Administrative Process - Rekoobe Evasion Pattern: Do not schedule yet; validate as an analyst-led hunt first.; baseline expected benign activity and define an alert-volume threshold.
- Suspicious Linux Process with Outbound Network Connection - Rekoobe Tiny SHell Backdoor Pattern: Do not schedule yet; validate as an analyst-led hunt first.; prove correlation keys join correctly on real tenant telemetry.

### Unique Blind Spot Callout

This run exposes an identity-risk licensing blind spot: detections using RiskLevelDuringSignIn lose fidelity in tenants without Entra ID P2 risk enrichment.

<br/>
---
<br/>

_Generated by DevSecOpsDadAttack threat intelligence and detection engineering. Validate detections before deployment._
