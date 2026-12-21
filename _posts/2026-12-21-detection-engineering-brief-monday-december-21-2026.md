---
layout: post
title: "Detection Engineering Brief - Monday, December 21, 2026"
subtitle: "Threat intelligence translated into detection engineering action."
date: 2026-12-21
author: DevSecOpsDad
tags:
  - detection-engineering
  - kql
  - Rekoobe
  - Linux
  - The Com
  - AWS
  - Azure
  - Google Cloud
  - IIS
  - Metasploit
  - PHP
  - T1222.002
  - T1543
  - T1213
  - T1567
  - T1078.004
  - T1078
  - T1059
  - T1505.003
  - T1505
---

## Detection Engineering Summary

This brief produced 5 detection candidates.

2 production candidates, 0 hunting-only, 3 require environment mapping, and 0 rejected.

5 detections include KQL. 5 include ATT&CK mappings. 5 include triage guidance.

Search metadata extracted for this run includes: Rekoobe, Linux, The Com, AWS, Azure, Google Cloud, IIS, Metasploit, PHP, T1222.002, T1543, T1213, T1567, T1078.004, T1078, T1059, T1505.003, T1505.

No explicit IOCs were preserved for this run.

Deployment blockers or scheduling gates were identified for: Rekoobe Linux Backdoor - Suspicious Binary Execution with SELinux Context Modification; The Com - Cloud Lateral Movement via Cross-Resource Azure Activity After Identity Compromise; The Com - Bulk Azure Resource Operations Following Risky Sign-In Indicating Extortion Precursor.

Detection candidates were derived from recent cybersecurity reporting, operational threat research, RSS intelligence feeds, and related detection engineering sources.

<br/>
---
<br/>

## Detection 1: Rekoobe Linux Backdoor - Suspicious Binary Execution with SELinux Context Modification

### Detection Opportunity

Rekoobe backdoor deployment on Linux followed by SELinux context modification via chcon or semanage executed by non-standard processes

### Intelligence Context

- Securelist: A new Rekoobe variant seen in the wild — [https://securelist.com/new-rekoobe-variant-linux-backdoor/122374/](https://securelist.com/new-rekoobe-variant-linux-backdoor/122374/)
  - Context: Kaspersky GERT discovered a new Rekoobe variant targeting Linux systems based on Tiny SHell. The malware modifies SELinux context as part of its post-deployment activity, indicating an attempt to blend into the host environment and evade security controls.

### Search Metadata

- CVEs: Not specified
- Threat actors: Not specified
- ATT&CK tags: T1222.002, T1543
- Products: Not specified
- Platforms: Linux
- Malware: Rekoobe
- Tools: Not specified
- Search tags: Rekoobe, Linux, T1222.002, T1543

### Relevant IOCs

No explicit IOCs were preserved for this detection.

### Metadata

- Readiness: requires environment mapping
- Platform: Both
- Analytic type: hunting
- Severity recommendation: high
- MITRE ATT&CK: Defense Evasion: T1222.002 File and Directory Permissions Modification/ T1222.002 Linux and Mac File and Directory Permissions Modification (high); Persistence: T1543 Create or Modify System Process (low)

### Deployment Gates

- Defender for Endpoint file-event coverage must be confirmed on the target host population.

**Required telemetry:**
- DeviceProcessEvents, DeviceFileEvents

### KQL

```kql
let selinux_changes = DeviceProcessEvents
| where TimeGenerated > ago(7d)
| where OSPlatform == "Linux"
| where FileName in~ ("chcon", "semanage")
| where InitiatingProcessFileName !in~ ("bash", "sh", "ansible", "puppet", "chef-client", "salt-minion", "salt-call")
| project SELinuxTime = TimeGenerated, DeviceName, SELinuxProcess = FileName, SELinuxCmdLine = ProcessCommandLine, InitiatingProcess = InitiatingProcessFileName, InitiatingProcessCmdLine = InitiatingProcessCommandLine, AccountName;
let new_binaries = DeviceFileEvents
| where TimeGenerated > ago(7d)
| where OSPlatform == "Linux"
| where ActionType == "FileCreated"
| where FolderPath !startswith "/usr/"
    and FolderPath !startswith "/bin/"
    and FolderPath !startswith "/sbin/"
    and FolderPath !startswith "/lib/"
    and FolderPath !startswith "/lib64/"
    and FolderPath !startswith "/opt/"
    and FolderPath !startswith "/etc/"
| where FileName !endswith ".log"
    and FileName !endswith ".conf"
    and FileName !endswith ".txt"
    and FileName !endswith ".json"
    and FileName !endswith ".yaml"
    and FileName !endswith ".yml"
| project FileTime = TimeGenerated, DeviceName, FileName, FolderPath, FileSHA256 = SHA256;
new_binaries
| join kind=inner selinux_changes on DeviceName
| where SELinuxTime between (FileTime .. (FileTime + 30m))
| project
    FileTime,
    SELinuxTime,
    DeviceName,
    AccountName,
    FileName,
    FolderPath,
    FileSHA256,
    SELinuxProcess,
    SELinuxCmdLine,
    InitiatingProcess,
    InitiatingProcessCmdLine
| order by FileTime desc
```

### False Positives / Tuning / Risks / Caveats

**Expected false positives:**
- Configuration management tools not in the exclusion list (e.g., saltstack, terraform provisioners) that invoke chcon or semanage as part of legitimate deployments.
- Container runtime operations on Linux hosts that write binaries to non-standard paths and subsequently adjust SELinux labels.
- Developer workstations running local builds that drop binaries to home directories and then relabel them.

**Tuning notes:**
- Expand InitiatingProcessFileName exclusions to include any configuration management or deployment agents present in the environment.
- Consider adding a file size or executable permission heuristic if the environment supports it to further reduce noise from non-executable file drops.
- Reduce lookback from 7d to 1d for scheduled rule deployment to manage query cost.

**Risks / caveats:**
- OSPlatform field population depends on MDE Linux agent version and configuration; absence of this field causes the OSPlatform == 'Linux' filter to silently drop all records.
- DeviceFileEvents ActionType 'FileCreated' must be confirmed as a collected event type on Linux MDE agents in the target environment; some Linux agent versions report file events under different ActionType values.
- The 30-minute correlation window may need adjustment based on observed Rekoobe dwell time in the specific environment.
- The InitiatingProcessFileName exclusion list covers common tools but will require expansion based on the organization's configuration management stack to reduce false positives.

### Triage Runbook

**First 15 minutes:**
- Confirm the host is a production Linux server and not a developer or lab system where custom binaries and SELinux relabeling are expected.
- Review the file path, file hash, and initiating process for the new binary drop; determine whether the binary is executable and whether it appeared in a non-standard location.
- Inspect the SELinux command line and parent process to see whether chcon or semanage was run interactively, by automation, or by an unknown process.
- Check whether the same account or host has additional suspicious process creation, network connections, or repeated file drops around the alert time.

**Evidence to collect:**
- DeviceName, AccountName, FileName, FolderPath, FileSHA256, FileTime, SELinuxTime
- SELinuxProcess, SELinuxCmdLine, InitiatingProcess, InitiatingProcessCmdLine
- Any related process tree from the initiating process and the dropped binary
- Recent authentication activity for the account used on the host

**Pivot points:**
- DeviceProcessEvents for the initiating process, child processes, and any follow-on shell activity on the same host
- DeviceFileEvents for additional file drops in the same folder or by the same account within the last 24 hours
- DeviceNetworkEvents for outbound connections from the host around the file drop and SELinux modification time
- If available, host login and authentication logs to validate whether the account was expected on the system

**Benign explanations:**
- Configuration management or deployment tooling not yet added to the allowlist may legitimately drop binaries and relabel SELinux contexts.
- Container runtime or application deployment workflows may write binaries to non-standard paths and adjust labels during installation.
- Developer workstations or build hosts may create local binaries in home directories and relabel them during testing.

**Escalation criteria:**
- The binary hash is unknown or matches malware intelligence, or the file path is clearly non-standard for the host role.
- The SELinux relabeling was performed by an unexpected process or by a user account that should not manage security contexts.
- There is evidence of additional suspicious activity such as persistence, outbound connections, credential access, or repeated file drops on the same host.

**Containment actions:**
- If the host is a production server and the activity is not clearly authorized, isolate the endpoint from the network.
- Suspend or disable the involved account if it is not a service account and there is no legitimate change record.
- Preserve the dropped binary and relevant process artifacts before remediation or reboot.

**Closure criteria:**
- The binary is confirmed legitimate, the SELinux change is tied to an approved deployment or admin action, and no other suspicious activity is found.
- The initiating process and account are validated against a change ticket or known automation workflow.
- No additional malicious binaries, persistence mechanisms, or outbound connections are identified on the host.

<br/>
---
<br/>

## Detection 2: The Com - Cloud Lateral Movement via Cross-Resource Azure Activity After Identity Compromise

### Detection Opportunity

Post-compromise lateral movement across Azure resources by a hijacked identity accessing multiple resource groups or subscriptions in a short time window

### Intelligence Context

- Unit 42: The Com's Identity-Centric Extortion Operations Are Using Cloud-Enabled Lateral Movement — [https://unit42.paloaltonetworks.com/identity-extortion-cloud-lateral-movement/](https://unit42.paloaltonetworks.com/identity-extortion-cloud-lateral-movement/)
  - Context: Unit 42 reported that Com-affiliated attackers hijack enterprise identities and use them to perform lateral movement across cloud services. The compound behavior of a risky or anomalous sign-in followed by rapid cross-resource Azure activity is the operational signature described in the reporting.

### Search Metadata

- CVEs: Not specified
- Threat actors: The Com
- ATT&CK tags: T1213, T1567, T1078.004, T1078
- Products: Not specified
- Platforms: Azure
- Malware: Not specified
- Tools: Not specified
- Search tags: The Com, AWS, Azure, Google Cloud, T1213, T1567, T1078.004, T1078

### Relevant IOCs

No explicit IOCs were preserved for this detection.

### Metadata

- Readiness: requires environment mapping
- Platform: Microsoft Sentinel
- Analytic type: hunting
- Severity recommendation: high
- MITRE ATT&CK: Collection: T1213 Data from Information Repositories (medium); Exfiltration: T1567 Exfiltration Over Web Service (low); Valid Accounts: T1078 Valid Accounts/ T1078.004 Cloud Accounts (high)

### Deployment Gates

- Entra ID P2 is required for RiskLevelDuringSignIn-based identity-risk detections.
- AzureActivity connector must be configured via Azure Monitor diagnostic settings forwarding to the Sentinel workspace; absence of this connector means the table is empty.

**Required telemetry:**
- SigninLogs, AzureActivity

### KQL

```kql
let risky_signins = SigninLogs
| where TimeGenerated > ago(1d)
| where ResultType == 0
| where RiskLevelDuringSignIn in ("high", "medium")
| project SigninTime = TimeGenerated, UserPrincipalName = tolower(UserPrincipalName), IPAddress, RiskLevelDuringSignIn, ConditionalAccessStatus;
let cloud_lateral = AzureActivity
| where TimeGenerated > ago(1d)
| where ActivityStatus == "Succeeded"
| where OperationName !startswith "List"
    and OperationName !startswith "Get"
    and OperationName !startswith "list"
    and OperationName !startswith "get"
| summarize
    ResourceGroupsAccessed = dcount(ResourceGroup),
    SubscriptionsAccessed = dcount(SubscriptionId),
    Operations = make_set(OperationName, 20),
    FirstActivity = min(TimeGenerated),
    LastActivity = max(TimeGenerated)
    by Caller = tolower(Caller)
| where ResourceGroupsAccessed >= 3;
risky_signins
| join kind=inner cloud_lateral on $left.UserPrincipalName == $right.Caller
| where FirstActivity between (SigninTime .. (SigninTime + 60m))
| project
    SigninTime,
    FirstActivity,
    LastActivity,
    UserPrincipalName,
    IPAddress,
    RiskLevelDuringSignIn,
    ConditionalAccessStatus,
    ResourceGroupsAccessed,
    SubscriptionsAccessed,
    Operations
| order by SigninTime desc
```

### False Positives / Tuning / Risks / Caveats

**Expected false positives:**
- Automation accounts and service principals that perform cross-resource operations and are also flagged as risky due to IP reputation or travel anomalies.
- Privileged administrators who legitimately access many resource groups and whose sign-ins are flagged due to travel or new device.
- Break-glass accounts used during incidents that trigger risk signals while performing legitimate broad access.

**Tuning notes:**
- Raise ResourceGroupsAccessed threshold based on baseline cross-resource access patterns for privileged identities in the environment.
- Consider adding a tolower(Caller) != tolower(UserPrincipalName) safety check if object IDs appear in Caller to avoid spurious matches.
- Extend lookback to 7d for initial hunting runs to establish baseline before scheduling.

**Risks / caveats:**
- RiskLevelDuringSignIn requires Entra ID P2 licensing; without it the field is null and the risky_signins subquery produces no results.
- AzureActivity Caller field format varies by resource provider and operation type; for some operations Caller is populated as an object ID rather than UPN, causing the join on UserPrincipalName to miss matches.
- AzureActivity connector must be configured via Azure Monitor diagnostic settings forwarding to the Sentinel workspace; absence of this connector means the table is empty.
- Caller field in AzureActivity may be populated as an object ID (GUID) rather than UPN for service principal operations, causing missed joins even after tolower() normalization.

### Triage Runbook

**First 15 minutes:**
- Validate whether the sign-in risk is credible and whether the account is a human user, service account, or break-glass identity.
- Review the IP address, conditional access result, and sign-in context to determine whether the login was expected for that user.
- Inspect the Azure operations performed after the sign-in and identify whether they span multiple resource groups or subscriptions.
- Check for concurrent alerts on the same account, IP, or tenant activity that suggest broader compromise.

**Evidence to collect:**
- UserPrincipalName, IPAddress, RiskLevelDuringSignIn, ConditionalAccessStatus
- SigninTime, FirstActivity, LastActivity, ResourceGroupsAccessed, SubscriptionsAccessed, Operations
- Affected resource groups, subscriptions, and operation names
- Any related identity protection, MFA, or conditional access logs

**Pivot points:**
- SigninLogs for additional sign-ins by the same user or from the same IP in the last 24 hours
- AzureActivity for all operations by the same Caller across the same time window
- AzureActivity or resource-specific logs for privileged actions such as role assignments, key access, or export operations
- Entra ID audit logs for changes to the account, MFA methods, or conditional access bypass events

**Benign explanations:**
- A privileged administrator may legitimately access multiple resource groups during maintenance or incident response.
- Automation accounts or service principals can generate broad cross-resource activity if they are incorrectly represented as user identities.
- Break-glass or emergency access accounts may trigger risk signals while performing legitimate broad administrative work.

**Escalation criteria:**
- The sign-in is high risk and the subsequent Azure activity is not tied to an approved change, automation, or incident response.
- The account accessed multiple subscriptions or sensitive resources that are unusual for the user.
- There are signs of privilege escalation, role assignment changes, key vault access, or other follow-on malicious activity.

**Containment actions:**
- Revoke active sessions and force password reset or credential rotation for the affected user if compromise is likely.
- Disable the account or block sign-in if the identity is not a service principal and there is no legitimate explanation.
- If a managed identity or service principal is involved, rotate secrets/certificates and review role assignments immediately.

**Closure criteria:**
- The risky sign-in is explained by a known benign event and the Azure activity matches approved administrative or automation behavior.
- No unauthorized resource access, privilege changes, or suspicious follow-on actions are found.
- The account owner or cloud operations team confirms the activity and provides supporting change evidence.

<br/>
---
<br/>

## Detection 3: NemesIIS Exploitation - IIS Worker Process Spawning Unexpected Child Shell

### Detection Opportunity

IIS worker process w3wp.exe spawning command interpreter child processes consistent with Metasploit NemesIIS exploitation

### Intelligence Context

- Rapid7: Metasploit Wrapup: NemesIIS, PHP2Shell, and a plugin to use NVIDIA's garak scanner straight from Metasploit — [https://www.rapid7.com/blog/post/pt-metasploit-wrapup-nemesiis-php2shell-nvidia-garak-plugin](https://www.rapid7.com/blog/post/pt-metasploit-wrapup-nemesiis-php2shell-nvidia-garak-plugin)
  - Context: Rapid7 published a Metasploit wrapup describing the NemesIIS exploit module targeting IIS web servers. Successful exploitation via Metasploit IIS modules characteristically results in the IIS worker process w3wp.exe spawning command-line interpreters as child processes.

### Search Metadata

- CVEs: Not specified
- Threat actors: Not specified
- ATT&CK tags: T1059, T1505.003, T1505
- Products: IIS, Metasploit
- Platforms: Not specified
- Malware: Not specified
- Tools: Metasploit
- Search tags: IIS, Metasploit, T1059, T1505.003, T1505

### Relevant IOCs

No explicit IOCs were preserved for this detection.

### Metadata

- Readiness: production candidate
- Platform: Defender XDR
- Analytic type: scheduled_rule
- Severity recommendation: high
- MITRE ATT&CK: Execution: T1059 Command and Scripting Interpreter (high); Persistence: T1505 Server Software Component/ T1505.003 Web Shell (medium)

### Deployment Gates

- No gate-level deployment blockers identified.

**Required telemetry:**
- DeviceProcessEvents

### KQL

```kql
DeviceProcessEvents
| where TimeGenerated > ago(1d)
| where InitiatingProcessFileName =~ "w3wp.exe"
| where FileName in~ (
    "cmd.exe",
    "powershell.exe",
    "pwsh.exe",
    "wscript.exe",
    "cscript.exe",
    "mshta.exe",
    "certutil.exe",
    "bitsadmin.exe",
    "rundll32.exe",
    "regsvr32.exe",
    "msiexec.exe"
)
| project
    TimeGenerated,
    DeviceName,
    AccountName,
    InitiatingProcessFileName,
    InitiatingProcessCommandLine,
    InitiatingProcessId,
    FileName,
    FolderPath,
    ProcessCommandLine,
    ProcessId,
    SHA256
| order by TimeGenerated desc
```

### False Positives / Tuning / Risks / Caveats

**Expected false positives:**
- IIS-hosted applications that invoke PowerShell or cmd.exe as part of legitimate server-side processing pipelines.
- Deployment automation that runs through IIS application pools and invokes scripting engines.
- Health check or monitoring scripts executed via IIS-hosted management endpoints.

**Tuning notes:**
- Scope DeviceName to known IIS server hostnames using a watchlist or dynamic group to reduce noise from developer workstations running IIS Express.
- Add ProcessCommandLine exclusions for known legitimate invocations once baseline is established.
- Consider adding rundll32.exe and regsvr32.exe to the child process list if COM-based exploitation is a concern in the environment.

**Risks / caveats:**
- MDE must be deployed on IIS-hosting Windows servers; if IIS servers are not onboarded to MDE, DeviceProcessEvents will contain no records for those hosts.
- Legitimate IIS applications that invoke scripting engines will generate false positives until an allowlist of known-good command lines or application pool names is established.
- The detection does not distinguish between IIS application pools running as different service accounts; AccountName triage is needed to assess privilege level of the spawned process.
- certutil.exe and bitsadmin.exe are included as high-risk LOLBins but may be invoked by some IIS-hosted .NET applications for legitimate certificate or download operations.

### Triage Runbook

**First 15 minutes:**
- Confirm the host is an IIS server and identify the application pool or site associated with the w3wp.exe process.
- Review the child process name, command line, and folder path to determine whether it is a common admin action or a suspicious LOLBin or shell.
- Check whether the same server has recent web requests, new files, or other signs of webshell activity around the alert time.
- Look for additional child processes from w3wp.exe on the same host to determine whether this is isolated or repeated exploitation.

**Evidence to collect:**
- DeviceName, AccountName, InitiatingProcessCommandLine, InitiatingProcessId, ProcessId
- FileName, FolderPath, ProcessCommandLine, SHA256, InitiatingProcessSHA256
- TimeGenerated and the full process tree around the event
- Any web server logs or IIS application pool context tied to the process

**Pivot points:**
- DeviceProcessEvents for all child processes spawned by w3wp.exe on the same host
- DeviceFileEvents for recent file creation or modification in web directories and temporary paths
- Web server logs or IIS logs for suspicious requests, upload attempts, or command injection patterns
- DeviceNetworkEvents for outbound connections from the server after the child process started

**Benign explanations:**
- A legitimate IIS application may invoke PowerShell, cmd.exe, or scripting engines for server-side processing.
- Deployment automation or health-check tooling may run through an IIS-hosted endpoint and spawn a shell.
- Some management portals hosted on IIS legitimately call system utilities, especially in legacy environments.

**Escalation criteria:**
- The child process is a shell, scripting engine, or LOLBin with no approved business justification.
- The command line indicates download, execution, credential access, or reverse shell behavior.
- There is evidence of webshell placement, suspicious web requests, or additional post-exploitation activity on the server.

**Containment actions:**
- If exploitation is likely, isolate the IIS server from the network or restrict inbound web access immediately.
- Preserve process artifacts and relevant web logs before restarting services or making changes.
- Coordinate with the web application owner before taking the server out of service if business impact is expected.

**Closure criteria:**
- The child process is confirmed to be part of a known-good IIS application or approved maintenance workflow.
- No suspicious web requests, file drops, or additional post-exploitation indicators are found.
- The server owner validates the activity and no further malicious process spawning occurs.

<br/>
---
<br/>

## Detection 4: PHP2Shell Webshell - PHP Interpreter Spawning OS Command Interpreter

### Detection Opportunity

PHP interpreter process spawning OS-level command shells as child processes consistent with PHP webshell execution via Metasploit PHP2Shell module

### Intelligence Context

- Rapid7: Metasploit Wrapup: NemesIIS, PHP2Shell, and a plugin to use NVIDIA's garak scanner straight from Metasploit — [https://www.rapid7.com/blog/post/pt-metasploit-wrapup-nemesiis-php2shell-nvidia-garak-plugin](https://www.rapid7.com/blog/post/pt-metasploit-wrapup-nemesiis-php2shell-nvidia-garak-plugin)
  - Context: Rapid7 described the PHP2Shell Metasploit module which deploys PHP-based webshells on web servers. Execution of these webshells results in the PHP interpreter spawning OS-level command interpreters, a detectable behavioral pattern across both Windows and Linux web servers.

### Search Metadata

- CVEs: Not specified
- Threat actors: Not specified
- ATT&CK tags: T1059, T1505.003, T1505
- Products: PHP, Metasploit
- Platforms: Not specified
- Malware: Not specified
- Tools: Metasploit
- Search tags: PHP, Metasploit, T1059, T1505.003, T1505

### Relevant IOCs

No explicit IOCs were preserved for this detection.

### Metadata

- Readiness: production candidate
- Platform: Both
- Analytic type: scheduled_rule
- Severity recommendation: high
- MITRE ATT&CK: Execution: T1059 Command and Scripting Interpreter (high); Persistence: T1505 Server Software Component/ T1505.003 Web Shell (medium)

### Deployment Gates

- No gate-level deployment blockers identified.

**Required telemetry:**
- DeviceProcessEvents

### KQL

```kql
DeviceProcessEvents
| where TimeGenerated > ago(1d)
| where InitiatingProcessFileName in~ (
    "php.exe",
    "php-cgi.exe",
    "php",
    "php8",
    "php7",
    "php8.1",
    "php8.2",
    "php7.4",
    "php-fpm"
)
| where FileName in~ (
    "cmd.exe",
    "powershell.exe",
    "pwsh.exe",
    "sh",
    "bash",
    "dash",
    "ksh",
    "zsh",
    "whoami",
    "id",
    "curl",
    "wget",
    "nc",
    "ncat",
    "netcat",
    "net"
)
| project
    TimeGenerated,
    DeviceName,
    AccountName,
    InitiatingProcessFileName,
    InitiatingProcessFolderPath,
    InitiatingProcessCommandLine,
    InitiatingProcessId,
    FileName,
    FolderPath,
    ProcessCommandLine,
    ProcessId,
    SHA256
| order by TimeGenerated desc
```

### False Positives / Tuning / Risks / Caveats

**Expected false positives:**
- PHP CLI scripts that legitimately invoke shell commands as part of build, test, or deployment pipelines.
- PHP-based server management panels (e.g., cPanel, Plesk components) that invoke system commands.
- Composer or other PHP package managers that spawn shell processes during dependency installation.
- PHP-FPM worker processes on Linux that invoke system utilities as part of application logic.

**Tuning notes:**
- Add FolderPath exclusions for known PHP CLI script directories once baseline is established.
- Scope InitiatingProcessFolderPath to web root directories if the environment has a consistent web root path to reduce noise from CLI PHP invocations.
- Add additional versioned PHP binary names specific to the environment if non-standard versions are deployed.

**Risks / caveats:**
- MDE agent must be deployed on web servers hosting PHP on both Windows and Linux; hosts not onboarded to MDE will produce no telemetry in DeviceProcessEvents.
- Linux PHP binary names are highly variable (php, php7, php7.4, php8, php8.1, php8.2, php-fpm, etc.); the query covers common variants but non-standard compiled or versioned binaries may be missed without environment-specific validation.
- PHP CLI scripts in deployment pipelines will generate false positives until FolderPath or ProcessCommandLine exclusions are established for known-good invocations.
- php-fpm on Linux may spawn shell processes as part of legitimate application logic; FolderPath of the initiating process should be reviewed to distinguish web-accessible from CLI contexts.

### Triage Runbook

**First 15 minutes:**
- Confirm whether the host is a web server running PHP and whether the PHP process path is expected for that server role.
- Review the child process and command line to determine whether it is a shell, downloader, reconnaissance tool, or other suspicious utility.
- Check the initiating PHP command line and folder path to see whether the process originated from a web-accessible directory or a CLI job.
- Look for repeated PHP-to-shell process chains or additional suspicious activity on the same host within the same time window.

**Evidence to collect:**
- DeviceName, AccountName, InitiatingProcessFileName, InitiatingProcessFolderPath, InitiatingProcessCommandLine
- FileName, FolderPath, ProcessCommandLine, ProcessId, InitiatingProcessId, SHA256
- Any web root or script path referenced in the PHP command line
- Recent web server logs, authentication logs, and outbound network connections from the host

**Pivot points:**
- DeviceProcessEvents for all child processes spawned by PHP on the same host
- DeviceFileEvents for recent changes in web root, upload, or temporary directories
- DeviceNetworkEvents for outbound connections from the host after the PHP process executed
- Web server access logs for suspicious requests, parameter injection, or file upload activity

**Benign explanations:**
- PHP CLI scripts used for deployment, maintenance, or batch jobs may legitimately spawn shell commands.
- Server management panels or hosting control software may invoke system utilities through PHP.
- PHP applications may call shell commands for legitimate business logic, especially in legacy environments.

**Escalation criteria:**
- The PHP process is running from a web-accessible path and spawns a shell or downloader without an approved change record.
- The child process performs reconnaissance, downloads payloads, or establishes outbound connections consistent with a webshell.
- There are signs of webshell file creation, suspicious web requests, or additional command execution on the host.

**Containment actions:**
- If compromise is likely, isolate the web server or block inbound access to the affected application.
- Preserve the PHP script, related web logs, and process artifacts before remediation.
- Rotate credentials or secrets exposed on the server if the investigation suggests they may have been accessed.

**Closure criteria:**
- The PHP-to-shell activity is confirmed to be a known-good script or approved administrative workflow.
- No suspicious web requests, file modifications, or outbound connections are found.
- The server owner confirms the activity and no further suspicious PHP process chains appear.

<br/>
---
<br/>

## Detection 5: The Com - Bulk Azure Resource Operations Following Risky Sign-In Indicating Extortion Precursor

### Detection Opportunity

Bulk data access or export operations in Azure Activity following a high-risk identity sign-in, consistent with The Com post-compromise extortion preparation

### Intelligence Context

- Unit 42: The Com's Identity-Centric Extortion Operations Are Using Cloud-Enabled Lateral Movement — [https://unit42.paloaltonetworks.com/identity-extortion-cloud-lateral-movement/](https://unit42.paloaltonetworks.com/identity-extortion-cloud-lateral-movement/)
  - Context: Unit 42 reported that The Com conducts extortion using compromised cloud access. While extortion intent is not directly observable, bulk data access or export operations following identity compromise are the detectable precursor behaviors that indicate extortion preparation in Azure environments.

### Search Metadata

- CVEs: Not specified
- Threat actors: The Com
- ATT&CK tags: T1213, T1567, T1078.004, T1078
- Products: Not specified
- Platforms: Azure
- Malware: Not specified
- Tools: Not specified
- Search tags: The Com, AWS, Azure, Google Cloud, T1213, T1567, T1078.004, T1078

### Relevant IOCs

No explicit IOCs were preserved for this detection.

### Metadata

- Readiness: requires environment mapping
- Platform: Microsoft Sentinel
- Analytic type: hunting
- Severity recommendation: high
- MITRE ATT&CK: Collection: T1213 Data from Information Repositories (medium); Exfiltration: T1567 Exfiltration Over Web Service (low); Valid Accounts: T1078 Valid Accounts/ T1078.004 Cloud Accounts (high)

### Deployment Gates

- Entra ID P2 is required for RiskLevelDuringSignIn-based identity-risk detections.
- AzureActivity connector must be configured via Azure Monitor diagnostic settings forwarding to the Sentinel workspace; absence of this connector means the table is empty.

**Required telemetry:**
- SigninLogs, AzureActivity

### KQL

```kql
let risky_signins = SigninLogs
| where TimeGenerated > ago(1d)
| where ResultType == 0
| where RiskLevelDuringSignIn == "high"
| project SigninTime = TimeGenerated, UserPrincipalName = tolower(UserPrincipalName);
let bulk_access = AzureActivity
| where TimeGenerated > ago(1d)
| where ActivityStatus == "Succeeded"
| where OperationName has_any (
    "read",
    "list",
    "export",
    "backup",
    "snapshot",
    "regenerateKey",
    "listKeys",
    "regenerate"
)
| summarize
    OperationCount = count(),
    DistinctResources = dcount(ResourceGroup),
    SubscriptionsAccessed = dcount(SubscriptionId),
    Operations = make_set(OperationName, 20),
    FirstOp = min(TimeGenerated),
    LastOp = max(TimeGenerated)
    by Caller = tolower(Caller)
| where OperationCount >= 20;
risky_signins
| join kind=inner bulk_access on $left.UserPrincipalName == $right.Caller
| where FirstOp between (SigninTime .. (SigninTime + 2h))
| project
    SigninTime,
    FirstOp,
    LastOp,
    UserPrincipalName,
    RiskLevelDuringSignIn,
    OperationCount,
    DistinctResources,
    SubscriptionsAccessed,
    Operations
| order by OperationCount desc
```

### False Positives / Tuning / Risks / Caveats

**Expected false positives:**
- Automation accounts and service principals flagged as risky due to IP reputation that perform legitimate bulk read operations.
- Backup and disaster recovery processes that perform bulk snapshot or export operations and whose associated identity triggers a risk signal.
- Privileged administrators performing legitimate bulk operations after a sign-in flagged due to travel or new device.

**Tuning notes:**
- To cover Key Vault secret access, add a separate subquery against AzureDiagnostics filtering on OperationName == 'SecretGet' and join it independently.
- Raise OperationCount threshold based on baseline bulk operation counts for automation accounts in the environment.
- Extend lookback to 7d for initial hunting runs to establish baseline before scheduling.
- Consider adding a separate branch for medium risk sign-ins with a higher OperationCount threshold to balance coverage and noise.

**Risks / caveats:**
- RiskLevelDuringSignIn requires Entra ID P2 licensing; without it the field is null and the risky_signins subquery produces no results.
- AzureActivity Caller field is populated as UPN only for user-initiated operations; service principal and managed identity operations populate Caller as an object ID or application ID, causing missed joins.
- AzureActivity connector must be configured via Azure Monitor diagnostic settings forwarding to the Sentinel workspace; absence of this connector means the table is empty.
- OperationName values for Key Vault GetSecretValue and storage export operations may not appear in AzureActivity in all tenant configurations; some Key Vault operations are logged in AzureDiagnostics rather than AzureActivity.

### Triage Runbook

**First 15 minutes:**
- Validate the risky sign-in and confirm whether the account is a user, automation identity, or break-glass account.
- Review the operation names and resource groups to determine whether the activity is bulk data access, export, snapshot, or key-related operations.
- Check whether the activity volume and timing are consistent with a legitimate backup, migration, or administrative task.
- Look for follow-on actions such as privilege changes, storage access, or repeated bulk operations from the same identity.

**Evidence to collect:**
- UserPrincipalName, RiskLevelDuringSignIn, SigninTime
- FirstOp, LastOp, OperationCount, DistinctResources, SubscriptionsAccessed, Operations
- Affected resource groups and subscriptions
- Any related identity protection, MFA, or conditional access logs

**Pivot points:**
- SigninLogs for additional sign-ins by the same identity or from the same IP
- AzureActivity for all operations by the same Caller before and after the alert window
- AzureDiagnostics if Key Vault secret access or other data-plane operations are suspected
- Storage, Key Vault, or resource-specific logs for evidence of export or bulk retrieval

**Benign explanations:**
- Backup, disaster recovery, or migration jobs may legitimately perform large volumes of read or export operations.
- Privileged administrators may run bulk operations during maintenance windows.
- Automation accounts may generate high-volume activity that appears suspicious if the identity is also flagged by risk signals.

**Escalation criteria:**
- The risky sign-in is not explained by a known automation, maintenance, or incident response activity.
- The operations involve sensitive resources, secrets, or data repositories and are unusual for the identity.
- There is evidence of exfiltration preparation, privilege abuse, or coordinated activity across multiple subscriptions.

**Containment actions:**
- Revoke sessions and force credential reset for the affected user if compromise is likely.
- Disable the account or block sign-in if there is no legitimate explanation and the identity is user-based.
- If a service principal or managed identity is involved, rotate secrets/certificates and review permissions immediately.

**Closure criteria:**
- The activity is confirmed as approved backup, migration, or administrative work and matches expected scope.
- No unauthorized data access, export, or privilege changes are identified.
- The account owner or cloud operations team validates the operations and no further suspicious activity is observed.

<br/>
---
<br/>

## Recommended Next Actions

### Pre-Deployment Checklist by Dependency Type

**Other deployment dependency:**
- Rekoobe Linux Backdoor - Suspicious Binary Execution with SELinux Context Modification: Defender for Endpoint file-event coverage must be confirmed on the target host population.

**Licensing / identity risk fields:**
- Entra ID P2 is required for RiskLevelDuringSignIn-based identity-risk detections.

**Telemetry availability:**
- The Com - Cloud Lateral Movement via Cross-Resource Azure Activity After Identity Compromise: AzureActivity connector must be configured via Azure Monitor diagnostic settings forwarding to the Sentinel workspace; absence of this connector means the table is empty.
- The Com - Bulk Azure Resource Operations Following Risky Sign-In Indicating Extortion Precursor: AzureActivity connector must be configured via Azure Monitor diagnostic settings forwarding to the Sentinel workspace; absence of this connector means the table is empty.

**Shared-table notes:**
- DeviceProcessEvents: shared by Rekoobe Linux Backdoor - Suspicious Binary Execution with SELinux Context Modification; NemesIIS Exploitation - IIS Worker Process Spawning Unexpected Child Shell; PHP2Shell Webshell - PHP Interpreter Spawning OS Command Interpreter
- SigninLogs: shared by The Com - Cloud Lateral Movement via Cross-Resource Azure Activity After Identity Compromise; The Com - Bulk Azure Resource Operations Following Risky Sign-In Indicating Extortion Precursor
- AzureActivity: shared by The Com - Cloud Lateral Movement via Cross-Resource Azure Activity After Identity Compromise; The Com - Bulk Azure Resource Operations Following Risky Sign-In Indicating Extortion Precursor

### Sequenced Deployment Plan

1. Start with production candidates that have no gate-level blockers: NemesIIS Exploitation - IIS Worker Process Spawning Unexpected Child Shell; PHP2Shell Webshell - PHP Interpreter Spawning OS Command Interpreter.
2. Resolve environment-mapping detections next: Rekoobe Linux Backdoor - Suspicious Binary Execution with SELinux Context Modification; The Com - Cloud Lateral Movement via Cross-Resource Azure Activity After Identity Compromise; The Com - Bulk Azure Resource Operations Following Risky Sign-In Indicating Extortion Precursor.

### Hunting Agenda and Promotion Criteria

- Rekoobe Linux Backdoor - Suspicious Binary Execution with SELinux Context Modification: Defender for Endpoint file-event coverage must be confirmed on the target host population.; baseline expected benign activity and define an alert-volume threshold.
- The Com - Cloud Lateral Movement via Cross-Resource Azure Activity After Identity Compromise: Entra ID P2 is required for RiskLevelDuringSignIn-based identity-risk detections.; baseline expected benign activity and define an alert-volume threshold; prove correlation keys join correctly on real tenant telemetry.
- The Com - Bulk Azure Resource Operations Following Risky Sign-In Indicating Extortion Precursor: Entra ID P2 is required for RiskLevelDuringSignIn-based identity-risk detections.; baseline expected benign activity and define an alert-volume threshold; prove correlation keys join correctly on real tenant telemetry.

### Unique Blind Spot Callout

This run exposes an identity-risk licensing blind spot: detections using RiskLevelDuringSignIn lose fidelity in tenants without Entra ID P2 risk enrichment.

<br/>
---
<br/>

_Generated by DevSecOpsDadAttack threat intelligence and detection engineering. Validate detections before deployment._
