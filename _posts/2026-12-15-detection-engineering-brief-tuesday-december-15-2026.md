---
layout: post
title: "Detection Engineering Brief - Tuesday, December 15, 2026"
subtitle: "Threat intelligence translated into detection engineering action."
date: 2026-12-15
author: DevSecOpsDad
tags:
  - detection-engineering
  - kql
  - email
  - endpoint
  - Stealer
  - Silver Fox
  - ValleyRAT
  - T1566
  - T1566.001
  - T1204
  - T1204.002
  - T1547
  - T1547.001
  - T1555
  - T1071
  - T1095
---

## Detection Engineering Summary

This brief produced 4 detection candidates.

1 production candidate, 2 hunting-only, 1 require environment mapping, and 0 rejected.

4 detections include KQL. 4 include ATT&CK mappings. 4 include triage guidance.

Search metadata extracted for this run includes: email, endpoint, Stealer, Silver Fox, ValleyRAT, T1566, T1566.001, T1204, T1204.002, T1547, T1547.001, T1555, T1071, T1095.

No explicit IOCs were preserved for this run.

Deployment blockers or scheduling gates were identified for: HTML Attachment Phishing with Bonus-Themed Lure Delivering Credential-Stealing Kit; Trusted Updater Process Spawning Credential-Access Child Process or Writing to Credential Store Paths; ValleyRAT Behavioral Indicators: Persistence Mechanism Creation and Outbound C2 Network Activity.

Detection candidates were derived from recent cybersecurity reporting, operational threat research, RSS intelligence feeds, and related detection engineering sources.

<br/>
---
<br/>

## Detection 1: HTML Attachment Phishing with Bonus-Themed Lure Delivering Credential-Stealing Kit

### Detection Opportunity

Phishing email with bonus-themed subject delivered an HTML attachment containing an embedded credential-stealing kit, with no binary payload — the kit was entirely within the HTML file.

### Intelligence Context

- SANS ISC: Multiple Stages Phishing with Lure Stored in an HTML <div>, (Mon, Dec 14th) — [https://isc.sans.edu/diary/rss/33622](https://isc.sans.edu/diary/rss/33622)
  - Context: Attackers sent a phishing email themed as a December salary bonus. The email carried an HTML attachment that contained no binary malware but embedded a full credential-stealing kit within the HTML structure, specifically within a div element. This multi-stage approach is designed to evade attachment-based scanning.

### Search Metadata

- CVEs: Not specified
- Threat actors: Not specified
- ATT&CK tags: T1566, T1566.001
- Products: Not specified
- Platforms: email, endpoint
- Malware: Not specified
- Tools: Not specified
- Search tags: email, endpoint, T1566, T1566.001

### Relevant IOCs

No explicit IOCs were preserved for this detection.

### Metadata

- Readiness: requires environment mapping
- Platform: Microsoft Sentinel
- Analytic type: scheduled_rule
- Severity recommendation: high
- MITRE ATT&CK: Initial Access: T1566 Phishing/ T1566.001 Spearphishing Attachment (high)

### Deployment Gates

- Defender for Endpoint file-event coverage must be confirmed on the target host population.

**Required telemetry:**
- OfficeActivity, DeviceFileEvents

### KQL

```kql
let BonusPhishEmails = OfficeActivity
| where TimeGenerated > ago(7d)
| where Operation == "MessageReceived"
| where Subject matches regex @"(?i)(salaris|salary|bonus|loon|vergoeding)"
| where AttachmentCount >= 1
| extend SenderDomain = tostring(split(SenderAddress, "@")[1])
| where SenderDomain !endswith ".internal"
| project EmailTime = TimeGenerated, RecipientAddress, SenderAddress, SenderDomain, Subject;
let UPNToDevice = IdentityInfo
| where TimeGenerated > ago(7d)
| where isnotempty(AccountUpn) and isnotempty(OnPremisesSid)
| summarize DeviceName = take_any(AccountDisplayName) by AccountUpn
| project RecipientAddress = tolower(AccountUpn), DeviceName;
let HTMLDrops = DeviceFileEvents
| where TimeGenerated > ago(7d)
| where FileExtension =~ "html" or FileExtension =~ "htm"
| where InitiatingProcessFileName in~ ("outlook.exe", "thunderbird.exe", "msedge.exe", "chrome.exe", "firefox.exe")
| where FolderPath has_any ("Downloads", "Temp", "AppData")
| project FileDropTime = TimeGenerated, DeviceName, FileName, FolderPath, InitiatingProcessFileName;
BonusPhishEmails
| extend RecipientAddressLower = tolower(RecipientAddress)
| join kind=inner (UPNToDevice) on $left.RecipientAddressLower == $right.RecipientAddress
| join kind=inner (HTMLDrops) on DeviceName
| where FileDropTime between (EmailTime .. (EmailTime + 30m))
| project EmailTime, FileDropTime, RecipientAddress, SenderAddress, SenderDomain, Subject, DeviceName, FileName, FolderPath, InitiatingProcessFileName
| order by EmailTime desc
```

### False Positives / Tuning / Risks / Caveats

**Expected false positives:**
- Legitimate HR or payroll emails with bonus-themed subjects during annual compensation cycles will match the subject regex.
- Users who download HTML files from browsers shortly after receiving any email will produce correlated hits if the subject happens to match.
- Shared device environments where DeviceName does not map 1:1 to a single recipient will produce cross-user false positives.

**Tuning notes:**
- Replace the IdentityInfo join with a watchlist mapping UPNs to device hostnames if IdentityInfo does not reliably populate DeviceName in the target workspace.
- Expand or restrict the subject regex to match regional language variants relevant to the monitored user population.
- Add known legitimate HR and payroll sender addresses to an exclusion filter to reduce false positives during compensation cycles.

**Risks / caveats:**
- RecipientAddress in OfficeActivity is a UPN (user@domain.com); DeviceName in DeviceFileEvents is a hostname. These fields do not share a common value and the join as written will return zero results. An intermediate identity-to-device mapping is required — for example joining through IdentityInfo on AccountUPN to resolve DeviceName, or through a watchlist.
- OfficeActivity MessageReceived events require Unified Audit Logging to be enabled in Exchange Online and the OfficeActivity connector to be configured in Sentinel. AttachmentCount field availability depends on the audit log schema version in use.
- DeviceFileEvents requires Microsoft Defender for Endpoint onboarding for the devices in scope.
- IdentityInfo.AccountDisplayName is not a reliable DeviceName proxy. This join approach requires validation against the actual IdentityInfo schema in the target workspace. A dedicated UPN-to-hostname watchlist is the more reliable resolution path.

### Triage Runbook

**First 15 minutes:**
- Validate the sender domain, recipient, subject, and attachment details against known HR/payroll communications and check whether the message was delivered externally or spoofed.
- Check the recipient endpoint for recent HTML file creation or opening activity in Downloads, Temp, or AppData within 30 minutes of email receipt.
- Determine whether the user interacted with the attachment, opened a browser from the HTML file, or reported credential prompts after opening the email.
- Look for follow-on signs of compromise such as unusual sign-in attempts, mailbox rule changes, or additional suspicious emails sent from the recipient account.

**Evidence to collect:**
- Email headers, sender address/domain, subject, recipient, attachment name/type, and delivery timestamp.
- Endpoint file creation/opening evidence for the HTML attachment and the parent process that wrote or opened it.
- User sign-in logs around the alert window, including unusual geolocation, MFA prompts, or impossible travel.
- Any browser history or process evidence showing the HTML file launched a browser or loaded remote content.

**Pivot points:**
- OfficeActivity for related MessageReceived events and other messages from the same sender domain.
- DeviceFileEvents for HTML/HTM file drops in Downloads, Temp, or AppData on the recipient device.
- SigninLogs or equivalent identity logs for suspicious authentication activity after the email was received.
- DeviceProcessEvents for browser or mail client activity tied to the file open event.

**Benign explanations:**
- Legitimate HR, payroll, or finance bonus communications during compensation cycles.
- Third-party payroll providers sending HTML pay slips or benefit notices.
- Users downloading benign HTML files from email or browser shortly after receiving unrelated mail.

**Escalation criteria:**
- The recipient opened the HTML attachment and then entered credentials into a page or form launched from the file.
- The same account shows suspicious sign-in activity, MFA fatigue prompts, or mailbox rule creation after the email.
- Multiple recipients received the same lure from the same sender domain or infrastructure.
- The HTML attachment or related browser activity leads to additional malicious downloads or process execution.

**Containment actions:**
- Quarantine the email and remove it from other mailboxes if the message is confirmed malicious.
- Disable or reset the affected user account if there is evidence of credential submission or suspicious sign-in activity.
- Block the sender domain/address and any discovered follow-on URLs at email and web controls.
- Isolate the endpoint if the HTML attachment triggered additional malicious execution or payload retrieval.

**Closure criteria:**
- The email is confirmed to be a legitimate HR/payroll communication and no suspicious endpoint or identity activity is found.
- The attachment was not opened, or it was opened without any credential submission, malicious process activity, or follow-on indicators.
- No additional recipients, sign-ins, mailbox changes, or endpoint artifacts indicate compromise.
- Any observed activity is fully explained by approved business communications and documented allowlisting is in place.

<br/>
---
<br/>

## Detection 2: Bonus-Themed Phishing Email with HTML Attachment Received via Exchange Online

### Detection Opportunity

Inbound email with a December salary bonus subject line carrying an HTML attachment, used as the delivery mechanism for an embedded credential-stealing kit.

### Intelligence Context

- SANS ISC: Multiple Stages Phishing with Lure Stored in an HTML <div>, (Mon, Dec 14th) — [https://isc.sans.edu/diary/rss/33622](https://isc.sans.edu/diary/rss/33622)
  - Context: The phishing campaign used a December Salaris Bonus subject theme with an HTML attachment. The attachment contained no binary but embedded a credential-stealing kit in HTML div elements, making it a pure HTML smuggling variant designed to bypass binary-based email filters.

### Search Metadata

- CVEs: Not specified
- Threat actors: Not specified
- ATT&CK tags: T1566, T1566.001
- Products: Not specified
- Platforms: email, endpoint
- Malware: Not specified
- Tools: Not specified
- Search tags: email, endpoint, T1566, T1566.001

### Relevant IOCs

No explicit IOCs were preserved for this detection.

### Metadata

- Readiness: production candidate
- Platform: Microsoft Sentinel
- Analytic type: scheduled_rule
- Severity recommendation: medium
- MITRE ATT&CK: Initial Access: T1566 Phishing/ T1566.001 Spearphishing Attachment (high)

### Deployment Gates

- No gate-level deployment blockers identified.

**Required telemetry:**
- OfficeActivity

### KQL

```kql
OfficeActivity
| where TimeGenerated > ago(7d)
| where Operation == "MessageReceived"
| where isnotempty(Subject)
| where Subject matches regex @"(?i)(salaris|salary|bonus|december.{0,10}(pay|loon|vergoeding))"
| where AttachmentCount >= 1
| extend SenderDomain = tostring(split(SenderAddress, "@")[1])
| where isnotempty(SenderDomain)
| where SenderDomain !endswith ".internal"
| project TimeGenerated, SenderAddress, SenderDomain, RecipientAddress, Subject, AttachmentCount
```

### False Positives / Tuning / Risks / Caveats

**Expected false positives:**
- Legitimate HR, payroll, or finance emails with bonus or salary subjects during annual compensation periods will match.
- Third-party payroll service providers sending HTML-attached pay slips will match if their sender domain is external.
- Recruitment or job offer emails referencing salary expectations may match the regex.

**Tuning notes:**
- Add known legitimate HR and payroll sender addresses or domains to an exclusion filter before scheduling to reduce noise during compensation cycles.
- Narrow the subject regex to the specific language variants observed in the monitored user population to reduce noise.
- If OfficeActivity exposes attachment file names, add a filter for .html or .htm attachment names to increase specificity to the HTML smuggling variant.

**Risks / caveats:**
- OfficeActivity MessageReceived events require Unified Audit Logging to be enabled in Exchange Online and the Microsoft 365 (Office 365) connector to be active in Sentinel. If UAL is not enabled, this query returns no results.
- The Subject and AttachmentCount fields are not guaranteed to be populated in all Exchange Online audit log configurations — verify field availability in the target tenant before scheduling.
- The external sender exclusion uses a static .internal suffix. Organizations using other internal domain suffixes must update this filter to match their actual domain naming convention.
- High false positive volume is expected during annual bonus seasons without an allowlist of known legitimate HR and payroll sender addresses.

### Triage Runbook

**First 15 minutes:**
- Review the sender domain, subject wording, recipient, and attachment presence for alignment with known internal payroll or HR patterns.
- Check whether the sender is external and whether the message was sent to one user or multiple users.
- Confirm whether the attachment is HTML/HTM and whether the recipient has a history of receiving similar messages from this sender.
- Assess whether the recipient has interacted with the message or reported any suspicious prompts after receipt.

**Evidence to collect:**
- Email metadata including sender, recipient, subject, timestamp, and attachment count.
- Message headers and authentication results if available, including SPF/DKIM/DMARC outcomes.
- Any available attachment name/type details and whether the message was forwarded to others.
- User report details or endpoint evidence showing the attachment was opened.

**Pivot points:**
- OfficeActivity for other MessageReceived events from the same sender or with similar subject patterns.
- OfficeActivity or mail trace data for additional recipients of the same message.
- SigninLogs for the recipient account if the message was opened and credentials may have been entered.
- DeviceFileEvents and DeviceProcessEvents for HTML file creation/opening on the recipient endpoint.

**Benign explanations:**
- Annual bonus, salary, or payroll communications from legitimate HR or finance teams.
- External payroll service providers sending pay-related notices with HTML attachments.
- Recruitment or compensation-related correspondence that uses bonus or salary language.
- Internal testing or awareness campaigns that intentionally use phishing-like lures.

**Escalation criteria:**
- The sender is spoofed, newly registered, or otherwise inconsistent with known business communications.
- The recipient opened the attachment and there are signs of credential submission or suspicious sign-in activity.
- The same message was delivered to multiple users or multiple similar messages were observed in a short period.
- The attachment or follow-on activity leads to browser launches, file drops, or additional suspicious processes.

**Containment actions:**
- Quarantine the message and remove it from other mailboxes if confirmed malicious.
- Block the sender domain/address if it is not a legitimate business partner.
- Reset credentials or enforce MFA reauthentication if the user interacted with the lure and suspicious sign-in activity is observed.
- Notify users who received the same message if campaign spread is confirmed.

**Closure criteria:**
- The message is verified as legitimate business mail from an approved sender and no suspicious follow-on activity exists.
- The attachment was not opened and no identity or endpoint indicators suggest compromise.
- The alert is attributable to an approved HR/payroll campaign and the sender is documented for allowlisting.
- No additional related messages or user reports indicate a broader phishing campaign.

<br/>
---
<br/>

## Detection 3: Trusted Updater Process Spawning Credential-Access Child Process or Writing to Credential Store Paths

### Detection Opportunity

A trusted diagnostic software updater process was abused to deliver a credential-stealing malware payload, observable as an anomalous child process spawn or file write to credential-sensitive paths from an updater-category parent.

### Intelligence Context

- Microsoft Security Blog: Agentic offensive framework used in software supply chain attack affecting hundreds — [https://www.microsoft.com/en-us/security/blog/2026/12/14/agentic-offensive-framework-used-software-supply-chain-attack-affecting-hundreds/](https://www.microsoft.com/en-us/security/blog/2026/12/14/agentic-offensive-framework-used-software-supply-chain-attack-affecting-hundreds/)
  - Context: A trusted diagnostic software updater was weaponized as the delivery mechanism for a credential-stealing malware payload as part of a software supply chain attack. The updater's trusted status was exploited to bypass controls, with the stealer delivered as a child process or dropped file from the updater process.

### Search Metadata

- CVEs: Not specified
- Threat actors: Not specified
- ATT&CK tags: T1204, T1204.002, T1547, T1547.001, T1555
- Products: Not specified
- Platforms: Not specified
- Malware: Stealer
- Tools: Not specified
- Search tags: Stealer, T1204, T1204.002, T1547, T1547.001, T1555

### Relevant IOCs

No explicit IOCs were preserved for this detection.

### Metadata

- Readiness: hunting-only
- Platform: Defender XDR
- Analytic type: hunting
- Severity recommendation: high
- MITRE ATT&CK: Execution: T1204 User Execution/ T1204.002 Malicious File (low); Persistence: T1547 Boot or Logon Autostart Execution/ T1547.001 Registry Run Keys / Startup Folder (medium); Credential Access: T1555 Credentials from Password Stores (low)

### Deployment Gates

- Do not schedule yet; validate as an analyst-led hunt first.

**Required telemetry:**
- DeviceProcessEvents, DeviceFileEvents, DeviceNetworkEvents

### KQL

```kql
let UpdaterSpawnedProcesses = DeviceProcessEvents
| where Timestamp > ago(7d)
| where InitiatingProcessFileName matches regex @"(?i)(updat|diagnos|patch|setup|install)"
| where FileName in~ ("cmd.exe", "powershell.exe", "wscript.exe", "cscript.exe", "mshta.exe", "rundll32.exe", "regsvr32.exe")
    or ProcessCommandLine has_any ("lsass", "credential", "vault", "wallet", "login data", "cookies")
| project EventTime = Timestamp, DeviceId, DeviceName, InitiatingProcessFileName, ChildProcessOrFile = FileName, CommandLineOrPath = ProcessCommandLine, EventType = "ProcessSpawn";
let UpdaterFileDrops = DeviceFileEvents
| where Timestamp > ago(7d)
| where InitiatingProcessFileName matches regex @"(?i)(updat|diagnos|patch|setup|install)"
| where FolderPath has_any ("Temp", "AppData", "ProgramData", "Users")
| where FileName endswith ".exe" or FileName endswith ".dll" or FileName endswith ".ps1"
| project EventTime = Timestamp, DeviceId, DeviceName, InitiatingProcessFileName, ChildProcessOrFile = FileName, CommandLineOrPath = FolderPath, EventType = "FileDrop";
let AllUpdaterEvents = UpdaterSpawnedProcesses
| union UpdaterFileDrops;
let UpdaterNetworkEvents = DeviceNetworkEvents
| where Timestamp > ago(7d)
| where InitiatingProcessFileName matches regex @"(?i)(updat|diagnos|patch|setup|install)"
| where not(ipv4_is_private(RemoteIP))
| where isempty(RemoteUrl) or (RemoteUrl !has ".microsoft.com" and RemoteUrl !has ".windowsupdate.com")
| project NetTime = Timestamp, DeviceId, InitiatingProcessFileName, RemoteIP, RemotePort, RemoteUrl;
AllUpdaterEvents
| join kind=leftouter (UpdaterNetworkEvents) on DeviceId, InitiatingProcessFileName
| where isempty(NetTime) or NetTime between (EventTime .. (EventTime + 30m))
| project EventTime, EventType, DeviceName, InitiatingProcessFileName, ChildProcessOrFile, CommandLineOrPath, RemoteIP, RemotePort, RemoteUrl
| order by EventTime desc
```

### False Positives / Tuning / Risks / Caveats

**Expected false positives:**
- Legitimate software management platforms (SCCM, Intune, PDQ, Chocolatey) with updater or setup in their process names will match the parent process pattern.
- Developer workstations running build or install scripts from AppData or Temp paths will generate file drop hits.
- Enterprise software with legitimate outbound update traffic to non-Microsoft domains will generate network hits.

**Tuning notes:**
- After running over 14 days, extract distinct InitiatingProcessFileName values and add confirmed legitimate updater process names to an exclusion filter.
- Add additional trusted vendor update domains to the RemoteUrl exclusion if enterprise software generates hits against known-good infrastructure.
- Consider splitting the ProcessSpawn and FileDrop result sets into separate hunting queries to reduce result set complexity during initial triage.

**Risks / caveats:**
- RemoteUrl is not a standard field in DeviceNetworkEvents in Defender XDR advanced hunting. The standard fields are RemoteIP, RemotePort, RemoteIPType, and RemoteUrl may not be populated for all connection types. Queries relying on RemoteUrl for domain-based exclusions may silently fail to exclude known-good traffic if the field is empty.
- DeviceNetworkEvents requires Microsoft Defender for Endpoint onboarding and network inspection to be active on monitored devices.
- The parent process regex is intentionally broad and will match many legitimate software management tools. Baselining InitiatingProcessFileName values over 14 days before analyst review is strongly recommended.
- RemoteUrl may be empty for many network events in DeviceNetworkEvents, causing the domain-based exclusion to silently not apply. RemoteIP-based filtering is the primary exclusion mechanism.

### Triage Runbook

**First 15 minutes:**
- Identify the parent updater process, its path, signer, and whether it is a known enterprise software updater or an unexpected binary.
- Review the child process name and command line for LOLBins, scripting engines, or credential-store targeting keywords.
- Check whether the updater wrote executable or script files into user-writable paths such as Temp, AppData, ProgramData, or Users\Public.
- Look for concurrent outbound network activity from the same device and process around the alert time.

**Evidence to collect:**
- Process tree showing the updater parent, child process, command line, and execution path.
- File creation or modification evidence for dropped executables, DLLs, or scripts in user-writable locations.
- Network connections from the same device and process, including remote IP, port, and destination reputation.
- Any persistence artifacts such as scheduled tasks, Run keys, startup folder entries, or new services created near the alert time.

**Pivot points:**
- DeviceProcessEvents for the parent updater, child process tree, and any schtasks or reg add activity.
- DeviceFileEvents for files written by the updater or its child processes.
- DeviceNetworkEvents for outbound connections from the same device and initiating process.
- DeviceRegistryEvents or scheduled task telemetry if available for persistence confirmation.

**Benign explanations:**
- Legitimate software management tools such as SCCM, Intune, PDQ, or vendor updaters.
- Developer or IT tooling that installs or updates software from user-writable paths.
- Approved installers that spawn scripting engines or helper processes during normal setup.
- Enterprise software that writes temporary files before cleanup and makes outbound update checks.

**Escalation criteria:**
- The updater is unsigned, unexpected, or not associated with approved software on the endpoint.
- The child process is a scripting engine, credential-dumping tool, or LOLBin with suspicious command-line arguments.
- Files are dropped into user-writable paths and followed by persistence creation or suspicious outbound connections.
- Multiple endpoints show the same updater behavior or the updater is tied to a known malicious campaign.

**Containment actions:**
- Isolate the endpoint if malicious child execution, persistence, or credential-store access is confirmed.
- Terminate the suspicious process tree and quarantine any dropped files if the activity is clearly malicious.
- Block the updater binary or associated hash through endpoint controls if it is not a legitimate enterprise tool.
- Reset affected credentials if there is evidence of credential-store access or token theft.

**Closure criteria:**
- The updater is verified as legitimate, signed, and consistent with approved software deployment behavior.
- No suspicious child process, dropped file, persistence, or outbound C2 activity is confirmed.
- The observed file writes and process launches are explained by a known installer or updater workflow.
- Any suspicious artifacts are removed and no additional endpoints show the same behavior.

<br/>
---
<br/>

## Detection 4: ValleyRAT Behavioral Indicators: Persistence Mechanism Creation and Outbound C2 Network Activity

### Detection Opportunity

ValleyRAT RAT deployed as a payload in an attack chain, exhibiting persistence via scheduled tasks or registry run key modifications and establishing outbound network connections consistent with C2 communication.

### Intelligence Context

- Securelist: Tracking Silver Fox in Belarus: from messenger phishing to ValleyRAT — [https://securelist.com/tr/valleyrat-targets-belarus/122281/](https://securelist.com/tr/valleyrat-targets-belarus/122281/)
  - Context: Silver Fox deployed ValleyRAT as the final payload in an attack chain initiated via messenger phishing against a Belarusian organization. ValleyRAT is a known RAT family with documented persistence and C2 behaviors. Detection focuses on post-deployment behavioral patterns including persistence registration and outbound C2 connections from processes dropped in user-writable locations.

### Search Metadata

- CVEs: Not specified
- Threat actors: Silver Fox
- ATT&CK tags: T1547, T1547.001, T1071, T1095
- Products: Not specified
- Platforms: Not specified
- Malware: ValleyRAT
- Tools: Not specified
- Search tags: Silver Fox, ValleyRAT, T1547, T1547.001, T1071, T1095

### Relevant IOCs

No explicit IOCs were preserved for this detection.

### Metadata

- Readiness: hunting-only
- Platform: Defender XDR
- Analytic type: hunting
- Severity recommendation: high
- MITRE ATT&CK: Persistence: T1547 Boot or Logon Autostart Execution/ T1547.001 Registry Run Keys / Startup Folder (high); Command and Control: T1071 Application Layer Protocol (low); Command and Control: T1095 Non-Application Layer Protocol (low)

### Deployment Gates

- Do not schedule yet; validate as an analyst-led hunt first.

**Required telemetry:**
- DeviceProcessEvents, DeviceNetworkEvents

### KQL

```kql
let SuspiciousExecPaths = DeviceProcessEvents
| where Timestamp > ago(14d)
| where FolderPath has_any ("AppData", "Temp", "ProgramData", "Users\\Public")
| where FileName !in~ ("MicrosoftEdgeUpdate.exe", "OneDriveSetup.exe")
| project ExecTime = Timestamp, DeviceId, DeviceName, FileName, FolderPath, ProcessCommandLine, AccountName;
let PersistenceActivity = DeviceProcessEvents
| where Timestamp > ago(14d)
| where (ProcessCommandLine has "schtasks" and ProcessCommandLine has "/create")
    or (ProcessCommandLine has "reg add" and ProcessCommandLine has_any ("CurrentVersion\\Run", "CurrentVersion\\RunOnce"))
| project PersistTime = Timestamp, DeviceId, PersistCmd = ProcessCommandLine;
let C2Network = DeviceNetworkEvents
| where Timestamp > ago(14d)
| where isnotempty(RemoteIP)
| where RemotePort !in (80, 443, 53, 8080)
| where not(ipv4_is_private(RemoteIP))
| project NetTime = Timestamp, DeviceId, RemoteIP, RemotePort, C2ProcessName = InitiatingProcessFileName;
SuspiciousExecPaths
| join kind=inner (PersistenceActivity) on DeviceId
| where PersistTime between (ExecTime .. (ExecTime + 10m))
| join kind=inner (C2Network) on DeviceId
| where NetTime between (ExecTime .. (ExecTime + 30m))
| project ExecTime, DeviceName, AccountName, FileName, FolderPath, ProcessCommandLine, PersistCmd, RemoteIP, RemotePort, C2ProcessName
| order by ExecTime desc
```

### False Positives / Tuning / Risks / Caveats

**Expected false positives:**
- Software installers and update agents executing from AppData or Temp paths that also register scheduled tasks for update checks will match all three signals.
- Developer tools that run from user-writable paths and make outbound connections on non-standard ports will generate hits.
- Enterprise software deployment tools that write to ProgramData and register scheduled tasks will match the persistence signal.

**Tuning notes:**
- Run over 14 days and extract distinct FileName values from SuspiciousExecPaths results to identify legitimate software for exclusion before scheduling.
- Extend the C2 port exclusion list to include additional known-legitimate high ports used by enterprise software in the monitored environment.
- Consider relaxing the three-way inner join to a two-way join (execution path plus either persistence or C2) to improve recall at the cost of increased false positive volume during initial hunting.

**Risks / caveats:**
- ipv4_is_private() is a standard KQL function supported in Defender XDR advanced hunting and Sentinel. No schema risk.
- DeviceNetworkEvents requires Microsoft Defender for Endpoint onboarding and network telemetry collection to be active. RemotePort and RemoteIP field availability depends on the network inspection configuration on monitored endpoints.
- No ValleyRAT-specific file hashes, mutex names, or C2 indicators are incorporated. The query detects behavioral patterns consistent with ValleyRAT but will also match other malware families and legitimate software with similar behavioral profiles.
- The three-way inner join requires all three signals to occur on the same DeviceId within the specified time windows. Attackers who stagger their activity beyond these windows will evade detection.

### Triage Runbook

**First 15 minutes:**
- Review the process execution path, parent process, and account context to determine whether the binary ran from a user-writable location.
- Inspect the persistence command line for explicit scheduled task creation or registry Run/RunOnce modification.
- Correlate the suspicious execution with outbound network connections to non-private IPs on non-standard ports.
- Check whether the device shows additional post-execution activity such as credential theft, lateral movement, or repeated beaconing.

**Evidence to collect:**
- Process tree and command lines for the initial execution and persistence action.
- Network telemetry showing remote IPs, ports, and timing relative to the execution event.
- File path and hash of the suspicious executable, plus any dropped files in Temp, AppData, ProgramData, or Users\Public.
- Any registry, scheduled task, or startup folder artifacts created by the process.

**Pivot points:**
- DeviceProcessEvents for related execution, schtasks, reg add, and child process activity.
- DeviceNetworkEvents for repeated outbound connections from the same device and initiating process.
- DeviceFileEvents for dropped payloads in user-writable paths.
- DeviceRegistryEvents or task creation telemetry for persistence confirmation.

**Benign explanations:**
- Legitimate software installers or update agents that run from user-writable paths and create scheduled tasks.
- Developer tools or admin scripts that make outbound connections on non-standard ports.
- Enterprise deployment tools that write to ProgramData and register startup or scheduled task entries.
- Remote administration or monitoring tools that resemble RAT-like behavior but are approved in the environment.

**Escalation criteria:**
- Persistence is confirmed and the outbound traffic is not attributable to an approved application or management tool.
- The process originates from a suspicious user-writable path and is not signed or is newly observed in the environment.
- The device shows repeated beaconing, additional suspicious child processes, or evidence of credential theft.
- Multiple hosts or user accounts exhibit the same persistence and network pattern.

**Containment actions:**
- Isolate the host from the network if persistence and suspicious C2 are confirmed.
- Terminate the malicious process tree and remove the persistence mechanism if safe to do so.
- Block the remote IPs and any related domains at network controls if they are confirmed malicious.
- Reset credentials for the affected user and any accounts used on the host if compromise is suspected.

**Closure criteria:**
- The persistence and network activity are fully explained by an approved application or management tool.
- No malicious payload, repeated beaconing, or additional post-execution activity is found.
- The suspicious process path, command line, and network destinations are documented as benign and allowlisted if appropriate.
- No other endpoints show the same behavioral pattern after scoping.

<br/>
---
<br/>

## Recommended Next Actions

### Pre-Deployment Checklist by Dependency Type

**Other deployment dependency:**
- HTML Attachment Phishing with Bonus-Themed Lure Delivering Credential-Stealing Kit: Defender for Endpoint file-event coverage must be confirmed on the target host population.

**Schema / correlation keys:**
- Trusted Updater Process Spawning Credential-Access Child Process or Writing to Credential Store Paths: Do not schedule yet; validate as an analyst-led hunt first.
- ValleyRAT Behavioral Indicators: Persistence Mechanism Creation and Outbound C2 Network Activity: Do not schedule yet; validate as an analyst-led hunt first.

**Shared-table notes:**
- OfficeActivity: shared by HTML Attachment Phishing with Bonus-Themed Lure Delivering Credential-Stealing Kit; Bonus-Themed Phishing Email with HTML Attachment Received via Exchange Online
- DeviceFileEvents: shared by HTML Attachment Phishing with Bonus-Themed Lure Delivering Credential-Stealing Kit; Trusted Updater Process Spawning Credential-Access Child Process or Writing to Credential Store Paths
- DeviceProcessEvents: shared by Trusted Updater Process Spawning Credential-Access Child Process or Writing to Credential Store Paths; ValleyRAT Behavioral Indicators: Persistence Mechanism Creation and Outbound C2 Network Activity
- DeviceNetworkEvents: shared by Trusted Updater Process Spawning Credential-Access Child Process or Writing to Credential Store Paths; ValleyRAT Behavioral Indicators: Persistence Mechanism Creation and Outbound C2 Network Activity

### Sequenced Deployment Plan

1. Start with production candidates that have no gate-level blockers: Bonus-Themed Phishing Email with HTML Attachment Received via Exchange Online.
2. Resolve environment-mapping detections next: HTML Attachment Phishing with Bonus-Themed Lure Delivering Credential-Stealing Kit.
3. Keep hunting-only detections in analyst-led mode until their promotion criteria are met: Trusted Updater Process Spawning Credential-Access Child Process or Writing to Credential Store Paths; ValleyRAT Behavioral Indicators: Persistence Mechanism Creation and Outbound C2 Network Activity.

### Hunting Agenda and Promotion Criteria

- Trusted Updater Process Spawning Credential-Access Child Process or Writing to Credential Store Paths: Do not schedule yet; validate as an analyst-led hunt first.; prove correlation keys join correctly on real tenant telemetry.
- ValleyRAT Behavioral Indicators: Persistence Mechanism Creation and Outbound C2 Network Activity: Do not schedule yet; validate as an analyst-led hunt first.; baseline expected benign activity and define an alert-volume threshold; prove correlation keys join correctly on real tenant telemetry.
- HTML Attachment Phishing with Bonus-Themed Lure Delivering Credential-Stealing Kit: Defender for Endpoint file-event coverage must be confirmed on the target host population.; baseline expected benign activity and define an alert-volume threshold; prove correlation keys join correctly on real tenant telemetry.

### Unique Blind Spot Callout

No unique blind spot was isolated beyond the detection-specific gates above.

<br/>
---
<br/>

_Generated by DevSecOpsDadAttack threat intelligence and detection engineering. Validate detections before deployment._
