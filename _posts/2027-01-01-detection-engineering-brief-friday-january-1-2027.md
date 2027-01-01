---
layout: post
title: "Detection Engineering Brief - Friday, January 1, 2027"
subtitle: "Threat intelligence translated into detection engineering action."
date: 2027-01-01
author: DevSecOpsDad
tags:
  - detection-engineering
  - kql
  - ScreenConnect
  - AnyDesk
  - Windows
  - Linux
  - macOS
  - KATA
  - Web servers
  - T1059
  - T1059.001
  - T1071
  - T1071.001
  - T1090
  - T1090.001
  - T1102
  - T1102.001
  - T1190
  - T1595
  - T1595.002
---

## Detection Engineering Summary

This brief produced 5 detection candidates.

2 production candidates, 2 hunting-only, 1 require environment mapping, and 0 rejected.

5 detections include KQL. 5 include ATT&CK mappings. 5 include triage guidance.

Search metadata extracted for this run includes: ScreenConnect, AnyDesk, Windows, Linux, macOS, KATA, Web servers, T1059, T1059.001, T1071, T1071.001, T1090, T1090.001, T1102, T1102.001, T1190, T1595, T1595.002.

No explicit IOCs were preserved for this run.

Deployment blockers or scheduling gates were identified for: Unauthorized RMM Tool Execution Outside Managed Software Inventory; Non-Browser Process Connecting to Blockchain RPC Endpoints for C2 Retrieval; High-Volume ToolShell-Pattern HTTP Requests from Single Source IP Against Web Services.

Detection candidates were derived from recent cybersecurity reporting, operational threat research, RSS intelligence feeds, and related detection engineering sources.

<br/>
---
<br/>

## Detection 1: RMM Tool Spawning Suspicious Child Processes

### Detection Opportunity

ScreenConnect or AnyDesk spawning interpreter processes (cmd.exe, powershell.exe, mshta.exe) with encoded or obfuscated command lines, indicative of malware deployment via abused RMM tooling.

### Intelligence Context

- Unit 42: Abuse With RMMs: The Needle in a Haystack — [https://unit42.paloaltonetworks.com/rmm-abuse-threat-hunting/](https://unit42.paloaltonetworks.com/rmm-abuse-threat-hunting/)
  - Context: Unit 42 reporting identified attackers exploiting legitimate RMM tools including ScreenConnect and AnyDesk to deploy malware, with suspicious child process spawning (cmd.exe, powershell.exe, mshta.exe) as a key indicator of malicious use versus legitimate admin activity.

### Search Metadata

- CVEs: Not specified
- Threat actors: Not specified
- ATT&CK tags: T1059, T1059.001
- Products: ScreenConnect, AnyDesk
- Platforms: Windows
- Malware: Not specified
- Tools: ScreenConnect, AnyDesk
- Search tags: ScreenConnect, AnyDesk, Windows, T1059, T1059.001

### Relevant IOCs

No explicit IOCs were preserved for this detection.

### Metadata

- Readiness: production candidate
- Platform: Defender XDR
- Analytic type: scheduled_rule
- Severity recommendation: high
- MITRE ATT&CK: Execution: T1059 Command and Scripting Interpreter/ T1059.001 PowerShell (low)

### Deployment Gates

- No gate-level deployment blockers identified.

**Required telemetry:**
- DeviceProcessEvents

### KQL

```kql
DeviceProcessEvents
| where Timestamp > ago(1d)
| where InitiatingProcessFileName has_any (
    "ScreenConnect.ClientService.exe",
    "ScreenConnect.WindowsClient.exe",
    "AnyDesk.exe"
)
| where FileName has_any (
    "cmd.exe",
    "powershell.exe",
    "mshta.exe",
    "wscript.exe",
    "cscript.exe"
)
| where ProcessCommandLine has_any (
    "-enc",
    "-EncodedCommand",
    "FromBase64String",
    "IEX",
    "Invoke-Expression",
    "DownloadString",
    "DownloadFile",
    "http",
    "bypass"
)
| project
    Timestamp,
    DeviceName,
    AccountName,
    InitiatingProcessAccountDomain,
    InitiatingProcessFileName,
    InitiatingProcessCommandLine,
    FileName,
    FolderPath,
    ProcessCommandLine
| order by Timestamp desc
```

### False Positives / Tuning / Risks / Caveats

**Expected false positives:**
- Legitimate IT helpdesk sessions where an admin runs PowerShell commands through ScreenConnect or AnyDesk.
- Automated software deployment scripts executed via RMM that use encoded PowerShell for packaging reasons.

**Tuning notes:**
- Add AccountName exclusions for documented IT admin accounts after reviewing initial alert volume.
- Add DeviceName exclusions for dedicated IT support workstations where RMM shell usage is expected.
- Consider adding InitiatingProcessParentFileName to detect cases where the RMM process itself was spawned by a suspicious parent.

**Risks / caveats:**
- Defender for Endpoint (Plan 2 or Microsoft 365 Defender) must be deployed and onboarded on Windows endpoints for DeviceProcessEvents to be populated.
- The http keyword in ProcessCommandLine is broad and may match benign administrative scripts that reference URLs in comments or log output.
- A 1-day lookback window may miss slow-burn intrusions; consider extending to 7d for initial deployment and tuning down after baselining.

### Triage Runbook

**First 15 minutes:**
- Confirm the parent process, child process, and command line on the alerting host; look for encoded PowerShell, mshta, cmd, wscript, or cscript launched from the RMM process.
- Check the account context and initiating account domain to determine whether the session belongs to a known IT/helpdesk user or an unexpected user/service account.
- Review recent process tree activity on the host for follow-on actions such as archive extraction, credential dumping, persistence creation, or additional script execution.
- Validate whether the device was in an approved remote support window or change ticket; if not, treat as suspicious and preserve evidence.

**Evidence to collect:**
- Full process tree for the RMM process and its children, including timestamps, command lines, and hashes.
- User/account details for the RMM session, including whether the account is privileged or a service account.
- Recent network connections and file writes from the same host around the alert time.
- Any related remote support logs, ticket references, or admin session records for the device.

**Pivot points:**
- DeviceProcessEvents filtered on the same DeviceId or DeviceName for 24 hours before and after the alert.
- DeviceNetworkEvents for the same host to identify outbound connections initiated by the child process.
- DeviceFileEvents or Advanced Hunting file activity to look for dropped payloads or staging artifacts.
- Identity and sign-in logs for the account used during the RMM session.

**Benign explanations:**
- A helpdesk technician legitimately used ScreenConnect or AnyDesk to run PowerShell during a support session.
- Automated software deployment or patching through an RMM agent used encoded PowerShell for packaging or download logic.
- A managed IT workstation routinely uses RMM tools for remote administration and scripting.

**Escalation criteria:**
- The child process command line is clearly malicious, obfuscated, or downloads payloads from the internet without a business justification.
- The RMM tool is present on a non-IT endpoint or used by an unexpected account outside normal support hours.
- You observe follow-on behaviors such as persistence, credential access, lateral movement, or malware execution.
- The device owner denies any support session and no approved change or ticket exists.

**Containment actions:**
- If malicious use is confirmed or strongly suspected, isolate the endpoint from the network.
- Disable or reset the involved account if it is not a known IT admin account or if compromise is suspected.
- Terminate the suspicious child process and, if necessary, the RMM session on the host.
- Preserve volatile evidence and notify endpoint response for deeper investigation.

**Closure criteria:**
- The activity is matched to a documented and approved support or deployment session.
- The child process and command line are confirmed benign and consistent with normal admin operations.
- No additional suspicious process, network, or file activity is found on the host.
- Any required allowlist or tuning decision is documented with the owning IT team.

<br/>
---
<br/>

## Detection 2: Unauthorized RMM Tool Execution Outside Managed Software Inventory

### Detection Opportunity

Execution of ScreenConnect or AnyDesk on devices where the tool is not part of the approved software inventory, indicating unauthorized or attacker-deployed RMM tooling.

### Intelligence Context

- Unit 42: Abuse With RMMs: The Needle in a Haystack — [https://unit42.paloaltonetworks.com/rmm-abuse-threat-hunting/](https://unit42.paloaltonetworks.com/rmm-abuse-threat-hunting/)
  - Context: Unit 42 reporting highlighted unauthorized installation and execution of RMM tools as a primary attack vector, with the challenge being distinguishing attacker-deployed instances from legitimate IT-managed deployments using software inventory context.

### Search Metadata

- CVEs: Not specified
- Threat actors: Not specified
- ATT&CK tags: T1059, T1059.001
- Products: ScreenConnect, AnyDesk
- Platforms: Windows
- Malware: Not specified
- Tools: ScreenConnect, AnyDesk
- Search tags: ScreenConnect, AnyDesk, Windows, T1059, T1059.001

### Relevant IOCs

No explicit IOCs were preserved for this detection.

### Metadata

- Readiness: hunting-only
- Platform: Defender XDR
- Analytic type: hunting
- Severity recommendation: high
- MITRE ATT&CK: Execution: T1059 Command and Scripting Interpreter/ T1059.001 PowerShell (low)

### Deployment Gates

- Do not schedule yet; validate as an analyst-led hunt first.

**Required telemetry:**
- DeviceProcessEvents

### KQL

```kql
let rmm_processes = dynamic([
    "ScreenConnect.ClientService.exe",
    "ScreenConnect.WindowsClient.exe",
    "ScreenConnect.WindowsBackstageShell.exe",
    "AnyDesk.exe"
]);
let managed_paths = dynamic([
    @"C:\Program Files\ScreenConnect",
    @"C:\Program Files (x86)\ScreenConnect",
    @"C:\Program Files\AnyDesk",
    @"C:\Program Files (x86)\AnyDesk"
]);
DeviceProcessEvents
| where Timestamp > ago(14d)
| where FileName has_any (rmm_processes)
| where not (FolderPath has_any (managed_paths))
| summarize
    FirstSeen = min(Timestamp),
    LastSeen = max(Timestamp),
    ExecutionCount = count(),
    Accounts = make_set(AccountName, 10),
    FolderPaths = make_set(FolderPath, 10),
    Hashes = make_set(SHA256, 5),
    CommandLines = make_set(ProcessCommandLine, 5),
    InitiatingProcesses = make_set(InitiatingProcessFileName, 5)
    by DeviceName, FileName
| order by FirstSeen desc
```

### False Positives / Tuning / Risks / Caveats

**Expected false positives:**
- IT-managed AnyDesk portable installations executed from user Desktop or Downloads folders for ad-hoc support.
- ScreenConnect instances deployed to custom directories by MSPs or IT teams that do not use the default Program Files path.

**Tuning notes:**
- To promote to a scheduled rule, join against a Sentinel watchlist or DeviceTvmSoftwareInventory to confirm the RMM tool is absent from the approved software list for the specific device.
- Add additional managed_paths entries to reflect any non-standard installation directories used by the organization's IT team.
- Consider adding a filter for FolderPath has_any ('AppData', 'Temp', 'Downloads', 'Desktop') to prioritize the highest-risk execution paths in analyst triage.

**Risks / caveats:**
- Defender for Endpoint (Plan 2 or Microsoft 365 Defender) must be deployed and onboarded on Windows endpoints for DeviceProcessEvents to be populated.
- Folder path exclusion is a heuristic; IT teams deploying RMM to non-standard paths will generate false positives until those paths are added to the managed_paths list.
- A 14-day lookback window increases result volume; consider reducing to 48-72 hours for focused hunting sessions.
- SHA256 field availability depends on Defender for Endpoint telemetry configuration; may be null for some process events.

### Triage Runbook

**First 15 minutes:**
- Verify the executable path, first seen time, and account that launched the RMM binary; prioritize executions from Downloads, Temp, Desktop, or AppData.
- Check whether the device is expected to have this RMM tool installed according to software inventory, endpoint management, or IT records.
- Review the command line and any associated parent process to see whether the tool was launched interactively, silently, or by another suspicious process.
- Look for evidence of remote access, persistence, or additional payloads on the same host around the first execution time.

**Evidence to collect:**
- File path, hash, and command line of the RMM binary.
- Account name and any initiating process information associated with execution.
- Software inventory or endpoint management record showing whether the tool is approved for that device.
- Recent network, process, and file activity from the host around the execution time.

**Pivot points:**
- DeviceProcessEvents for the same DeviceName to identify first-seen and repeated executions of the RMM binary.
- DeviceFileEvents to locate the installer, archive, or dropped supporting files.
- DeviceNetworkEvents to identify outbound connections from the RMM process or related child processes.
- Software inventory or device management data to confirm whether the tool is authorized on the endpoint.

**Benign explanations:**
- IT or MSP staff installed the tool in a non-standard directory for ad hoc support.
- A portable or ZIP-extracted version of AnyDesk was used temporarily for legitimate support.
- A custom deployment path was used by the organization’s endpoint management process.

**Escalation criteria:**
- The RMM tool is not approved for the device and there is no valid business justification.
- The binary is running from a user-writable or suspicious path and is associated with other malicious activity.
- The host shows signs of remote control, persistence, credential theft, or lateral movement.
- The account or device is not owned by IT and the presence of the tool is unexpected.

**Containment actions:**
- If unauthorized use is confirmed, isolate the endpoint from the network.
- Remove or quarantine the unauthorized RMM binary after preserving evidence, if your process allows.
- Disable the account used to launch the tool if it is not a trusted IT admin account or if compromise is suspected.
- Block the hash or path if the tool is confirmed malicious and not needed for business operations.

**Closure criteria:**
- The tool is confirmed as approved for the device and the execution path is expected for that deployment model.
- The alert is attributable to a documented IT support or MSP activity with supporting records.
- No suspicious follow-on activity is found on the endpoint.
- The device or account is added to an approved exception list only after validation by the owning team.

<br/>
---
<br/>

## Detection 3: Non-Browser Process Connecting to Blockchain RPC Endpoints for C2 Retrieval

### Detection Opportunity

A non-browser, non-developer process initiates outbound network connections to known Ethereum JSON-RPC ports or public blockchain gateway domains, consistent with malware using blockchain smart contracts for command-and-control.

### Intelligence Context

- Unit 42: Smart Contracts, Smarter Malware: Unmasking On-Chain Command-and-Control Campaigns — [https://unit42.paloaltonetworks.com/etherhiding-blockchain-c2-threat-hunting/](https://unit42.paloaltonetworks.com/etherhiding-blockchain-c2-threat-hunting/)
  - Context: Unit 42 identified campaigns where malware queries blockchain smart contracts via Ethereum RPC endpoints to retrieve live C2 payloads, with operator wallets traceable on-chain. The key detection opportunity is non-browser processes making outbound connections to blockchain RPC infrastructure.

### Search Metadata

- CVEs: Not specified
- Threat actors: Not specified
- ATT&CK tags: T1071, T1071.001, T1090, T1090.001
- Products: Not specified
- Platforms: Windows, Linux, macOS
- Malware: Not specified
- Tools: Not specified
- Search tags: Windows, Linux, macOS, T1071, T1071.001, T1090, T1090.001

### Relevant IOCs

No explicit IOCs were preserved for this detection.

### Metadata

- Readiness: hunting-only
- Platform: Defender XDR
- Analytic type: hunting
- Severity recommendation: medium
- MITRE ATT&CK: Command and Control: T1071 Application Layer Protocol/ T1071.001 Web Protocols (medium); Command and Control: T1090 Proxy/ T1090.001 Internal Proxy (low)

### Deployment Gates

- Do not schedule yet; validate as an analyst-led hunt first.

**Required telemetry:**
- DeviceNetworkEvents

### KQL

```kql
let browser_processes = dynamic([
    "chrome.exe",
    "firefox.exe",
    "msedge.exe",
    "brave.exe",
    "opera.exe",
    "iexplore.exe"
]);
let developer_tools = dynamic([
    "node.exe",
    "python.exe",
    "python3",
    "go.exe"
]);
let blockchain_domains = dynamic([
    "infura.io",
    "alchemy.com",
    "moralis.io",
    "quicknode.pro",
    "cloudflare-eth.com",
    "ankr.com",
    "publicnode.com"
]);
DeviceNetworkEvents
| where Timestamp > ago(7d)
| where (
    RemotePort in (8545, 8546)
    or RemoteUrl has_any (blockchain_domains)
)
| where not (InitiatingProcessFileName has_any (browser_processes))
| where not (InitiatingProcessFileName has_any (developer_tools))
| project
    Timestamp,
    DeviceName,
    InitiatingProcessAccountName,
    InitiatingProcessFileName,
    InitiatingProcessCommandLine,
    InitiatingProcessSHA256,
    RemoteUrl,
    RemotePort,
    RemoteIP,
    RemoteIPType
| order by Timestamp desc
```

### False Positives / Tuning / Risks / Caveats

**Expected false positives:**
- Cryptocurrency wallet applications or browser extensions running as standalone processes.
- Internal blockchain development or testing environments where non-browser processes legitimately query RPC endpoints.
- Security tooling that queries blockchain APIs for threat intelligence enrichment.

**Tuning notes:**
- Expand blockchain_domains as new public RPC providers are identified in threat intelligence reporting.
- Add environment-specific developer tool process names to the developer_tools exclusion list.
- Consider adding a filter for InitiatingProcessFileName has_any ('powershell.exe', 'cmd.exe', 'wscript.exe') to create a higher-confidence sub-query for scheduled alerting.

**Risks / caveats:**
- RemoteUrl may be null or empty in DeviceNetworkEvents for connections where DNS resolution is not captured; domain-based matching will miss connections logged only by IP.
- Defender for Endpoint must be deployed on Windows, Linux, and macOS endpoints for cross-platform coverage; Linux and macOS onboarding is not universal in all deployments.
- The blockchain_domains list is not exhaustive; novel or private RPC gateway providers will not be detected.
- Connections to blockchain infrastructure logged only by IP (no RemoteUrl) will not be matched by the domain filter.

### Triage Runbook

**First 15 minutes:**
- Identify the initiating process and account; confirm whether it is a browser, developer tool, or an unexpected binary.
- Review the remote URL, remote IP, and port to determine whether the connection is to a public RPC provider, a local node, or an unusual endpoint.
- Check the process command line and hash for signs of scripting, automation, or malware staging.
- Assess whether the device is a known Web3/developer workstation or a standard enterprise endpoint.

**Evidence to collect:**
- Initiating process name, command line, and hash.
- Remote URL, remote IP, and port for the connection.
- User/account context and device role or owner.
- Any related DNS, proxy, or firewall logs showing repeated access to blockchain infrastructure.

**Pivot points:**
- DeviceNetworkEvents for the same host to identify repeated blockchain-related connections or other suspicious destinations.
- DeviceProcessEvents to see whether the initiating process spawned scripts or child processes after the network activity.
- Proxy, firewall, or DNS logs to confirm the destination and frequency of access.
- Identity logs to determine whether the account is a developer, researcher, or standard user.

**Benign explanations:**
- A developer workstation is running node, python, or go-based tooling that queries blockchain RPC endpoints.
- A security research or threat intelligence tool is enriching data from blockchain APIs.
- A legitimate internal blockchain application or test environment is using RPC services.

**Escalation criteria:**
- The process is not a browser or approved developer tool and has no clear business purpose.
- The host is a standard user workstation and the activity is not expected.
- You see additional suspicious behavior such as script execution, persistence, or outbound connections to other C2-like infrastructure.
- The process hash or command line matches known malware patterns or is otherwise highly suspicious.

**Containment actions:**
- If malicious use is likely, isolate the host from the network.
- Block the suspicious process or hash if your tooling supports it and the activity is not business-critical.
- Suspend or review the user account if compromise is suspected.
- Preserve process and network evidence before remediation.

**Closure criteria:**
- The activity is confirmed as legitimate developer, research, or internal blockchain application traffic.
- The initiating process and account are approved for blockchain access and no other suspicious behavior is present.
- The destination is a known and documented RPC service used by the business.
- Any required exclusions are documented and approved by the owning team.

<br/>
---
<br/>

## Detection 4: Non-Browser Process Connecting to Known LOLC2 Dead Drop Services

### Detection Opportunity

A non-browser process makes outbound connections to services commonly abused as dead drop resolvers (e.g., pastebin.com, raw.githubusercontent.com), consistent with living-off-the-land C2 techniques described in malware C2 communication research.

### Intelligence Context

- Securelist: What happens after infection? A look at common C2 communication methods — [https://securelist.com/tr/how-malware-communicates-with-c2-servers/122579/](https://securelist.com/tr/how-malware-communicates-with-c2-servers/122579/)
  - Context: Securelist research described malware abusing legitimate cloud and platform services such as Pastebin and GitHub as dead drop resolvers to retrieve C2 instructions, a technique classified as LOLC2. The detection opportunity is non-browser processes accessing these services, particularly when combined with suspicious command-line context.

### Search Metadata

- CVEs: Not specified
- Threat actors: Not specified
- ATT&CK tags: T1102, T1102.001, T1071, T1071.001
- Products: KATA
- Platforms: Windows, Linux, macOS
- Malware: Not specified
- Tools: Not specified
- Search tags: KATA, Windows, Linux, macOS, T1102, T1102.001, T1071, T1071.001

### Relevant IOCs

No explicit IOCs were preserved for this detection.

### Metadata

- Readiness: production candidate
- Platform: Defender XDR
- Analytic type: hunting
- Severity recommendation: high
- MITRE ATT&CK: Command and Control: T1102 Web Service/ T1102.001 Dead Drop Resolver (high); Command and Control: T1071 Application Layer Protocol/ T1071.001 Web Protocols (medium)

### Deployment Gates

- No gate-level deployment blockers identified.

**Required telemetry:**
- DeviceNetworkEvents

### KQL

```kql
let browser_processes = dynamic([
    "chrome.exe",
    "firefox.exe",
    "msedge.exe",
    "brave.exe",
    "opera.exe",
    "iexplore.exe"
]);
let lolc2_domains = dynamic([
    "pastebin.com",
    "raw.githubusercontent.com",
    "gist.githubusercontent.com",
    "paste.ee",
    "hastebin.com",
    "controlc.com",
    "ghostbin.com"
]);
let suspicious_initiators = dynamic([
    "powershell.exe",
    "cmd.exe",
    "wscript.exe",
    "cscript.exe",
    "mshta.exe",
    "rundll32.exe",
    "regsvr32.exe",
    "certutil.exe",
    "bitsadmin.exe"
]);
DeviceNetworkEvents
| where Timestamp > ago(7d)
| where RemoteUrl has_any (lolc2_domains)
| where not (InitiatingProcessFileName has_any (browser_processes))
| where InitiatingProcessFileName has_any (suspicious_initiators)
| project
    Timestamp,
    DeviceName,
    InitiatingProcessAccountName,
    InitiatingProcessFileName,
    InitiatingProcessCommandLine,
    InitiatingProcessSHA256,
    RemoteUrl,
    RemotePort,
    RemoteIP
| order by Timestamp desc
```

### False Positives / Tuning / Risks / Caveats

**Expected false positives:**
- DevOps pipelines and build agents using PowerShell to fetch dependencies from raw.githubusercontent.com.
- IT automation scripts using certutil.exe or bitsadmin.exe for legitimate software staging.
- Security tooling that uses scripting engines to retrieve threat intelligence from paste sites.

**Tuning notes:**
- Add DeviceName or AccountName exclusions for known CI/CD build agents and automation service accounts after reviewing initial alert volume.
- Consider splitting into two sub-rules: one for paste sites (pastebin.com, paste.ee, controlc.com) at higher severity, and one for raw.githubusercontent.com at medium severity, to allow independent tuning.
- Expand lolc2_domains as new dead drop services are identified in threat intelligence reporting.

**Risks / caveats:**
- Defender for Endpoint must be deployed and onboarded on Windows, Linux, and macOS endpoints for DeviceNetworkEvents to be populated.
- RemoteUrl may be null for connections where DNS resolution is not captured by the sensor; domain-based matching will miss those events.
- The lolc2_domains list is not exhaustive; novel paste or dead drop services will not be detected without list updates.
- Connections where RemoteUrl is null will not be matched; this affects environments where DNS telemetry is incomplete.

### Triage Runbook

**First 15 minutes:**
- Identify the initiating process, account, and command line; prioritize scripting engines, LOLBins, and unusual parent-child chains.
- Review the destination URL and remote IP to confirm whether the connection is to a known dead drop service or a benign internal repository.
- Check whether the process is expected on the host; look for PowerShell, cmd, wscript, cscript, mshta, certutil, or bitsadmin usage.
- Look for immediate follow-on activity such as additional downloads, script execution, or persistence creation.

**Evidence to collect:**
- Initiating process name, command line, and hash.
- Remote URL, remote IP, and port.
- User/account context and host role.
- Any related file writes, child processes, or subsequent network connections.

**Pivot points:**
- DeviceNetworkEvents for the same host to identify other connections to paste sites, raw content hosts, or suspicious domains.
- DeviceProcessEvents to inspect the full process tree around the alert time.
- DeviceFileEvents to find downloaded scripts, archives, or dropped payloads.
- Proxy or DNS logs to determine whether the connection pattern is repeated across multiple hosts.

**Benign explanations:**
- A CI/CD or automation agent legitimately fetched scripts or dependencies from raw.githubusercontent.com.
- An IT automation script used certutil or bitsadmin for software staging or deployment.
- A security tool or research workflow retrieved threat intelligence from a paste service.

**Escalation criteria:**
- The initiating process is not approved and the command line suggests script retrieval or execution.
- The host shows evidence of payload download, persistence, or credential access after the connection.
- The activity occurs on a non-developer endpoint with no business justification.
- Multiple hosts show the same pattern, suggesting broader compromise or campaign activity.

**Containment actions:**
- Isolate the host if the activity is not clearly authorized or if follow-on malicious behavior is observed.
- Block the destination domain or URL pattern if it is confirmed malicious and not required for business use.
- Disable or review the account if compromise is suspected.
- Preserve evidence from the host before cleanup or reimaging.

**Closure criteria:**
- The connection is tied to a documented automation, CI/CD, or security workflow.
- The process and destination are approved and no suspicious follow-on activity is found.
- The alert is explained by a known business use case and documented for tuning.
- No additional hosts or accounts show the same suspicious pattern.

<br/>
---
<br/>

## Detection 5: High-Volume ToolShell-Pattern HTTP Requests from Single Source IP Against Web Services

### Detection Opportunity

A single source IP generates a high volume of exploit-pattern HTTP requests consistent with ToolShell scanning or attack activity against exposed web services, as observed in honeypot telemetry.

### Intelligence Context

- SANS ISC: Scan or Attack? 51 ToolShell Requests Hit My Honeypot [Guest Diary] — [https://isc.sans.edu/diary/rss/33658](https://isc.sans.edu/diary/rss/33658)
  - Context: SANS ISC honeypot data recorded 51 ToolShell-related HTTP requests from a single source, indicating active scanning or exploitation attempts against exposed web services. The volume and pattern of requests from a single IP is the primary detection signal.

### Search Metadata

- CVEs: Not specified
- Threat actors: Not specified
- ATT&CK tags: T1190, T1595, T1595.002
- Products: Not specified
- Platforms: Web servers
- Malware: Not specified
- Tools: Not specified
- Search tags: Web servers, T1190, T1595, T1595.002

### Relevant IOCs

No explicit IOCs were preserved for this detection.

### Metadata

- Readiness: requires environment mapping
- Platform: Microsoft Sentinel
- Analytic type: scheduled_rule
- Severity recommendation: high
- MITRE ATT&CK: Initial Access: T1190 Exploit Public-Facing Application (high); Reconnaissance: T1595 Active Scanning/ T1595.002 Vulnerability Scanning (medium)

### Deployment Gates

- Environment-specific telemetry or field mapping must be resolved for Microsoft Sentinel: CommonSecurityLog before scheduling.

**Required telemetry:**
- CommonSecurityLog

### KQL

```kql
CommonSecurityLog
| where TimeGenerated > ago(1h)
| where RequestMethod in ("GET", "POST", "PUT")
| where (
    RequestURL has_any (
        "ToolShell",
        ".ashx",
        "sugarcrm",
        "webshell",
        "shell.aspx",
        "cmd.aspx",
        "upload.aspx"
    )
    or tostring(EventOutcome) in ("400", "401", "403", "404", "500")
)
| summarize
    TotalRequests = count(),
    UniqueURLs = dcount(RequestURL),
    ErrorResponses = countif(tostring(EventOutcome) in ("400", "401", "403", "404", "500")),
    SampleURLs = make_set(RequestURL, 5),
    DeviceVendors = make_set(DeviceVendor, 3),
    DestinationHosts = make_set(DestinationHostName, 3)
    by SourceIP
| where TotalRequests > 20
| extend ErrorRatio = toreal(ErrorResponses) / toreal(TotalRequests)
| where ErrorRatio > 0.5 or TotalRequests > 40
| project
    SourceIP,
    TotalRequests,
    UniqueURLs,
    ErrorResponses,
    ErrorRatio,
    SampleURLs,
    DeviceVendors,
    DestinationHosts
| order by TotalRequests desc
```

### False Positives / Tuning / Risks / Caveats

**Expected false positives:**
- Authorized internal vulnerability scanning infrastructure.
- Web application monitoring tools that probe specific URIs on a schedule.
- Penetration testing activity from authorized external assessors.

**Tuning notes:**
- Before deploying, confirm which DeviceVendor value corresponds to the WAF or proxy connector in use and add a DeviceVendor filter to scope the query to that source.
- Validate that EventOutcome is populated with HTTP status codes by the specific connector; if not, identify the correct field name in AdditionalExtensions or a vendor-specific column.
- Adjust TotalRequests thresholds (20/40) based on observed baseline request rates for the protected web services.
- Add SourceIP exclusions for known authorized vulnerability scanners and monitoring probes.

**Risks / caveats:**
- CommonSecurityLog requires a configured data connector (e.g., CEF-based WAF, Palo Alto, Fortinet, F5, or similar) that maps HTTP access log fields to RequestURL, RequestMethod, SourceIP, and EventOutcome. Without a confirmed connector, the query will return no results.
- EventOutcome in CommonSecurityLog is a string field populated by the source device; numeric HTTP status codes (400, 404, 500) may not be present as-is and may instead appear as vendor-specific strings or in a different field such as AdditionalExtensions.
- RequestURL may be null or unpopulated depending on the CEF connector and whether the source device forwards full HTTP request URIs.
- EventOutcome field content varies by connector vendor; numeric HTTP status codes may not be present in this field for all CommonSecurityLog sources.

### Triage Runbook

**First 15 minutes:**
- Identify the source IP, targeted hostnames, and sample URLs to understand the scope and pattern of requests.
- Check whether the source IP belongs to an authorized scanner, monitoring system, or external assessor.
- Review the request volume, error ratio, and targeted endpoints to assess whether this is opportunistic scanning or focused exploitation.
- If the source is external and unauthorized, notify the web service owner to check for signs of successful exploitation.

**Evidence to collect:**
- Source IP, request count, error ratio, and sample URLs.
- Destination hostnames and any affected web applications or reverse proxies.
- Request methods and timestamps to determine burstiness or sustained scanning.
- Any server-side logs showing authentication failures, webshell indicators, or unusual file changes.

**Pivot points:**
- CommonSecurityLog or web proxy/WAF logs for the same source IP and time window.
- Web server access and error logs on the targeted host to look for exploitation success or webshell placement.
- Firewall or reverse proxy logs to determine whether the source IP is external, internal, or NATed.
- Threat intelligence or scanner allowlists to validate whether the source is authorized.

**Benign explanations:**
- An authorized vulnerability scanner or penetration tester generated the traffic.
- A monitoring probe or load balancer health check repeatedly hit the same endpoints.
- A security team test or validation exercise intentionally exercised the target URLs.

**Escalation criteria:**
- The source IP is not an approved scanner and the request pattern matches exploit attempts.
- The targeted service shows signs of compromise, such as unexpected files, new accounts, or suspicious responses.
- Multiple services or hosts are being targeted from the same source IP.
- The activity is external and ongoing, with no legitimate business explanation.

**Containment actions:**
- Block or rate-limit the source IP at the WAF, reverse proxy, or firewall if unauthorized scanning is confirmed.
- Place the targeted web service into heightened monitoring or protective mode if exploitation is suspected.
- Notify the application owner and web operations team immediately to inspect for compromise.
- Preserve relevant logs before making changes that could overwrite evidence.

**Closure criteria:**
- The source IP is confirmed as an authorized scanner, monitor, or tester.
- The targeted service shows no signs of successful exploitation or compromise.
- The request pattern is explained by a documented maintenance or validation activity.
- Any allowlist or threshold tuning is approved by the web service owner.

<br/>
---
<br/>

## Recommended Next Actions

### Pre-Deployment Checklist by Dependency Type

**Schema / correlation keys:**
- Unauthorized RMM Tool Execution Outside Managed Software Inventory: Do not schedule yet; validate as an analyst-led hunt first.
- Non-Browser Process Connecting to Blockchain RPC Endpoints for C2 Retrieval: Do not schedule yet; validate as an analyst-led hunt first.

**Telemetry availability:**
- High-Volume ToolShell-Pattern HTTP Requests from Single Source IP Against Web Services: Environment-specific telemetry or field mapping must be resolved for Microsoft Sentinel: CommonSecurityLog before scheduling.

**Shared-table notes:**
- DeviceProcessEvents: shared by RMM Tool Spawning Suspicious Child Processes; Unauthorized RMM Tool Execution Outside Managed Software Inventory
- DeviceNetworkEvents: shared by Non-Browser Process Connecting to Blockchain RPC Endpoints for C2 Retrieval; Non-Browser Process Connecting to Known LOLC2 Dead Drop Services

### Sequenced Deployment Plan

1. Start with production candidates that have no gate-level blockers: RMM Tool Spawning Suspicious Child Processes; Non-Browser Process Connecting to Known LOLC2 Dead Drop Services.
2. Resolve environment-mapping detections next: High-Volume ToolShell-Pattern HTTP Requests from Single Source IP Against Web Services.
3. Keep hunting-only detections in analyst-led mode until their promotion criteria are met: Unauthorized RMM Tool Execution Outside Managed Software Inventory; Non-Browser Process Connecting to Blockchain RPC Endpoints for C2 Retrieval.

### Hunting Agenda and Promotion Criteria

- Unauthorized RMM Tool Execution Outside Managed Software Inventory: Do not schedule yet; validate as an analyst-led hunt first.; baseline expected benign activity and define an alert-volume threshold; prove correlation keys join correctly on real tenant telemetry.
- Non-Browser Process Connecting to Blockchain RPC Endpoints for C2 Retrieval: Do not schedule yet; validate as an analyst-led hunt first..
- High-Volume ToolShell-Pattern HTTP Requests from Single Source IP Against Web Services: Environment-specific telemetry or field mapping must be resolved for Microsoft Sentinel: CommonSecurityLog before scheduling.; baseline expected benign activity and define an alert-volume threshold.

### Unique Blind Spot Callout

No unique blind spot was isolated beyond the detection-specific gates above.

<br/>
---
<br/>

_Generated by DevSecOpsDadAttack threat intelligence and detection engineering. Validate detections before deployment._
