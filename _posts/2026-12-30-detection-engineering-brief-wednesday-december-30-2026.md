---
layout: post
title: "Detection Engineering Brief - Wednesday, December 30, 2026"
subtitle: "Threat intelligence translated into detection engineering action."
date: 2026-12-30
author: DevSecOpsDad
tags:
  - detection-engineering
  - kql
  - ScreenConnect
  - AnyDesk
  - Windows
  - endpoint
  - network
  - T1190
  - ToolShell
  - web applications
  - internet-facing services
  - T1219
  - T1102
  - T1102.001
---

## Detection Engineering Summary

This brief produced 5 detection candidates.

1 production candidate, 2 hunting-only, 2 require environment mapping, and 0 rejected.

5 detections include KQL. 5 include ATT&CK mappings. 5 include triage guidance.

Search metadata extracted for this run includes: ScreenConnect, AnyDesk, Windows, endpoint, network, T1190, ToolShell, web applications, internet-facing services, T1219, T1102, T1102.001.

No explicit IOCs were preserved for this run.

Deployment blockers or scheduling gates were identified for: RMM Tool Execution on Endpoints Without Authorized Deployment; Process Beaconing Pattern: Repeated Periodic Outbound Connections to Single Remote IP; Non-Browser Process Querying Known Dead Drop Platforms for C2 Address Retrieval; High-Frequency HTTP Error Responses from Single Source IP Against Internet-Facing Endpoints.

Detection candidates were derived from recent cybersecurity reporting, operational threat research, RSS intelligence feeds, and related detection engineering sources.

<br/>
---
<br/>

## Detection 1: RMM Tool Spawning Shell or Scripting Engine

### Detection Opportunity

ScreenConnect or AnyDesk spawning command interpreters or scripting engines, indicating potential malware deployment via abused RMM tooling

### Intelligence Context

- Unit 42: Abuse With RMMs: The Needle in a Haystack — [https://unit42.paloaltonetworks.com/rmm-abuse-threat-hunting/](https://unit42.paloaltonetworks.com/rmm-abuse-threat-hunting/)
  - Context: Unit 42 reporting describes attackers exploiting legitimate RMM tools such as ScreenConnect and AnyDesk to deploy malware, with hunting guidance focused on unusual parent-child process chains where RMM binaries spawn shells or scripting engines.

### Search Metadata

- CVEs: Not specified
- Threat actors: Not specified
- ATT&CK tags: T1219
- Products: ScreenConnect, AnyDesk
- Platforms: Windows
- Malware: Not specified
- Tools: ScreenConnect, AnyDesk
- Search tags: ScreenConnect, AnyDesk, Windows, T1219

### Relevant IOCs

No explicit IOCs were preserved for this detection.

### Metadata

- Readiness: production candidate
- Platform: Both
- Analytic type: scheduled_rule
- Severity recommendation: high
- MITRE ATT&CK: Command and Control: T1219 Remote Access Software (high)

### Deployment Gates

- No gate-level deployment blockers identified.

**Required telemetry:**
- DeviceProcessEvents

### KQL

```kql
DeviceProcessEvents
| where InitiatingProcessFileName in~ (
    "ScreenConnect.ClientService.exe",
    "ScreenConnect.WindowsClient.exe",
    "ScreenConnect.WindowsBackstageShell.exe",
    "AnyDesk.exe"
)
| where FileName in~ (
    "cmd.exe",
    "powershell.exe",
    "pwsh.exe",
    "wscript.exe",
    "cscript.exe",
    "mshta.exe",
    "rundll32.exe",
    "regsvr32.exe"
)
| project
    Timestamp,
    DeviceName,
    AccountName,
    InitiatingProcessFileName,
    InitiatingProcessFolderPath,
    InitiatingProcessCommandLine,
    InitiatingProcessAccountName,
    FileName,
    FolderPath,
    ProcessCommandLine
```

### False Positives / Tuning / Risks / Caveats

**Expected false positives:**
- Legitimate IT helpdesk sessions where an admin uses ScreenConnect to open a command prompt on a user machine.
- Automated RMM-based patch management scripts that invoke powershell.exe or cmd.exe as part of authorized workflows.

**Tuning notes:**
- Add an AccountName exclusion list for known IT admin or service accounts that legitimately use RMM tools to run scripts.
- Scope to device groups where RMM software is not part of an authorized deployment to reduce volume from managed endpoints.
- Consider adding a FolderPath condition on the child process to prioritize executions from user-writable paths as higher confidence.

**Risks / caveats:**
- ScreenConnect executable names vary across product versions and custom deployments; additional binary names may be required for full coverage.
- Environments with high volumes of legitimate RMM-driven scripting will require account-based or device-group-based allowlisting before scheduling as an alert.
- AnyDesk portable builds may run under different filenames; coverage of portable variants is not guaranteed by filename matching alone.

### Triage Runbook

**First 15 minutes:**
- Identify the parent RMM process, child process, account name, device name, and command line from the alert.
- Check whether the initiating account is a known IT/admin/service account and whether the device is in a managed support population.
- Review the child process command line for suspicious actions such as downloading payloads, disabling security tools, creating persistence, or launching LOLBins like rundll32.exe or regsvr32.exe.
- Look for nearby process activity on the same host before and after the alert, especially PowerShell, cmd, wscript/cscript, mshta, archive tools, or credential access behavior.

**Evidence to collect:**
- Full process tree for the RMM parent and spawned child processes.
- RMM session details if available: initiating user, remote operator, session start time, and remote endpoint/IP.
- Recent DeviceProcessEvents on the host for 1-2 hours around the alert.
- Any related security alerts, sign-in events, or remote access logs for the same account and device.

**Pivot points:**
- DeviceProcessEvents for the same DeviceName and InitiatingProcessAccountName around the alert window.
- DeviceLogonEvents or identity sign-in logs for the initiating account to confirm interactive or remote access context.
- DeviceNetworkEvents for the same host to identify downloads, C2 traffic, or follow-on connections.
- If available, RMM platform audit logs for session history and operator identity.

**Benign explanations:**
- Helpdesk or endpoint support staff used ScreenConnect or AnyDesk to open a shell for legitimate maintenance.
- Automated patching or software deployment scripts launched through an approved RMM workflow.
- A managed service provider performed authorized remote support on the endpoint.

**Escalation criteria:**
- The initiating account is not a known admin/service account or the device is not expected to have RMM support.
- The spawned process performs suspicious actions such as payload download, persistence creation, credential dumping, or security tampering.
- Multiple hosts show the same RMM-to-shell pattern in a short period, suggesting broad abuse.
- The RMM session cannot be tied to an approved support ticket or maintenance window.

**Containment actions:**
- If unauthorized use is likely, isolate the endpoint from the network while preserving evidence.
- Disable or reset the initiating account if it appears compromised and not a legitimate admin account.
- Terminate suspicious child processes and, if needed, suspend the RMM session from the management console.
- Block the RMM binary or remote operator account only after confirming it is not required for business operations.

**Closure criteria:**
- The activity is confirmed as approved administration and matches a valid support ticket or maintenance window.
- The account, device, and command line are consistent with normal RMM usage and no suspicious follow-on activity is found.
- No additional hosts or accounts show the same suspicious parent-child pattern after review.
- Any allowlist or suppression is documented with owner approval and scope.

<br/>
---
<br/>

## Detection 2: RMM Tool Execution on Endpoints Without Authorized Deployment

### Detection Opportunity

ScreenConnect or AnyDesk binaries executing on endpoints where RMM software is not part of an authorized deployment, indicating unauthorized remote access tooling

### Intelligence Context

- Unit 42: Abuse With RMMs: The Needle in a Haystack — [https://unit42.paloaltonetworks.com/rmm-abuse-threat-hunting/](https://unit42.paloaltonetworks.com/rmm-abuse-threat-hunting/)
  - Context: Unit 42 reporting highlights that detecting RMM execution on endpoints where the software is not authorized is a high-value, low-false-positive signal for unauthorized access, particularly when attackers install RMM tools as a persistence or access mechanism.

### Search Metadata

- CVEs: Not specified
- Threat actors: Not specified
- ATT&CK tags: T1219
- Products: ScreenConnect, AnyDesk
- Platforms: Windows
- Malware: Not specified
- Tools: ScreenConnect, AnyDesk
- Search tags: ScreenConnect, AnyDesk, Windows, T1219

### Relevant IOCs

No explicit IOCs were preserved for this detection.

### Metadata

- Readiness: hunting-only
- Platform: Both
- Analytic type: hunting
- Severity recommendation: high
- MITRE ATT&CK: Command and Control: T1219 Remote Access Software (high)

### Deployment Gates

- Do not schedule yet; validate as an analyst-led hunt first.

**Required telemetry:**
- DeviceProcessEvents

### KQL

```kql
DeviceProcessEvents
| where FileName in~ (
    "ScreenConnect.ClientService.exe",
    "ScreenConnect.WindowsClient.exe",
    "ScreenConnect.WindowsBackstageShell.exe",
    "AnyDesk.exe"
)
| where FolderPath has_any (
    "\\AppData\\",
    "\\Temp\\",
    "\\Users\\Public\\",
    "\\Downloads\\",
    "\\Desktop\\"
)
| summarize
    FirstSeen = min(Timestamp),
    LastSeen = max(Timestamp),
    ExecutionCount = count(),
    Paths = make_set(FolderPath, 20),
    Accounts = make_set(AccountName, 20),
    SampleCommandLines = make_set(ProcessCommandLine, 5),
    InitiatingProcesses = make_set(InitiatingProcessFileName, 10)
    by DeviceName, FileName
| order by FirstSeen desc
```

### False Positives / Tuning / Risks / Caveats

**Expected false positives:**
- Self-installed AnyDesk portable by end users stored in AppData\Local or AppData\Roaming.
- Temporary RMM installations placed in ProgramData by legitimate MSP technicians during on-site support visits.

**Tuning notes:**
- To promote toward production_candidate, join results against a watchlist or DeviceTvmSoftwareInventory to confirm the device does not have an authorized RMM installation.
- Add a FirstSeen recency filter such as FirstSeen > ago(7d) to focus on newly observed executions rather than persistent shadow IT.
- Consider adding a minimum ExecutionCount threshold to suppress one-off installer runs that do not persist.

**Risks / caveats:**
- FolderPath field population depends on MDE sensor version and onboarding configuration; verify the field is non-null for process events in the environment before relying on path-based filtering.
- The query surfaces path-anomalous executions but cannot confirm whether a device has an authorized RMM deployment without joining against a software inventory source or device group tag.
- Environments with large numbers of self-service AnyDesk users will see high initial volume; a 30-day baseline suppression pass is recommended before treating results as actionable.
- Portable AnyDesk builds may be renamed by attackers, bypassing filename-based detection entirely.

### Triage Runbook

**First 15 minutes:**
- Verify the device against software inventory or endpoint management records to confirm whether RMM is authorized on that host.
- Review the file path, first seen time, execution count, and command line to determine whether this is a portable build, installer drop, or persistent service.
- Check the account that launched the binary and whether it is a local user, admin, or service account.
- Look for evidence of remote access activity, persistence, or additional tooling installed around the same time.

**Evidence to collect:**
- File path and hash if available for the RMM binary.
- Execution history on the host, including first seen, last seen, and repeated launches.
- Associated process tree and any child processes spawned by the RMM binary.
- Endpoint management or software inventory records showing whether the tool is approved on the device.

**Pivot points:**
- DeviceProcessEvents for the same DeviceName and FileName to see broader execution history.
- DeviceFileEvents or software inventory sources to confirm installation source and persistence artifacts.
- DeviceNetworkEvents for outbound connections from the RMM binary or related child processes.
- DeviceLogonEvents to identify who was active on the host when the tool appeared.

**Benign explanations:**
- A user self-installed AnyDesk or ScreenConnect for personal remote support.
- A departmental IT team deployed RMM outside central IT governance.
- A temporary on-site support visit used a portable RMM build that was not centrally recorded.

**Escalation criteria:**
- The device is not supposed to have any RMM software and the binary is executing persistently or repeatedly.
- The RMM binary is running from user-writable or staging paths and is associated with suspicious child processes or network activity.
- The account launching the tool is unknown, non-admin, or inconsistent with support operations.
- Multiple unauthorized endpoints show the same RMM binary or path pattern.

**Containment actions:**
- If unauthorized, isolate the endpoint and preserve the binary for analysis.
- Remove the unauthorized RMM software after evidence capture and confirm no persistence remains.
- Reset credentials for any account used to install or operate the tool if compromise is suspected.
- Block the tool via application control or EDR policy if it is not approved in the environment.

**Closure criteria:**
- Software inventory confirms the tool is approved and the execution aligns with documented support activity.
- The binary is a known legitimate installation or portable support tool with no suspicious follow-on behavior.
- No persistence, remote abuse, or additional unauthorized endpoints are identified.
- The device is added to an approved allowlist or managed support scope with owner approval.

<br/>
---
<br/>

## Detection 3: Process Beaconing Pattern: Repeated Periodic Outbound Connections to Single Remote IP

### Detection Opportunity

A non-browser process making highly regular periodic outbound connections to a single remote IP, consistent with malware C2 beaconing behavior described in post-infection C2 communication analysis

### Intelligence Context

- Securelist: What happens after infection? A look at common C2 communication methods — [https://securelist.com/tr/how-malware-communicates-with-c2-servers/122579/](https://securelist.com/tr/how-malware-communicates-with-c2-servers/122579/)
  - Context: Securelist analysis of post-infection C2 communication methods identifies beaconing as a primary technique where malware makes periodic outbound connections at regular intervals to C2 infrastructure, distinguishable from legitimate software by connection regularity and low byte variance.

### Search Metadata

- CVEs: Not specified
- Threat actors: Not specified
- ATT&CK tags: T1102, T1102.001
- Products: Not specified
- Platforms: endpoint, network
- Malware: Not specified
- Tools: Not specified
- Search tags: endpoint, network, T1102, T1102.001

### Relevant IOCs

No explicit IOCs were preserved for this detection.

### Metadata

- Readiness: hunting-only
- Platform: Both
- Analytic type: hunting
- Severity recommendation: medium
- MITRE ATT&CK: Command and Control: T1102 Web Service/ T1102.001 Dead Drop Resolver (high)

### Deployment Gates

- Do not schedule yet; validate as an analyst-led hunt first.

**Required telemetry:**
- DeviceNetworkEvents

### KQL

```kql
let lookback = 24h;
let minConnections = 20;
let excludedProcesses = dynamic([
    "svchost.exe", "MsMpEng.exe", "OneDrive.exe", "Teams.exe",
    "msedge.exe", "chrome.exe", "firefox.exe", "SearchIndexer.exe",
    "WaAppAgent.exe", "MonAgentCore.exe", "AzureAttestService.exe"
]);
DeviceNetworkEvents
| where Timestamp > ago(lookback)
| where ActionType == "ConnectionSuccess"
| where isnotempty(InitiatingProcessFileName)
| where InitiatingProcessFileName !in~ (excludedProcesses)
| where not(ipv4_is_private(RemoteIP))
| summarize
    ConnectionCount = count(),
    FirstConnection = min(Timestamp),
    LastConnection = max(Timestamp),
    DistinctPorts = dcount(RemotePort),
    InitiatingProcessFolderPath = take_any(InitiatingProcessFolderPath),
    InitiatingProcessAccountName = take_any(InitiatingProcessAccountName)
    by DeviceName, InitiatingProcessFileName, RemoteIP, RemotePort
| where ConnectionCount >= minConnections
| extend
    ObservationWindowMinutes = datetime_diff('minute', LastConnection, FirstConnection),
    AvgIntervalSeconds = iff(
        ConnectionCount > 1,
        toreal(datetime_diff('second', LastConnection, FirstConnection)) / toreal(ConnectionCount - 1),
        real(null)
    )
| where ObservationWindowMinutes > 0
| project
    DeviceName,
    InitiatingProcessFileName,
    InitiatingProcessFolderPath,
    InitiatingProcessAccountName,
    RemoteIP,
    RemotePort,
    ConnectionCount,
    ObservationWindowMinutes,
    AvgIntervalSeconds,
    FirstConnection,
    LastConnection
| order by ConnectionCount desc
```

### False Positives / Tuning / Risks / Caveats

**Expected false positives:**
- Endpoint telemetry and monitoring agents making regular heartbeat connections to management infrastructure.
- Custom line-of-business applications with polling architectures connecting to internal or cloud APIs at fixed intervals.

**Tuning notes:**
- Narrow RemotePort to exclude 443 and 80 if the environment has high volumes of legitimate HTTPS polling traffic, then run a separate pass for those ports with a higher ConnectionCount threshold.
- Add an AvgIntervalSeconds filter such as AvgIntervalSeconds between (25 .. 3600) to focus on beacon intervals consistent with known malware families and exclude very high-frequency noise.
- Consider joining results against ThreatIntelligenceIndicator on RemoteIP to immediately surface known-bad C2 infrastructure as a higher-confidence subset.

**Risks / caveats:**
- InitiatingProcessFileName may be null for network events generated by kernel-level or system components depending on MDE sensor version; rows with null values will be excluded by the not-in filter.
- ActionType value 'ConnectionSuccess' must be present in the environment's DeviceNetworkEvents ingestion; verify this ActionType is populated before running.
- Average inter-arrival interval is a coarse beaconing proxy; it does not measure variance and will not distinguish a true fixed-interval beacon from a process that happens to make many connections over a long window.
- The minConnections threshold of 20 over 24 hours will miss slow beacons with intervals longer than 72 minutes.

### Triage Runbook

**First 15 minutes:**
- Identify the initiating process, remote IP, port, connection count, and average interval from the alert.
- Check whether the process is a known browser, updater, telemetry agent, or security product that commonly polls on a schedule.
- Review whether the remote IP is internal, cloud-hosted, or associated with a known vendor or service.
- Look for concurrent suspicious host activity such as script execution, persistence, or unusual child processes.

**Evidence to collect:**
- Process name, folder path, and account context for the initiating process.
- Connection timeline showing first and last connection times and the regularity of the interval.
- DNS, proxy, or firewall logs for the same remote IP to identify the destination service.
- Any related endpoint alerts or process events on the same host during the observation window.

**Pivot points:**
- DeviceNetworkEvents for the same DeviceName, InitiatingProcessFileName, and RemoteIP to expand the timeline.
- DeviceProcessEvents to determine whether the process was newly introduced or spawned by suspicious parents.
- DeviceDnsEvents or proxy logs to resolve the remote IP to a domain or service name.
- Threat intelligence or reputation sources for the remote IP if available.

**Benign explanations:**
- Endpoint management, backup, or telemetry software making regular heartbeat connections.
- A line-of-business application polling an API at fixed intervals.
- Cloud sync or collaboration software generating predictable outbound traffic.

**Escalation criteria:**
- The process is unknown, unsigned, or launched from an unusual path and the traffic pattern is highly regular.
- The remote IP is malicious, newly registered, or associated with other suspicious activity.
- The host also shows script execution, persistence, credential access, or other signs of compromise.
- Multiple hosts exhibit the same process-to-IP beaconing pattern, suggesting a campaign.

**Containment actions:**
- If the process is suspicious and not business-critical, isolate the host to stop possible C2 communication.
- Block the remote IP at the network edge if it is confirmed malicious and not required for operations.
- Terminate the suspicious process only after capturing evidence if the host is actively beaconing.
- Escalate to incident response if beaconing is paired with other compromise indicators.

**Closure criteria:**
- The process is identified as approved software with expected periodic polling behavior.
- The remote IP is confirmed as a legitimate vendor or internal service and no other suspicious activity exists.
- No additional suspicious hosts or processes are found during the pivot review.
- The alert is documented as benign telemetry or application polling with supporting evidence.

<br/>
---
<br/>

## Detection 4: Non-Browser Process Querying Known Dead Drop Platforms for C2 Address Retrieval

### Detection Opportunity

Non-browser processes making outbound connections to known dead drop resolver platforms such as Pastebin or GitHub Gist, consistent with malware retrieving C2 addresses from legitimate web services post-infection

### Intelligence Context

- Securelist: What happens after infection? A look at common C2 communication methods — [https://securelist.com/tr/how-malware-communicates-with-c2-servers/122579/](https://securelist.com/tr/how-malware-communicates-with-c2-servers/122579/)
  - Context: Securelist describes dead drop resolvers as a C2 technique where malware queries legitimate web services such as Pastebin or GitHub Gist to retrieve the actual C2 server address, evading static IP-based detection. The key detection signal is non-browser processes initiating these queries.

### Search Metadata

- CVEs: Not specified
- Threat actors: Not specified
- ATT&CK tags: T1102, T1102.001
- Products: Not specified
- Platforms: endpoint, network
- Malware: Not specified
- Tools: Not specified
- Search tags: endpoint, network, T1102, T1102.001

### Relevant IOCs

No explicit IOCs were preserved for this detection.

### Metadata

- Readiness: requires environment mapping
- Platform: Both
- Analytic type: hunting
- Severity recommendation: high
- MITRE ATT&CK: Command and Control: T1102 Web Service/ T1102.001 Dead Drop Resolver (high)

### Deployment Gates

- If RemoteUrl is not populated for HTTPS traffic in the environment, this query will produce no results for the majority of dead drop connections, which use HTTPS exclusively.

**Required telemetry:**
- DeviceNetworkEvents

### KQL

```kql
let deadDropDomains = dynamic([
    "pastebin.com",
    "gist.github.com",
    "paste.ee",
    "ghostbin.com",
    "hastebin.com",
    "t.me",
    "api.telegram.org"
]);
let browserProcesses = dynamic([
    "msedge.exe", "chrome.exe", "firefox.exe",
    "iexplore.exe", "opera.exe", "brave.exe"
]);
let developerTools = dynamic([
    "git.exe", "gh.exe", "curl.exe", "wget.exe"
]);
DeviceNetworkEvents
| where Timestamp > ago(7d)
| where isnotempty(RemoteUrl)
| where RemoteUrl has_any (deadDropDomains)
| where InitiatingProcessFileName !in~ (browserProcesses)
| where InitiatingProcessFileName !in~ (developerTools)
| project
    Timestamp,
    DeviceName,
    InitiatingProcessFileName,
    InitiatingProcessFolderPath,
    InitiatingProcessAccountName,
    InitiatingProcessCommandLine,
    RemoteUrl,
    RemoteIP,
    RemotePort
| order by Timestamp desc
```

### False Positives / Tuning / Risks / Caveats

**Expected false positives:**
- PowerShell or Python scripts used by developers or IT automation that legitimately fetch configuration or data from Pastebin or GitHub Gist.
- Security orchestration tools querying paste sites for threat intelligence enrichment.

**Tuning notes:**
- Confirm RemoteUrl field population by running DeviceNetworkEvents → where isnotempty(RemoteUrl) → take 100 before relying on this query.
- If RemoteUrl is sparsely populated, consider pivoting to DNS-based detection using DeviceDnsEvents where QueryName has_any (deadDropDomains) as a complementary approach with broader coverage.
- Prioritize results where InitiatingProcessFileName is powershell.exe, wscript.exe, cscript.exe, mshta.exe, python.exe, or node.exe as highest-confidence findings.

**Risks / caveats:**
- RemoteUrl is only populated in DeviceNetworkEvents for HTTP connections or when MDE network protection with URL inspection is active; HTTPS connections to dead drop domains will not populate this field without TLS inspection, causing the query to return no results for the majority of real-world traffic.
- Environments without MDE network protection enabled at block or audit level may have sparse RemoteUrl population even for HTTP traffic.
- If RemoteUrl is not populated for HTTPS traffic in the environment, this query will produce no results for the majority of dead drop connections, which use HTTPS exclusively.
- Attackers using custom or less-known paste services not in the deadDropDomains list will evade detection.

### Triage Runbook

**First 15 minutes:**
- Confirm the initiating process, command line, account, and remote URL from the alert.
- Determine whether the process is a browser, developer tool, automation script, or a suspicious interpreter such as PowerShell, Python, or Node.
- Review the URL path and content indicators to see whether the request is to a paste or gist service and whether it is part of a known workflow.
- Check for related network activity from the same host that suggests follow-on C2 communication or payload retrieval.

**Evidence to collect:**
- Full process command line and parent process chain for the initiating process.
- Remote URL, remote IP, and port from the alert.
- Recent DeviceNetworkEvents and DeviceProcessEvents for the host around the same time.
- Any downloaded files, script content, or subsequent connections that follow the dead drop request.

**Pivot points:**
- DeviceNetworkEvents filtered to the same DeviceName and InitiatingProcessAccountName for related outbound requests.
- DeviceProcessEvents for the same host to identify script interpreters, downloaders, or LOLBins.
- DeviceFileEvents for newly created or modified files after the request.
- DNS or proxy logs to confirm the destination and any repeated access patterns.

**Benign explanations:**
- Developer or IT automation scripts legitimately fetching configuration or code snippets from GitHub Gist or Pastebin.
- Security tooling or threat intelligence enrichment jobs querying paste services.
- A user running a custom script from a lab or test environment.

**Escalation criteria:**
- The process is not a known browser or approved developer/automation tool and the request is not tied to a legitimate workflow.
- The request is followed by additional suspicious network activity, payload download, or script execution.
- The same host or account shows repeated dead drop queries or multiple suspicious destinations.
- The URL content or command line indicates retrieval of C2 configuration or malware staging data.

**Containment actions:**
- If malicious behavior is likely, isolate the host to prevent further C2 retrieval.
- Block the destination domain or URL pattern if it is confirmed malicious and not needed for business use.
- Quarantine any downloaded files or scripts associated with the request.
- Reset credentials if the process appears to have been launched from a compromised user context.

**Closure criteria:**
- The activity is confirmed as approved automation, development, or security tooling.
- The URL and command line match a documented benign workflow and no suspicious follow-on activity is present.
- No additional dead drop queries or related compromise indicators are found on the host.
- The alert is documented with the approved use case and any necessary allowlist updates.

<br/>
---
<br/>

## Detection 5: High-Frequency HTTP Error Responses from Single Source IP Against Internet-Facing Endpoints

### Detection Opportunity

A single source IP generating a high volume of HTTP requests resulting in error responses against internet-facing web endpoints within a short time window, consistent with ToolShell exploitation scanning observed against honeypot infrastructure

### Intelligence Context

- SANS ISC: Scan or Attack? 51 ToolShell Requests Hit My Honeypot [Guest Diary], (Tue, Dec 29th) — [https://isc.sans.edu/diary/rss/33658](https://isc.sans.edu/diary/rss/33658)
  - Context: SANS ISC honeypot data recorded 51 ToolShell-related HTTP requests from external sources probing vulnerable web endpoints, with repeated request patterns and error responses indicating automated scanning or exploitation attempts against internet-facing services.

### Search Metadata

- CVEs: Not specified
- Threat actors: Not specified
- ATT&CK tags: T1190
- Products: ToolShell
- Platforms: web applications, internet-facing services
- Malware: Not specified
- Tools: Not specified
- Search tags: T1190, ToolShell, web applications, internet-facing services

### Relevant IOCs

No explicit IOCs were preserved for this detection.

### Metadata

- Readiness: requires environment mapping
- Platform: Microsoft Sentinel
- Analytic type: scheduled_rule
- Severity recommendation: medium
- MITRE ATT&CK: Initial Access: T1190 Exploit Public-Facing Application (medium)

### Deployment Gates

- If RequestURL is not populated by the connector, the isnotempty filter will exclude all rows; confirm field mapping before deployment.

**Required telemetry:**
- CommonSecurityLog

### KQL

```kql
CommonSecurityLog
| where TimeGenerated > ago(1h)
| where isnotempty(RequestURL)
| where isnotempty(SourceIP)
| where ResponseCode between (400 .. 599)
| summarize
    RequestCount = count(),
    DistinctURLs = dcount(RequestURL),
    Methods = make_set(RequestMethod, 10),
    SampleURLs = make_set(RequestURL, 5),
    DeviceVendor = take_any(DeviceVendor),
    DeviceProduct = take_any(DeviceProduct)
    by SourceIP, bin(TimeGenerated, 5m)
| where RequestCount > 20
| order by RequestCount desc
```

### False Positives / Tuning / Risks / Caveats

**Expected false positives:**
- Authorized penetration testing or vulnerability scanning from internal or contracted security teams.
- Misconfigured load balancer health checks generating repeated 4xx responses from a single internal IP.
- Aggressive web crawlers hitting non-existent URLs and receiving 404 responses at scale.

**Tuning notes:**
- After confirming ResponseCode field population, run the query over 24 hours of historical data to establish a baseline RequestCount distribution before setting the production threshold.
- Add a SourceIP exclusion list for known authorized scanners, monitoring tools, and load balancer health check IPs.
- Consider adding a DestinationHostName or DeviceCustomString1 filter scoped to specific internet-facing application hostnames to reduce noise from internal or non-production systems.
- If the environment uses a specific WAF vendor, add a DeviceVendor filter to ensure the query only processes relevant log sources and does not mix response code semantics across different device types.

**Risks / caveats:**
- CommonSecurityLog requires an active CEF connector from a WAF, proxy, or perimeter device; if no such connector is configured, the table will be empty or absent.
- ResponseCode field population is vendor-dependent in CEF; some vendors emit HTTP response codes in AdditionalExtensions as a key-value string rather than in the standard ResponseCode field. The correct field name must be confirmed against the specific vendor's CEF mapping before the query produces accurate results.
- RequestURL field population is also vendor-dependent; some WAF vendors emit the URL in RequestURL while others use DeviceCustomString fields. Confirm field mapping for the specific connector in use.
- toint(AdditionalExtensions) in the original query is invalid — AdditionalExtensions is a string field containing semicolon-delimited key=value pairs and cannot be cast directly to int. This has been removed in the hardened query.

### Triage Runbook

**First 15 minutes:**
- Identify the source IP, request volume, response codes, URLs, and device product that generated the alert.
- Check whether the source IP belongs to an internal scanner, security vendor, load balancer, or monitoring service.
- Review the requested URLs for exploit patterns, repeated 404s, or requests targeting a specific application or path.
- Assess whether the activity is concentrated on one host or spread across multiple internet-facing endpoints.

**Evidence to collect:**
- Source IP, request count, distinct URLs, methods, and sample URLs from the alert.
- WAF, proxy, or perimeter device logs for the same source IP and time window.
- Any corresponding server-side logs showing authentication failures, 4xx/5xx spikes, or unusual request patterns.
- Asset inventory for the targeted application or endpoint to determine exposure and ownership.

**Pivot points:**
- CommonSecurityLog for the same SourceIP and broader time window to see whether the activity continues or expands.
- Web server or WAF logs for the targeted application to validate request paths and response behavior.
- Threat intelligence or reputation checks for the source IP.
- Change or vulnerability management records to see whether a scan or test was scheduled.

**Benign explanations:**
- Authorized vulnerability scanning or penetration testing from internal or contracted security teams.
- Load balancer or health-check misconfiguration causing repeated error responses.
- Search engine crawlers or uptime monitors hitting invalid or deprecated URLs.

**Escalation criteria:**
- The source IP is external, unauthorized, or associated with exploit-like request patterns against a public application.
- The requests target a known vulnerable service, unusual admin paths, or show signs of automated exploitation.
- The activity is accompanied by successful logins, file uploads, command execution, or other signs of compromise on the target.
- Multiple internet-facing assets are being probed from the same source IP in a short period.

**Containment actions:**
- Block or rate-limit the source IP at the WAF or perimeter if the activity is confirmed malicious.
- Place the targeted application into heightened monitoring and review for successful exploitation attempts.
- Notify the application owner and incident response team if the requests appear to be active exploitation.
- If compromise is suspected, isolate the affected internet-facing host or service and preserve logs.

**Closure criteria:**
- The source IP is confirmed as an approved scanner, monitor, or internal service.
- The request pattern matches a scheduled test or known benign misconfiguration and no exploitation evidence exists.
- No successful attacks, authentication bypass, or suspicious server-side activity are found.
- The alert is documented with the approved source and any suppression or tuning action.

<br/>
---
<br/>

## Recommended Next Actions

### Pre-Deployment Checklist by Dependency Type

**Schema / correlation keys:**
- RMM Tool Execution on Endpoints Without Authorized Deployment: Do not schedule yet; validate as an analyst-led hunt first.
- Process Beaconing Pattern: Repeated Periodic Outbound Connections to Single Remote IP: Do not schedule yet; validate as an analyst-led hunt first.

**Other deployment dependency:**
- Non-Browser Process Querying Known Dead Drop Platforms for C2 Address Retrieval: If RemoteUrl is not populated for HTTPS traffic in the environment, this query will produce no results for the majority of dead drop connections, which use HTTPS exclusively.

**Telemetry availability:**
- High-Frequency HTTP Error Responses from Single Source IP Against Internet-Facing Endpoints: If RequestURL is not populated by the connector, the isnotempty filter will exclude all rows; confirm field mapping before deployment.

**Shared-table notes:**
- DeviceProcessEvents: shared by RMM Tool Spawning Shell or Scripting Engine; RMM Tool Execution on Endpoints Without Authorized Deployment
- DeviceNetworkEvents: shared by Process Beaconing Pattern: Repeated Periodic Outbound Connections to Single Remote IP; Non-Browser Process Querying Known Dead Drop Platforms for C2 Address Retrieval

### Sequenced Deployment Plan

1. Start with production candidates that have no gate-level blockers: RMM Tool Spawning Shell or Scripting Engine.
2. Resolve environment-mapping detections next: Non-Browser Process Querying Known Dead Drop Platforms for C2 Address Retrieval; High-Frequency HTTP Error Responses from Single Source IP Against Internet-Facing Endpoints.
3. Keep hunting-only detections in analyst-led mode until their promotion criteria are met: RMM Tool Execution on Endpoints Without Authorized Deployment; Process Beaconing Pattern: Repeated Periodic Outbound Connections to Single Remote IP.

### Hunting Agenda and Promotion Criteria

- RMM Tool Execution on Endpoints Without Authorized Deployment: Do not schedule yet; validate as an analyst-led hunt first.; baseline expected benign activity and define an alert-volume threshold; prove correlation keys join correctly on real tenant telemetry.
- Process Beaconing Pattern: Repeated Periodic Outbound Connections to Single Remote IP: Do not schedule yet; validate as an analyst-led hunt first.; baseline expected benign activity and define an alert-volume threshold; prove correlation keys join correctly on real tenant telemetry.
- Non-Browser Process Querying Known Dead Drop Platforms for C2 Address Retrieval: If RemoteUrl is not populated for HTTPS traffic in the environment, this query will produce no results for the majority of dead drop connections, which use HTTPS exclusively..
- High-Frequency HTTP Error Responses from Single Source IP Against Internet-Facing Endpoints: If RequestURL is not populated by the connector, the isnotempty filter will exclude all rows; confirm field mapping before deployment.; baseline expected benign activity and define an alert-volume threshold.

### Unique Blind Spot Callout

No unique blind spot was isolated beyond the detection-specific gates above.

<br/>
---
<br/>

_Generated by DevSecOpsDadAttack threat intelligence and detection engineering. Validate detections before deployment._
