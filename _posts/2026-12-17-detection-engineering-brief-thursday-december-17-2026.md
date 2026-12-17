---
layout: post
title: "Detection Engineering Brief - Thursday, December 17, 2026"
subtitle: "Threat intelligence translated into detection engineering action."
date: 2026-12-17
author: DevSecOpsDad
tags:
  - detection-engineering
  - kql
  - CVE-2026-131524
  - T1190
  - Cisco Secure Firewall Adaptive Security Appliance
  - Cisco Secure Firewall Threat Defense
  - Cisco ASA
  - Cisco FTD
  - T1059
  - Python
  - PyInstaller
  - T1059.006
---

## Detection Engineering Summary

This brief produced 4 detection candidates.

0 production candidates, 2 hunting-only, 2 require environment mapping, and 0 rejected.

4 detections include KQL. 4 include ATT&CK mappings. 4 include triage guidance.

Search metadata extracted for this run includes: CVE-2026-131524, T1190, Cisco Secure Firewall Adaptive Security Appliance, Cisco Secure Firewall Threat Defense, Cisco ASA, Cisco FTD, T1059, Python, PyInstaller, T1059.006.

No explicit IOCs were preserved for this run.

Deployment blockers or scheduling gates were identified for: CVE-2026-131524 - Anomalous HTTP Requests to Cisco ASA/FTD VPN Web Service; CVE-2026-131524 - Cisco ASA/FTD VPN HTTP Anomaly Correlated with Threat Intelligence; Python Pickle Deserialization Spawning Suspicious Child Processes; PyInstaller Self-Extracting Executable Writing to Temp Directory and Spawning Child Process.

Detection candidates were derived from recent cybersecurity reporting, operational threat research, RSS intelligence feeds, and related detection engineering sources.

<br/>
---
<br/>

## Detection 1: CVE-2026-131524 - Anomalous HTTP Requests to Cisco ASA/FTD VPN Web Service

### Detection Opportunity

Unauthenticated remote attacker sends crafted HTTP requests to the Cisco ASA/FTD VPN web server, consistent with active exploitation of CVE-2026-131524.

### Intelligence Context

- Rapid7: CVE-2026-131524, Critical RCE Vulnerability in Cisco ASA and FTD — [https://www.rapid7.com/blog/post/etr-cve-2026-131524-critical-rce-vulnerability-in-cisco-asa-and-ftd](https://www.rapid7.com/blog/post/etr-cve-2026-131524-critical-rce-vulnerability-in-cisco-asa-and-ftd)
  - Context: Rapid7 reported active exploitation of CVE-2026-131524 in which unauthenticated remote attackers send crafted HTTP requests to the VPN web server on Cisco ASA and FTD devices, enabling arbitrary code execution as root or device crash.

### Search Metadata

- CVEs: CVE-2026-131524
- Threat actors: Not specified
- ATT&CK tags: T1190
- Products: Cisco Secure Firewall Adaptive Security Appliance, Cisco Secure Firewall Threat Defense, Cisco ASA, Cisco FTD
- Platforms: Not specified
- Malware: Not specified
- Tools: Not specified
- Search tags: CVE-2026-131524, T1190, Cisco Secure Firewall Adaptive Security Appliance, Cisco Secure Firewall Threat Defense, Cisco ASA, Cisco FTD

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
let lookback = 30m;
let query_window = 1h;
let vpn_ports = dynamic([443, 8443]);
let vpn_paths = dynamic(["/+CSCOE+/", "/+webvpn+/", "/vpn", "/remote"]);
let crash_keywords = dynamic(["reload", "crash", "traceback", "failover", "device reset"]);
let cisco_products = dynamic(["asa", "ftd", "cisco firepower threat defense", "cisco adaptive security appliance"]);
let http_hits = CommonSecurityLog
    | where TimeGenerated >= ago(query_window)
    | where DeviceVendor =~ "Cisco"
    | where tolower(DeviceProduct) in (cisco_products)
    | where DestinationPort in (vpn_ports)
    | where isnotempty(SourceIP)
    | where isnotempty(DeviceName)
    | where (Activity has_any ("webvpn", "http", "ssl", "clientless"))
        or (RequestURL has_any (vpn_paths))
    | summarize
        RequestCount = count(),
        FirstSeen = min(TimeGenerated),
        LastSeen = max(TimeGenerated),
        URLs = make_set(RequestURL, 20)
        by SourceIP, DeviceName, DeviceProduct;
let crash_events = CommonSecurityLog
    | where TimeGenerated >= ago(query_window)
    | where DeviceVendor =~ "Cisco"
    | where tolower(DeviceProduct) in (cisco_products)
    | where isnotempty(DeviceName)
    | where Message has_any (crash_keywords)
    | summarize CrashCount = count(), CrashTime = min(TimeGenerated) by DeviceName;
http_hits
| join kind=leftouter crash_events on DeviceName
| where RequestCount >= 10 or isnotempty(CrashTime)
| extend CorrelatedCrash = iff(
    isnotempty(CrashTime)
        and CrashTime >= FirstSeen
        and CrashTime <= LastSeen + lookback,
    true,
    false)
| project
    TimeGenerated = FirstSeen,
    LastSeen,
    SourceIP,
    DeviceName,
    DeviceProduct,
    RequestCount,
    URLs,
    CorrelatedCrash,
    CrashCount,
    CrashTime
| sort by CorrelatedCrash desc, RequestCount desc
```

### False Positives / Tuning / Risks / Caveats

**Expected false positives:**
- Legitimate VPN users generating high request counts during authentication storms or reconnect loops will exceed the RequestCount threshold.
- Planned device reloads or maintenance failovers will produce CorrelatedCrash=true without any exploitation.
- Security scanners and vulnerability assessment tools targeting the VPN endpoint will match the HTTP pattern.

**Tuning notes:**
- Run the http_hits sub-query alone over 7 days to establish a baseline RequestCount distribution before setting the production threshold.
- Review DeviceProduct values in your CommonSecurityLog with: CommonSecurityLog → where DeviceVendor =~ 'Cisco' → summarize count() by DeviceProduct — then update the cisco_products list to match exactly.
- If RequestURL is consistently empty in your environment, remove the URL path filter and rely solely on Activity keywords and DestinationPort.

**Risks / caveats:**
- CommonSecurityLog RequestURL and Activity fields are only populated when Cisco ASA/FTD syslog verbosity is configured to emit HTTP inspection messages; these fields are empty in many default syslog configurations.
- DeviceProduct values in CommonSecurityLog are derived from the syslog header and vary by firmware version and connector configuration — the four product name variants in the query may not match ingested values.
- The Message field crash keyword match (reload, crash, traceback, failover, device reset) depends on the exact syslog message format emitted by the specific ASA/FTD firmware version in use.
- RequestCount threshold of 10 may need upward adjustment in high-traffic VPN environments to avoid alert fatigue.

### Triage Runbook

**First 15 minutes:**
- Confirm the alert is tied to a real Cisco ASA/FTD device and not a parsing artifact by checking DeviceName, DeviceProduct, and the exact RequestURL/Activity values.
- Review the SourceIP reputation and whether the source is external, internal, a scanner, or a known corporate egress address.
- Check whether the alert includes CorrelatedCrash=true or a nearby CrashTime, and look for reload, traceback, failover, or device reset messages around the same time.
- Determine whether the request pattern is concentrated on VPN paths such as /+CSCOE+/, /+webvpn+/, /vpn, or /remote and whether RequestCount is unusually high.
- If the device is customer-facing and the activity is not clearly benign, treat as potential active exploitation and escalate immediately.

**Evidence to collect:**
- SourceIP, DeviceName, DeviceProduct, RequestCount, FirstSeen, LastSeen, URLs, CorrelatedCrash, CrashTime.
- Cisco ASA/FTD syslog messages around the alert window, especially any crash, reload, failover, traceback, or management-plane errors.
- Any authentication logs or VPN session logs showing successful logons, failed logons, or unusual session creation from the same SourceIP.
- Device uptime, recent reload history, and whether maintenance or failover was scheduled.
- Any concurrent alerts on the same device, especially process anomalies, configuration changes, or outbound connections from the appliance.

**Pivot points:**
- CommonSecurityLog for the same DeviceName over the prior 24 hours to identify repeated SourceIP activity and other suspicious URLs.
- CommonSecurityLog for crash-related Message keywords on the same DeviceName to confirm whether the appliance rebooted or crashed.
- Firewall or edge logs for the SourceIP to see whether it targeted other public services or only the VPN endpoint.
- VPN authentication/session logs to determine whether the source achieved any authenticated access.
- ThreatIntelligenceIndicator or external TI portal to check whether the SourceIP is associated with known exploitation activity.

**Benign explanations:**
- Planned reloads, failovers, or firmware maintenance can produce crash-like syslog keywords and device instability.
- Security scanners or vulnerability assessment tools may generate repeated HTTP requests to VPN endpoints.
- Legitimate users can create bursts of VPN traffic during reconnect storms or authentication retries.
- Connector or syslog parsing issues can misclassify generic HTTPS traffic as VPN-related if RequestURL/Activity fields are incomplete.

**Escalation criteria:**
- CorrelatedCrash is true and the crash/reload occurred during or immediately after the suspicious HTTP burst.
- The SourceIP is external, untrusted, and the request pattern matches known VPN exploitation behavior.
- There is evidence of successful VPN authentication, unexpected admin access, or device instability after the requests.
- The device becomes unreachable, reloads unexpectedly, or shows repeated crash/restart behavior.
- Multiple Cisco VPN appliances show similar activity from the same source or source range.

**Containment actions:**
- If exploitation is strongly suspected, block the SourceIP at the perimeter and restrict VPN management exposure where feasible.
- Place the Cisco ASA/FTD into heightened monitoring and preserve logs before any reboot or failover action.
- If the device is unstable, coordinate with network operations to fail over to a standby unit or isolate the management plane while preserving service.
- Capture volatile evidence and configuration backups before remediation if the appliance is still responsive.

**Closure criteria:**
- The SourceIP is confirmed as a benign scanner, internal tester, or approved monitoring source.
- The activity aligns with a documented maintenance window or planned failover and no compromise indicators are present.
- No crash, reload, authentication success, or post-alert malicious activity is found after reviewing logs and device state.
- The alert is attributable to a known false-positive pattern in the environment and the detection context is documented for future tuning.

<br/>
---
<br/>

## Detection 2: CVE-2026-131524 - Cisco ASA/FTD VPN HTTP Anomaly Correlated with Threat Intelligence

### Detection Opportunity

Inbound HTTP requests to Cisco ASA/FTD VPN endpoints from source IPs matching threat intelligence indicators, consistent with confirmed active exploitation of CVE-2026-131524.

### Intelligence Context

- Rapid7: CVE-2026-131524, Critical RCE Vulnerability in Cisco ASA and FTD — [https://www.rapid7.com/blog/post/etr-cve-2026-131524-critical-rce-vulnerability-in-cisco-asa-and-ftd](https://www.rapid7.com/blog/post/etr-cve-2026-131524-critical-rce-vulnerability-in-cisco-asa-and-ftd)
  - Context: Cisco confirmed active exploitation of CVE-2026-131524 in the wild. Rapid7 reported that unauthenticated attackers are actively targeting Cisco ASA and FTD VPN web services. Correlating inbound VPN HTTP traffic with threat intelligence enriches detection urgency even in the absence of specific published IOCs.

### Search Metadata

- CVEs: CVE-2026-131524
- Threat actors: Not specified
- ATT&CK tags: T1190
- Products: Cisco Secure Firewall Adaptive Security Appliance, Cisco Secure Firewall Threat Defense, Cisco ASA, Cisco FTD
- Platforms: Not specified
- Malware: Not specified
- Tools: Not specified
- Search tags: CVE-2026-131524, T1190, Cisco Secure Firewall Adaptive Security Appliance, Cisco Secure Firewall Threat Defense, Cisco ASA, Cisco FTD

### Relevant IOCs

No explicit IOCs were preserved for this detection.

### Metadata

- Readiness: requires environment mapping
- Platform: Microsoft Sentinel
- Analytic type: correlation
- Severity recommendation: high
- MITRE ATT&CK: Initial Access: T1190 Exploit Public-Facing Application (high)

### Deployment Gates

- ThreatIntelligenceIndicator.NetworkIP is not populated by all TI connectors — some connectors use NetworkSourceIP or custom fields depending on the STIX indicator type.
- If the TI feed does not populate NetworkIP (using NetworkSourceIP or other fields instead), the ti_ips sub-query returns zero rows and the join produces no results.

**Required telemetry:**
- CommonSecurityLog, ThreatIntelligenceIndicator

### KQL

```kql
let vpn_ports = dynamic([443, 8443]);
let cisco_products = dynamic(["asa", "ftd", "cisco firepower threat defense", "cisco adaptive security appliance"]);
let ti_ips = ThreatIntelligenceIndicator
    | where TimeGenerated >= ago(7d)
    | where isnotempty(NetworkIP)
    | where Active == true
    | where (isempty(ExpirationDateTime) or ExpirationDateTime > now())
    | where ConfidenceScore >= 50
    | summarize
        ThreatType = make_set(ThreatType, 5),
        MaxConfidence = max(ConfidenceScore),
        TI_Description = take_any(Description)
        by TI_IP = NetworkIP;
CommonSecurityLog
| where TimeGenerated >= ago(1h)
| where DeviceVendor =~ "Cisco"
| where tolower(DeviceProduct) in (cisco_products)
| where DestinationPort in (vpn_ports)
| where isnotempty(SourceIP)
| join kind=inner ti_ips on $left.SourceIP == $right.TI_IP
| project
    TimeGenerated,
    SourceIP,
    DeviceName,
    DeviceProduct,
    DestinationPort,
    Activity,
    RequestURL,
    Message,
    ThreatType,
    ConfidenceScore = MaxConfidence,
    TI_Description
| sort by ConfidenceScore desc, TimeGenerated desc
```

### False Positives / Tuning / Risks / Caveats

**Expected false positives:**
- Shared infrastructure IPs (CDNs, cloud egress ranges) flagged in TI feeds may match legitimate VPN users behind those IPs.
- TI feeds with low-quality or recycled IP indicators will produce matches against benign traffic.

**Tuning notes:**
- Verify TI indicator field population with: ThreatIntelligenceIndicator → where isnotempty(NetworkIP) → summarize count() by bin(TimeGenerated, 1d) — if count is zero, check NetworkSourceIP as an alternative join field.
- Raise ConfidenceScore threshold to 75 or higher if the connected TI feed is known to include low-fidelity indicators.
- Extend TI lookback beyond 7 days if the feed updates infrequently or indicators have long validity windows.

**Risks / caveats:**
- ThreatIntelligenceIndicator table is only present and populated when a TI connector is configured in the Sentinel workspace; the table may not exist or may contain no NetworkIP entries.
- ThreatIntelligenceIndicator.NetworkIP is not populated by all TI connectors — some connectors use NetworkSourceIP or custom fields depending on the STIX indicator type.
- CommonSecurityLog SourceIP population depends on Cisco ASA/FTD syslog verbosity and connector configuration, as noted in the companion detection.
- If the TI feed does not populate NetworkIP (using NetworkSourceIP or other fields instead), the ti_ips sub-query returns zero rows and the join produces no results.

### Triage Runbook

**First 15 minutes:**
- Verify the TI indicator details: ThreatType, ConfidenceScore, TI_Description, and whether the indicator is active and unexpired.
- Confirm the SourceIP in CommonSecurityLog is the same address matched by ThreatIntelligenceIndicator and that it is not a NAT, proxy, or shared egress address.
- Check whether the VPN request pattern is consistent with exploitation of the Cisco ASA/FTD web service and whether the device is a real internet-facing VPN endpoint.
- Review whether the same SourceIP has generated multiple requests, authentication attempts, or requests to VPN-specific paths.
- If the TI confidence is high and the traffic is inbound to a public VPN endpoint, escalate as likely active exploitation.

**Evidence to collect:**
- SourceIP, DeviceName, DeviceProduct, DestinationPort, Activity, RequestURL, TimeGenerated, ThreatType, ConfidenceScore, TI_Description.
- The original TI record details, including indicator source, expiration, and any associated campaign or malware context.
- Cisco VPN logs showing whether the source attempted authentication, established a session, or triggered errors.
- Network context for the SourceIP, including whether it belongs to a cloud provider, CDN, VPN service, or corporate proxy.
- Any related alerts from the same SourceIP across other security tools or network sensors.

**Pivot points:**
- ThreatIntelligenceIndicator for the matched IP and any related indicators from the same feed or campaign.
- CommonSecurityLog for the same SourceIP across a wider time range to identify repeated targeting or other affected devices.
- Firewall, proxy, or DNS logs to determine whether the SourceIP is a known shared infrastructure address.
- VPN authentication and session logs to check for successful access or repeated failures.
- Other detections in Sentinel for the same SourceIP or DeviceName to identify correlated compromise activity.

**Benign explanations:**
- The TI feed may contain recycled, stale, or low-fidelity IP indicators that match benign traffic.
- Shared infrastructure such as cloud egress, CDNs, or corporate proxies can cause legitimate users to match TI indicators.
- A security scanner or research tool may be listed in TI even when used for benign testing.
- SourceIP may reflect NAT or proxy translation rather than the true remote client, causing misleading matches.

**Escalation criteria:**
- ConfidenceScore is high and the SourceIP is clearly external, untrusted, and targeting the VPN endpoint.
- The same SourceIP is associated with repeated suspicious requests, authentication attempts, or crash behavior.
- The TI description references active exploitation, botnet activity, or a campaign aligned with public reporting.
- There is any evidence of successful VPN access, device instability, or follow-on activity from the same source.
- Multiple TI-matched sources target the same device or subnet within a short period.

**Containment actions:**
- Block the SourceIP or associated range if it is confirmed malicious and not a shared service address.
- Increase monitoring on the VPN appliance and preserve logs for incident response.
- If exploitation is suspected, coordinate with network operations to restrict exposure of the VPN service until the device is assessed.
- Escalate to threat intel and network teams to validate whether the indicator should be suppressed or retained.

**Closure criteria:**
- The TI match is confirmed to be a benign shared infrastructure or approved scanner address.
- The indicator is stale, low-confidence, or unrelated to the observed traffic pattern.
- No additional suspicious activity is found on the VPN appliance or related network telemetry.
- The alert is documented as a false positive with the TI source and matching rationale recorded.

<br/>
---
<br/>

## Detection 3: Python Pickle Deserialization Spawning Suspicious Child Processes

### Detection Opportunity

Python interpreter spawns unexpected child processes or network connections following execution, consistent with malicious pickle deserialization payloads delivering code execution.

### Intelligence Context

- Securelist: Pickle attacks: how threat actors use AI models and PyInstaller for stealthy code execution — [https://securelist.com/python-pickle-exploitation/122317/](https://securelist.com/python-pickle-exploitation/122317/)
  - Context: Securelist reported that attackers embed malicious payloads in Python pickle files, including those distributed as AI model files. When deserialized, these payloads execute arbitrary code. A key behavioral indicator is the Python interpreter spawning unexpected child processes or initiating network connections as a result of loading a .pkl file.

### Search Metadata

- CVEs: Not specified
- Threat actors: Not specified
- ATT&CK tags: T1059, T1059.006
- Products: Not specified
- Platforms: Python
- Malware: Not specified
- Tools: Not specified
- Search tags: T1059, Python, T1059.006

### Relevant IOCs

No explicit IOCs were preserved for this detection.

### Metadata

- Readiness: hunting-only
- Platform: Both
- Analytic type: hunting
- Severity recommendation: medium
- MITRE ATT&CK: Execution: T1059 Command and Scripting Interpreter/ T1059.006 Python (medium)

### Deployment Gates

- Do not schedule yet; validate as an analyst-led hunt first.

**Required telemetry:**
- DeviceProcessEvents

### KQL

```kql
let suspicious_children = dynamic([
    "cmd.exe", "powershell.exe", "pwsh.exe",
    "sh", "bash", "zsh",
    "curl", "wget",
    "certutil.exe", "mshta.exe", "wscript.exe", "cscript.exe",
    "regsvr32.exe", "rundll32.exe"
]);
DeviceProcessEvents
| where Timestamp >= ago(7d)
| where InitiatingProcessFileName in~ ("python.exe", "python3", "python3.exe", "python")
| where FileName in~ (suspicious_children)
| project
    Timestamp,
    DeviceName,
    AccountName,
    AccountUpn,
    InitiatingProcessId,
    InitiatingProcessFileName,
    InitiatingProcessFolderPath,
    InitiatingProcessCommandLine,
    InitiatingProcessSHA256,
    ProcessId,
    FileName,
    ProcessCommandLine,
    FolderPath,
    SHA256
| sort by Timestamp desc
```

### False Positives / Tuning / Risks / Caveats

**Expected false positives:**
- CI/CD pipeline agents running Python test frameworks that invoke shell commands (pytest, tox, invoke, fabric).
- Data science workflows using subprocess to call system utilities from Jupyter or script runners.
- Python-based configuration management tools (Ansible, SaltStack) that legitimately spawn shell processes.
- ML training scripts that call curl or wget to download datasets or model weights.

**Tuning notes:**
- To narrow to pickle-specific invocations, add: → where InitiatingProcessCommandLine has_any ('.pkl', 'pickle', 'load(', 'loads(')
- Add AccountName exclusions for known CI/CD service accounts after reviewing baseline results.
- Correlate InitiatingProcessSHA256 against VirusTotal or MDTI to prioritize results involving unsigned or low-prevalence Python binaries.

**Risks / caveats:**
- DeviceProcessEvents is only available when Microsoft Defender for Endpoint is onboarded on the target endpoints; endpoints without MDE coverage produce no telemetry.
- Without filtering InitiatingProcessCommandLine for pickle or pkl references, results will include large volumes of legitimate Python automation spawning shell processes.
- Python interpreter filenames vary across virtual environments, conda environments, and Linux distributions — variants not in the initiating process list will be missed.
- The 7-day lookback is appropriate for hunting but will be expensive on large MDE deployments; consider narrowing to 24-48 hours for repeated runs.

### Triage Runbook

**First 15 minutes:**
- Inspect the InitiatingProcessCommandLine for pickle, pkl, load, or loads references and determine whether the Python process was expected.
- Review the child process name, command line, and folder path to see whether Python spawned shell, download, or LOLBin activity.
- Check the AccountName and AccountUpn to identify whether the activity came from a developer, service account, CI/CD agent, or an unusual user.
- Look at InitiatingProcessFolderPath to distinguish system Python, virtual environments, conda, or user-writable locations.
- If the child process is a shell, downloader, or script host and the parent command line references a pickle file, escalate for deeper investigation.

**Evidence to collect:**
- Timestamp, DeviceName, AccountName, AccountUpn, InitiatingProcessFileName, InitiatingProcessFolderPath, InitiatingProcessCommandLine, InitiatingProcessSHA256, FileName, ProcessCommandLine, FolderPath, InitiatingProcessId, ProcessId.
- The full process tree before and after the alert to identify any additional spawned processes or network activity.
- File path and origin of the pickle or related input file, including whether it came from email, download, shared storage, or a model repository.
- Any network connections made by the child process or the Python interpreter after deserialization.
- Hash reputation and prevalence for the initiating Python binary and any suspicious child binaries.

**Pivot points:**
- DeviceProcessEvents for the same DeviceName and AccountName to reconstruct the full process tree around the alert time.
- DeviceFileEvents or DeviceNetworkEvents to identify file drops, downloads, or outbound connections associated with the Python process.
- Email, browser, or download telemetry to determine how the pickle file arrived on the endpoint.
- Threat intelligence or reputation lookups for InitiatingProcessSHA256 and any child process hashes.
- Identity logs to confirm whether the account is a known automation or developer identity.

**Benign explanations:**
- CI/CD pipelines and build agents often use Python to invoke shell commands or utilities as part of automation.
- Data science and ML workflows may legitimately load pickle files and spawn helper processes.
- Configuration management tools such as Ansible or SaltStack can use Python to launch shell commands.
- Scripts that download datasets or model artifacts may legitimately call curl or wget from Python.

**Escalation criteria:**
- The command line references a pickle or pkl file and the spawned child process is a shell, downloader, or script host not normally used by the account.
- The initiating Python binary is unsigned, low-prevalence, or located in an unusual writable directory.
- The activity is associated with a user or host that does not normally run Python automation.
- There is evidence of additional suspicious process spawning, persistence, or outbound network activity after the alert.
- The same host shows repeated Python-to-shell behavior outside approved development or automation windows.

**Containment actions:**
- If malicious deserialization is likely, isolate the host from the network to prevent further execution and data access.
- Terminate the suspicious process tree only after preserving process and command-line evidence where possible.
- Block or quarantine the suspicious file or archive that introduced the pickle payload.
- Reset credentials for the affected account if there is evidence of interactive compromise or token theft.

**Closure criteria:**
- The activity is confirmed to be a known-good automation, CI/CD job, or approved data science workflow.
- The pickle reference is absent and the child process behavior matches documented baseline use for the account or host.
- No additional suspicious processes, network connections, or file writes are found after review.
- The alert is documented with an approved exception or exclusion for the specific host, account, or process hash.

<br/>
---
<br/>

## Detection 4: PyInstaller Self-Extracting Executable Writing to Temp Directory and Spawning Child Process

### Detection Opportunity

PyInstaller-bundled executable extracts contents to a temporary directory and spawns a Python interpreter or unexpected child process, consistent with hidden threat delivery via malicious PyInstaller files.

### Intelligence Context

- Securelist: Pickle attacks: how threat actors use AI models and PyInstaller for stealthy code execution — [https://securelist.com/python-pickle-exploitation/122317/](https://securelist.com/python-pickle-exploitation/122317/)
  - Context: Securelist reported that attackers embed hidden threats inside PyInstaller-packaged executables. PyInstaller bundles self-extract to temporary directories at runtime. Malicious variants use this extraction behavior to unpack and execute hidden payloads, making temp-directory extraction followed by child process spawning a key behavioral indicator.

### Search Metadata

- CVEs: Not specified
- Threat actors: Not specified
- ATT&CK tags: T1059, T1059.006
- Products: PyInstaller
- Platforms: Python
- Malware: Not specified
- Tools: Not specified
- Search tags: T1059, PyInstaller, Python, T1059.006

### Relevant IOCs

No explicit IOCs were preserved for this detection.

### Metadata

- Readiness: hunting-only
- Platform: Both
- Analytic type: hunting
- Severity recommendation: medium
- MITRE ATT&CK: Execution: T1059 Command and Scripting Interpreter/ T1059.006 Python (medium)

### Deployment Gates

- Do not schedule yet; validate as an analyst-led hunt first.

**Required telemetry:**
- DeviceFileEvents, DeviceProcessEvents

### KQL

```kql
let file_extensions = dynamic([".exe", ".dll", ".pyd", ".pkl", ".pyc"]);
let excluded_installers = dynamic(["msiexec.exe", "setup.exe", "installer.exe", "update.exe", "uninstall.exe"]);
let temp_paths = dynamic(["\\Temp\\", "\\AppData\\Local\\Temp\\", "/tmp/", "\\Windows\\Temp\\", "_MEI"]);
let suspicious_children = dynamic(["python.exe", "python3.exe", "cmd.exe", "powershell.exe", "pwsh.exe"]);
let temp_writes = DeviceFileEvents
    | where Timestamp >= ago(7d)
    | where FolderPath has_any (temp_paths)
    | where FileName has_any (file_extensions)
    | where InitiatingProcessFileName !in~ (excluded_installers)
    | where isnotempty(InitiatingProcessFileName)
    | project
        TempWriteTime = Timestamp,
        DeviceName,
        InitiatingProcessFileName,
        InitiatingProcessId,
        InitiatingProcessSHA256,
        WrittenFile = FileName,
        WrittenPath = FolderPath,
        WrittenFileSHA256 = SHA256;
let child_spawns = DeviceProcessEvents
    | where Timestamp >= ago(7d)
    | where FileName in~ (suspicious_children)
    | project
        SpawnTime = Timestamp,
        DeviceName,
        ParentProcessFileName = InitiatingProcessFileName,
        ParentProcessId = InitiatingProcessId,
        ChildProcess = FileName,
        ChildProcessId = ProcessId,
        ChildCommandLine = ProcessCommandLine,
        AccountName,
        AccountUpn;
temp_writes
| join kind=inner child_spawns
    on DeviceName,
       $left.InitiatingProcessId == $right.ParentProcessId
| where SpawnTime between (TempWriteTime .. TempWriteTime + 2m)
| project
    TempWriteTime,
    SpawnTime,
    DeviceName,
    AccountName,
    AccountUpn,
    InitiatingProcessFileName,
    InitiatingProcessId,
    InitiatingProcessSHA256,
    WrittenFile,
    WrittenPath,
    WrittenFileSHA256,
    ChildProcess,
    ChildProcessId,
    ChildCommandLine
| sort by TempWriteTime desc
```

### False Positives / Tuning / Risks / Caveats

**Expected false positives:**
- Legitimate PyInstaller-packaged applications (e.g., commercial software distributed as single-file executables) that extract to temp and spawn Python.
- Software update mechanisms that extract payloads to temp directories and invoke Python post-install scripts.
- Development environments where developers run their own PyInstaller builds during testing.

**Tuning notes:**
- Add InitiatingProcessSHA256 values for known-good PyInstaller applications in your environment to an exclusion list after reviewing baseline results.
- Narrow the query to FolderPath has '_MEI' to focus on PyInstaller's default extraction directory prefix, which significantly reduces noise from generic temp-directory activity.
- Reduce the lookback to 24 hours for repeated scheduled hunting runs to limit join cost across 7 days of DeviceFileEvents and DeviceProcessEvents.

**Risks / caveats:**
- DeviceFileEvents and DeviceProcessEvents are only available when Microsoft Defender for Endpoint is onboarded on the target endpoints.
- DeviceFileEvents InitiatingProcessSHA256 maps to the SHA256 of the file write event's initiating process, not the written file — the original query aliased SHA256 from DeviceFileEvents as InitiatingProcessSHA256, which is incorrect; the written file hash is in SHA256 on DeviceFileEvents and the initiating process hash is in InitiatingProcessSHA256.
- InitiatingProcessId is recycled by the OS over time; PID-based correlation across a 7-day window may produce false matches if a PID is reused between the file write and process spawn events on the same device.
- The 2-minute correlation window may be too narrow for PyInstaller bundles with large extraction payloads on slow storage.

### Triage Runbook

**First 15 minutes:**
- Review the temp write path and confirm whether it includes PyInstaller indicators such as _MEI or a user-writable temp directory.
- Check the parent executable hash, filename, and initiating process ID to see whether it matches a known application, installer, or suspicious unknown binary.
- Inspect the child process command line and folder path to determine whether the extracted content launched Python, a shell, or another unexpected process.
- Verify the account context and whether the activity occurred during software installation, update, or a user-initiated launch.
- If the executable is unknown, unsigned, or the child process is suspicious, escalate for malware investigation.

**Evidence to collect:**
- TempWriteTime, SpawnTime, DeviceName, AccountName, AccountUpn, InitiatingProcessFileName, InitiatingProcessId, InitiatingProcessSHA256, WrittenFile, WrittenPath, WrittenFileSHA256, ChildProcess, ChildProcessId, ChildCommandLine.
- The full process tree for the parent executable and any subsequent child processes.
- File origin details for the parent executable, including download source, email attachment, removable media, or shared folder.
- Hash reputation and prevalence for both the parent executable and the extracted file.
- Any network connections, persistence changes, or additional file writes that occurred after the child process spawned.

**Pivot points:**
- DeviceProcessEvents for the same DeviceName and ParentProcessId to reconstruct the full execution chain.
- DeviceFileEvents for the same host and time window to identify additional temp writes or dropped files.
- DeviceNetworkEvents to check whether the child process made outbound connections after extraction.
- Email, browser, or download telemetry to determine how the executable arrived on the endpoint.
- Threat intelligence or reputation services for InitiatingProcessSHA256 and WrittenFileSHA256.

**Benign explanations:**
- Legitimate PyInstaller-packaged commercial software often self-extracts to temp and launches helper processes.
- Software installers and update mechanisms may extract payloads to temp directories before running post-install steps.
- Developer testing of PyInstaller builds can produce the same extraction and child process pattern.
- Some internal tools are distributed as single-file executables and will naturally match this behavior.

**Escalation criteria:**
- The parent executable is unknown, unsigned, or low-prevalence and the child process is a shell, Python interpreter, or downloader.
- The extracted file or parent executable is associated with suspicious network activity, persistence, or additional payload drops.
- The activity occurs outside a known software installation or update window and is not tied to an approved application.
- Multiple temp writes and child process spawns occur from the same executable in a short period.
- The host shows other indicators of compromise such as credential access, lateral movement, or unusual outbound connections.

**Containment actions:**
- If the executable is untrusted and the child process is suspicious, isolate the host from the network.
- Quarantine the parent executable and any extracted files if they are confirmed malicious.
- Terminate the suspicious process tree after preserving evidence if the host is actively executing malicious code.
- Coordinate with endpoint response to remove persistence and review for additional dropped artifacts.

**Closure criteria:**
- The executable is identified as a known-good PyInstaller application or approved installer.
- The temp extraction and child process behavior matches documented vendor or internal software behavior.
- No suspicious network activity, persistence, or additional malicious artifacts are found.
- The alert is added to an approved allowlist or exception based on the parent hash or application identity.

<br/>
---
<br/>

## Recommended Next Actions

### Pre-Deployment Checklist by Dependency Type

**Telemetry availability:**
- CVE-2026-131524 - Anomalous HTTP Requests to Cisco ASA/FTD VPN Web Service: Environment-specific telemetry or field mapping must be resolved for Microsoft Sentinel: CommonSecurityLog before scheduling.
- CVE-2026-131524 - Cisco ASA/FTD VPN HTTP Anomaly Correlated with Threat Intelligence: ThreatIntelligenceIndicator.NetworkIP is not populated by all TI connectors — some connectors use NetworkSourceIP or custom fields depending on the STIX indicator type.

**Schema / correlation keys:**
- CVE-2026-131524 - Cisco ASA/FTD VPN HTTP Anomaly Correlated with Threat Intelligence: If the TI feed does not populate NetworkIP (using NetworkSourceIP or other fields instead), the ti_ips sub-query returns zero rows and the join produces no results.
- Python Pickle Deserialization Spawning Suspicious Child Processes: Do not schedule yet; validate as an analyst-led hunt first.
- PyInstaller Self-Extracting Executable Writing to Temp Directory and Spawning Child Process: Do not schedule yet; validate as an analyst-led hunt first.

**Shared-table notes:**
- CommonSecurityLog: shared by CVE-2026-131524 - Anomalous HTTP Requests to Cisco ASA/FTD VPN Web Service; CVE-2026-131524 - Cisco ASA/FTD VPN HTTP Anomaly Correlated with Threat Intelligence
- DeviceProcessEvents: shared by Python Pickle Deserialization Spawning Suspicious Child Processes; PyInstaller Self-Extracting Executable Writing to Temp Directory and Spawning Child Process

### Sequenced Deployment Plan

1. Resolve environment-mapping detections next: CVE-2026-131524 - Anomalous HTTP Requests to Cisco ASA/FTD VPN Web Service; CVE-2026-131524 - Cisco ASA/FTD VPN HTTP Anomaly Correlated with Threat Intelligence.
2. Keep hunting-only detections in analyst-led mode until their promotion criteria are met: Python Pickle Deserialization Spawning Suspicious Child Processes; PyInstaller Self-Extracting Executable Writing to Temp Directory and Spawning Child Process.

### Hunting Agenda and Promotion Criteria

- Python Pickle Deserialization Spawning Suspicious Child Processes: Do not schedule yet; validate as an analyst-led hunt first.; baseline expected benign activity and define an alert-volume threshold.
- PyInstaller Self-Extracting Executable Writing to Temp Directory and Spawning Child Process: Do not schedule yet; validate as an analyst-led hunt first.; baseline expected benign activity and define an alert-volume threshold; prove correlation keys join correctly on real tenant telemetry.
- CVE-2026-131524 - Anomalous HTTP Requests to Cisco ASA/FTD VPN Web Service: Environment-specific telemetry or field mapping must be resolved for Microsoft Sentinel: CommonSecurityLog before scheduling.; baseline expected benign activity and define an alert-volume threshold.
- CVE-2026-131524 - Cisco ASA/FTD VPN HTTP Anomaly Correlated with Threat Intelligence: ThreatIntelligenceIndicator.NetworkIP is not populated by all TI connectors — some connectors use NetworkSourceIP or custom fields depending on the STIX indicator type.; baseline expected benign activity and define an alert-volume threshold; prove correlation keys join correctly on real tenant telemetry.

### Unique Blind Spot Callout

No unique blind spot was isolated beyond the detection-specific gates above.

<br/>
---
<br/>

_Generated by DevSecOpsDadAttack threat intelligence and detection engineering. Validate detections before deployment._
