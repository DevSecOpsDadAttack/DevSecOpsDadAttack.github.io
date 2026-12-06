---
layout: post
title: "Detection Engineering Brief - Sunday, December 6, 2026"
subtitle: "Threat intelligence translated into detection engineering action."
date: 2026-12-06
author: DevSecOpsDad
tags:
  - detection-engineering
  - kql
  - Q-Dir
  - DesktopOK
  - Windows
  - Python
  - CVE-2026-114938
  - T1190
  - Keycloak
  - Java
  - JVM
  - T1071
  - T1547
  - T1547.001
  - T1595
---

## Detection Engineering Summary

This brief produced 4 detection candidates.

1 production candidate, 2 hunting-only, 1 require environment mapping, and 0 rejected.

4 detections include KQL. 4 include ATT&CK mappings. 4 include triage guidance.

Search metadata extracted for this run includes: Q-Dir, DesktopOK, Windows, Python, CVE-2026-114938, T1190, Keycloak, Java, JVM, T1071, T1547, T1547.001, T1595.

No explicit IOCs were preserved for this run.

Deployment blockers or scheduling gates were identified for: Python Backdoor Establishing Outbound Connection with Persistence Artifact; Malformed Base64 Input to Keycloak Authentication Endpoint Indicating CVE-2026-114938 Exploitation Attempt; High-Volume External Scanning Against Internet-Exposed Keycloak Port.

Detection candidates were derived from recent cybersecurity reporting, operational threat research, RSS intelligence feeds, and related detection engineering sources.

<br/>
---
<br/>

## Detection 1: Tampered SoftwareOK Installer Spawning Python Interpreter

### Detection Opportunity

Tampered Q-Dir or DesktopOK installer processes spawning python.exe as a child process, indicating deployment of a Python-based backdoor via trojanized software.

### Intelligence Context

- Microsoft Security Blog: Unpacking the SoftwareOK attack chain: A Python RAT and native backdoor — [https://www.microsoft.com/en-us/security/blog/2026/12/02/unpacking-the-softwareok-attack-chain-a-python-rat-and-native-backdoor/](https://www.microsoft.com/en-us/security/blog/2026/12/02/unpacking-the-softwareok-attack-chain-a-python-rat-and-native-backdoor/)
  - Context: Microsoft investigated tampered Q-Dir and DesktopOK installers that deployed Python-based backdoors enabling persistent remote access to Windows devices. The attack chain involved installer processes spawning Python interpreter processes as part of backdoor deployment.

### Search Metadata

- CVEs: Not specified
- Threat actors: Not specified
- ATT&CK tags: T1071, T1547, T1547.001
- Products: Q-Dir, DesktopOK
- Platforms: Windows, Python
- Malware: Not specified
- Tools: Not specified
- Search tags: Q-Dir, DesktopOK, Windows, Python, T1071, T1547, T1547.001

### Relevant IOCs

No explicit IOCs were preserved for this detection.

### Metadata

- Readiness: production candidate
- Platform: Defender XDR
- Analytic type: scheduled_rule
- Severity recommendation: high
- MITRE ATT&CK: command-and-control: T1071 Application Layer Protocol (medium); persistence: T1547 Boot or Logon Autostart Execution/ T1547.001 Registry Run Keys / Startup Folder (high)

### Deployment Gates

- No gate-level deployment blockers identified.

**Required telemetry:**
- DeviceProcessEvents

### KQL

```kql
DeviceProcessEvents
| where Timestamp > ago(7d)
| where FileName in~ ("python.exe", "pythonw.exe")
| where InitiatingProcessFileName has_any ("Q-Dir", "DesktopOK")
    or (
        InitiatingProcessCommandLine has_any ("Q-Dir", "DesktopOK")
        and not (InitiatingProcessFileName in~ ("explorer.exe", "cmd.exe", "powershell.exe", "msiexec.exe"))
    )
| extend SuspiciousScriptPath = ProcessCommandLine matches regex @"(?i)(\\temp\\|\\appdata\\|\\users\\public\\|\\programdata\\)[^\s]+\.py"
| project
    Timestamp,
    DeviceId,
    DeviceName,
    AccountName,
    AccountDomain,
    InitiatingProcessFileName,
    InitiatingProcessFolderPath,
    InitiatingProcessCommandLine,
    InitiatingProcessParentFileName,
    FileName,
    ProcessCommandLine,
    FolderPath,
    SuspiciousScriptPath
| order by Timestamp desc
```

### False Positives / Tuning / Risks / Caveats

**Expected false positives:**
- Environments where Q-Dir or DesktopOK are used alongside Python-based automation tools that happen to share a parent process chain.
- Custom enterprise builds of Q-Dir or DesktopOK that legitimately bundle or invoke Python for plugin functionality.

**Tuning notes:**
- If the tampered installer executables use specific known filenames (e.g., Q-Dir_x64.exe), replace the has_any string match with an exact in~ match for lower false-positive rate.
- Add a FolderPath filter on the Python process (e.g., FolderPath contains 'Temp' or 'AppData') to further restrict to non-standard Python installations.
- Consider adding a SHA256 allowlist for known-good Q-Dir and DesktopOK installer hashes if available from your software inventory.

**Risks / caveats:**
- If the tampered installer uses a renamed executable that does not contain 'Q-Dir' or 'DesktopOK' in its filename, the detection will not fire; hash-based or folder-path-based supplementary rules should be considered.
- The 7-day lookback window may miss older infections; adjust based on retention and investigation scope.
- Environments with legitimate Python tooling invoked from non-standard parent processes may require an allowlist of known-good InitiatingProcessFileName values.

### Triage Runbook

**First 15 minutes:**
- Confirm the parent process is a Q-Dir or DesktopOK installer and note the full parent command line, folder path, and timestamp.
- Check whether the Python process is running from a user-writable or temp path and whether the command line references a .py script or unusual arguments.
- Identify the user account that launched the process and verify whether that user recently installed or updated Q-Dir/DesktopOK intentionally.
- Look for follow-on activity from the same host such as outbound connections, additional child processes, or registry run key creation.

**Evidence to collect:**
- DeviceName, AccountName, AccountDomain, Timestamp, FileName, ProcessCommandLine, FolderPath, InitiatingProcessFileName, InitiatingProcessFolderPath, InitiatingProcessCommandLine, InitiatingProcessParentFileName.
- Any file hashes, signer information, and installation source for the Q-Dir/DesktopOK installer if available from endpoint telemetry or software inventory.
- Recent DeviceNetworkEvents for the same DeviceId showing python.exe/pythonw.exe outbound connections.
- Recent DeviceRegistryEvents or scheduled task creation on the same host to determine whether persistence was established.

**Pivot points:**
- DeviceProcessEvents for the same DeviceId to reconstruct the full process tree around the installer and python.exe launch.
- DeviceNetworkEvents for python.exe/pythonw.exe to identify outbound C2-like traffic or unusual remote destinations.
- DeviceRegistryEvents and DeviceScheduledEvents to check for Run keys, RunOnce, Startup folder, or scheduled task persistence.
- Software inventory or file reputation sources to validate whether the installer hash matches a known-good Q-Dir/DesktopOK package.

**Benign explanations:**
- A legitimate Q-Dir or DesktopOK installation that bundles Python for plugin or automation functionality.
- An internal packaging or deployment process that launches Python as part of software customization.
- A developer or power user manually invoking Python from a legitimate installer test environment.

**Escalation criteria:**
- Python is launched from a temp, downloads, or AppData path and the parent installer is unsigned, unexpected, or recently downloaded.
- The same host shows outbound connections from python.exe plus persistence artifacts or additional suspicious child processes.
- The installer hash is unknown, mismatched, or the user denies installing Q-Dir/DesktopOK.
- Any evidence of credential theft, lateral movement, or additional payload staging appears on the host.

**Containment actions:**
- Isolate the endpoint from the network if the Python process is still active or persistence is confirmed.
- Terminate the suspicious python.exe/pythonw.exe process and preserve the installer and script artifacts for analysis.
- Disable or reset the affected user account if there is evidence of malicious installation or account misuse.
- Block the installer hash and any confirmed malicious script or payload paths across the environment.

**Closure criteria:**
- The installer is verified as a known-good, signed package from an approved source and Python usage is explained by documented software behavior.
- No suspicious outbound connections, persistence, or additional malicious activity are found on the host.
- The parent process path, command line, and file reputation align with an approved deployment or automation workflow.
- Any suspicious artifacts are removed or remediated and the host is monitored for recurrence.

<br/>
---
<br/>

## Detection 2: Python Backdoor Establishing Outbound Connection with Persistence Artifact

### Detection Opportunity

Python interpreter process making outbound network connections combined with creation of a registry run key or scheduled task, consistent with a Python-based RAT establishing persistent remote access after delivery via tampered SoftwareOK installers.

### Intelligence Context

- Microsoft Security Blog: Unpacking the SoftwareOK attack chain: A Python RAT and native backdoor — [https://www.microsoft.com/en-us/security/blog/2026/12/02/unpacking-the-softwareok-attack-chain-a-python-rat-and-native-backdoor/](https://www.microsoft.com/en-us/security/blog/2026/12/02/unpacking-the-softwareok-attack-chain-a-python-rat-and-native-backdoor/)
  - Context: The Python-based backdoor deployed via tampered SoftwareOK installers enabled persistent remote access to Windows devices. This detection correlates outbound network activity from python.exe with concurrent registry-based persistence creation on the same device within a short time window.

### Search Metadata

- CVEs: Not specified
- Threat actors: Not specified
- ATT&CK tags: T1071, T1547, T1547.001
- Products: Q-Dir, DesktopOK
- Platforms: Windows, Python
- Malware: Not specified
- Tools: Not specified
- Search tags: Q-Dir, DesktopOK, Windows, Python, T1071, T1547, T1547.001

### Relevant IOCs

No explicit IOCs were preserved for this detection.

### Metadata

- Readiness: hunting-only
- Platform: Defender XDR
- Analytic type: hunting
- Severity recommendation: high
- MITRE ATT&CK: command-and-control: T1071 Application Layer Protocol (medium); persistence: T1547 Boot or Logon Autostart Execution/ T1547.001 Registry Run Keys / Startup Folder (high)

### Deployment Gates

- Do not schedule yet; validate as an analyst-led hunt first.

**Required telemetry:**
- DeviceNetworkEvents, DeviceRegistryEvents

### KQL

```kql
let PythonNetworkEvents = DeviceNetworkEvents
| where Timestamp > ago(7d)
| where InitiatingProcessFileName in~ ("python.exe", "pythonw.exe")
| where RemoteIPType == "Public"
| project
    DeviceId,
    DeviceName,
    NetworkTimestamp = Timestamp,
    RemoteIP,
    RemotePort,
    InitiatingProcessFolderPath,
    NetworkCommandLine = InitiatingProcessCommandLine;
let PythonPersistence = DeviceRegistryEvents
| where Timestamp > ago(7d)
| where InitiatingProcessFileName in~ ("python.exe", "pythonw.exe")
| where ActionType == "RegistryValueSet"
| where RegistryKey has_any (
    "\\CurrentVersion\\Run",
    "\\CurrentVersion\\RunOnce",
    "\\Winlogon"
)
| project
    DeviceId,
    DeviceName,
    PersistenceTimestamp = Timestamp,
    RegistryKey,
    RegistryValueName,
    RegistryValueData,
    PersistenceCommandLine = InitiatingProcessCommandLine;
PythonNetworkEvents
| join kind=inner PythonPersistence on DeviceId
| extend TimeDeltaMinutes = abs(datetime_diff('minute', NetworkTimestamp, PersistenceTimestamp))
| where TimeDeltaMinutes <= 30
| project
    DeviceId,
    DeviceName,
    NetworkTimestamp,
    PersistenceTimestamp,
    TimeDeltaMinutes,
    RemoteIP,
    RemotePort,
    InitiatingProcessFolderPath,
    NetworkCommandLine,
    RegistryKey,
    RegistryValueName,
    RegistryValueData,
    PersistenceCommandLine
| order by NetworkTimestamp desc
```

### False Positives / Tuning / Risks / Caveats

**Expected false positives:**
- Python-based software update agents or package managers (e.g., pip, conda) that make outbound connections and write run keys as part of legitimate update scheduling.
- Python-based enterprise monitoring or RMM agents that establish outbound connections and register themselves for persistence.
- Developer workstations where Python scripts are used for automation and may incidentally write to run keys.

**Tuning notes:**
- To reduce false positives from legitimate Python tooling, add an InitiatingProcessFolderPath filter excluding standard Python installation paths such as 'C:\\Python' or 'C:\\Program Files\\Python'.
- Restrict RemotePort to uncommon ports (exclude 80, 443) if legitimate Python tools in the environment use standard web ports.
- Consider chaining this query with the SoftwareOK installer spawning detection by filtering DeviceId to devices that also appear in the first detection's results within the same time window.
- Adjust the TimeDeltaMinutes threshold based on observed campaign timing if telemetry from the specific campaign becomes available.

**Risks / caveats:**
- RemoteIPType field availability in DeviceNetworkEvents depends on Defender for Endpoint plan and sensor version; if unpopulated, the public IP filter will silently drop all rows. Validate that RemoteIPType is populated in your environment before relying on this filter.
- RemoteIPType may not be populated in all Defender for Endpoint deployments; if empty, the public IP filter will exclude all events and the query will return no results.
- The 30-minute correlation window is a heuristic; slow-moving implants that establish persistence before or long after the first C2 beacon will be missed.
- The query does not chain back to the SoftwareOK installer parent process, so it will fire on any Python-based RAT regardless of delivery mechanism.

### Triage Runbook

**First 15 minutes:**
- Validate the timing between the outbound connection and the persistence event on the same DeviceId and confirm both are tied to python.exe/pythonw.exe.
- Review the remote IP, port, and connection pattern to determine whether the traffic looks like C2, update traffic, or legitimate service communication.
- Inspect the registry key/value written and determine whether it is a Run, RunOnce, or Winlogon persistence mechanism.
- Check the Python process folder path and command line for a script in Temp, AppData, ProgramData, or another user-writable location.

**Evidence to collect:**
- DeviceName, DeviceId, NetworkTimestamp, PersistenceTimestamp, TimeDeltaMinutes, RemoteIP, RemotePort, InitiatingProcessFolderPath, NetworkCommandLine, RegistryKey, RegistryValueName, RegistryValueData, PersistenceCommandLine.
- Any additional DeviceNetworkEvents from the same host showing repeated connections, beaconing intervals, or unusual destinations.
- Any DeviceProcessEvents showing the parent process that launched python.exe/pythonw.exe and any child processes spawned afterward.
- Any DeviceRegistryEvents or DeviceScheduledEvents showing additional persistence beyond the first observed artifact.

**Pivot points:**
- DeviceNetworkEvents for the same DeviceId and time window to identify all remote destinations and ports used by python.exe/pythonw.exe.
- DeviceRegistryEvents to enumerate all registry writes by the same process and confirm whether persistence is limited or multi-pronged.
- DeviceProcessEvents to reconstruct the process tree and identify the original installer or launcher.
- DeviceFileEvents if available to locate the script, dropped payloads, or supporting files referenced by the Python command line.

**Benign explanations:**
- Legitimate Python-based update agents, package managers, or enterprise tooling that both connect externally and register persistence.
- Developer automation scripts that use Run keys or scheduled tasks for convenience on test or lab systems.
- Remote management or monitoring agents built on Python that are intentionally persistent and network-connected.

**Escalation criteria:**
- The Python process runs from a non-standard path and the registry value points to a suspicious script or executable.
- Outbound traffic is to an unknown public IP, uses unusual ports, or shows periodic beaconing with no business justification.
- The host also shows evidence of the tampered SoftwareOK installer chain or other malicious process activity.
- Multiple hosts exhibit the same pattern, suggesting a broader campaign or shared payload.

**Containment actions:**
- Isolate the host if persistence is confirmed or if the remote connection appears to be active C2.
- Kill the Python process and remove the persistence artifact after preserving evidence.
- Block the remote IP/domain/port if confirmed malicious and coordinate with network controls.
- Reset credentials for the affected user if the process was launched in a suspicious user context or account compromise is suspected.

**Closure criteria:**
- The Python activity is attributed to a known-good application, update agent, or approved automation workflow.
- The registry artifact is validated as legitimate and no additional suspicious network or process behavior is present.
- No evidence of the tampered installer chain, dropped scripts, or malicious persistence remains on the host.
- The host is clean after remediation and monitored without recurrence for an agreed observation period.

<br/>
---
<br/>

## Detection 3: Malformed Base64 Input to Keycloak Authentication Endpoint Indicating CVE-2026-114938 Exploitation Attempt

### Detection Opportunity

Inbound HTTP requests to Keycloak authentication endpoints containing anomalously large or structurally malformed Base64-encoded parameters, consistent with exploitation attempts targeting the Java BASE64 decoder memory corruption vulnerability CVE-2026-114938.

### Intelligence Context

- SANS ISC: Exposing a Vulnerable Keycloak Server to the Internet, (Fri, Dec 4th) — [https://isc.sans.edu/diary/rss/33576](https://isc.sans.edu/diary/rss/33576)
  - Context: A researcher exposed a vulnerable Keycloak instance to the internet and observed active exploitation attempts. Attackers sent specially crafted Base64 strings to exploit a Java BASE64 decoder memory corruption vulnerability (CVE-2026-114938), targeting Keycloak authentication endpoints.

### Search Metadata

- CVEs: CVE-2026-114938
- Threat actors: Not specified
- ATT&CK tags: T1190, T1595
- Products: Keycloak
- Platforms: Java, JVM
- Malware: Not specified
- Tools: Not specified
- Search tags: CVE-2026-114938, T1190, Keycloak, Java, JVM, T1595

### Relevant IOCs

No explicit IOCs were preserved for this detection.

### Metadata

- Readiness: requires environment mapping
- Platform: Microsoft Sentinel
- Analytic type: hunting
- Severity recommendation: high
- MITRE ATT&CK: reconnaissance: T1595 Active Scanning (high); initial-access: T1190 Exploit Public-Facing Application (medium)

### Deployment Gates

- RequestBody is not populated by default in CommonSecurityLog for most CEF connectors; it requires a WAF or reverse proxy explicitly configured to forward HTTP request body content. If RequestBody is empty, the isnotempty(RequestBody) filter will exclude all rows and the query will return no results.

**Required telemetry:**
- CommonSecurityLog

### KQL

```kql
CommonSecurityLog
| where TimeGenerated > ago(7d)
| where RequestURL has_any ("/auth/realms", "/realms", "/protocol/openid-connect", "/token")
| where isnotempty(RequestBody)
| extend Base64Candidates = extract_all(@"[A-Za-z0-9+/=]{200,}", RequestBody)
| extend MalformedChars = extract_all(@"[^A-Za-z0-9+/=\t\r\n ]{3,}", RequestBody)
| where array_length(Base64Candidates) > 0 or array_length(MalformedChars) > 0
| project
    TimeGenerated,
    SourceIP,
    DestinationPort,
    RequestURL,
    Activity,
    DeviceVendor,
    DeviceProduct,
    Base64Candidates,
    MalformedChars,
    RequestBody
| order by TimeGenerated desc
```

### False Positives / Tuning / Risks / Caveats

**Expected false positives:**
- Large legitimate OAuth tokens or SAML assertions passed to Keycloak endpoints that exceed the 200-character Base64 threshold.
- Security scanners or penetration testing tools that send oversized payloads to authentication endpoints as part of authorized testing.
- Applications that pass large JWT tokens or encrypted blobs through Keycloak authentication flows.

**Tuning notes:**
- Confirm that your WAF or reverse proxy connector populates the RequestBody field in CommonSecurityLog before deploying; run a baseline query with only the RequestURL filter and check whether RequestBody is non-empty.
- Add a DeviceVendor or DeviceProduct filter to restrict results to the specific log source fronting your Keycloak instance.
- Adjust the Base64 length threshold based on the maximum legitimate token size observed in your Keycloak deployment by baselining normal RequestBody content.
- Add a DestinationPort filter matching your Keycloak listener port (8080 or 8443) if the log source populates DestinationPort.

**Risks / caveats:**
- RequestBody is not populated by default in CommonSecurityLog for most CEF connectors; it requires a WAF or reverse proxy explicitly configured to forward HTTP request body content. If RequestBody is empty, the isnotempty(RequestBody) filter will exclude all rows and the query will return no results.
- CommonSecurityLog RequestURL field population depends on the specific connector and device type forwarding logs; Keycloak application logs forwarded via syslog may not populate RequestURL in the standard CEF mapping.
- The 200-character Base64 length threshold is a heuristic; the actual exploit payload length for CVE-2026-114938 is not publicly documented, so the threshold may need adjustment once exploit details are available.
- The CVE identifier CVE-2026-114938 is future-dated and cannot be cross-referenced against current public vulnerability databases; the detection logic is based on the behavioral description in the source article rather than confirmed exploit payload structure.

### Triage Runbook

**First 15 minutes:**
- Confirm the request targets a Keycloak authentication endpoint and review the source IP, destination port, and request body characteristics.
- Check whether the request body contains oversized, malformed, or repeated Base64-like strings and whether the same source has made multiple attempts.
- Validate whether the Keycloak instance is internet-facing and whether the relevant WAF, reverse proxy, or application logs show any server-side errors or crashes around the same time.
- Determine whether the source IP is a scanner, known testing tool, or a normal client behind a corporate NAT.

**Evidence to collect:**
- TimeGenerated, SourceIP, DestinationPort, RequestURL, Activity, DeviceVendor, DeviceProduct, Base64Candidates, MalformedChars, RequestBody.
- Any Keycloak application logs, WAF logs, reverse proxy logs, or JVM crash/error logs from the same time window.
- Any repeated requests from the same SourceIP or related IPs to the same endpoint or adjacent authentication paths.
- Asset details for the Keycloak host, including version, exposure status, and whether compensating controls are in place.

**Pivot points:**
- CommonSecurityLog for the same SourceIP to identify repeated attempts, other targeted URLs, and request volume.
- Keycloak application logs or reverse proxy logs to look for 500 errors, stack traces, or abnormal authentication failures.
- WAF or perimeter firewall logs to determine whether the request was blocked, allowed, or inspected.
- Vulnerability management or CMDB data to confirm whether the Keycloak instance is internet-facing and potentially affected.

**Benign explanations:**
- Authorized penetration testing or vulnerability scanning against the Keycloak service.
- Large legitimate authentication payloads such as SAML assertions, JWTs, or long OAuth-related tokens.
- Misconfigured client applications sending malformed authentication data due to application bugs rather than hostile intent.

**Escalation criteria:**
- The same source IP sends repeated malformed requests across multiple endpoints or hosts.
- Keycloak logs show crashes, memory corruption symptoms, or abnormal authentication service behavior after the request.
- The host is internet-exposed and not patched or otherwise protected against the referenced vulnerability.
- There are signs of successful exploitation such as new sessions, unexpected admin actions, or post-exploitation activity.

**Containment actions:**
- Block or rate-limit the source IP at the WAF or perimeter if the activity is clearly malicious and ongoing.
- Increase inspection or temporarily restrict access to the Keycloak endpoint if exploitation is active and the service is exposed.
- If compromise is suspected, isolate the Keycloak host or move it behind emergency access controls while preserving logs.
- Coordinate rapid patching or mitigation with the application owner if the environment is confirmed vulnerable.

**Closure criteria:**
- The request is confirmed as authorized testing or a benign client error and no server-side impact is observed.
- No repeated malicious activity from the source IP is present after review of surrounding logs.
- Keycloak logs show no crash, exploit success, or unauthorized access tied to the request.
- The exposure and patch status are documented and any required mitigations are in place.

<br/>
---
<br/>

## Detection 4: High-Volume External Scanning Against Internet-Exposed Keycloak Port

### Detection Opportunity

High-volume or geographically distributed inbound connection attempts to Keycloak default service ports from external IP addresses, consistent with active scanning and exploitation targeting of internet-exposed Keycloak instances vulnerable to CVE-2026-114938.

### Intelligence Context

- SANS ISC: Exposing a Vulnerable Keycloak Server to the Internet, (Fri, Dec 4th) — [https://isc.sans.edu/diary/rss/33576](https://isc.sans.edu/diary/rss/33576)
  - Context: Active attacks were observed against an internet-exposed Keycloak instance, with multiple inbound connection attempts from external sources targeting the authentication service. The researcher documented the attack patterns observed against the exposed instance.

### Search Metadata

- CVEs: CVE-2026-114938
- Threat actors: Not specified
- ATT&CK tags: T1190, T1595
- Products: Keycloak
- Platforms: Java, JVM
- Malware: Not specified
- Tools: Not specified
- Search tags: CVE-2026-114938, T1190, Keycloak, Java, JVM, T1595

### Relevant IOCs

No explicit IOCs were preserved for this detection.

### Metadata

- Readiness: hunting-only
- Platform: Defender XDR
- Analytic type: hunting
- Severity recommendation: medium
- MITRE ATT&CK: reconnaissance: T1595 Active Scanning (high); initial-access: T1190 Exploit Public-Facing Application (medium)

### Deployment Gates

- Do not schedule yet; validate as an analyst-led hunt first.

**Required telemetry:**
- DeviceNetworkEvents

### KQL

```kql
let KeycloakPorts = dynamic([8080, 8443]);
DeviceNetworkEvents
| where Timestamp > ago(1d)
| where LocalPort in (KeycloakPorts)
| where RemoteIPType == "Public"
| where ActionType in ("InboundConnectionAccepted", "ConnectionRequest")
| summarize
    ConnectionCount = count(),
    UniqueRemoteIPs = dcount(RemoteIP)
    by DeviceId, DeviceName, LocalPort, HourBucket = bin(Timestamp, 1h)
| where ConnectionCount > 50 or UniqueRemoteIPs > 10
| project
    HourBucket,
    DeviceName,
    DeviceId,
    LocalPort,
    ConnectionCount,
    UniqueRemoteIPs
| order by UniqueRemoteIPs desc, ConnectionCount desc
```

### False Positives / Tuning / Risks / Caveats

**Expected false positives:**
- Legitimate high-traffic Keycloak deployments serving many external clients may exceed the connection threshold during peak usage.
- Load balancer health checks from external probes may generate repeated connections to Keycloak ports.
- Security scanning tools authorized by the organization targeting the Keycloak host.

**Tuning notes:**
- Update the KeycloakPorts list to match the actual listener ports configured in your Keycloak deployment if non-default ports are used.
- After baselining normal inbound connection volume to the Keycloak host, adjust the ConnectionCount and UniqueRemoteIPs thresholds to match the 99th percentile of normal traffic plus a margin.
- To restrict the detection to the specific Keycloak host, add a DeviceName filter matching your Keycloak server's hostname.
- For a Sentinel variant, replace DeviceNetworkEvents with CommonSecurityLog filtered by DeviceProduct matching your network perimeter device and DestinationPort in (8080, 8443), then summarize by SourceIP and TimeGenerated bin.

**Risks / caveats:**
- ActionType values 'InboundConnectionAccepted' and 'ConnectionRequest' must be validated against the ActionType values actually present in DeviceNetworkEvents in the target environment; available ActionType values vary by sensor version and OS.
- RemoteIPType field availability depends on Defender for Endpoint plan and sensor version; if unpopulated, the public IP filter will silently exclude all rows.
- ActionType values 'InboundConnectionAccepted' and 'ConnectionRequest' may not be present in all Defender for Endpoint deployments; run a distinct ActionType query against DeviceNetworkEvents to confirm available values before relying on this filter.
- The connection count threshold of 50 per hour and unique source IP threshold of 10 are heuristics; they must be baselined against normal inbound traffic to the Keycloak host to avoid chronic false positives or missed detections.

### Triage Runbook

**First 15 minutes:**
- Confirm the target host and local port are actually Keycloak listeners and not another public web service.
- Review the hourly connection count and unique source IP count to see whether the spike is isolated or sustained across multiple hours.
- Check whether the source IPs are geographically distributed, from cloud providers, or associated with known scanners.
- Verify whether the traffic was accepted, rejected, or rate-limited and whether any application errors occurred on the host.

**Evidence to collect:**
- DeviceName, DeviceId, LocalPort, HourBucket, ConnectionCount, UniqueRemoteIPs.
- A sample of raw DeviceNetworkEvents for the same host to inspect source IPs, timing, and ActionType values.
- Any Keycloak, reverse proxy, or firewall logs showing whether requests reached the application layer.
- Asset metadata showing whether the host is internet-facing, load balanced, or protected by a WAF/CDN.

**Pivot points:**
- DeviceNetworkEvents for the same DeviceId and a wider time window to identify the start and end of the scan.
- Firewall, WAF, or load balancer logs to determine whether the traffic was blocked or passed through.
- Keycloak application logs to check for authentication failures or error spikes during the scan window.
- Threat intelligence or scanner reputation sources for the most frequent source IPs if available.

**Benign explanations:**
- Legitimate load balancer health checks or uptime monitoring from external probes.
- Authorized vulnerability scanning or red team activity.
- A high-traffic public Keycloak deployment serving many external users, especially during peak login periods.

**Escalation criteria:**
- The scan is sustained, distributed, and accompanied by exploit-like request patterns or application errors.
- The Keycloak host is internet-exposed, unpatched, or known to be vulnerable to the referenced issue.
- The same source IPs also appear in malformed payload or exploit attempt detections.
- There is evidence of successful authentication abuse, crashes, or service degradation.

**Containment actions:**
- If the traffic is clearly malicious and ongoing, block or rate-limit the most aggressive source IPs at the perimeter.
- Tighten exposure by restricting Keycloak access to trusted networks or a WAF if operationally feasible.
- Increase monitoring on the host and surrounding perimeter for follow-on exploit attempts.
- Coordinate with the service owner to validate patching and hardening if the host is exposed.

**Closure criteria:**
- Traffic is attributable to approved monitoring, testing, or expected public usage and no abnormal application behavior is observed.
- The host is confirmed to be protected by compensating controls and no exploit indicators are present.
- Connection volume returns to baseline and no related malicious requests are observed.
- Any required hardening actions are documented and tracked to completion.

<br/>
---
<br/>

## Recommended Next Actions

### Pre-Deployment Checklist by Dependency Type

**Schema / correlation keys:**
- Python Backdoor Establishing Outbound Connection with Persistence Artifact: Do not schedule yet; validate as an analyst-led hunt first.
- High-Volume External Scanning Against Internet-Exposed Keycloak Port: Do not schedule yet; validate as an analyst-led hunt first.

**Telemetry availability:**
- Malformed Base64 Input to Keycloak Authentication Endpoint Indicating CVE-2026-114938 Exploitation Attempt: RequestBody is not populated by default in CommonSecurityLog for most CEF connectors; it requires a WAF or reverse proxy explicitly configured to forward HTTP request body content. If RequestBody is empty, the isnotempty(RequestBody) filter will exclude all rows and the query will return no results.

**Shared-table notes:**
- DeviceNetworkEvents: shared by Python Backdoor Establishing Outbound Connection with Persistence Artifact; High-Volume External Scanning Against Internet-Exposed Keycloak Port

### Sequenced Deployment Plan

1. Start with production candidates that have no gate-level blockers: Tampered SoftwareOK Installer Spawning Python Interpreter.
2. Resolve environment-mapping detections next: Malformed Base64 Input to Keycloak Authentication Endpoint Indicating CVE-2026-114938 Exploitation Attempt.
3. Keep hunting-only detections in analyst-led mode until their promotion criteria are met: Python Backdoor Establishing Outbound Connection with Persistence Artifact; High-Volume External Scanning Against Internet-Exposed Keycloak Port.

### Hunting Agenda and Promotion Criteria

- Python Backdoor Establishing Outbound Connection with Persistence Artifact: Do not schedule yet; validate as an analyst-led hunt first.; baseline expected benign activity and define an alert-volume threshold.
- High-Volume External Scanning Against Internet-Exposed Keycloak Port: Do not schedule yet; validate as an analyst-led hunt first.; baseline expected benign activity and define an alert-volume threshold.
- Malformed Base64 Input to Keycloak Authentication Endpoint Indicating CVE-2026-114938 Exploitation Attempt: RequestBody is not populated by default in CommonSecurityLog for most CEF connectors; it requires a WAF or reverse proxy explicitly configured to forward HTTP request body content. If RequestBody is empty, the isnotempty(RequestBody) filter will exclude all rows and the query will return no results.; baseline expected benign activity and define an alert-volume threshold.

### Unique Blind Spot Callout

No unique blind spot was isolated beyond the detection-specific gates above.

<br/>
---
<br/>

_Generated by DevSecOpsDadAttack threat intelligence and detection engineering. Validate detections before deployment._
