---
layout: post
title: "Detection Engineering Brief - Saturday, December 5, 2026"
subtitle: "Threat intelligence translated into detection engineering action."
date: 2026-12-05
author: DevSecOpsDad
tags:
  - detection-engineering
  - kql
  - T1059
  - Windows
  - CVE-2026-114938
  - T1190
  - Keycloak
  - Java
  - email security gateways
  - T1071
  - T1053
  - T1053.005
  - T1547
  - T1547.001
---

## Detection Engineering Summary

This brief produced 5 detection candidates.

1 production candidate, 2 hunting-only, 2 require environment mapping, and 0 rejected.

5 detections include KQL. 4 include ATT&CK mappings. 5 include triage guidance.

Search metadata extracted for this run includes: T1059, Windows, CVE-2026-114938, T1190, Keycloak, Java, email security gateways, T1071, T1053, T1053.005, T1547, T1547.001.

No explicit IOCs were preserved for this run.

Deployment blockers or scheduling gates were identified for: Tampered Installer Spawning Python Process - SoftwareOK Attack Chain; Python RAT Outbound Network Connection with Persistence Artifact Creation; Anomalous BASE64 Payload in Requests to Keycloak Endpoint - CVE-2026-114938; High-Rate Inbound Scanning to Internet-Exposed Keycloak Service from External IPs.

Detection candidates were derived from recent cybersecurity reporting, operational threat research, RSS intelligence feeds, and related detection engineering sources.

<br/>
---
<br/>

## Detection 1: Tampered Installer Spawning Python Process - SoftwareOK Attack Chain

### Detection Opportunity

Tampered Q-Dir or DesktopOK installers spawning Python interpreter processes as part of a backdoor deployment chain.

### Intelligence Context

- Microsoft Security Blog: Unpacking the SoftwareOK attack chain: A Python RAT and native backdoor — [https://www.microsoft.com/en-us/security/blog/2026/12/02/unpacking-the-softwareok-attack-chain-a-python-rat-and-native-backdoor/](https://www.microsoft.com/en-us/security/blog/2026/12/02/unpacking-the-softwareok-attack-chain-a-python-rat-and-native-backdoor/)
  - Context: Tampered Q-Dir and DesktopOK installers were observed deploying Python-based backdoors, with python.exe spawned as a child of the installer process to establish persistent remote access on Windows devices.

### Search Metadata

- CVEs: Not specified
- Threat actors: Not specified
- ATT&CK tags: T1059, T1071, T1053, T1053.005, T1547, T1547.001
- Products: Not specified
- Platforms: Windows
- Malware: Not specified
- Tools: Not specified
- Search tags: T1059, Windows, T1071, T1053, T1053.005, T1547, T1547.001

### Relevant IOCs

No explicit IOCs were preserved for this detection.

### Metadata

- Readiness: hunting-only
- Platform: Defender XDR
- Analytic type: hunting
- Severity recommendation: high
- MITRE ATT&CK: command-and-control: T1071 Application Layer Protocol (medium); persistence: T1053 Scheduled Task/Job/ T1053.005 Scheduled Task (high); persistence: T1547 Boot or Logon Autostart Execution/ T1547.001 Registry Run Keys / Startup Folder (high)

### Deployment Gates

- Do not schedule yet; validate as an analyst-led hunt first.

**Required telemetry:**
- DeviceProcessEvents, DeviceFileEvents

### KQL

```kql
let PythonFromInstaller = DeviceProcessEvents
| where Timestamp > ago(7d)
| where FileName in~ ("python.exe", "pythonw.exe")
| where InitiatingProcessFileName has_any ("q-dir", "desktopok", "setup", "install")
| extend MatchConfidence = iff(InitiatingProcessFileName has_any ("q-dir", "desktopok"), "High", "Medium")
| project DeviceId, DeviceName, InstallTimestamp = Timestamp, InitiatingProcessFileName,
    InitiatingProcessFolderPath, InitiatingProcessCommandLine, InitiatingProcessSHA256,
    ProcessCommandLine, FolderPath, MatchConfidence;
let FilesDropped = DeviceFileEvents
| where Timestamp > ago(7d)
| where ActionType == "FileCreated"
| where FolderPath has_any ("AppData", "Temp", "ProgramData")
| where FileName endswith ".py" or FileName endswith ".pyw" or FileName endswith ".exe"
| project DeviceId, FileTimestamp = Timestamp, DroppedFileName = FileName,
    DroppedFilePath = FolderPath, DroppedFileSHA256 = SHA256;
PythonFromInstaller
| join kind=inner FilesDropped on DeviceId
| where FileTimestamp between (InstallTimestamp .. (InstallTimestamp + 2m))
| project DeviceName, InstallTimestamp, InitiatingProcessFileName, InitiatingProcessFolderPath,
    InitiatingProcessCommandLine, InitiatingProcessSHA256, ProcessCommandLine,
    DroppedFileName, DroppedFilePath, DroppedFileSHA256, FileTimestamp, MatchConfidence
| order by MatchConfidence asc, InstallTimestamp desc
```

### False Positives / Tuning / Risks / Caveats

**Expected false positives:**
- Legitimate software installers that bundle Python (e.g., machine learning toolkits, scientific software, game engines) will match the broad 'setup' and 'install' keywords.
- Developer environments where pip or conda is invoked during installation workflows will generate matches.
- Corporate software deployment tools that use Python-based post-install scripts may trigger this logic.

**Tuning notes:**
- After initial hunting runs, build an exclusion list of known-good InitiatingProcessFileName values that legitimately spawn Python and add them as a 'let KnownGoodInstallers' filter.
- Consider narrowing to InitiatingProcessFolderPath values outside of 'C:\Program Files' and 'C:\Program Files (x86)' to reduce noise from legitimate vendor installers.
- Adjust the file creation correlation window (currently 2 minutes) based on observed timing in confirmed malicious cases from threat hunting results.
- If the environment has no legitimate use of Q-Dir or DesktopOK, a separate high-fidelity rule scoped only to those two filenames could be promoted to production_candidate.

**Risks / caveats:**
- The 'setup' and 'install' keyword matches will produce high false-positive volume in environments with active software deployment. Analysts should focus on MatchConfidence='High' results first.
- The 2-minute correlation window between process spawn and file drop may miss slow-executing installers or be too wide for some environments.
- InitiatingProcessFileName reflects only the filename, not the full path; a tampered binary with a generic name like 'setup.exe' will not be distinguishable from legitimate installers without path context.
- DeviceFileEvents SHA256 field (DroppedFileSHA256) may not be populated for all file creation events depending on MDE sensor configuration and file size.

### Triage Runbook

**First 15 minutes:**
- Confirm whether the parent process is exactly q-dir or desktopok; treat those as higher confidence than generic setup/install matches.
- Review the parent process path and hash; prioritize installers launched from AppData, Temp, Downloads, or other user-writable locations.
- Inspect the python.exe command line and any dropped files for script paths, encoded content, or execution from the same temporary directory.
- Check whether the same host also shows scheduled task creation, Run key modification, or additional suspicious child processes shortly after the installer ran.

**Evidence to collect:**
- InitiatingProcessFileName, InitiatingProcessFolderPath, InitiatingProcessCommandLine, and InitiatingProcessSHA256 for the installer.
- ProcessCommandLine for python.exe and any child processes spawned by python.exe.
- DroppedFileName, DroppedFilePath, DroppedFileSHA256, and FileTimestamp for files created near the install time.
- Any related DeviceProcessEvents showing reg.exe, schtasks.exe, powershell.exe, cmd.exe, or other persistence-related activity on the same DeviceId.

**Pivot points:**
- DeviceProcessEvents for the same DeviceId and a 30-minute window around InstallTimestamp to find additional child processes and persistence commands.
- DeviceFileEvents for the same DeviceId to identify other files created in AppData, Temp, or ProgramData around the same time.
- DeviceRegistryEvents for Run key or RunOnce modifications if available in the environment.
- DeviceNetworkEvents for outbound connections from python.exe or related processes to identify possible C2 activity.

**Benign explanations:**
- Legitimate software installers that bundle Python or run post-install scripts, especially developer tools, scientific software, or machine learning packages.
- Corporate software deployment tools that use Python for installation or configuration tasks.
- Known-good installers such as conda, pip bootstrappers, or Anaconda-related setup binaries if they are present in the environment.

**Escalation criteria:**
- The installer is q-dir or desktopok and the binary is running from a user-writable path or has an unexpected hash.
- python.exe launches with a suspicious script path, encoded command line, or immediately creates additional files in AppData, Temp, or ProgramData.
- There is evidence of persistence creation, such as Run key changes or scheduled task creation, on the same host.
- The host also shows outbound network activity from python.exe to unusual destinations or non-standard ports.

**Containment actions:**
- If the installer is confirmed malicious or strongly suspicious, isolate the endpoint from the network.
- Terminate the suspicious installer and python.exe processes if they are still active and the host is not required for critical operations.
- Quarantine or collect the installer and dropped files for malware analysis.
- Block the identified file hashes and any confirmed malicious child processes through endpoint controls if available.

**Closure criteria:**
- The installer is verified as a legitimate, signed SoftwareOK package from a trusted source and no suspicious child activity is present.
- Dropped files and python.exe behavior are consistent with a known-good installer workflow and no persistence or outbound C2 is observed.
- The host shows no additional suspicious process, file, registry, or network activity after review.
- Any false positive is documented with the exact installer name, path, and hash for future exclusion.

<br/>
---
<br/>

## Detection 2: Python RAT Outbound Network Connection with Persistence Artifact Creation

### Detection Opportunity

Python interpreter making outbound network connections combined with creation of a registry run key or scheduled task, consistent with Python RAT establishing persistent remote access.

### Intelligence Context

- Microsoft Security Blog: Unpacking the SoftwareOK attack chain: A Python RAT and native backdoor — [https://www.microsoft.com/en-us/security/blog/2026/12/02/unpacking-the-softwareok-attack-chain-a-python-rat-and-native-backdoor/](https://www.microsoft.com/en-us/security/blog/2026/12/02/unpacking-the-softwareok-attack-chain-a-python-rat-and-native-backdoor/)
  - Context: A Python-based RAT was used to enable persistent remote access on Windows devices. The attack chain involved Python processes making outbound connections alongside persistence mechanisms such as registry run keys or scheduled tasks.

### Search Metadata

- CVEs: Not specified
- Threat actors: Not specified
- ATT&CK tags: T1059, T1071, T1053, T1053.005, T1547, T1547.001
- Products: Not specified
- Platforms: Windows
- Malware: Not specified
- Tools: Not specified
- Search tags: T1059, Windows, T1071, T1053, T1053.005, T1547, T1547.001

### Relevant IOCs

No explicit IOCs were preserved for this detection.

### Metadata

- Readiness: hunting-only
- Platform: Defender XDR
- Analytic type: hunting
- Severity recommendation: high
- MITRE ATT&CK: command-and-control: T1071 Application Layer Protocol (medium); persistence: T1053 Scheduled Task/Job/ T1053.005 Scheduled Task (high); persistence: T1547 Boot or Logon Autostart Execution/ T1547.001 Registry Run Keys / Startup Folder (high)

### Deployment Gates

- Do not schedule yet; validate as an analyst-led hunt first.

**Required telemetry:**
- DeviceNetworkEvents, DeviceProcessEvents

### KQL

```kql
let PythonC2 = DeviceNetworkEvents
| where Timestamp > ago(7d)
| where InitiatingProcessFileName in~ ("python.exe", "pythonw.exe")
| where ActionType == "ConnectionSuccess"
| where isnotempty(RemoteIP)
| where not(ipv4_is_private(RemoteIP))
| where RemoteIP !in ("127.0.0.1", "::1")
| where RemotePort in (80, 443, 4444, 8080, 8443, 1337)
| project DeviceId, DeviceName, C2Timestamp = Timestamp, RemoteIP, RemotePort,
    PythonCommandLine = InitiatingProcessCommandLine, AccountName = InitiatingProcessAccountName;
let PythonPersistenceCLI = DeviceProcessEvents
| where Timestamp > ago(7d)
| where InitiatingProcessFileName in~ ("python.exe", "pythonw.exe")
| where FileName in~ ("reg.exe", "schtasks.exe", "powershell.exe", "cmd.exe")
| where ProcessCommandLine has_any (
    "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run",
    "HKLM\\Software\\Microsoft\\Windows\\CurrentVersion\\Run",
    "schtasks",
    "New-ScheduledTask",
    "Register-ScheduledTask"
  )
| project DeviceId, PersistTimestamp = Timestamp,
    PersistenceType = "CommandLine",
    PersistenceDetail = ProcessCommandLine;
let PythonPersistenceReg = DeviceRegistryEvents
| where Timestamp > ago(7d)
| where InitiatingProcessFileName in~ ("python.exe", "pythonw.exe")
| where RegistryKey has_any (
    "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run",
    "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\RunOnce"
  )
| where ActionType in ("RegistryValueSet", "RegistryKeyCreated")
| project DeviceId, PersistTimestamp = Timestamp,
    PersistenceType = "RegistryDirect",
    PersistenceDetail = strcat(RegistryKey, " | ", RegistryValueName, " = ", RegistryValueData);
let AllPersistence = union PythonPersistenceCLI, PythonPersistenceReg;
PythonC2
| join kind=inner AllPersistence on DeviceId
| where PersistTimestamp between (C2Timestamp .. (C2Timestamp + 10m))
| project DeviceName, AccountName, C2Timestamp, RemoteIP, RemotePort, PythonCommandLine,
    PersistTimestamp, PersistenceType, PersistenceDetail
| order by C2Timestamp desc
```

### False Positives / Tuning / Risks / Caveats

**Expected false positives:**
- Python-based monitoring agents, RMM tools, or automation scripts that make outbound HTTP/HTTPS connections and also configure scheduled tasks for self-update or health-check purposes.
- Developer workstations running Python web frameworks (Flask, FastAPI) with local task scheduling.
- Software deployment pipelines that use Python to configure scheduled tasks as part of legitimate post-install steps.

**Tuning notes:**
- After initial hunting, build an exclusion list of known-good Python processes by their full command-line path (e.g., paths under 'C:\Program Files\' or known automation agent directories) and apply as a pre-filter.
- Consider splitting into two separate scheduled rules: one for non-standard ports (4444, 1337) at higher confidence, and one for web ports (80, 443, 8080, 8443) requiring additional context.
- DeviceRegistryEvents must be confirmed as available and populated for the monitored device population before the PythonPersistenceReg sub-query can be relied upon.

**Risks / caveats:**
- DeviceNetworkEvents.InitiatingProcessFileName may not be populated for all outbound connections depending on MDE sensor version and OS configuration. Verify field availability for Python processes in the target environment before relying on this filter.
- Python RATs that use Windows API calls directly (ctypes, win32api) to write registry persistence without spawning reg.exe will only be caught by the PythonPersistenceReg sub-query, which depends on DeviceRegistryEvents being collected for the target device.
- Port 80 and 443 will generate false positives from legitimate Python HTTP activity; analysts should focus on non-standard ports (4444, 1337, 8080, 8443) as higher-confidence signals.
- The 10-minute correlation window between C2 connection and persistence creation is an approximation; actual timing may vary and the window may need adjustment based on observed attack chain timing.

### Triage Runbook

**First 15 minutes:**
- Validate that the outbound connection is from python.exe or pythonw.exe and note the remote IP, port, and account context.
- Prioritize non-standard ports such as 4444, 1337, 8080, or 8443 over common web ports unless the destination is clearly suspicious.
- Review the persistence artifact details to determine whether the host used a scheduled task, Run key, or direct registry write.
- Check whether the same host also triggered the installer-spawning-python detection or any other suspicious process/file activity.

**Evidence to collect:**
- RemoteIP, RemotePort, C2Timestamp, and PythonCommandLine from the network event.
- PersistTimestamp, PersistenceType, and PersistenceDetail from the persistence event.
- AccountName associated with the Python process to determine user context and privilege level.
- Any related DeviceProcessEvents and DeviceRegistryEvents showing the exact command or registry path used for persistence.

**Pivot points:**
- DeviceNetworkEvents for the same DeviceId to enumerate all outbound connections from python.exe or pythonw.exe around C2Timestamp.
- DeviceProcessEvents to find the parent process of python.exe and any child processes spawned after the network connection.
- DeviceRegistryEvents to confirm direct Run key or RunOnce modifications if the persistence detail suggests registry writes.
- DeviceFileEvents to identify scripts, payloads, or dropped executables associated with the Python process.

**Benign explanations:**
- Legitimate Python automation, monitoring, or RMM tooling that makes outbound HTTP/HTTPS connections and creates scheduled tasks for self-update or health checks.
- Developer workstations running Python web frameworks or local automation scripts that use scheduled tasks.
- Software deployment or configuration workflows that use Python and create persistence-like artifacts as part of normal operations.

**Escalation criteria:**
- Python connects to an external IP on a non-standard port and creates persistence within a short time window.
- The persistence detail shows a Run key, RunOnce key, or scheduled task that launches python.exe or a script from a user-writable path.
- The same host also has evidence of tampered installer activity, suspicious file drops, or additional malicious process behavior.
- The remote IP is unknown, not part of approved infrastructure, or associated with repeated connections from multiple hosts.

**Containment actions:**
- Isolate the endpoint if the Python process is confirmed or strongly suspected to be malicious.
- Terminate the python.exe/pythonw.exe process and any associated persistence processes if operationally safe.
- Remove the malicious scheduled task or registry persistence after preserving evidence.
- Block the remote IP and any confirmed malicious hashes or script paths through security controls.

**Closure criteria:**
- The outbound connection is attributable to a known-good Python application, automation agent, or approved service.
- The persistence artifact is validated as legitimate and tied to an approved installation or management workflow.
- No additional suspicious network, registry, file, or process activity is found on the host.
- The remote IP and command line are documented as benign and added to an exclusion list if appropriate.

<br/>
---
<br/>

## Detection 3: Anomalous BASE64 Payload in Requests to Keycloak Endpoint - CVE-2026-114938

### Detection Opportunity

Specially crafted BASE64 strings sent to an internet-exposed Keycloak instance to exploit Java decoder memory corruption vulnerability.

### Intelligence Context

- SANS ISC: Exposing a Vulnerable Keycloak Server to the Internet, (Fri, Dec 4th) — [https://isc.sans.edu/diary/rss/33576](https://isc.sans.edu/diary/rss/33576)
  - Context: An internet-exposed Keycloak instance was actively targeted by attackers sending specially crafted BASE64 strings to exploit a Java decoder memory corruption vulnerability (CVE-2026-114938), observed through honeypot exposure.

### Search Metadata

- CVEs: CVE-2026-114938
- Threat actors: Not specified
- ATT&CK tags: T1190
- Products: Keycloak
- Platforms: Java
- Malware: Not specified
- Tools: Not specified
- Search tags: CVE-2026-114938, T1190, Keycloak, Java

### Relevant IOCs

No explicit IOCs were preserved for this detection.

### Metadata

- Readiness: requires environment mapping
- Platform: Microsoft Sentinel
- Analytic type: hunting
- Severity recommendation: high
- MITRE ATT&CK: initial-access: T1190 Exploit Public-Facing Application (medium)

### Deployment Gates

- The detection is entirely dependent on the upstream CommonSecurityLog connector capturing full HTTP request URLs including query strings. This must be validated against the specific WAF or proxy connector in use before the query can be trusted to produce meaningful results.

**Required telemetry:**
- CommonSecurityLog

### KQL

```kql
CommonSecurityLog
| where TimeGenerated > ago(7d)
| where isnotempty(RequestURL)
| where RequestURL has_any ("/auth/realms", "/auth/admin", "/realms", "/protocol/openid-connect")
| where DestinationPort in (8080, 8443, 443) or ApplicationProtocol in ("HTTP", "HTTPS")
| extend PayloadLength = strlen(RequestURL)
| where PayloadLength > 500
| extend Base64Match = extract(@"([A-Za-z0-9+/]{200,}={0,2})", 1, RequestURL)
| where isnotempty(Base64Match)
| summarize
    RequestCount = count(),
    DistinctURLs = dcount(RequestURL),
    ResponseCodes = make_set(ResponseCode),
    SampleURL = any(RequestURL),
    DeviceVendor = any(DeviceVendor),
    DeviceProduct = any(DeviceProduct)
    by SourceIP, bin(TimeGenerated, 5m)
| where RequestCount > 3
| order by RequestCount desc
```

### False Positives / Tuning / Risks / Caveats

**Expected false positives:**
- SAML SSO flows that pass large BASE64-encoded assertions through Keycloak OpenID Connect endpoints.
- OAuth2 flows with large state parameters or PKCE code challenges encoded in the URL.
- Automated monitoring or synthetic transaction tools that repeatedly probe Keycloak authentication endpoints.

**Tuning notes:**
- Before scheduling, confirm which DeviceVendor and DeviceProduct values in CommonSecurityLog correspond to the appliance monitoring Keycloak traffic, and add a pre-filter on those values to scope the query.
- Baseline legitimate Keycloak request URL lengths from the specific connector to set an appropriate PayloadLength threshold that excludes normal SAML/OAuth payloads.
- Consider adding a ResponseCode filter (e.g., where ResponseCode in (400, 500, 503)) as an additional signal for exploitation attempts if the connector reliably populates this field.

**Risks / caveats:**
- CommonSecurityLog.RequestURL field population is entirely dependent on the upstream log source connector. Many firewall and IDS connectors do not populate RequestURL with full HTTP request paths including query strings or POST body content. The BASE64 regex match will produce no results if RequestURL is empty or truncated.
- The ApplicationProtocol field is not consistently populated across all CommonSecurityLog connectors; the DestinationPort fallback is the more reliable filter for this query.
- ResponseCode field availability varies by connector; some network appliances do not log HTTP response codes in CommonSecurityLog.
- The detection is entirely dependent on the upstream CommonSecurityLog connector capturing full HTTP request URLs including query strings. This must be validated against the specific WAF or proxy connector in use before the query can be trusted to produce meaningful results.

### Triage Runbook

**First 15 minutes:**
- Confirm the log source is the correct WAF, reverse proxy, or security appliance that actually sees Keycloak-bound requests with full RequestURL values.
- Review the source IP, request volume, and response codes to determine whether this is a burst of exploit attempts or normal authentication traffic.
- Inspect the sample URL for unusually long BASE64 strings and compare it to known legitimate Keycloak SSO or token exchange patterns.
- Check whether the targeted Keycloak service experienced errors, crashes, restarts, or unusual authentication failures at the same time.

**Evidence to collect:**
- SourceIP, RequestCount, DistinctURLs, ResponseCodes, and SampleURL from the alert.
- DeviceVendor and DeviceProduct to identify the exact appliance or connector generating the event.
- Any available web server, proxy, or WAF logs showing the full request path, headers, and response details.
- Keycloak application logs and host logs for errors, exceptions, restarts, or memory-related failures around TimeGenerated.

**Pivot points:**
- CommonSecurityLog for additional requests from the same SourceIP across a wider time window.
- Keycloak application logs or reverse proxy logs to correlate the suspicious request with server-side errors.
- Firewall or WAF logs to determine whether the source IP is part of a broader scanning campaign.
- Host or container telemetry for the Keycloak server to check for process crashes, restarts, or abnormal resource usage.

**Benign explanations:**
- Legitimate SAML or OAuth flows that carry large BASE64-encoded assertions or state values.
- Synthetic monitoring or health-check tools repeatedly probing Keycloak endpoints.
- Normal user authentication traffic if the environment has unusually large tokens or encoded parameters.

**Escalation criteria:**
- The same source IP sends repeated long BASE64 requests and the Keycloak service returns errors or exhibits instability.
- The request pattern is consistent with exploit probing and is not explainable by known SSO or monitoring traffic.
- There are signs of successful exploitation, such as application exceptions, crashes, or unexpected outbound activity from the Keycloak host.
- Multiple source IPs or a broader scan campaign target the same Keycloak endpoint.

**Containment actions:**
- Block or rate-limit the source IPs at the WAF or perimeter if the activity is clearly malicious.
- Temporarily restrict external access to the Keycloak service if exploitation is suspected and business impact is acceptable.
- Engage the application owner to validate service health and apply emergency mitigations or patches if available.
- Preserve relevant logs before making changes that could destroy evidence.

**Closure criteria:**
- The traffic is confirmed as legitimate SSO, OAuth, or monitoring activity after review of the full request context.
- The source IPs are known scanners or benign monitoring systems and no server-side impact is observed.
- No application errors, crashes, or suspicious follow-on activity are found on the Keycloak host.
- The connector and request patterns are documented so future alerts can be tuned more precisely.

<br/>
---
<br/>

## Detection 4: Mailbox Forwarding Rule Created to Re-Send External Consumer Email to Corporate Inbox

### Detection Opportunity

Automated inbox forwarding rules created to re-send email from personal consumer domains into corporate mailboxes, enabling phishing messages to bypass secure email gateways.

### Intelligence Context

- Unit 42: The Risk of Consumer-to-Corporate Re-Sent Emails — [https://unit42.paloaltonetworks.com/resent-email-phishing-bypass/](https://unit42.paloaltonetworks.com/resent-email-phishing-bypass/)
  - Context: Automated mailbox rules were observed re-sending email from personal consumer accounts into corporate inboxes, allowing phishing messages to bypass secure email gateway inspection by appearing to originate from a trusted internal forwarding source.

### Search Metadata

- CVEs: Not specified
- Threat actors: Not specified
- ATT&CK tags: Not specified
- Products: Not specified
- Platforms: email security gateways
- Malware: Not specified
- Tools: Not specified
- Search tags: email security gateways

### Relevant IOCs

No explicit IOCs were preserved for this detection.

### Metadata

- Readiness: production candidate
- Platform: Microsoft Sentinel
- Analytic type: scheduled_rule
- Severity recommendation: medium
- MITRE ATT&CK: Not mapped

### Deployment Gates

- No gate-level deployment blockers identified.

**Required telemetry:**
- OfficeActivity

### KQL

```kql
let ConsumerDomains = dynamic(["gmail.com", "yahoo.com", "hotmail.com", "outlook.com", "icloud.com", "protonmail.com", "live.com"]);
OfficeActivity
| where TimeGenerated > ago(14d)
| where Operation in ("New-InboxRule", "Set-InboxRule", "UpdateInboxRules")
| extend RuleParams = tostring(Parameters)
| where RuleParams has_any ("ForwardTo", "RedirectTo", "ForwardAsAttachmentTo")
| extend ForwardingTarget = extract(@"(?:ForwardTo|RedirectTo|ForwardAsAttachmentTo)[^a-zA-Z0-9]*([a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,})", 1, RuleParams)
| extend MatchedConsumerDomain = extract(@"@([a-zA-Z0-9.\-]+\.[a-zA-Z]{2,})", 1, tolower(ForwardingTarget))
| where MatchedConsumerDomain in~ (ConsumerDomains)
| project TimeGenerated, UserId, Operation, ClientIP, ForwardingTarget, MatchedConsumerDomain, RuleParams
| order by TimeGenerated desc
```

### False Positives / Tuning / Risks / Caveats

**Expected false positives:**
- Users who legitimately forward their personal email to their corporate inbox for convenience.
- Executive assistants or delegates who configure forwarding rules on behalf of other users.
- Shared mailbox configurations that aggregate mail from multiple sources including consumer accounts.

**Tuning notes:**
- Expand the ConsumerDomains list to include regional free email providers relevant to the organization's user population.
- After initial deployment, review the UserId values in results and add known-legitimate forwarding configurations to an exclusion watchlist.
- Consider adding a join to SigninLogs or AuditLogs to correlate rule creation with anomalous sign-in activity (new location, new device) for higher-confidence alerting.
- If the Parameters field in the environment uses JSON structure, replace the regex extraction with: extend ParsedParams = parse_json(Parameters) and extract ForwardTo values from the parsed object.

**Risks / caveats:**
- OfficeActivity requires the Microsoft 365 (formerly Office 365) connector to be enabled in Microsoft Sentinel. If this connector is not deployed, the table will be empty.
- The Parameters field in OfficeActivity is a JSON-serialized string for some operations and a plain string for others. The extract() regex approach assumes the forwarding target address appears as a parseable substring; complex nested JSON structures may require parse_json() instead for reliable extraction.
- The Parameters field structure in OfficeActivity varies across Microsoft 365 tenants and audit log schema versions. The regex extraction may fail to capture forwarding targets if the field uses a different serialization format in the target environment.
- The consumer domain list covers major providers but will miss regional free email services, corporate-lookalike domains used in phishing infrastructure, or less common providers.

### Triage Runbook

**First 15 minutes:**
- Identify the user who created the rule, the forwarding target, and whether the rule was created from an expected corporate location or device.
- Review the rule parameters to confirm whether the action is ForwardTo, RedirectTo, or ForwardAsAttachmentTo and whether the target is a consumer domain.
- Check for recent sign-in anomalies, impossible travel, or unfamiliar client IPs associated with the mailbox owner.
- Determine whether the mailbox is a shared mailbox, executive mailbox, or delegated account that may legitimately use forwarding.

**Evidence to collect:**
- TimeGenerated, UserId, Operation, ClientIP, ForwardingTarget, MatchedConsumerDomain, and RuleParams.
- Any related sign-in logs for the same user around the rule creation time.
- Mailbox audit history showing whether the rule was created, updated, or later used to forward messages.
- If available, the specific message flow or mail trace showing whether consumer-origin mail was re-sent into the corporate inbox.

**Pivot points:**
- SigninLogs or equivalent identity logs for the same UserId and ClientIP around the rule creation time.
- OfficeActivity for additional mailbox rule changes, forwarding changes, or suspicious mail actions by the same user.
- Mail trace or message tracking logs to determine whether forwarded consumer mail was actually delivered into the corporate inbox.
- AuditLogs for related identity or mailbox configuration changes if available in the tenant.

**Benign explanations:**
- A user legitimately forwarding personal email to a corporate mailbox for convenience.
- Executive assistant or delegate workflows that manage mail on behalf of another user.
- Shared mailbox or business process configurations that intentionally route mail from external consumer accounts.

**Escalation criteria:**
- The forwarding rule was created from an unusual IP, new device, or suspicious sign-in context.
- The target is a consumer email domain and the rule appears designed to re-send external mail into the corporate inbox without user awareness.
- There is evidence of concurrent phishing activity, suspicious inbox access, or other mailbox tampering.
- The user denies creating the rule or the mailbox owner cannot explain the configuration.

**Containment actions:**
- Disable or remove the forwarding rule if it is unauthorized or clearly malicious.
- Reset the user’s password and revoke active sessions if account compromise is suspected.
- Review mailbox delegation and forwarding settings for additional unauthorized changes.
- Escalate to email security operations to inspect any messages that may have bypassed gateway controls.

**Closure criteria:**
- The rule is confirmed as a legitimate business or user-approved forwarding configuration.
- The user, mailbox owner, or service owner validates the forwarding target and purpose.
- No suspicious sign-in activity or additional mailbox tampering is found.
- The rule is documented and, if appropriate, added to an allowlist or exception process.

<br/>
---
<br/>

## Detection 5: High-Rate Inbound Scanning to Internet-Exposed Keycloak Service from External IPs

### Detection Opportunity

Internet-exposed Keycloak instance receiving high-volume inbound connection attempts from external IP addresses, consistent with active exploitation scanning observed against CVE-2026-114938.

### Intelligence Context

- SANS ISC: Exposing a Vulnerable Keycloak Server to the Internet, (Fri, Dec 4th) — [https://isc.sans.edu/diary/rss/33576](https://isc.sans.edu/diary/rss/33576)
  - Context: A honeypot Keycloak instance exposed to the internet was actively scanned and targeted by external actors, with attackers probing the service and sending exploit payloads. The reporting documents real-world opportunistic targeting of exposed Keycloak endpoints.

### Search Metadata

- CVEs: CVE-2026-114938
- Threat actors: Not specified
- ATT&CK tags: T1190
- Products: Keycloak
- Platforms: Java
- Malware: Not specified
- Tools: Not specified
- Search tags: CVE-2026-114938, T1190, Keycloak, Java

### Relevant IOCs

No explicit IOCs were preserved for this detection.

### Metadata

- Readiness: requires environment mapping
- Platform: Defender XDR
- Analytic type: hunting
- Severity recommendation: high
- MITRE ATT&CK: initial-access: T1190 Exploit Public-Facing Application (medium)

### Deployment Gates

- Environment-specific telemetry or field mapping must be resolved for Defender XDR: DeviceNetworkEvents before scheduling.

**Required telemetry:**
- DeviceNetworkEvents

### KQL

```kql
let KeycloakDevices = dynamic([]);
DeviceNetworkEvents
| where Timestamp > ago(3d)
| where (array_length(KeycloakDevices) == 0 or DeviceName in~ (KeycloakDevices))
| where LocalPort in (8080, 8443, 443)
| where isnotempty(RemoteIP)
| where not(ipv4_is_private(RemoteIP))
| where RemoteIP !in ("127.0.0.1", "::1")
| where ActionType == "InboundConnectionAccepted"
| summarize
    ConnectionCount = count(),
    DistinctPorts = dcount(LocalPort),
    FirstSeen = min(Timestamp),
    LastSeen = max(Timestamp),
    LocalIP = any(LocalIP),
    DeviceName = any(DeviceName)
    by RemoteIP, DeviceId
| where ConnectionCount > 20
| order by ConnectionCount desc
```

### False Positives / Tuning / Risks / Caveats

**Expected false positives:**
- High-traffic Keycloak deployments serving many concurrent users will legitimately exceed the ConnectionCount threshold from individual source IPs such as NAT gateways or corporate egress points.
- CDN edge nodes or reverse proxies forwarding user traffic to Keycloak will appear as high-frequency sources.
- Automated health monitoring and synthetic transaction tools probing Keycloak availability.

**Tuning notes:**
- Populate the KeycloakDevices dynamic array with the DeviceName values of all Keycloak hosts in the environment before running this query. This is required for the query to be scoped correctly.
- After identifying the Keycloak host DeviceId, consider replacing the DeviceName filter with a DeviceId filter for more precise matching.
- Adjust the ConnectionCount threshold based on observed peak legitimate traffic to the Keycloak service during business hours.
- Add known CDN, load balancer, and internal proxy IP ranges to an exclusion list to reduce false positives from legitimate high-frequency sources.

**Risks / caveats:**
- DeviceNetworkEvents inbound connection telemetry (ActionType 'InboundConnectionAccepted') may not be available for Linux-hosted Keycloak instances depending on MDE Linux agent version and configuration. Verify that inbound connection events are captured for the specific Keycloak host OS.
- ActionType 'ConnectionFound' is a passive observation event and may not reliably indicate inbound scanning; its availability and semantics vary by MDE sensor version. 'InboundConnectionAccepted' is the more precise ActionType for this use case.
- Ports 443 and 8080 are used by many services beyond Keycloak. Without scoping to the specific Keycloak host device, this query will return high-volume results from all internet-facing web services monitored by MDE.
- The KeycloakDevices dynamic array is empty by default, meaning the query will scan all MDE-monitored devices for inbound connections on the specified ports. Analysts must populate this array with the actual Keycloak hostname(s) before the query produces scoped, meaningful results. This is the primary environment-mapping dependency.

### Triage Runbook

**First 15 minutes:**
- Confirm the alert is scoped to the actual Keycloak host or host group and not to unrelated web services on the same ports.
- Review the source IP, connection count, distinct ports, and time range to determine whether this is a scan or normal user traffic.
- Check whether the Keycloak host is experiencing elevated CPU, memory pressure, service restarts, or authentication errors.
- Identify whether the source IPs are known scanners, CDN edges, load balancers, or internal security tools.

**Evidence to collect:**
- RemoteIP, DeviceName, LocalIP, ConnectionCount, DistinctPorts, FirstSeen, and LastSeen.
- Any Keycloak application logs showing failed requests, exceptions, or unusual authentication attempts.
- Host or container telemetry for the Keycloak server to confirm service health and resource usage.
- Firewall, reverse proxy, or WAF logs that show the request pattern and whether the traffic was blocked or allowed.

**Pivot points:**
- DeviceNetworkEvents for the same DeviceId to see whether the source IP touched other ports or hosts.
- Keycloak application logs to correlate inbound spikes with server-side errors or exploit attempts.
- Firewall or WAF logs to determine whether the source IP is part of a broader scan campaign.
- Endpoint or container telemetry for the Keycloak host to check for crashes, restarts, or suspicious child processes.

**Benign explanations:**
- High-traffic Keycloak deployments with many legitimate users behind NAT or proxy infrastructure.
- CDN, reverse proxy, or load balancer traffic that concentrates many users behind a small number of source IPs.
- Approved vulnerability scanning or synthetic monitoring from internal security tooling.

**Escalation criteria:**
- The same external IP generates sustained high-rate connections and the Keycloak service shows errors or instability.
- The traffic pattern aligns with active exploit probing rather than normal user access.
- Multiple source IPs or a broader campaign target the same Keycloak host or service ports.
- There is any sign of successful exploitation, such as crashes, restarts, or unexpected outbound activity from the host.

**Containment actions:**
- Block or rate-limit malicious source IPs at the perimeter if the activity is clearly hostile.
- Temporarily restrict external access to the Keycloak service if exploitation is suspected and the business can tolerate it.
- Notify the application owner to validate service health and apply patches or mitigations as needed.
- Preserve logs before making changes that could affect evidence.

**Closure criteria:**
- The traffic is confirmed as legitimate load balancer, CDN, monitoring, or user traffic.
- The source IPs are known and approved, and no service impact is observed.
- No exploit indicators, crashes, or suspicious follow-on activity are found on the Keycloak host.
- The alert is documented with the approved source ranges or service behavior for future tuning.

<br/>
---
<br/>

## Recommended Next Actions

### Pre-Deployment Checklist by Dependency Type

**Schema / correlation keys:**
- Tampered Installer Spawning Python Process - SoftwareOK Attack Chain: Do not schedule yet; validate as an analyst-led hunt first.
- Python RAT Outbound Network Connection with Persistence Artifact Creation: Do not schedule yet; validate as an analyst-led hunt first.

**Telemetry availability:**
- Anomalous BASE64 Payload in Requests to Keycloak Endpoint - CVE-2026-114938: The detection is entirely dependent on the upstream CommonSecurityLog connector capturing full HTTP request URLs including query strings. This must be validated against the specific WAF or proxy connector in use before the query can be trusted to produce meaningful results.
- High-Rate Inbound Scanning to Internet-Exposed Keycloak Service from External IPs: Environment-specific telemetry or field mapping must be resolved for Defender XDR: DeviceNetworkEvents before scheduling.

**Shared-table notes:**
- DeviceProcessEvents: shared by Tampered Installer Spawning Python Process - SoftwareOK Attack Chain; Python RAT Outbound Network Connection with Persistence Artifact Creation
- DeviceNetworkEvents: shared by Python RAT Outbound Network Connection with Persistence Artifact Creation; High-Rate Inbound Scanning to Internet-Exposed Keycloak Service from External IPs

### Sequenced Deployment Plan

1. Start with production candidates that have no gate-level blockers: Mailbox Forwarding Rule Created to Re-Send External Consumer Email to Corporate Inbox.
2. Resolve environment-mapping detections next: Anomalous BASE64 Payload in Requests to Keycloak Endpoint - CVE-2026-114938; High-Rate Inbound Scanning to Internet-Exposed Keycloak Service from External IPs.
3. Keep hunting-only detections in analyst-led mode until their promotion criteria are met: Tampered Installer Spawning Python Process - SoftwareOK Attack Chain; Python RAT Outbound Network Connection with Persistence Artifact Creation.

### Hunting Agenda and Promotion Criteria

- Tampered Installer Spawning Python Process - SoftwareOK Attack Chain: Do not schedule yet; validate as an analyst-led hunt first..
- Python RAT Outbound Network Connection with Persistence Artifact Creation: Do not schedule yet; validate as an analyst-led hunt first.; baseline expected benign activity and define an alert-volume threshold.
- Anomalous BASE64 Payload in Requests to Keycloak Endpoint - CVE-2026-114938: The detection is entirely dependent on the upstream CommonSecurityLog connector capturing full HTTP request URLs including query strings. This must be validated against the specific WAF or proxy connector in use before the query can be trusted to produce meaningful results.; baseline expected benign activity and define an alert-volume threshold.
- High-Rate Inbound Scanning to Internet-Exposed Keycloak Service from External IPs: Environment-specific telemetry or field mapping must be resolved for Defender XDR: DeviceNetworkEvents before scheduling.; baseline expected benign activity and define an alert-volume threshold.

### Unique Blind Spot Callout

No unique blind spot was isolated beyond the detection-specific gates above.

<br/>
---
<br/>

_Generated by DevSecOpsDadAttack threat intelligence and detection engineering. Validate detections before deployment._
