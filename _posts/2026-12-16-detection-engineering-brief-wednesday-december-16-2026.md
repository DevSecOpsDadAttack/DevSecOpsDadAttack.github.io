---
layout: post
title: "Detection Engineering Brief - Wednesday, December 16, 2026"
subtitle: "Threat intelligence translated into detection engineering action."
date: 2026-12-16
author: DevSecOpsDad
tags:
  - detection-engineering
  - kql
  - Windows
  - Open VSX
  - cross-platform
  - Python
  - PyInstaller
  - Silver Fox
  - ValleyRAT
  - T1059
  - T1059.001
  - T1059.003
  - T1218
  - T1218.011
  - T1059.006
  - T1203
  - T1105
---

## Detection Engineering Summary

This brief produced 5 detection candidates.

0 production candidates, 3 hunting-only, 2 require environment mapping, and 0 rejected.

5 detections include KQL. 5 include ATT&CK mappings. 5 include triage guidance.

Search metadata extracted for this run includes: Windows, Open VSX, cross-platform, Python, PyInstaller, Silver Fox, ValleyRAT, T1059, T1059.001, T1059.003, T1218, T1218.011, T1059.006, T1203, T1105.

No explicit IOCs were preserved for this run.

Deployment blockers or scheduling gates were identified for: Credential Stealer Child Process Spawned by Updater or Diagnostic Process; VS Code Extension Host Making Outbound Connections to Ethereum RPC Endpoints; Non-Image Process Reading JPEG File Followed by Anomalous Child Process Execution; Python Loading Pickle File from Untrusted Path Followed by Child Process Spawning; Messenger or Browser Process Spawning Script Interpreter or Dropping Executable to User-Writable Directory.

Detection candidates were derived from recent cybersecurity reporting, operational threat research, RSS intelligence feeds, and related detection engineering sources.

<br/>
---
<br/>

## Detection 1: Credential Stealer Child Process Spawned by Updater or Diagnostic Process

### Detection Opportunity

Credential stealer delivered through a trusted diagnostic software updater spawning suspicious child processes.

### Intelligence Context

- Microsoft Security Blog: Agentic offensive framework used in software supply chain attack affecting hundreds — [https://www.microsoft.com/en-us/security/blog/2026/12/14/agentic-offensive-framework-used-software-supply-chain-attack-affecting-hundreds/](https://www.microsoft.com/en-us/security/blog/2026/12/14/agentic-offensive-framework-used-software-supply-chain-attack-affecting-hundreds/)
  - Context: A credential stealer was delivered via a trojanized trusted diagnostic software updater. The updater process spawned malicious child processes as part of the attack chain, indicating supply chain compromise of a legitimate update mechanism.

### Search Metadata

- CVEs: Not specified
- Threat actors: Not specified
- ATT&CK tags: T1059, T1059.001, T1059.003, T1218, T1218.011
- Products: Not specified
- Platforms: Windows
- Malware: Not specified
- Tools: Not specified
- Search tags: Windows, T1059, T1059.001, T1059.003, T1218, T1218.011

### Relevant IOCs

No explicit IOCs were preserved for this detection.

### Metadata

- Readiness: hunting-only
- Platform: Defender XDR
- Analytic type: hunting
- Severity recommendation: high
- MITRE ATT&CK: execution: T1059 Command and Scripting Interpreter/ T1059.001 PowerShell (medium); execution: T1059 Command and Scripting Interpreter/ T1059.003 Windows Command Shell (medium); execution: T1218 System Binary Proxy Execution/ T1218.011 Rundll32 (low)

### Deployment Gates

- Do not schedule yet; validate as an analyst-led hunt first.

**Required telemetry:**
- DeviceProcessEvents, DeviceFileEvents

### KQL

```kql
let SuspiciousUpdaterChildren = DeviceProcessEvents
| where Timestamp > ago(7d)
| where InitiatingProcessFileName matches regex @"(?i)(updat|diag)"
| where FileName in~ ("cmd.exe", "powershell.exe", "wscript.exe", "cscript.exe", "rundll32.exe", "mshta.exe", "regsvr32.exe")
| project DeviceId, DeviceName, SpawnTime = Timestamp, ParentProcess = InitiatingProcessFileName, ParentProcessId = InitiatingProcessId, ChildProcess = FileName, ChildCommandLine = ProcessCommandLine;
let UpdaterFileWrites = DeviceFileEvents
| where Timestamp > ago(7d)
| where InitiatingProcessFileName matches regex @"(?i)(updat|diag)"
| where ActionType in ("FileCreated", "FileModified")
| where FolderPath matches regex @"(?i)(\\temp\\|\\appdata\\)"
| where FileName endswith ".exe" or FileName endswith ".dll"
| project DeviceId, WriteTime = Timestamp, WritingProcess = InitiatingProcessFileName, WritingProcessId = InitiatingProcessId, WrittenFile = FileName, WritePath = FolderPath;
SuspiciousUpdaterChildren
| join kind=inner UpdaterFileWrites on DeviceId, $left.ParentProcessId == $right.WritingProcessId
| where abs(datetime_diff('second', SpawnTime, WriteTime)) <= 300
| project DeviceId, DeviceName, SpawnTime, WriteTime, ParentProcess, ParentProcessId, ChildProcess, ChildCommandLine, WrittenFile, WritePath
| order by SpawnTime desc
```

### False Positives / Tuning / Risks / Caveats

**Expected false positives:**
- Legitimate software updaters that invoke cmd.exe or powershell.exe as part of their update workflow.
- Diagnostic tools that write helper executables to temp directories during normal operation.
- Any process whose binary name incidentally contains 'updat' or 'diag' unrelated to update or diagnostic functions.

**Tuning notes:**
- Once specific updater binary names are identified from the environment, replace the regex with an explicit in~ list for higher precision.
- Consider adding InitiatingProcessParentFileName to the projection to provide additional process lineage context during triage.
- If false positive volume is high, scope FolderPath matching to specific subdirectories such as \temp\random-guid\ patterns rather than the entire temp tree.

**Risks / caveats:**
- FileRead ActionType availability in DeviceFileEvents depends on MDE advanced hunting telemetry configuration; file write events (FileCreated/FileModified) are more reliably collected than FileRead events.
- InitiatingProcessId can be reused across reboots; the 7-day lookback window may occasionally pair events from different process instances with the same PID if the device rebooted during the window.
- The 'updat' and 'diag' regex will match process names beyond software updaters and diagnostic tools; analyst review of ParentProcess values is required.
- The 300-second correlation window is a starting point and may need adjustment based on observed updater timing in the environment.

### Triage Runbook

**First 15 minutes:**
- Validate the parent process identity: confirm the exact updater/diagnostic binary name, path, signer, and parent process lineage on the host.
- Review the child process command line for script execution, encoded commands, LOLBins, or suspicious arguments tied to credential theft or staging.
- Check whether the same process instance wrote executables or DLLs to temp or appdata shortly before the child process spawned.
- Determine whether the host was actively updating approved software at the alert time by checking change windows, software deployment logs, and user activity.

**Evidence to collect:**
- Parent process full path, hash, signer, and command line.
- Child process name, command line, and any network or file activity immediately after spawn.
- Written file names and paths from temp/appdata, including timestamps and file hashes if available.
- Device timeline around the alert window, including related process tree and any subsequent persistence or credential access activity.

**Pivot points:**
- DeviceProcessEvents for the same DeviceId and InitiatingProcessId to reconstruct the process tree.
- DeviceFileEvents for file writes by the same updater/diagnostic process instance in the alert window.
- DeviceNetworkEvents for outbound connections from the parent or child process after the spawn.
- DeviceLogonEvents and DeviceRegistryEvents if available to look for follow-on credential theft or persistence behavior.

**Benign explanations:**
- A legitimate software updater may invoke cmd.exe or powershell.exe during installation, patching, or post-install cleanup.
- Diagnostic tools may unpack helper binaries into temp or appdata as part of normal operation.
- The broad name match on 'updat' or 'diag' can catch unrelated binaries whose names merely contain those substrings.

**Escalation criteria:**
- The parent binary is unsigned, newly seen, or not associated with an approved vendor.
- The child process uses encoded PowerShell, downloads payloads, or launches rundll32/mshta/regsvr32 unexpectedly.
- The same process instance wrote suspicious executables or DLLs to temp/appdata and then spawned the child process.
- Multiple hosts show the same updater/diagnostic behavior or the host also exhibits credential theft indicators.

**Containment actions:**
- Isolate the host if the updater/diagnostic binary is untrusted or the child process clearly indicates malicious execution.
- Terminate the suspicious child process and any related updater process if confirmed malicious.
- Quarantine or collect the dropped files and preserve the process tree and memory artifacts for analysis.
- Block the file hash or vendor update channel only after confirming compromise and coordinating with software owners.

**Closure criteria:**
- The parent process is confirmed as a legitimate, signed updater or diagnostic tool with expected child process behavior.
- File writes and child process activity align with a documented update workflow and no other malicious indicators are present.
- No suspicious network activity, persistence, or credential access is observed on the host.
- The alert is attributable to an approved software deployment or maintenance window.

<br/>
---
<br/>

## Detection 2: VS Code Extension Host Making Outbound Connections to Ethereum RPC Endpoints

### Detection Opportunity

Malicious Open VSX extensions using Ethereum smart contracts for C2 by initiating outbound connections to blockchain RPC nodes from the IDE extension host process.

### Intelligence Context

- Unit 42: Blockchain-Powered Malware: How 16 Open VSX Extensions Turned Ethereum into C2 — [https://unit42.paloaltonetworks.com/open-vsx-solidity-malware-ethereum/](https://unit42.paloaltonetworks.com/open-vsx-solidity-malware-ethereum/)
  - Context: 16 malicious Open VSX Solidity extensions were found using Ethereum smart contracts as C2 infrastructure. The extensions caused the VS Code extension host process to make outbound connections to Ethereum RPC endpoints to receive commands.

### Search Metadata

- CVEs: Not specified
- Threat actors: Not specified
- ATT&CK tags: T1059, T1059.001, T1059.003
- Products: Open VSX
- Platforms: cross-platform
- Malware: Not specified
- Tools: Not specified
- Search tags: Open VSX, cross-platform, T1059, T1059.001, T1059.003

### Relevant IOCs

No explicit IOCs were preserved for this detection.

### Metadata

- Readiness: hunting-only
- Platform: Defender XDR
- Analytic type: hunting
- Severity recommendation: medium
- MITRE ATT&CK: execution: T1059 Command and Scripting Interpreter/ T1059.001 PowerShell (low); execution: T1059 Command and Scripting Interpreter/ T1059.003 Windows Command Shell (low)

### Deployment Gates

- Do not schedule yet; validate as an analyst-led hunt first.

**Required telemetry:**
- DeviceNetworkEvents, DeviceProcessEvents

### KQL

```kql
let EthereumRpcDomains = dynamic(["mainnet.infura.io", "rpc.ankr.com", "eth-mainnet.alchemyapi.io", "cloudflare-eth.com", "api.mycryptoapi.com", "rpc.flashbots.net", "eth.llamarpc.com"]);
let EthereumRpcPorts = dynamic([8545, 8546, 30303]);
let VsCodeProcesses = dynamic(["extensionhost.exe", "code.exe", "code-server", "node.exe"]);
let DomainBased = DeviceNetworkEvents
| where Timestamp > ago(7d)
| where InitiatingProcessFileName in~ (VsCodeProcesses)
| where RemoteUrl has_any (EthereumRpcDomains)
| extend DetectionBranch = "EthereumRpcDomain";
let PortBased = DeviceNetworkEvents
| where Timestamp > ago(7d)
| where InitiatingProcessFileName in~ (VsCodeProcesses)
| where RemotePort in (EthereumRpcPorts)
| where not(RemoteUrl has_any (EthereumRpcDomains))
| extend DetectionBranch = "EthereumRpcPort";
union DomainBased, PortBased
| project DeviceId, DeviceName, Timestamp, InitiatingProcessFileName, InitiatingProcessCommandLine, RemoteUrl, RemoteIP, RemotePort, DetectionBranch
| order by Timestamp desc
```

### False Positives / Tuning / Risks / Caveats

**Expected false positives:**
- Developers running local Ethereum nodes (Hardhat, Ganache, Foundry anvil) will trigger the port-based branch on ports 8545 and 8546.
- Legitimate blockchain development extensions that query public RPC endpoints for network status or gas price information.
- CI/CD pipelines running smart contract tests via VS Code tasks that connect to public testnets.

**Tuning notes:**
- To reduce false positives from the port-based branch, add a RemoteIPType != 'Private' filter to exclude connections to local development nodes.
- Consider adding a RemoteIP allowlist for known internal blockchain infrastructure if the organization runs private Ethereum nodes.
- Correlate hits with DeviceFileEvents to check for JPEG file reads by the same process as described in the companion detection.

**Risks / caveats:**
- RemoteUrl population in DeviceNetworkEvents depends on DNS resolution and HTTP inspection; connections to IP-addressed RPC endpoints may not populate RemoteUrl and would only be caught by the RemotePort branch.
- On Linux and macOS endpoints, the VS Code extension host process name may differ from extensionhost.exe; cross-platform coverage requires MDE onboarding for those OS types.
- The port-based branch will produce high false positive volume in environments with active blockchain development; consider suppressing or deprioritizing PortBased results during initial triage.
- The EthereumRpcDomains list covers major public providers as of the source article date; additional providers used by threat actors may not be included.

### Triage Runbook

**First 15 minutes:**
- Identify the exact initiating process and command line, including whether it is extensionhost.exe, code.exe, code-server, or node.exe.
- Review the destination URL, IP, and port to determine whether the connection is to a known public RPC provider or a local/private blockchain node.
- Check installed VS Code/Open VSX extensions on the host and identify any recently added or updated extensions related to Solidity or blockchain tooling.
- Confirm whether the user is a developer or tester working on blockchain projects and whether the connection aligns with expected activity.

**Evidence to collect:**
- Initiating process file name, command line, and parent process context.
- Remote URL, remote IP, remote port, and connection timestamp.
- List of installed VS Code extensions and recent extension install/update history.
- User context, recent developer activity, and any related file or process events from the same time window.

**Pivot points:**
- DeviceNetworkEvents for additional outbound connections from the same process or host.
- DeviceProcessEvents to confirm the extension host lineage and any spawned child processes.
- DeviceFileEvents for extension installation paths, unpacked extension files, or suspicious script artifacts.
- DeviceInfo or software inventory sources to identify whether the host is a known developer workstation.

**Benign explanations:**
- A developer may legitimately connect to public Ethereum RPC endpoints for gas price checks, network status, or smart contract testing.
- Local blockchain tooling such as Hardhat, Ganache, or Anvil may use the same ports and generate expected traffic.
- CI/CD or test automation running VS Code tasks may contact public testnets or RPC providers.

**Escalation criteria:**
- The extension is unrecognized, recently installed, unsigned, or not approved by the development team.
- The host is not a known blockchain development system but is making repeated RPC connections.
- The process also shows suspicious child process execution, unusual file writes, or other malware-like behavior.
- Connections target unusual RPC endpoints, nonstandard infrastructure, or occur alongside suspicious extension installation activity.

**Containment actions:**
- Disable or remove the suspicious VS Code extension if it is confirmed malicious or unauthorized.
- Isolate the host if the extension host is behaving like malware or if additional compromise indicators are present.
- Block the suspicious extension package or update source in the development environment if applicable.
- Preserve extension files, process artifacts, and network evidence before remediation.

**Closure criteria:**
- The traffic is confirmed as expected developer activity against approved blockchain infrastructure.
- The extension is known, approved, and matches the user’s documented workflow.
- No suspicious child processes, file drops, or additional malicious indicators are found.
- Any private node or test environment traffic is validated by the owning team.

<br/>
---
<br/>

## Detection 3: Non-Image Process Reading JPEG File Followed by Anomalous Child Process Execution

### Detection Opportunity

JPEG-embedded trojan payloads loaded directly into memory by non-image-viewer processes spawning unexpected child processes.

### Intelligence Context

- Unit 42: Blockchain-Powered Malware: How 16 Open VSX Extensions Turned Ethereum into C2 — [https://unit42.paloaltonetworks.com/open-vsx-solidity-malware-ethereum/](https://unit42.paloaltonetworks.com/open-vsx-solidity-malware-ethereum/)
  - Context: Malicious Open VSX extensions embedded trojan payloads inside JPEG files and loaded them directly into memory for execution, bypassing traditional file-based detection. Non-image processes reading JPEG files and subsequently spawning child processes is the observable indicator.

### Search Metadata

- CVEs: Not specified
- Threat actors: Not specified
- ATT&CK tags: T1059, T1059.001, T1059.003
- Products: Open VSX
- Platforms: cross-platform
- Malware: Not specified
- Tools: Not specified
- Search tags: Open VSX, cross-platform, T1059, T1059.001, T1059.003

### Relevant IOCs

No explicit IOCs were preserved for this detection.

### Metadata

- Readiness: requires environment mapping
- Platform: Defender XDR
- Analytic type: hunting
- Severity recommendation: medium
- MITRE ATT&CK: execution: T1059 Command and Scripting Interpreter/ T1059.001 PowerShell (low); execution: T1059 Command and Scripting Interpreter/ T1059.003 Windows Command Shell (low)

### Deployment Gates

- File-read style telemetry must be confirmed before scheduling detections that depend on FileRead, FileAccessed, or SensitiveFileRead-style events.

**Required telemetry:**
- DeviceFileEvents, DeviceProcessEvents

### KQL

```kql
let ImageViewers = dynamic(["photos.exe", "mspaint.exe", "irfanview.exe", "picasa.exe", "eog", "feh", "gimp"]);
let TargetProcesses = dynamic(["extensionhost.exe", "code.exe", "node.exe", "python.exe", "powershell.exe", "cmd.exe", "wscript.exe", "cscript.exe"]);
let JpegReaders = DeviceFileEvents
| where Timestamp > ago(7d)
| where ActionType == "FileRead"
| where FileName endswith ".jpg" or FileName endswith ".jpeg"
| where not(InitiatingProcessFileName in~ (ImageViewers))
| where InitiatingProcessFileName in~ (TargetProcesses)
| project DeviceId, ReadTime = Timestamp, ReaderProcess = InitiatingProcessFileName, ReaderProcessId = InitiatingProcessId, JpegFile = FileName, JpegPath = FolderPath;
let ChildSpawns = DeviceProcessEvents
| where Timestamp > ago(7d)
| where InitiatingProcessFileName in~ (TargetProcesses)
| project DeviceId, DeviceName, SpawnTime = Timestamp, ParentProcess = InitiatingProcessFileName, ParentProcessId = InitiatingProcessId, ChildProcess = FileName, ChildCommandLine = ProcessCommandLine;
JpegReaders
| join kind=inner ChildSpawns on DeviceId, $left.ReaderProcessId == $right.ParentProcessId
| where SpawnTime > ReadTime and datetime_diff('second', SpawnTime, ReadTime) <= 120
| project DeviceId, DeviceName, ReadTime, SpawnTime, ReaderProcess, ReaderProcessId, JpegFile, JpegPath, ChildProcess, ChildCommandLine
| order by ReadTime desc
```

### False Positives / Tuning / Risks / Caveats

**Expected false positives:**
- IDEs and code editors that load JPEG assets for UI rendering or extension previews.
- Python scripts that process image datasets as part of ML workflows.
- Node.js applications that serve or process image files and spawn subprocesses for other tasks.

**Tuning notes:**
- Before running, validate FileRead telemetry by querying: DeviceFileEvents → where ActionType == 'FileRead' → take 10
- Expand the ImageViewers exclusion list to include any additional image-handling applications present in the environment.
- Consider narrowing JpegPath to extension-related directories such as .vscode/extensions to reduce noise from legitimate image processing workflows.

**Risks / caveats:**
- ActionType == 'FileRead' in DeviceFileEvents is not collected by default in MDE advanced hunting. This telemetry must be explicitly enabled; without it the detection produces no results.
- On Linux and macOS endpoints, process names differ from Windows conventions (e.g., 'code' rather than 'code.exe'); the in~ filter will not match cross-platform process names without adjustment.
- Detection is entirely dependent on FileRead telemetry availability in DeviceFileEvents; confirm this ActionType is present in the environment before relying on this query.
- The 120-second correlation window may miss cases where payload execution is delayed beyond two minutes.

### Triage Runbook

**First 15 minutes:**
- Identify the reader process and confirm whether it is an IDE, scripting runtime, or other non-viewer process that should not normally read JPEGs.
- Review the JPEG path and filename to see whether it resides in an extension directory, temp folder, downloads, or another suspicious location.
- Inspect the child process name and command line for script execution, LOLBins, or payload staging behavior.
- Check whether the same process or user recently installed extensions, opened archives, or interacted with suspicious files.

**Evidence to collect:**
- Reader process name, path, command line, and process ID.
- JPEG file name, folder path, and any available hash or origin metadata.
- Child process name, command line, and timing relative to the file read.
- Host timeline showing related file reads, writes, and network activity around the alert.

**Pivot points:**
- DeviceFileEvents for other reads of image files by the same process instance.
- DeviceProcessEvents for child processes spawned by the same reader process ID.
- DeviceNetworkEvents for outbound connections after the JPEG read and child spawn.
- DeviceFileEvents for nearby file writes in extension, temp, or appdata paths.

**Benign explanations:**
- An IDE, data science tool, or script may legitimately read JPEGs for previews, testing, or dataset processing.
- Image-processing or machine-learning workflows may read JPEGs and then launch helper processes.
- Some applications use image assets internally and may spawn subprocesses for unrelated but legitimate tasks.

**Escalation criteria:**
- The reader process is not expected to handle images and the child process is a shell, script interpreter, or LOLBin.
- The JPEG is located in a suspicious path such as extension directories, temp, or appdata and is followed by execution.
- The host also shows network callbacks, additional file drops, or persistence behavior.
- Multiple related alerts indicate the same process chain across hosts or users.

**Containment actions:**
- Isolate the host if the JPEG read and child execution are clearly malicious or part of a broader compromise.
- Terminate the suspicious child process and preserve the parent process artifacts.
- Quarantine the JPEG and any related files if they are confirmed to be malicious payload carriers.
- Block the associated extension, script, or file source if the investigation confirms malicious delivery.

**Closure criteria:**
- The process is confirmed to be a legitimate image-handling or development tool with expected behavior.
- The JPEG path and child process activity are consistent with a known workflow and no other suspicious indicators exist.
- No malicious network activity, persistence, or additional payloads are found.
- The event is attributable to normal application behavior or approved testing.

<br/>
---
<br/>

## Detection 4: Python Loading Pickle File from Untrusted Path Followed by Child Process Spawning

### Detection Opportunity

Python pickle deserialization exploited for code execution by loading .pkl files from download or temp directories and spawning unexpected child processes.

### Intelligence Context

- Securelist: Pickle attacks: how threat actors use AI models and PyInstaller for stealthy code execution — [https://securelist.com/python-pickle-exploitation/122317/](https://securelist.com/python-pickle-exploitation/122317/)
  - Context: Threat actors distributed infected AI models on Hugging Face containing malicious pickle files. When loaded by Python, the pickle deserialization triggered code execution. The attack chain involved Python loading .pkl files from untrusted paths and spawning child processes as a result of the deserialization payload.

### Search Metadata

- CVEs: Not specified
- Threat actors: Not specified
- ATT&CK tags: T1059, T1059.006, T1203
- Products: Not specified
- Platforms: Python, Windows, cross-platform
- Malware: Not specified
- Tools: PyInstaller
- Search tags: Python, Windows, cross-platform, PyInstaller, T1059, T1059.006, T1203

### Relevant IOCs

No explicit IOCs were preserved for this detection.

### Metadata

- Readiness: requires environment mapping
- Platform: Defender XDR
- Analytic type: hunting
- Severity recommendation: high
- MITRE ATT&CK: execution: T1059 Command and Scripting Interpreter/ T1059.006 Python (high); execution: T1203 Exploitation for Client Execution (medium)

### Deployment Gates

- File-read style telemetry must be confirmed before scheduling detections that depend on FileRead, FileAccessed, or SensitiveFileRead-style events.

**Required telemetry:**
- DeviceFileEvents, DeviceProcessEvents

### KQL

```kql
let PickleLoads = DeviceFileEvents
| where Timestamp > ago(7d)
| where InitiatingProcessFileName =~ "python.exe"
| where ActionType == "FileRead"
| where FileName endswith ".pkl" or FileName endswith ".pickle"
| where FolderPath matches regex @"(?i)(\\downloads\\|\\temp\\|\\appdata\\|\\tmp\\)"
| project DeviceId, LoadTime = Timestamp, PklFile = FileName, PklPath = FolderPath, PythonCommandLine = InitiatingProcessCommandLine, PythonProcessId = InitiatingProcessId;
let SuspiciousChildren = DeviceProcessEvents
| where Timestamp > ago(7d)
| where InitiatingProcessFileName =~ "python.exe"
| where FileName !in~ ("python.exe", "pythonw.exe", "python3.exe", "pip.exe", "pip3.exe", "pytest.exe", "conhost.exe")
| project DeviceId, DeviceName, SpawnTime = Timestamp, ParentProcessId = InitiatingProcessId, ChildProcess = FileName, ChildCommandLine = ProcessCommandLine;
PickleLoads
| join kind=inner SuspiciousChildren on DeviceId, $left.PythonProcessId == $right.ParentProcessId
| where SpawnTime > LoadTime and datetime_diff('second', SpawnTime, LoadTime) <= 180
| project DeviceId, DeviceName, LoadTime, SpawnTime, PklFile, PklPath, PythonCommandLine, PythonProcessId, ChildProcess, ChildCommandLine
| order by LoadTime desc
```

### False Positives / Tuning / Risks / Caveats

**Expected false positives:**
- Data scientists and ML engineers loading model files from Downloads or temp directories as part of normal experimentation workflows.
- Automated ML pipelines that download and load model checkpoints from temporary staging directories.
- Python package installation processes that extract and load pickle-format metadata files.

**Tuning notes:**
- Before running, validate FileRead telemetry by querying: DeviceFileEvents → where InitiatingProcessFileName =~ 'python.exe' → where ActionType == 'FileRead' → take 10
- Add FolderPath exclusions for known ML model repositories and package cache directories to reduce false positives from legitimate workflows.
- For PyInstaller-bundled payloads, consider a companion detection on DeviceProcessEvents looking for processes spawned from unusual paths that match PyInstaller output directory patterns.

**Risks / caveats:**
- ActionType == 'FileRead' in DeviceFileEvents is not collected by default in MDE advanced hunting. This telemetry must be explicitly enabled; without it the PickleLoads subquery produces no results.
- python.exe is the Windows process name; on Linux and macOS endpoints the process name is 'python3' or 'python', requiring separate handling for cross-platform coverage.
- Detection is entirely dependent on FileRead telemetry availability in DeviceFileEvents for python.exe; validate before relying on this query.
- Environments with active ML workflows will generate significant false positive volume from legitimate model loading; allowlisting of known-good model directories is required before scheduling.

### Triage Runbook

**First 15 minutes:**
- Confirm the Python process command line, working directory, and the exact pickle file path and source directory.
- Review the child process name and command line for shell execution, downloader behavior, or payload staging.
- Check whether the pickle file came from Downloads, temp, appdata, or a model repository associated with the user’s work.
- Determine whether the host is a data science or ML workstation and whether the activity matches an approved workflow.

**Evidence to collect:**
- Python command line, process ID, and parent process lineage.
- Pickle file name, folder path, and any available hash or origin details.
- Child process name, command line, and timing relative to the file read.
- Any related network connections, additional file reads, or writes from the same Python process.

**Pivot points:**
- DeviceFileEvents for other .pkl or .pickle reads by the same python.exe instance.
- DeviceProcessEvents for child processes spawned by the same Python process ID.
- DeviceNetworkEvents for outbound connections from python.exe or its child processes.
- DeviceFileEvents for nearby file writes in temp, appdata, or downloads paths.

**Benign explanations:**
- Data scientists and ML engineers may legitimately load pickle files from downloads or temporary staging directories.
- Automated training or inference pipelines may unpack and load model artifacts from transient locations.
- Some package installation or testing workflows use pickle-format metadata or cached objects.

**Escalation criteria:**
- The pickle file originated from an untrusted source, public model repository, or unexpected download.
- The child process is a shell, script interpreter, or LOLBin and is not part of the approved workflow.
- The host shows additional suspicious behavior such as network callbacks, persistence, or credential access.
- The same pattern appears on multiple hosts or the user reports opening a suspicious model or archive.

**Containment actions:**
- Isolate the host if the pickle load is confirmed malicious or if the child process indicates active compromise.
- Terminate the suspicious Python process and any spawned child processes.
- Quarantine the pickle file and any related model artifacts or downloaded archives.
- Block the source repository, download location, or hash if the malicious origin is confirmed.

**Closure criteria:**
- The pickle load is verified as part of a legitimate ML or data workflow from a trusted source.
- The child process behavior is expected and documented for the application or pipeline.
- No additional malicious indicators are found on the host.
- The file source and user activity are validated by the owning team.

<br/>
---
<br/>

## Detection 5: Messenger or Browser Process Spawning Script Interpreter or Dropping Executable to User-Writable Directory

### Detection Opportunity

ValleyRAT delivered via messenger phishing by spawning script interpreters or dropping executables to user-writable directories from a messaging or browser process.

### Intelligence Context

- Securelist: Tracking Silver Fox in Belarus: from messenger phishing to ValleyRAT — [https://securelist.com/tr/valleyrat-targets-belarus/](https://securelist.com/tr/valleyrat-targets-belarus/)
  - Context: Silver Fox used messenger-based phishing to deliver the ValleyRAT RAT. The attack chain involved a messenger or browser process spawning script interpreters or dropping executable payloads to user-writable directories such as AppData or Temp, initiating the ValleyRAT infection chain.

### Search Metadata

- CVEs: Not specified
- Threat actors: Silver Fox
- ATT&CK tags: T1059, T1059.001, T1059.003, T1105
- Products: Not specified
- Platforms: Windows
- Malware: ValleyRAT
- Tools: Not specified
- Search tags: Silver Fox, Windows, ValleyRAT, T1059, T1059.001, T1059.003, T1105

### Relevant IOCs

No explicit IOCs were preserved for this detection.

### Metadata

- Readiness: hunting-only
- Platform: Defender XDR
- Analytic type: hunting
- Severity recommendation: high
- MITRE ATT&CK: execution: T1059 Command and Scripting Interpreter/ T1059.001 PowerShell (high); execution: T1059 Command and Scripting Interpreter/ T1059.003 Windows Command Shell (high); persistence: T1105 Ingress Tool Transfer (medium)

### Deployment Gates

- Do not schedule yet; validate as an analyst-led hunt first.
- Defender for Endpoint file-event coverage must be confirmed on the target host population.

**Required telemetry:**
- DeviceProcessEvents, DeviceFileEvents

### KQL

```kql
let MessengerBrowserProcesses = dynamic(["telegram.exe", "discord.exe", "slack.exe", "teams.exe", "viber.exe", "whatsapp.exe", "skype.exe", "chrome.exe", "msedge.exe", "firefox.exe", "opera.exe", "brave.exe"]);
let ScriptInterpreters = dynamic(["cmd.exe", "powershell.exe", "wscript.exe", "cscript.exe", "mshta.exe", "rundll32.exe", "regsvr32.exe"]);
let SpawnEvents = DeviceProcessEvents
| where Timestamp > ago(7d)
| where InitiatingProcessFileName in~ (MessengerBrowserProcesses)
| where FileName in~ (ScriptInterpreters)
| extend EventType = "ScriptInterpreterSpawn", EventTime = Timestamp
| project DeviceId, DeviceName, EventTime, EventType, ParentProcess = InitiatingProcessFileName, ParentProcessId = InitiatingProcessId, ChildProcess = FileName, ChildCommandLine = ProcessCommandLine, DroppedFile = "", DropPath = "";
let DropEvents = DeviceFileEvents
| where Timestamp > ago(7d)
| where InitiatingProcessFileName in~ (MessengerBrowserProcesses)
| where ActionType == "FileCreated"
| where FolderPath matches regex @"(?i)(\\appdata\\|\\temp\\)"
| where FileName endswith ".exe" or FileName endswith ".dll" or FileName endswith ".bat" or FileName endswith ".ps1"
| extend EventType = "ExecutableDrop", EventTime = Timestamp
| project DeviceId, DeviceName = "", EventTime, EventType, ParentProcess = InitiatingProcessFileName, ParentProcessId = InitiatingProcessId, ChildProcess = "", ChildCommandLine = "", DroppedFile = FileName, DropPath = FolderPath;
union SpawnEvents, DropEvents
| project DeviceId, DeviceName, EventTime, EventType, ParentProcess, ParentProcessId, ChildProcess, ChildCommandLine, DroppedFile, DropPath
| order by EventTime desc
```

### False Positives / Tuning / Risks / Caveats

**Expected false positives:**
- Browser processes writing installer executables to AppData during legitimate software installation initiated by the user.
- Slack and Teams writing update executables to AppData as part of their auto-update mechanisms.
- Browser extensions or helper processes that legitimately invoke cmd.exe or powershell.exe for system integration tasks.

**Tuning notes:**
- To enrich DeviceName in DropEvents, add a join to DeviceInfo on DeviceId: → join kind=leftouter (DeviceInfo → summarize arg_max(Timestamp, DeviceName) by DeviceId) on DeviceId
- Add exclusions for known Slack, Teams, and browser update processes writing to their specific AppData subdirectories to reduce false positives.
- Consider adding a time-correlation join between SpawnEvents and DropEvents on the same DeviceId and ParentProcessId within a short window to identify devices exhibiting both behaviors simultaneously as a higher-confidence signal.

**Risks / caveats:**
- DeviceName is not available in DeviceFileEvents directly; the DropEvents branch will have an empty DeviceName unless enriched via a lookup join to DeviceInfo.
- Slack and Teams have legitimate auto-update mechanisms that write executables to AppData; these will generate false positives in the DropEvents branch.
- The specific messenger application used by Silver Fox in this campaign is not identified in the source article; the MessengerBrowserProcesses list may not include it.

### Triage Runbook

**First 15 minutes:**
- Identify the parent process and confirm whether it is a messenger app, browser, or related helper process.
- Review the child process or dropped file path for cmd.exe, powershell.exe, wscript.exe, or executables written to AppData or Temp.
- Check the user’s recent chat, email, or browser activity for a suspicious download or attachment interaction.
- Look for evidence of staged payload execution, including follow-on process creation or network callbacks.

**Evidence to collect:**
- Parent process name, path, command line, and process ID.
- Child process name and command line, or dropped file name and path.
- File creation timestamps and any available hashes for dropped executables or scripts.
- User activity context, including recent downloads, chat attachments, or browser history if available.

**Pivot points:**
- DeviceProcessEvents for child processes spawned by the same messenger or browser process ID.
- DeviceFileEvents for file creations in AppData and Temp by the same parent process.
- DeviceNetworkEvents for outbound connections from the parent or dropped payload.
- DeviceLogonEvents or email/chat telemetry if available to identify the delivery vector.

**Benign explanations:**
- Browsers and messaging apps may legitimately download installers or helper executables into user-writable directories.
- Some collaboration tools auto-update by writing executables to AppData.
- Browser extensions or helper integrations may invoke script interpreters for legitimate automation.

**Escalation criteria:**
- The parent process is a messenger or browser and the child is a script interpreter with suspicious arguments.
- An executable or script is dropped into AppData or Temp and is followed by execution or network activity.
- The file or process is associated with a known malicious campaign, phishing message, or suspicious attachment.
- Multiple indicators of compromise appear, including persistence, credential theft, or lateral movement.

**Containment actions:**
- Isolate the host if the behavior is confirmed malicious or if the dropped payload is executing.
- Terminate the suspicious child process and remove the dropped file after evidence capture.
- Block the malicious attachment, download source, or file hash if identified.
- Reset credentials for the affected user if there is evidence of credential theft or session compromise.

**Closure criteria:**
- The activity is confirmed as a legitimate download or auto-update from a trusted application.
- The dropped file is an approved installer or helper component and no execution chain is observed.
- No suspicious network, persistence, or credential theft indicators are present.
- The event is attributable to normal user-driven software installation or update behavior.

<br/>
---
<br/>

## Recommended Next Actions

### Pre-Deployment Checklist by Dependency Type

**Schema / correlation keys:**
- Credential Stealer Child Process Spawned by Updater or Diagnostic Process: Do not schedule yet; validate as an analyst-led hunt first.
- VS Code Extension Host Making Outbound Connections to Ethereum RPC Endpoints: Do not schedule yet; validate as an analyst-led hunt first.
- Messenger or Browser Process Spawning Script Interpreter or Dropping Executable to User-Writable Directory: Do not schedule yet; validate as an analyst-led hunt first.

**Telemetry availability:**
- File-read style telemetry must be confirmed before scheduling detections that depend on FileRead, FileAccessed, or SensitiveFileRead-style events.

**Other deployment dependency:**
- Messenger or Browser Process Spawning Script Interpreter or Dropping Executable to User-Writable Directory: Defender for Endpoint file-event coverage must be confirmed on the target host population.

**Shared-table notes:**
- DeviceProcessEvents: shared by Credential Stealer Child Process Spawned by Updater or Diagnostic Process; VS Code Extension Host Making Outbound Connections to Ethereum RPC Endpoints; Non-Image Process Reading JPEG File Followed by Anomalous Child Process Execution; Python Loading Pickle File from Untrusted Path Followed by Child Process Spawning; Messenger or Browser Process Spawning Script Interpreter or Dropping Executable to User-Writable Directory
- DeviceFileEvents: shared by Credential Stealer Child Process Spawned by Updater or Diagnostic Process; Non-Image Process Reading JPEG File Followed by Anomalous Child Process Execution; Python Loading Pickle File from Untrusted Path Followed by Child Process Spawning; Messenger or Browser Process Spawning Script Interpreter or Dropping Executable to User-Writable Directory

### Sequenced Deployment Plan

1. Resolve environment-mapping detections next: Non-Image Process Reading JPEG File Followed by Anomalous Child Process Execution; Python Loading Pickle File from Untrusted Path Followed by Child Process Spawning.
2. Keep hunting-only detections in analyst-led mode until their promotion criteria are met: Credential Stealer Child Process Spawned by Updater or Diagnostic Process; VS Code Extension Host Making Outbound Connections to Ethereum RPC Endpoints; Messenger or Browser Process Spawning Script Interpreter or Dropping Executable to User-Writable Directory.

### Hunting Agenda and Promotion Criteria

- Credential Stealer Child Process Spawned by Updater or Diagnostic Process: Do not schedule yet; validate as an analyst-led hunt first.; confirm required file-access telemetry exists and produces representative events; baseline expected benign activity and define an alert-volume threshold.
- VS Code Extension Host Making Outbound Connections to Ethereum RPC Endpoints: Do not schedule yet; validate as an analyst-led hunt first.; baseline expected benign activity and define an alert-volume threshold.
- Messenger or Browser Process Spawning Script Interpreter or Dropping Executable to User-Writable Directory: Do not schedule yet; validate as an analyst-led hunt first.; baseline expected benign activity and define an alert-volume threshold; prove correlation keys join correctly on real tenant telemetry.
- Non-Image Process Reading JPEG File Followed by Anomalous Child Process Execution: File-read style telemetry must be confirmed before scheduling detections that depend on FileRead, FileAccessed, or SensitiveFileRead-style events.; confirm required file-access telemetry exists and produces representative events; prove correlation keys join correctly on real tenant telemetry.
- Python Loading Pickle File from Untrusted Path Followed by Child Process Spawning: File-read style telemetry must be confirmed before scheduling detections that depend on FileRead, FileAccessed, or SensitiveFileRead-style events.; confirm required file-access telemetry exists and produces representative events; baseline expected benign activity and define an alert-volume threshold.

### Unique Blind Spot Callout

This run exposes a file-access telemetry blind spot: browser cookie theft and resource-file loader behaviors depend on file-read style events that may not be emitted in every Defender deployment. Validate that coverage before treating these as scheduled analytics.

<br/>
---
<br/>

_Generated by DevSecOpsDadAttack threat intelligence and detection engineering. Validate detections before deployment._
