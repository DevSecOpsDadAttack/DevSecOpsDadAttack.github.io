---
layout: page
title: Hunt Linux Executed Then Unlinked Binary By Location
subtitle: "Linux binaries executed and then unlinked within a short window, tiered by where they ran from rather than what they were named, enriched with who wrote them and whether the process outlived its own deletion."
permalink: /kql-library/hunting/hunt-linux-executed-then-unlinked-binary-by-location/
js:
  - "/assets/js/kql-library.js"
---

<p class="kql-lib-crumbs">
  <a href="{{ '/kql-library/' | relative_url }}">KQL Library</a>
  &nbsp;/&nbsp;
  <a href="{{ '/kql-library/hunting/' | relative_url }}">Hunting</a>
</p>

<div class="kql-lib-query-header">
  <span class="attack-badge attack-badge-lib"><i class="fas fa-magnifying-glass" aria-hidden="true"></i>&nbsp;Hunting</span>
  <code class="kql-lib-query-file">hunt-linux-executed-then-unlinked-binary-by-location.kql</code>
</div>

<p class="kql-lib-query-longdesc">Linux binaries executed and then unlinked within a short window, tiered by where they ran from rather than what they were named, enriched with who wrote them and whether the process outlived its own deletion.</p>

<div class="kql-lib-tags-block">
  <div class="kql-lib-tag-row">
    <span class="kql-lib-tag-label">Tactics</span>
    <a class="kql-lib-tag kql-lib-tag-tactic" href="{{ '/kql-library/tag/defense-evasion/' | relative_url }}">Defense Evasion</a>
    <a class="kql-lib-tag kql-lib-tag-tactic" href="{{ '/kql-library/tag/execution/' | relative_url }}">Execution</a>
  </div>
  <div class="kql-lib-tag-row">
    <span class="kql-lib-tag-label">Techniques</span>
    <a class="kql-lib-tag kql-lib-tag-technique" href="{{ '/kql-library/tag/t1070-004/' | relative_url }}">T1070.004</a>
    <a class="kql-lib-tag kql-lib-tag-technique" href="{{ '/kql-library/tag/t1036-005/' | relative_url }}">T1036.005</a>
    <a class="kql-lib-tag kql-lib-tag-technique" href="{{ '/kql-library/tag/t1059-004/' | relative_url }}">T1059.004</a>
  </div>
  <div class="kql-lib-tag-row">
    <span class="kql-lib-tag-label">Platforms</span>
    <a class="kql-lib-tag kql-lib-tag-platform" href="{{ '/kql-library/tag/linux/' | relative_url }}">Linux</a>
  </div>
  <div class="kql-lib-tag-row">
    <span class="kql-lib-tag-label">Data</span>
    <a class="kql-lib-tag kql-lib-tag-data" href="{{ '/kql-library/tag/devicefileevents/' | relative_url }}">DeviceFileEvents</a>
    <a class="kql-lib-tag kql-lib-tag-data" href="{{ '/kql-library/tag/deviceprocessevents/' | relative_url }}">DeviceProcessEvents</a>
    <a class="kql-lib-tag kql-lib-tag-data" href="{{ '/kql-library/tag/devicenetworkevents/' | relative_url }}">DeviceNetworkEvents</a>
  </div>
  <div class="kql-lib-tag-row">
    <span class="kql-lib-tag-label">Deep Dive</span>
    <a class="kql-lib-tag kql-lib-tag-deepdive" href="{{ '/kql-library/tag/deep-dive/' | relative_url }}"><i class="fas fa-bolt" aria-hidden="true"></i>&nbsp;Deep Dive</a>
</div>
<div class="kql-lib-query-actions">
  <a class="kql-lib-deep-dive-btn" href="https://devsecopsdadattack.com/2026-10-06-KQL-Detection-of-the-Week-The-Activity-Log-Is-Not-The-Activity/" target="_blank" rel="noopener">
    <i class="fas fa-bolt" aria-hidden="true"></i>&nbsp;Deep Dive
  </a>
  <button type="button" class="kql-lib-copy-btn" data-copy-target="kql-code-hunt-linux-executed-then-unlinked-binary-by-location">
    <i class="far fa-copy" aria-hidden="true"></i>&nbsp;Copy query
  </button>
  <a class="kql-lib-download-btn" href="{{ '/assets/kql/hunting/hunt-linux-executed-then-unlinked-binary-by-location.kql' | relative_url }}" download="hunt-linux-executed-then-unlinked-binary-by-location.kql">
    <i class="fas fa-download" aria-hidden="true"></i>&nbsp;Download .kql
  </a>
</div>

<div id="kql-code-hunt-linux-executed-then-unlinked-binary-by-location" markdown="1">

```kusto
// Author: Ian D. Hanley (DevSecOpsDad) | linkedin.com/in/ianhanley | devsecopsdad.com | devsecopsdadattack.com
// Linux binaries executed and then unlinked within a short window, tiered by where they ran from
// rather than what they were named, enriched with who wrote them and whether the process outlived its
// own deletion.
// Source: KQL Detection of the Week: The Activity Log Is Not the Activity (2026-10-06) — https://devsecopsdadattack.com/2026-10-06-KQL-Detection-of-the-Week-The-Activity-Log-Is-Not-The-Activity/
// Tactics: Defense Evasion, Execution
// Techniques: T1070.004, T1036.005, T1059.004
// Platforms: Linux
// Data: DeviceFileEvents, DeviceProcessEvents, DeviceNetworkEvents

let lookback       = 1d;
let unlinkWindow   = 60s;   // exec → unlink
let stageWindow    = 5m;    // write → exec
let survivalWindow = 30m;   // unlink → evidence of life
// ============================================================
// LOCATION TIERS, NOT FILENAMES.
//
// Binaries in these directories are installed by a package
// manager and stay on disk. One that is executed and unlinked
// within a minute is anomalous whatever it's called.
// ============================================================
let SystemBinDirs = dynamic([
    "/sbin", "/usr/sbin", "/bin", "/usr/bin",
    "/usr/local/sbin", "/usr/local/bin", "/lib", "/usr/lib"
]);
// ============================================================
// STAGE A: UNLINKS (smaller side of the join — goes left).
//
// FolderPath semantics vary (some events include the file
// name, some don't); normalise to a full path either way.
// ============================================================
let Unlinks =
    DeviceFileEvents
    | where Timestamp >= ago(lookback)
    | where ActionType == "FileDeleted"
    | extend ImagePath = iff(FolderPath endswith strcat("/", FileName),
                             FolderPath,
                             strcat(trim_end("/", FolderPath), "/", FileName))
    | where ImagePath startswith "/"           // Linux paths only
    | project DeleteTime = Timestamp, DeviceId, ImagePath,
              DeleterName = InitiatingProcessFileName,
              DeleterCommandLine = InitiatingProcessCommandLine;
let Execs =
    DeviceProcessEvents
    | where Timestamp >= ago(lookback)
    | extend ImagePath = iff(FolderPath endswith strcat("/", FileName),
                             FolderPath,
                             strcat(trim_end("/", FolderPath), "/", FileName))
    | where ImagePath startswith "/"
    // Semi-join: keep only executions of paths that were
    // deleted on the same device. This is the expensive scan —
    // every Linux process creation in the lookback — and it
    // shrinks to candidates before the time-window join runs.
    | join kind=leftsemi (Unlinks | distinct DeviceId, ImagePath)
        on DeviceId, ImagePath
    | project ExecTime = Timestamp, DeviceId, DeviceName, ImagePath,
              FileName, ProcessId, ProcessCreationTime,
              ProcessCommandLine, SHA256, AccountName,
              ParentName = InitiatingProcessFileName,
              ParentCommandLine = InitiatingProcessCommandLine;
// ============================================================
// THE ANCHOR: executed, then unlinked within the window.
// Correlate → constrain → collapse, one row per process.
// (DeviceId, ProcessId, ProcessCreationTime) identifies a
// process; PIDs alone recycle.
// ============================================================
let ExecThenUnlink =
    Unlinks
    | join kind=inner Execs on DeviceId, ImagePath
    | where DeleteTime between (ExecTime .. (ExecTime + unlinkWindow))
    | summarize arg_min(DeleteTime, *)
        by DeviceId, ProcessId, ProcessCreationTime;
// ============================================================
// ENRICHMENT 1: WHO PUT IT THERE, AND FROM WHERE.
//
// In the reported chain the stager is `cp`, and its command
// line names the SOURCE — the copy still on disk in the
// appliance's package directory. That's the file the
// responder can actually hash and quarantine.
// ============================================================
let Stagings =
    DeviceFileEvents
    | where Timestamp >= ago(lookback)
    | where ActionType in ("FileCreated", "FileRenamed", "FileModified")
    | extend ImagePath = iff(FolderPath endswith strcat("/", FileName),
                             FolderPath,
                             strcat(trim_end("/", FolderPath), "/", FileName))
    | where ImagePath startswith "/"
    | project StageTime = Timestamp, DeviceId, ImagePath,
              StagerName = InitiatingProcessFileName,
              StagerCommandLine = InitiatingProcessCommandLine,
              StagerParent = InitiatingProcessParentFileName;
let CorrelatedStaging =
    ExecThenUnlink
    | project DeviceId, ProcessId, ProcessCreationTime, ImagePath, ExecTime
    | join kind=inner Stagings on DeviceId, ImagePath
    | where StageTime between ((ExecTime - stageWindow) .. ExecTime)
    | summarize arg_max(StageTime, StagerName, StagerCommandLine, StagerParent)
        by DeviceId, ProcessId, ProcessCreationTime
    | extend CopySource = iff(StagerName in~ ("cp", "mv", "install", "busybox"),
          extract(@"\s(/[^\s]+)\s+/[^\s]+\s*$", 1, StagerCommandLine), "");
// ============================================================
// ENRICHMENT 2: DID IT SURVIVE ITS OWN DELETION?
//
// Any network, file, or child-process event initiated by the
// same process AFTER its image was unlinked. This is what
// separates the implant (unlinked while running) from
// conftest (exited, then cleaned up).
//
// Enrichment, not a gate: a passive BPF sniffer may emit
// nothing until it receives a magic packet.
// ============================================================
// PIDs are device-local and recycled, so candidates are
// (DeviceId, ProcessId) pairs, applied as a semi-join — not a
// global PID list, which make_set() can silently truncate.
let CandidateProcs = ExecThenUnlink | distinct DeviceId, ProcessId;
let ProcessActivity =
    union
      (DeviceNetworkEvents
       | where Timestamp >= ago(lookback)
       | project ActTime = Timestamp, DeviceId,
                 ProcessId = InitiatingProcessId,
                 ActCreationTime = InitiatingProcessCreationTime,
                 ActKind = "Network",
                 ActDetail = strcat(RemoteIP, ":", RemotePort)
       | join kind=leftsemi CandidateProcs on DeviceId, ProcessId),
      (DeviceFileEvents
       | where Timestamp >= ago(lookback)
       | project ActTime = Timestamp, DeviceId,
                 ProcessId = InitiatingProcessId,
                 ActCreationTime = InitiatingProcessCreationTime,
                 ActKind = "File", ActDetail = FolderPath
       | join kind=leftsemi CandidateProcs on DeviceId, ProcessId),
      (DeviceProcessEvents
       | where Timestamp >= ago(lookback)
       | project ActTime = Timestamp, DeviceId,
                 ProcessId = InitiatingProcessId,
                 ActCreationTime = InitiatingProcessCreationTime,
                 ActKind = "ChildProcess", ActDetail = ProcessCommandLine
       | join kind=leftsemi CandidateProcs on DeviceId, ProcessId);
let CorrelatedSurvival =
    ExecThenUnlink
    | project DeviceId, ProcessId, ProcessCreationTime, DeleteTime
    | join kind=inner ProcessActivity on DeviceId, ProcessId
    | where abs(datetime_diff('second', ActCreationTime, ProcessCreationTime)) <= 1
    | where ActTime > DeleteTime and ActTime <= DeleteTime + survivalWindow
    | summarize
        PostUnlinkEvents = count(),
        PostUnlinkKinds  = make_set(ActKind),
        FirstPostUnlink  = min(ActTime),
        PostUnlinkSample = make_set(ActDetail, 10)
      by DeviceId, ProcessId, ProcessCreationTime;
// ============================================================
// THE VERDICT.
// ============================================================
ExecThenUnlink
| join kind=leftouter CorrelatedStaging  on DeviceId, ProcessId, ProcessCreationTime
| join kind=leftouter CorrelatedSurvival on DeviceId, ProcessId, ProcessCreationTime
| extend ImageDir       = extract(@"^(.*)/[^/]+$", 1, ImagePath)
| extend LocationTier   = case(
      ImageDir in (SystemBinDirs),                                    "SystemBin",
      ImageDir startswith "/tmp" or ImageDir startswith "/var/tmp"
        or ImageDir startswith "/dev/shm",                            "Temp",
                                                                      "Other")
| extend SurvivedUnlink = coalesce(PostUnlinkEvents, 0) > 0
| extend SecondsToUnlink = datetime_diff('second', DeleteTime, ExecTime)
| extend Verdict = case(
      SurvivedUnlink and LocationTier == "SystemBin", "ResidentFromDeletedSystemImage",
      SurvivedUnlink,                                 "ResidentFromDeletedImage",
      LocationTier == "SystemBin",                    "SystemBinExecThenUnlink",
                                                      "ExecThenUnlink")
// Outside system dirs, require proof of life — this is the
// line that removes conftest and installer noise.
| where LocationTier == "SystemBin" or SurvivedUnlink
| project
    ExecTime, DeleteTime, SecondsToUnlink, Verdict, LocationTier,
    DeviceName, ImagePath, FileName, SHA256, ProcessId,
    ProcessCommandLine, AccountName, ParentName, ParentCommandLine,
    StageTime, StagerName, StagerCommandLine, StagerParent, CopySource,
    DeleterName, DeleterCommandLine,
    SurvivedUnlink, PostUnlinkEvents, PostUnlinkKinds,
    FirstPostUnlink, PostUnlinkSample
| order by SurvivedUnlink desc, ExecTime desc
```

</div>
