---
layout: page
title: Hunt Linux File Written Then Passed To Shell
subtitle: "A file written to disk and handed to a shell by path within a minute — the dropper step identified by how the file was used, not by a .sh extension."
permalink: /kql-library/hunting/hunt-linux-file-written-then-passed-to-shell/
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
  <code class="kql-lib-query-file">hunt-linux-file-written-then-passed-to-shell.kql</code>
</div>

<p class="kql-lib-query-longdesc">A file written to disk and handed to a shell by path within a minute — the dropper step identified by how the file was used, not by a .sh extension.</p>

<div class="kql-lib-tags-block">
  <div class="kql-lib-tag-row">
    <span class="kql-lib-tag-label">Tactics</span>
    <a class="kql-lib-tag kql-lib-tag-tactic" href="{{ '/kql-library/tag/execution/' | relative_url }}">Execution</a>
  </div>
  <div class="kql-lib-tag-row">
    <span class="kql-lib-tag-label">Techniques</span>
    <a class="kql-lib-tag kql-lib-tag-technique" href="{{ '/kql-library/tag/t1059-004/' | relative_url }}">T1059.004</a>
  </div>
  <div class="kql-lib-tag-row">
    <span class="kql-lib-tag-label">Platforms</span>
    <a class="kql-lib-tag kql-lib-tag-platform" href="{{ '/kql-library/tag/linux/' | relative_url }}">Linux</a>
  </div>
  <div class="kql-lib-tag-row">
    <span class="kql-lib-tag-label">Data</span>
    <a class="kql-lib-tag kql-lib-tag-data" href="{{ '/kql-library/tag/deviceprocessevents/' | relative_url }}">DeviceProcessEvents</a>
    <a class="kql-lib-tag kql-lib-tag-data" href="{{ '/kql-library/tag/devicefileevents/' | relative_url }}">DeviceFileEvents</a>
  </div>
  <div class="kql-lib-tag-row">
    <span class="kql-lib-tag-label">Deep Dive</span>
    <a class="kql-lib-tag kql-lib-tag-deepdive" href="{{ '/kql-library/tag/deep-dive/' | relative_url }}"><i class="fas fa-bolt" aria-hidden="true"></i>&nbsp;Deep Dive</a>
</div>
<div class="kql-lib-query-actions">
  <a class="kql-lib-deep-dive-btn" href="https://devsecopsdadattack.com/2026-10-06-KQL-Detection-of-the-Week-The-Activity-Log-Is-Not-The-Activity/" target="_blank" rel="noopener">
    <i class="fas fa-bolt" aria-hidden="true"></i>&nbsp;Deep Dive
  </a>
  <button type="button" class="kql-lib-copy-btn" data-copy-target="kql-code-hunt-linux-file-written-then-passed-to-shell">
    <i class="far fa-copy" aria-hidden="true"></i>&nbsp;Copy query
  </button>
  <a class="kql-lib-download-btn" href="{{ '/assets/kql/hunting/hunt-linux-file-written-then-passed-to-shell.kql' | relative_url }}" download="hunt-linux-file-written-then-passed-to-shell.kql">
    <i class="fas fa-download" aria-hidden="true"></i>&nbsp;Download .kql
  </a>
</div>

<div id="kql-code-hunt-linux-file-written-then-passed-to-shell" markdown="1">

```kusto
// Author: Ian D. Hanley (DevSecOpsDad) | linkedin.com/in/ianhanley | devsecopsdad.com | devsecopsdadattack.com
// A file written to disk and handed to a shell by path within a minute — the dropper step identified
// by how the file was used, not by a .sh extension.
// Source: KQL Detection of the Week: The Activity Log Is Not the Activity (2026-10-06) — https://devsecopsdadattack.com/2026-10-06-KQL-Detection-of-the-Week-The-Activity-Log-Is-Not-The-Activity/
// Tactics: Execution
// Techniques: T1059.004
// Platforms: Linux
// Data: DeviceProcessEvents, DeviceFileEvents

let lookback   = 1d;
let execWindow = 60s;
let Shells = dynamic(["sh", "bash", "dash", "ash", "ksh", "zsh", "busybox"]);
// Every absolute path passed to a shell — `sh -c /path`,
// `/bin/sh /path`, or a shebang exec, which surfaces as the
// interpreter with the script path as an argument.
let ShellRuns =
    DeviceProcessEvents
    | where Timestamp >= ago(lookback)
    | where FileName in~ (Shells)
    | extend ScriptArgs = extract_all(@"\s(/[^\s'""]+)", ProcessCommandLine)
    | mv-expand WrittenPath = ScriptArgs to typeof(string)
    | project ExecTime = Timestamp, DeviceId, DeviceName, WrittenPath,
              ShellCommandLine = ProcessCommandLine,
              ShellParent = InitiatingProcessFileName;
let Writes =
    DeviceFileEvents
    | where Timestamp >= ago(lookback)
    | where ActionType in ("FileCreated", "FileModified")
    | extend WrittenPath = iff(FolderPath endswith strcat("/", FileName),
                               FolderPath,
                               strcat(trim_end("/", FolderPath), "/", FileName))
    | project WriteTime = Timestamp, DeviceId, WrittenPath,
              WriterName = InitiatingProcessFileName,
              WriterCommandLine = InitiatingProcessCommandLine;
ShellRuns
| join kind=inner Writes on DeviceId, WrittenPath
| where ExecTime between (WriteTime .. (WriteTime + execWindow))
| summarize arg_min(ExecTime, *) by DeviceId, WrittenPath
// The extension is enrichment, not a filter — and a script
// whose extension claims to be something else is a stronger
// signal, not a reason to skip it.
| extend ScriptExt     = tolower(extract(@"\.([A-Za-z0-9]+)$", 1, WrittenPath))
| extend ExtensionLies = isnotempty(ScriptExt) and ScriptExt !in ("sh", "bash")
| extend WriterIsShell = WriterName in~ (Shells)
| project WriteTime, ExecTime, DeviceName, WrittenPath, ScriptExt,
          ExtensionLies, WriterName, WriterIsShell, WriterCommandLine,
          ShellCommandLine, ShellParent
| order by ExtensionLies desc, ExecTime desc
```

</div>
