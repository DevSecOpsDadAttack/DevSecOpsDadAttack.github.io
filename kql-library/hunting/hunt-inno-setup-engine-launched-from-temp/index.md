---
layout: page
title: Hunt Inno Setup Engine Launched From Temp
subtitle: "The Inno Setup engine identified precisely (.tmp image in an is-*.tmp folder with /SL5=), with the original installer's path recovered for pivoting."
permalink: /kql-library/hunting/hunt-inno-setup-engine-launched-from-temp/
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
  <code class="kql-lib-query-file">hunt-inno-setup-engine-launched-from-temp.kql</code>
</div>

<p class="kql-lib-query-longdesc">The Inno Setup engine identified precisely (.tmp image in an is-*.tmp folder with /SL5=), with the original installer's path recovered for pivoting.</p>

<div class="kql-lib-tags-block">
  <div class="kql-lib-tag-row">
    <span class="kql-lib-tag-label">Tactics</span>
    <a class="kql-lib-tag kql-lib-tag-tactic" href="{{ '/kql-library/tag/execution/' | relative_url }}">Execution</a>
  </div>
  <div class="kql-lib-tag-row">
    <span class="kql-lib-tag-label">Techniques</span>
    <a class="kql-lib-tag kql-lib-tag-technique" href="{{ '/kql-library/tag/t1204-002/' | relative_url }}">T1204.002</a>
  </div>
  <div class="kql-lib-tag-row">
    <span class="kql-lib-tag-label">Platforms</span>
    <a class="kql-lib-tag kql-lib-tag-platform" href="{{ '/kql-library/tag/windows/' | relative_url }}">Windows</a>
  </div>
  <div class="kql-lib-tag-row">
    <span class="kql-lib-tag-label">Data</span>
    <a class="kql-lib-tag kql-lib-tag-data" href="{{ '/kql-library/tag/deviceprocessevents/' | relative_url }}">DeviceProcessEvents</a>
  </div>
  <div class="kql-lib-tag-row">
    <span class="kql-lib-tag-label">Deep Dive</span>
    <a class="kql-lib-tag kql-lib-tag-deepdive" href="{{ '/kql-library/tag/deep-dive/' | relative_url }}"><i class="fas fa-bolt" aria-hidden="true"></i>&nbsp;Deep Dive</a>
</div>
<div class="kql-lib-query-actions">
  <a class="kql-lib-deep-dive-btn" href="https://devsecopsdadattack.com/2026-11-12-KQL-Detection-of-the-Week-Two-Things-Called-SharePoint/" target="_blank" rel="noopener">
    <i class="fas fa-bolt" aria-hidden="true"></i>&nbsp;Deep Dive
  </a>
  <button type="button" class="kql-lib-copy-btn" data-copy-target="kql-code-hunt-inno-setup-engine-launched-from-temp">
    <i class="far fa-copy" aria-hidden="true"></i>&nbsp;Copy query
  </button>
  <a class="kql-lib-download-btn" href="{{ '/assets/kql/hunting/hunt-inno-setup-engine-launched-from-temp.kql' | relative_url }}" download="hunt-inno-setup-engine-launched-from-temp.kql">
    <i class="fas fa-download" aria-hidden="true"></i>&nbsp;Download .kql
  </a>
</div>

<div id="kql-code-hunt-inno-setup-engine-launched-from-temp" markdown="1">

```kusto
// Author: Ian D. Hanley (DevSecOpsDad) | linkedin.com/in/ianhanley | devsecopsdad.com | devsecopsdadattack.com
// The Inno Setup engine identified precisely (.tmp image in an is-*.tmp folder with /SL5=), with the
// original installer's path recovered for pivoting.
// Source: KQL Detection of the Week: Two Things Called SharePoint (2026-11-12) — https://devsecopsdadattack.com/2026-11-12-KQL-Detection-of-the-Week-Two-Things-Called-SharePoint/
// Tactics: Execution
// Techniques: T1204.002
// Platforms: Windows
// Data: DeviceProcessEvents

let lookback = 7d;
let Interpreters = dynamic([
    "powershell.exe", "pwsh.exe", "cmd.exe", "wscript.exe", "cscript.exe",
    "mshta.exe", "rundll32.exe", "regsvr32.exe", "certutil.exe",
    "bitsadmin.exe", "curl.exe", "msiexec.exe", "schtasks.exe"
]);
DeviceProcessEvents
| where Timestamp >= ago(lookback)
// The Inno engine: <name>.tmp in %TEMP%\is-XXXXX.tmp\, started by
// the stub with /SL5="$hwnd,size,offset,<stub path>".
| where InitiatingProcessFileName endswith ".tmp"
| where InitiatingProcessFolderPath matches regex @"(?i)\\is-[a-z0-9]+\.tmp\\"
| where InitiatingProcessCommandLine contains "/SL5="
// The stub relaunching itself elevated, and Inno's own uninstaller.
| where not(ProcessCommandLine contains "/SPAWNWND=")
| where not(FileName matches regex @"(?i)^unins\d{3}\.exe$")
| extend IsInterpreter = FileName in~ (Interpreters),
         RunsFromUserPath = FolderPath matches regex @"(?i)\\(AppData|Temp|Downloads|Users\\Public)\\"
                            and not(FolderPath matches regex @"(?i)\\is-[a-z0-9]+\.tmp\\")
| where IsInterpreter or RunsFromUserPath
| extend StubPath = extract(@"/SL5=""[^""]*,([A-Za-z]:\\[^""]+)""", 1, InitiatingProcessCommandLine)
// One row per engine PROCESS: device ID + PID + creation time.
// DeviceId, not DeviceName, because names get reused.
| summarize
    FirstChild  = min(Timestamp),
    ChildCount  = count(),
    Children    = make_set(strcat(FileName, " :: ", ProcessCommandLine), 20),
    // SHA256 isn't always populated, so SHA1 comes along too.
    ChildSHA256 = make_set_if(SHA256, isnotempty(SHA256), 20),
    ChildSHA1   = make_set_if(SHA1, isnotempty(SHA1), 20)
  by DeviceId, DeviceName, AccountName,
     EngineId      = InitiatingProcessId,
     EngineCreated = InitiatingProcessCreationTime,
     Engine        = InitiatingProcessFileName,
     Stub          = InitiatingProcessParentFileName,
     StubPath
| order by FirstChild desc
```

</div>
