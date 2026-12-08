---
layout: page
title: Detect Clickfix Runmru Paste Then Explorer Launch
subtitle: "ClickFix: a command written to the Run dialog's RunMRU key, then launched by explorer.exe within seconds — the parent the technique actually produces, not a browser."
permalink: /kql-library/analytics-rules/detect-clickfix-runmru-paste-then-explorer-launch/
js:
  - "/assets/js/kql-library.js"
---

<p class="kql-lib-crumbs">
  <a href="{{ '/kql-library/' | relative_url }}">KQL Library</a>
  &nbsp;/&nbsp;
  <a href="{{ '/kql-library/analytics-rules/' | relative_url }}">Analytics Rules</a>
</p>

<div class="kql-lib-query-header">
  <span class="attack-badge attack-badge-lib"><i class="fas fa-shield-halved" aria-hidden="true"></i>&nbsp;Analytics Rules</span>
  <code class="kql-lib-query-file">detect-clickfix-runmru-paste-then-explorer-launch.kql</code>
</div>

<p class="kql-lib-query-longdesc">ClickFix: a command written to the Run dialog's RunMRU key, then launched by explorer.exe within seconds — the parent the technique actually produces, not a browser.</p>

<div class="kql-lib-tags-block">
  <div class="kql-lib-tag-row">
    <span class="kql-lib-tag-label">Tactics</span>
    <a class="kql-lib-tag kql-lib-tag-tactic" href="{{ '/kql-library/tag/execution/' | relative_url }}">Execution</a>
  </div>
  <div class="kql-lib-tag-row">
    <span class="kql-lib-tag-label">Techniques</span>
    <a class="kql-lib-tag kql-lib-tag-technique" href="{{ '/kql-library/tag/t1204-004/' | relative_url }}">T1204.004</a>
    <a class="kql-lib-tag kql-lib-tag-technique" href="{{ '/kql-library/tag/t1059-001/' | relative_url }}">T1059.001</a>
    <a class="kql-lib-tag kql-lib-tag-technique" href="{{ '/kql-library/tag/t1059-003/' | relative_url }}">T1059.003</a>
  </div>
  <div class="kql-lib-tag-row">
    <span class="kql-lib-tag-label">Platforms</span>
    <a class="kql-lib-tag kql-lib-tag-platform" href="{{ '/kql-library/tag/windows/' | relative_url }}">Windows</a>
  </div>
  <div class="kql-lib-tag-row">
    <span class="kql-lib-tag-label">Data</span>
    <a class="kql-lib-tag kql-lib-tag-data" href="{{ '/kql-library/tag/deviceregistryevents/' | relative_url }}">DeviceRegistryEvents</a>
    <a class="kql-lib-tag kql-lib-tag-data" href="{{ '/kql-library/tag/deviceprocessevents/' | relative_url }}">DeviceProcessEvents</a>
  </div>
  <div class="kql-lib-tag-row">
    <span class="kql-lib-tag-label">Deep Dive</span>
    <a class="kql-lib-tag kql-lib-tag-deepdive" href="{{ '/kql-library/tag/deep-dive/' | relative_url }}"><i class="fas fa-bolt" aria-hidden="true"></i>&nbsp;Deep Dive</a>
</div>
<div class="kql-lib-query-actions">
  <a class="kql-lib-deep-dive-btn" href="https://devsecopsdadattack.com/2026-11-02-KQL-Detection-of-the-Week-Your-Detection-Is-Looking-For-a-Process-That-Never-Existed/" target="_blank" rel="noopener">
    <i class="fas fa-bolt" aria-hidden="true"></i>&nbsp;Deep Dive
  </a>
  <button type="button" class="kql-lib-copy-btn" data-copy-target="kql-code-detect-clickfix-runmru-paste-then-explorer-launch">
    <i class="far fa-copy" aria-hidden="true"></i>&nbsp;Copy query
  </button>
  <a class="kql-lib-download-btn" href="{{ '/assets/kql/analytics-rules/detect-clickfix-runmru-paste-then-explorer-launch.kql' | relative_url }}" download="detect-clickfix-runmru-paste-then-explorer-launch.kql">
    <i class="fas fa-download" aria-hidden="true"></i>&nbsp;Download .kql
  </a>
</div>

<div id="kql-code-detect-clickfix-runmru-paste-then-explorer-launch" markdown="1">

```kusto
// Author: Ian D. Hanley (DevSecOpsDad) | linkedin.com/in/ianhanley | devsecopsdad.com | devsecopsdadattack.com
// ClickFix: a command written to the Run dialog's RunMRU key, then launched by explorer.exe within
// seconds — the parent the technique actually produces, not a browser.
// Source: KQL Detection of the Week: Your Detection Is Looking For a Process That Never Existed (2026-11-02) — https://devsecopsdadattack.com/2026-11-02-KQL-Detection-of-the-Week-Your-Detection-Is-Looking-For-a-Process-That-Never-Existed/
// Tactics: Execution
// Techniques: T1204.004, T1059.001, T1059.003
// Platforms: Windows
// Data: DeviceRegistryEvents, DeviceProcessEvents

let lookback     = 1d;
let launchWindow = 15s;
// Tools a pasted one-liner needs in order to do anything.
// These are requirements of the payload, not names the lure
// gets to choose.
let PayloadTools = dynamic([
    "powershell", "pwsh", "mshta", "cmd", "wscript", "cscript",
    "rundll32", "regsvr32", "msiexec", "curl", "bitsadmin",
    "certutil", "conhost", "forfiles", "finger", "wmic"
]);
// ============================================================
// STAGE 1: WHAT WAS TYPED, OR PASTED, INTO AN EXPLORER
// INPUT SURFACE.
//
//   RunMRU     = the Win+R Run dialog
//   TypedPaths = the File Explorer address bar ("FileFix")
//
// explorer.exe writes these values in the user's hive when
// something is run from them. The browser never touches them.
// ============================================================
let TypedCommands =
    DeviceRegistryEvents
    | where Timestamp >= ago(lookback)
    | where ActionType == "RegistryValueSet"
    | where RegistryKey endswith @"\Explorer\RunMRU"
         or RegistryKey endswith @"\Explorer\TypedPaths"
    | where RegistryValueName != "MRUList"
    | extend Surface = iff(RegistryKey endswith @"\RunMRU",
                           "RunDialog", "ExplorerAddressBar")
    // RunMRU entries carry a trailing "\1". Strip it.
    | extend Typed      = trim_end(@"\\1", RegistryValueData)
    | extend TypedLower = tolower(Typed)
    // ── What makes a typed command look pasted ──
    | extend HasTool     = TypedLower has_any (PayloadTools)
    | extend HasRemote   = TypedLower contains "http://"
                        or TypedLower contains "https://"
    | extend HasEncoding = TypedLower matches regex
          @"(-e(nc(odedcommand)?)?\s|frombase64|\biex\b|invoke-expression|downloadstring|\birm\b|\biwr\b)"
    // Lures pad the command with a "# I am not a robot..." comment
    // so the visible tail of the Run box looks harmless.
    | extend HasDecoy    = Typed contains "#"
    // Hand-typed Run commands are rarely 80+ characters.
    | extend IsLong      = strlen(Typed) >= 80
    | extend PasteScore  = toint(HasRemote) + toint(HasEncoding)
                         + toint(HasDecoy)  + toint(IsLong)
    | where HasTool and PasteScore >= 1
    // The first token is what explorer.exe will launch:
    // "powershell", "mshta", "conhost", or a full path to one.
    | extend FirstToken = tolower(extract(
          @"^\s*""?(?:[^\s""]*[\\/])?([^\\/\s"".]+)", 1, Typed))
    | project RegTime = Timestamp, DeviceId, DeviceName,
              RegistryKey, RegistryValueName, Surface, Typed,
              FirstToken, HasRemote, HasEncoding, HasDecoy, IsLong,
              PasteScore, Writer = InitiatingProcessFileName;
// ============================================================
// STAGE 2: WHAT EXPLORER LAUNCHED.
// ============================================================
let ExplorerLaunches =
    DeviceProcessEvents
    | where Timestamp >= ago(lookback)
    | where InitiatingProcessFileName =~ "explorer.exe"
    | extend ChildStem = tolower(extract(@"^([^.]+)", 1, FileName))
    | project LaunchTime = Timestamp, DeviceId, ChildStem,
              ChildName = FileName, ChildCommandLine = ProcessCommandLine,
              ChildProcessId = ProcessId,
              ChildCreationTime = ProcessCreationTime,
              ChildSHA256 = SHA256, AccountName;
// ============================================================
// CORRELATE → CONSTRAIN → COLLAPSE, in its own CTE, so a
// launch outside the window can't null out the typed command.
// ============================================================
let CorrelatedLaunch =
    TypedCommands
    | project DeviceId, RegTime, RegistryKey, RegistryValueName, FirstToken
    | join kind=inner ExplorerLaunches
        on DeviceId, $left.FirstToken == $right.ChildStem
    | where LaunchTime between ((RegTime - launchWindow) .. (RegTime + launchWindow))
    | summarize arg_min(abs(datetime_diff('millisecond', LaunchTime, RegTime)), *)
        by DeviceId, RegTime, RegistryKey, RegistryValueName
    | project DeviceId, RegTime, RegistryKey, RegistryValueName,
              LaunchTime, ChildName, ChildCommandLine, ChildProcessId,
              ChildCreationTime, ChildSHA256, AccountName;
// ============================================================
// THE VERDICT.
// A suspicious entry with no observed launch is still reported:
// the registry value was written whether or not a process
// event arrived. Whether it was pasted is an inference.
// ============================================================
TypedCommands
| join kind=leftouter CorrelatedLaunch
    on DeviceId, RegTime, RegistryKey, RegistryValueName
| extend Launched = isnotempty(ChildName)
| extend Verdict = case(
      Launched and HasRemote,  "PasteLikeDownloadCradleLaunched",
      Launched,                "PasteLikeCommandLaunched",
                               "PasteLikeCommandLaunchNotObserved")
| project
    RegTime, Verdict, PasteScore, Surface, DeviceName, AccountName,
    Typed, HasRemote, HasEncoding, HasDecoy, IsLong,
    LaunchTime, ChildName, ChildCommandLine, ChildProcessId,
    ChildCreationTime, ChildSHA256, Writer
| order by PasteScore desc, RegTime desc
```

</div>
