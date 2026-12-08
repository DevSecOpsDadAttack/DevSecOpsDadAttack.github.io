---
layout: page
title: Hunt Compromised Python Package And Pth Startup Hook
subtitle: "Known-bad LiteLLM releases landing on disk, plus new .pth startup hooks that run at every interpreter start — detected from what was written, not from what was typed."
permalink: /kql-library/hunting/hunt-compromised-python-package-and-pth-startup-hook/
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
  <code class="kql-lib-query-file">hunt-compromised-python-package-and-pth-startup-hook.kql</code>
</div>

<p class="kql-lib-query-longdesc">Known-bad LiteLLM releases landing on disk, plus new .pth startup hooks that run at every interpreter start — detected from what was written, not from what was typed.</p>

<div class="kql-lib-tags-block">
  <div class="kql-lib-tag-row">
    <span class="kql-lib-tag-label">Tactics</span>
    <a class="kql-lib-tag kql-lib-tag-tactic" href="{{ '/kql-library/tag/initial-access/' | relative_url }}">Initial Access</a>
    <a class="kql-lib-tag kql-lib-tag-tactic" href="{{ '/kql-library/tag/persistence/' | relative_url }}">Persistence</a>
  </div>
  <div class="kql-lib-tag-row">
    <span class="kql-lib-tag-label">Techniques</span>
    <a class="kql-lib-tag kql-lib-tag-technique" href="{{ '/kql-library/tag/t1195-001/' | relative_url }}">T1195.001</a>
    <a class="kql-lib-tag kql-lib-tag-technique" href="{{ '/kql-library/tag/t1546-018/' | relative_url }}">T1546.018</a>
  </div>
  <div class="kql-lib-tag-row">
    <span class="kql-lib-tag-label">Platforms</span>
    <a class="kql-lib-tag kql-lib-tag-platform" href="{{ '/kql-library/tag/linux/' | relative_url }}">Linux</a>
    <a class="kql-lib-tag kql-lib-tag-platform" href="{{ '/kql-library/tag/windows/' | relative_url }}">Windows</a>
    <a class="kql-lib-tag kql-lib-tag-platform" href="{{ '/kql-library/tag/macos/' | relative_url }}">macOS</a>
  </div>
  <div class="kql-lib-tag-row">
    <span class="kql-lib-tag-label">Data</span>
    <a class="kql-lib-tag kql-lib-tag-data" href="{{ '/kql-library/tag/devicefileevents/' | relative_url }}">DeviceFileEvents</a>
  </div>
  <div class="kql-lib-tag-row">
    <span class="kql-lib-tag-label">Deep Dive</span>
    <a class="kql-lib-tag kql-lib-tag-deepdive" href="{{ '/kql-library/tag/deep-dive/' | relative_url }}"><i class="fas fa-bolt" aria-hidden="true"></i>&nbsp;Deep Dive</a>
</div>
<div class="kql-lib-query-actions">
  <a class="kql-lib-deep-dive-btn" href="https://devsecopsdadattack.com/2026-11-02-KQL-Detection-of-the-Week-Your-Detection-Is-Looking-For-a-Process-That-Never-Existed/" target="_blank" rel="noopener">
    <i class="fas fa-bolt" aria-hidden="true"></i>&nbsp;Deep Dive
  </a>
  <button type="button" class="kql-lib-copy-btn" data-copy-target="kql-code-hunt-compromised-python-package-and-pth-startup-hook">
    <i class="far fa-copy" aria-hidden="true"></i>&nbsp;Copy query
  </button>
  <a class="kql-lib-download-btn" href="{{ '/assets/kql/hunting/hunt-compromised-python-package-and-pth-startup-hook.kql' | relative_url }}" download="hunt-compromised-python-package-and-pth-startup-hook.kql">
    <i class="fas fa-download" aria-hidden="true"></i>&nbsp;Download .kql
  </a>
</div>

<div id="kql-code-hunt-compromised-python-package-and-pth-startup-hook" markdown="1">

```kusto
// Author: Ian D. Hanley (DevSecOpsDad) | linkedin.com/in/ianhanley | devsecopsdad.com | devsecopsdadattack.com
// Known-bad LiteLLM releases landing on disk, plus new .pth startup hooks that run at every
// interpreter start — detected from what was written, not from what was typed.
// Source: KQL Detection of the Week: Your Detection Is Looking For a Process That Never Existed (2026-11-02) — https://devsecopsdadattack.com/2026-11-02-KQL-Detection-of-the-Week-Your-Detection-Is-Looking-For-a-Process-That-Never-Existed/
// Tactics: Initial Access, Persistence
// Techniques: T1195.001, T1546.018
// Platforms: Linux, Windows, macOS
// Data: DeviceFileEvents

let lookback = 30d;
// Known-bad releases. This is the only list in the query, and
// it's a list of facts from advisories, not guesses about names.
let CompromisedReleases = datatable(Package:string, Version:string) [
    "litellm", "1.107.0"
];
// .pth files that ship nearly everywhere. Baseline yours with
// check 2 below before trusting this list.
let BenignPth = dynamic(["distutils-precedence.pth", "_virtualenv.pth"]);
let PythonArtifacts =
    DeviceFileEvents
    | where Timestamp >= ago(lookback)
    | where ActionType in ("FileCreated", "FileModified", "FileRenamed")
    | where FolderPath has_any ("site-packages", "dist-packages")
    // ============================================================
    // WHAT GOT INSTALLED.
    // Every wheel install writes {name}-{version}.dist-info.
    // Name normalised per PEP 503 so "LiteLLM" and "litellm"
    // compare equal.
    // ============================================================
    | extend DistInfo = extract(@"[\\/]([^\\/]+)\.dist-info(?:[\\/]|$)", 1, FolderPath)
    | extend Package  = tolower(replace_regex(
                            extract(@"^(.+)-[^-]+$", 1, DistInfo), @"[-_.]+", "-")),
             Version  = extract(@"-([^-]+)$", 1, DistInfo)
    // ============================================================
    // WHAT WILL RUN AT EVERY INTERPRETER START.
    // All three T1546.018 hook points, not two of them.
    // ============================================================
    | extend IsStartupHook =
          FileName in~ ("sitecustomize.py", "usercustomize.py")
          or (FileName endswith ".pth"
              and FileName !in~ (BenignPth)
              and not(FileName startswith "__editable__")
              and not(FileName endswith "-nspkg.pth"))
    | where isnotempty(DistInfo) or IsStartupHook
    | lookup kind=leftouter (CompromisedReleases | extend IsCompromised = true)
        on Package, Version
    | extend IsCompromised = coalesce(IsCompromised, false);
// ============================================================
// ONE ROW PER WRITING PROCESS.
// A process is (device, PID, creation time). Grouping by it ties
// a startup hook to the install that dropped it, or shows that
// no install did.
// ============================================================
PythonArtifacts
| summarize
    FirstWrite   = min(Timestamp),
    LastWrite    = max(Timestamp),
    InstallCount = dcountif(Package, isnotempty(Package)),
    Installed    = make_set_if(strcat(Package, "==", Version), isnotempty(Package), 100),
    Compromised  = make_set_if(strcat(Package, "==", Version), IsCompromised, 10),
    StartupHooks = make_set_if(FolderPath, IsStartupHook, 20),
    HookNames    = make_set_if(FileName, IsStartupHook, 20)
  by DeviceId, DeviceName,
     WriterPid         = InitiatingProcessId,
     WriterCreated     = InitiatingProcessCreationTime,
     Writer            = InitiatingProcessFileName,
     WriterCommandLine = InitiatingProcessCommandLine,
     WriterAccount     = InitiatingProcessAccountName
| extend HasCompromised = array_length(Compromised) > 0,
         HasHook        = array_length(StartupHooks) > 0
// A hint, not a finding: the writer's name suggests how the
// files arrived but doesn't establish it.
| extend WriteKind = iff(Writer matches regex
      @"(?i)^(python[0-9.]*|pip[0-9.]*|uv|poetry|conda|pdm)(\.exe)?$",
      "LikelyInstaller", "OtherWriter")
// ============================================================
// THE VERDICT.
// A hook from a process with no observed install is the most
// interesting row. It's consistent with a package writing its
// hook at import time, though a missed metadata write or a
// split installer process can produce it too.
// ============================================================
| extend Verdict = case(
      HasCompromised and HasHook,        "CompromisedReleaseWithStartupHook",
      HasHook and InstallCount == 0,     "StartupHookNoInstallObserved",
      HasCompromised,                    "CompromisedReleaseInstalled",
      HasHook,                           "InstallDroppedStartupHook",
                                         "")
| where isnotempty(Verdict)
| extend Severity = case(
      Verdict == "CompromisedReleaseWithStartupHook", 1,
      Verdict == "StartupHookNoInstallObserved",  2,
      Verdict == "CompromisedReleaseInstalled",       3,
                                                      4)
// Did anyone ask for the bad version by name? Usually not, which
// is the point. Single-entry list here; mv-apply if you track many.
| extend VersionInCommandLine = HasCompromised
      and WriterCommandLine contains tostring(split(tostring(Compromised[0]), "==")[1])
| project
    Severity, Verdict, WriteKind, FirstWrite, LastWrite, DeviceName, WriterAccount,
    Writer, WriterPid, WriterCommandLine, VersionInCommandLine,
    Compromised, HookNames, StartupHooks, InstallCount, Installed
| order by Severity asc, FirstWrite desc
```

</div>
