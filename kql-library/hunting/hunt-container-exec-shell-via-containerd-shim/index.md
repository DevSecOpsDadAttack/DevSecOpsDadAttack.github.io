---
layout: page
title: Hunt Container Exec Shell Via Containerd Shim
subtitle: "Interactive shells exec'd into a running container, keyed on containerd-shim parentage and arrival after the container's entrypoint, with repeating liveness probes excluded."
permalink: /kql-library/hunting/hunt-container-exec-shell-via-containerd-shim/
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
  <code class="kql-lib-query-file">hunt-container-exec-shell-via-containerd-shim.kql</code>
</div>

<p class="kql-lib-query-longdesc">Interactive shells exec'd into a running container, keyed on containerd-shim parentage and arrival after the container's entrypoint, with repeating liveness probes excluded.</p>

<div class="kql-lib-tags-block">
  <div class="kql-lib-tag-row">
    <span class="kql-lib-tag-label">Tactics</span>
    <a class="kql-lib-tag kql-lib-tag-tactic" href="{{ '/kql-library/tag/execution/' | relative_url }}">Execution</a>
  </div>
  <div class="kql-lib-tag-row">
    <span class="kql-lib-tag-label">Techniques</span>
    <a class="kql-lib-tag kql-lib-tag-technique" href="{{ '/kql-library/tag/t1609/' | relative_url }}">T1609</a>
  </div>
  <div class="kql-lib-tag-row">
    <span class="kql-lib-tag-label">Platforms</span>
    <a class="kql-lib-tag kql-lib-tag-platform" href="{{ '/kql-library/tag/linux/' | relative_url }}">Linux</a>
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
  <a class="kql-lib-deep-dive-btn" href="https://devsecopsdadattack.com/2026-11-02-KQL-Detection-of-the-Week-Your-Detection-Is-Looking-For-a-Process-That-Never-Existed/" target="_blank" rel="noopener">
    <i class="fas fa-bolt" aria-hidden="true"></i>&nbsp;Deep Dive
  </a>
  <button type="button" class="kql-lib-copy-btn" data-copy-target="kql-code-hunt-container-exec-shell-via-containerd-shim">
    <i class="far fa-copy" aria-hidden="true"></i>&nbsp;Copy query
  </button>
  <a class="kql-lib-download-btn" href="{{ '/assets/kql/hunting/hunt-container-exec-shell-via-containerd-shim.kql' | relative_url }}" download="hunt-container-exec-shell-via-containerd-shim.kql">
    <i class="fas fa-download" aria-hidden="true"></i>&nbsp;Download .kql
  </a>
</div>

<div id="kql-code-hunt-container-exec-shell-via-containerd-shim" markdown="1">

```kusto
// Author: Ian D. Hanley (DevSecOpsDad) | linkedin.com/in/ianhanley | devsecopsdad.com | devsecopsdadattack.com
// Interactive shells exec'd into a running container, keyed on containerd-shim parentage and arrival
// after the container's entrypoint, with repeating liveness probes excluded.
// Source: KQL Detection of the Week: Your Detection Is Looking For a Process That Never Existed (2026-11-02) — https://devsecopsdadattack.com/2026-11-02-KQL-Detection-of-the-Week-Your-Detection-Is-Looking-For-a-Process-That-Never-Existed/
// Tactics: Execution
// Techniques: T1609
// Platforms: Linux
// Data: DeviceProcessEvents

let lookback = 1d;
let entrypointGraceSeconds = 120;
DeviceProcessEvents
| where Timestamp >= ago(lookback)
| where InitiatingProcessFileName startswith "containerd-shim"
     or InitiatingProcessFileName in~ ("conmon", "crun", "runc")
| where FileName in~ ("sh", "bash", "dash", "ash", "zsh", "busybox")
| extend SecondsAfterParentStart =
      datetime_diff('second', ProcessCreationTime, InitiatingProcessCreationTime)
// The entrypoint is born with the container. An exec arrives later.
| where SecondsAfterParentStart > entrypointGraceSeconds
| summarize
    Execs     = count(),
    FirstExec = min(Timestamp),
    LastExec  = max(Timestamp),
    Accounts  = make_set(AccountName, 5)
  by DeviceName, ShimPid = InitiatingProcessId, ProcessCommandLine
// Exec liveness/readiness probes repeat on a schedule.
// Humans and attackers usually don't.
| where Execs <= 3
| order by FirstExec desc
```

</div>
