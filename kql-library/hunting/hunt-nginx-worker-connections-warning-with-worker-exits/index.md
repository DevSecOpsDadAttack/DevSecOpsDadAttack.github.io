---
layout: page
title: Hunt Nginx Worker Connections Warning With Worker Exits
subtitle: "NGINX worker_connections exhaustion warnings as the lead, with worker exits in the same window as context — not crash signatures alone."
permalink: /kql-library/hunting/hunt-nginx-worker-connections-warning-with-worker-exits/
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
  <code class="kql-lib-query-file">hunt-nginx-worker-connections-warning-with-worker-exits.kql</code>
</div>

<p class="kql-lib-query-longdesc">NGINX worker_connections exhaustion warnings as the lead, with worker exits in the same window as context — not crash signatures alone.</p>

<div class="kql-lib-tags-block">
  <div class="kql-lib-tag-row">
    <span class="kql-lib-tag-label">Tactics</span>
    <a class="kql-lib-tag kql-lib-tag-tactic" href="{{ '/kql-library/tag/initial-access/' | relative_url }}">Initial Access</a>
  </div>
  <div class="kql-lib-tag-row">
    <span class="kql-lib-tag-label">Techniques</span>
    <a class="kql-lib-tag kql-lib-tag-technique" href="{{ '/kql-library/tag/t1190/' | relative_url }}">T1190</a>
  </div>
  <div class="kql-lib-tag-row">
    <span class="kql-lib-tag-label">Platforms</span>
    <a class="kql-lib-tag kql-lib-tag-platform" href="{{ '/kql-library/tag/linux/' | relative_url }}">Linux</a>
  </div>
  <div class="kql-lib-tag-row">
    <span class="kql-lib-tag-label">Data</span>
    <a class="kql-lib-tag kql-lib-tag-data" href="{{ '/kql-library/tag/syslog/' | relative_url }}">Syslog</a>
  </div>
  <div class="kql-lib-tag-row">
    <span class="kql-lib-tag-label">Deep Dive</span>
    <a class="kql-lib-tag kql-lib-tag-deepdive" href="{{ '/kql-library/tag/deep-dive/' | relative_url }}"><i class="fas fa-bolt" aria-hidden="true"></i>&nbsp;Deep Dive</a>
</div>
<div class="kql-lib-query-actions">
  <a class="kql-lib-deep-dive-btn" href="https://devsecopsdadattack.com/2026-12-01-KQL-Detection-of-the-Week-Lost-in-Paraphrase/" target="_blank" rel="noopener">
    <i class="fas fa-bolt" aria-hidden="true"></i>&nbsp;Deep Dive
  </a>
  <button type="button" class="kql-lib-copy-btn" data-copy-target="kql-code-hunt-nginx-worker-connections-warning-with-worker-exits">
    <i class="far fa-copy" aria-hidden="true"></i>&nbsp;Copy query
  </button>
  <a class="kql-lib-download-btn" href="{{ '/assets/kql/hunting/hunt-nginx-worker-connections-warning-with-worker-exits.kql' | relative_url }}" download="hunt-nginx-worker-connections-warning-with-worker-exits.kql">
    <i class="fas fa-download" aria-hidden="true"></i>&nbsp;Download .kql
  </a>
</div>

<div id="kql-code-hunt-nginx-worker-connections-warning-with-worker-exits" markdown="1">

```kusto
// Author: Ian D. Hanley (DevSecOpsDad) | linkedin.com/in/ianhanley | devsecopsdad.com | devsecopsdadattack.com
// NGINX worker_connections exhaustion warnings as the lead, with worker exits in the same window as
// context — not crash signatures alone.
// Source: KQL Detection of the Week: Lost in Paraphrase (2026-12-01) — https://devsecopsdadattack.com/2026-12-01-KQL-Detection-of-the-Week-Lost-in-Paraphrase/
// Tactics: Initial Access
// Techniques: T1190
// Platforms: Linux
// Data: Syslog

Syslog
| where TimeGenerated >= ago(1d)
| where ProcessName has "nginx" or SyslogMessage has "nginx"
| extend Signal = case(
      SyslogMessage has "worker_connections are not enough",  "ConnectionDrainWarning",
      SyslogMessage has_any ("exited on signal", "segfault"), "WorkerExit",
                                                              "")
| where isnotempty(Signal)
| summarize
    DrainWarnings = countif(Signal == "ConnectionDrainWarning"),
    WorkerExits   = countif(Signal == "WorkerExit"),
    Samples       = make_set(SyslogMessage, 5)
  by HostName, Window = bin(TimeGenerated, 10m)
// The warning is the lead. An exit next to it is context, not proof.
| where DrainWarnings > 0
| order by WorkerExits desc, DrainWarnings desc
```

</div>
