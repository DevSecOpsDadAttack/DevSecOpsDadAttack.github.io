---
layout: page
title: Column Population Check
subtitle: "How populated every column in a table actually is in your workspace — the check to run before a detection filters on a field, and again after an agent upgrade."
permalink: /kql-library/health-checks/column-population-check/
js:
  - "/assets/js/kql-library.js"
---

<p class="kql-lib-crumbs">
  <a href="{{ '/kql-library/' | relative_url }}">KQL Library</a>
  &nbsp;/&nbsp;
  <a href="{{ '/kql-library/health-checks/' | relative_url }}">Health Checks</a>
</p>

<div class="kql-lib-query-header">
  <span class="attack-badge attack-badge-lib"><i class="fas fa-heart-pulse" aria-hidden="true"></i>&nbsp;Health Checks</span>
  <code class="kql-lib-query-file">column-population-check.kql</code>
</div>

<p class="kql-lib-query-longdesc">How populated every column in a table actually is in your workspace — the check to run before a detection filters on a field, and again after an agent upgrade.</p>

<div class="kql-lib-tags-block">
  <div class="kql-lib-tag-row">
    <span class="kql-lib-tag-label">Data</span>
    <a class="kql-lib-tag kql-lib-tag-data" href="{{ '/kql-library/tag/devicenetworkevents/' | relative_url }}">DeviceNetworkEvents</a>
  </div>
  <div class="kql-lib-tag-row">
    <span class="kql-lib-tag-label">Deep Dive</span>
    <a class="kql-lib-tag kql-lib-tag-deepdive" href="{{ '/kql-library/tag/deep-dive/' | relative_url }}"><i class="fas fa-bolt" aria-hidden="true"></i>&nbsp;Deep Dive</a>
</div>
<div class="kql-lib-query-actions">
  <a class="kql-lib-deep-dive-btn" href="https://devsecopsdadattack.com/2026-12-07-KQL-Detection-of-the-Week-The-Last-Ledger/" target="_blank" rel="noopener">
    <i class="fas fa-bolt" aria-hidden="true"></i>&nbsp;Deep Dive
  </a>
  <button type="button" class="kql-lib-copy-btn" data-copy-target="kql-code-column-population-check">
    <i class="far fa-copy" aria-hidden="true"></i>&nbsp;Copy query
  </button>
  <a class="kql-lib-download-btn" href="{{ '/assets/kql/health-checks/column-population-check.kql' | relative_url }}" download="column-population-check.kql">
    <i class="fas fa-download" aria-hidden="true"></i>&nbsp;Download .kql
  </a>
</div>

<div id="kql-code-column-population-check" markdown="1">

```kusto
// Author: Ian D. Hanley (DevSecOpsDad) | linkedin.com/in/ianhanley | devsecopsdad.com | devsecopsdadattack.com
// How populated every column in a table actually is in your workspace — the check to run before a
// detection filters on a field, and again after an agent upgrade.
// Source: KQL Detection of the Week: The Last Ledger (2026-12-07) — https://devsecopsdadattack.com/2026-12-07-KQL-Detection-of-the-Week-The-Last-Ledger/
// Data: DeviceNetworkEvents

// How populated is every column in this table, in this workspace?
// Swap the table name; sort ascending to see what your detections can't rely on.
DeviceNetworkEvents
| where Timestamp > ago(1d)
| take 10000
| project Row = pack_all(false)   // false = keep null/empty columns; the count depends on them
| mv-expand kind=array Field = Row
| extend Column = tostring(Field[0]), Value = tostring(Field[1])
| summarize Rows = count(), Populated = countif(isnotempty(Value) and Value !in ("{}", "[]")) by Column
| extend PctPopulated = round(100.0 * Populated / Rows, 1)
| order by PctPopulated asc
```

</div>
