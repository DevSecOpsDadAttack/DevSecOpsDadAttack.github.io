---
layout: page
title: Hunt Service Principal New To Microsoft Graph
subtitle: "Service principals calling Microsoft Graph for the first time, baselined against the same resource so long-lived apps that just started using Graph aren't dropped."
permalink: /kql-library/hunting/hunt-service-principal-new-to-microsoft-graph/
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
  <code class="kql-lib-query-file">hunt-service-principal-new-to-microsoft-graph.kql</code>
</div>

<p class="kql-lib-query-longdesc">Service principals calling Microsoft Graph for the first time, baselined against the same resource so long-lived apps that just started using Graph aren't dropped.</p>

<div class="kql-lib-tags-block">
  <div class="kql-lib-tag-row">
    <span class="kql-lib-tag-label">Tactics</span>
    <a class="kql-lib-tag kql-lib-tag-tactic" href="{{ '/kql-library/tag/command-and-control/' | relative_url }}">Command and Control</a>
  </div>
  <div class="kql-lib-tag-row">
    <span class="kql-lib-tag-label">Techniques</span>
    <a class="kql-lib-tag kql-lib-tag-technique" href="{{ '/kql-library/tag/t1102-002/' | relative_url }}">T1102.002</a>
  </div>
  <div class="kql-lib-tag-row">
    <span class="kql-lib-tag-label">Platforms</span>
    <a class="kql-lib-tag kql-lib-tag-platform" href="{{ '/kql-library/tag/azure-ad/' | relative_url }}">Azure AD</a>
  </div>
  <div class="kql-lib-tag-row">
    <span class="kql-lib-tag-label">Data</span>
    <a class="kql-lib-tag kql-lib-tag-data" href="{{ '/kql-library/tag/aadserviceprincipalsigninlogs/' | relative_url }}">AADServicePrincipalSignInLogs</a>
  </div>
  <div class="kql-lib-tag-row">
    <span class="kql-lib-tag-label">Deep Dive</span>
    <a class="kql-lib-tag kql-lib-tag-deepdive" href="{{ '/kql-library/tag/deep-dive/' | relative_url }}"><i class="fas fa-bolt" aria-hidden="true"></i>&nbsp;Deep Dive</a>
</div>
<div class="kql-lib-query-actions">
  <a class="kql-lib-deep-dive-btn" href="https://devsecopsdadattack.com/2026-07-27-KQL-Detection-of-the-Week_-A-Meeting-in-2050-%28Detecting-Project-CAV3RN%27s-Outlook-Calendar-C2-and-DNS-AAAA-Recovery-Channel%29/" target="_blank" rel="noopener">
    <i class="fas fa-bolt" aria-hidden="true"></i>&nbsp;Deep Dive
  </a>
  <button type="button" class="kql-lib-copy-btn" data-copy-target="kql-code-hunt-service-principal-new-to-microsoft-graph">
    <i class="far fa-copy" aria-hidden="true"></i>&nbsp;Copy query
  </button>
  <a class="kql-lib-download-btn" href="{{ '/assets/kql/hunting/hunt-service-principal-new-to-microsoft-graph.kql' | relative_url }}" download="hunt-service-principal-new-to-microsoft-graph.kql">
    <i class="fas fa-download" aria-hidden="true"></i>&nbsp;Download .kql
  </a>
</div>

<div id="kql-code-hunt-service-principal-new-to-microsoft-graph" markdown="1">

```kusto
// Author: Ian D. Hanley (DevSecOpsDad) | linkedin.com/in/ianhanley | devsecopsdad.com | devsecopsdadattack.com
// Service principals calling Microsoft Graph for the first time, baselined against the same resource
// so long-lived apps that just started using Graph aren't dropped.
// Source: KQL Detection of the Week: A Meeting in 2050 (2026-07-27) — https://devsecopsdadattack.com/2026-07-27-KQL-Detection-of-the-Week_-A-Meeting-in-2050-%28Detecting-Project-CAV3RN%27s-Outlook-Calendar-C2-and-DNS-AAAA-Recovery-Channel%29/
// Tactics: Command and Control
// Techniques: T1102.002
// Platforms: Azure AD
// Data: AADServicePrincipalSignInLogs

// The baseline must be scoped to the SAME resource as the population, or the
// anti-join answers "new service principal" instead of "new to Graph" -- and
// silently drops the likeliest case: an app registration that has existed for
// years against other resources and started calling Graph last week.
let Baseline = AADServicePrincipalSignInLogs
| where TimeGenerated between (ago(180d) .. ago(30d))
| where ResultType == "0"   // ResultType is a string in this table
| where ResourceDisplayName =~ "Microsoft Graph"
| distinct AppId;
AADServicePrincipalSignInLogs
| where TimeGenerated > ago(30d)
| where ResultType == "0"   // ResultType is a string in this table
| where ResourceDisplayName =~ "Microsoft Graph"
| summarize
    SignIns     = count(),
    IPs         = make_set(IPAddress, 10),
    DistinctIPs = dcount(IPAddress),
    Countries   = make_set(Location, 10),
    FirstSeen   = min(TimeGenerated),
    LastSeen    = max(TimeGenerated),
    ActiveDays  = dcount(bin(TimeGenerated, 1d))
    by AppId, ServicePrincipalName, ServicePrincipalId
| join kind=leftanti Baseline on AppId
| extend ObservedSpanDays = datetime_diff('day', LastSeen, FirstSeen)
// DistinctIPs and ActiveDays are triage columns, NOT filters. A threshold here
// would be the volume-gating mistake from two bullets down; read them, don't gate on them.
| order by FirstSeen desc
```

</div>
