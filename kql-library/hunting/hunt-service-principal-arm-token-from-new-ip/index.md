---
layout: page
title: Hunt Service Principal Arm Token From New IP
subtitle: "Service principals obtaining Azure Resource Manager tokens from an IP not seen for that app in the prior 30 days — the closest defender-side view of ARM reads that AzureActivity never records."
permalink: /kql-library/hunting/hunt-service-principal-arm-token-from-new-ip/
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
  <code class="kql-lib-query-file">hunt-service-principal-arm-token-from-new-ip.kql</code>
</div>

<p class="kql-lib-query-longdesc">Service principals obtaining Azure Resource Manager tokens from an IP not seen for that app in the prior 30 days — the closest defender-side view of ARM reads that AzureActivity never records.</p>

<div class="kql-lib-tags-block">
  <div class="kql-lib-tag-row">
    <span class="kql-lib-tag-label">Tactics</span>
    <a class="kql-lib-tag kql-lib-tag-tactic" href="{{ '/kql-library/tag/initial-access/' | relative_url }}">Initial Access</a>
    <a class="kql-lib-tag kql-lib-tag-tactic" href="{{ '/kql-library/tag/persistence/' | relative_url }}">Persistence</a>
  </div>
  <div class="kql-lib-tag-row">
    <span class="kql-lib-tag-label">Techniques</span>
    <a class="kql-lib-tag kql-lib-tag-technique" href="{{ '/kql-library/tag/t1078-004/' | relative_url }}">T1078.004</a>
  </div>
  <div class="kql-lib-tag-row">
    <span class="kql-lib-tag-label">Actors</span>
    <a class="kql-lib-tag kql-lib-tag-actor" href="{{ '/kql-library/tag/storm-3168/' | relative_url }}">Storm-3168</a>
  </div>
  <div class="kql-lib-tag-row">
    <span class="kql-lib-tag-label">Platforms</span>
    <a class="kql-lib-tag kql-lib-tag-platform" href="{{ '/kql-library/tag/azure/' | relative_url }}">Azure</a>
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
  <a class="kql-lib-deep-dive-btn" href="https://devsecopsdadattack.com/2026-10-06-KQL-Detection-of-the-Week-The-Activity-Log-Is-Not-The-Activity/" target="_blank" rel="noopener">
    <i class="fas fa-bolt" aria-hidden="true"></i>&nbsp;Deep Dive
  </a>
  <button type="button" class="kql-lib-copy-btn" data-copy-target="kql-code-hunt-service-principal-arm-token-from-new-ip">
    <i class="far fa-copy" aria-hidden="true"></i>&nbsp;Copy query
  </button>
  <a class="kql-lib-download-btn" href="{{ '/assets/kql/hunting/hunt-service-principal-arm-token-from-new-ip.kql' | relative_url }}" download="hunt-service-principal-arm-token-from-new-ip.kql">
    <i class="fas fa-download" aria-hidden="true"></i>&nbsp;Download .kql
  </a>
</div>

<div id="kql-code-hunt-service-principal-arm-token-from-new-ip" markdown="1">

```kusto
// Author: Ian D. Hanley (DevSecOpsDad) | linkedin.com/in/ianhanley | devsecopsdad.com | devsecopsdadattack.com
// Service principals obtaining Azure Resource Manager tokens from an IP not seen for that app in the
// prior 30 days — the closest defender-side view of ARM reads that AzureActivity never records.
// Source: KQL Detection of the Week: The Activity Log Is Not the Activity (2026-10-06) — https://devsecopsdadattack.com/2026-10-06-KQL-Detection-of-the-Week-The-Activity-Log-Is-Not-The-Activity/
// Tactics: Initial Access, Persistence
// Techniques: T1078.004
// Actors: Storm-3168
// Platforms: Azure, Azure AD
// Data: AADServicePrincipalSignInLogs

// Service principals obtaining ARM tokens from an IP not seen
// for that app in the prior 30 days. Requires the
// AADServicePrincipalSignInLogs diagnostic category.
let lookback = 1d;
let ArmResourceId = "797f4846-ba00-4fd7-ba43-dac1f8f63013"; // Azure Resource Manager
let Recent =
    AADServicePrincipalSignInLogs
    | where TimeGenerated >= ago(lookback)
    | where ResourceIdentity == ArmResourceId
    // tostring() works whether ResultType is typed as int or
    // string in your workspace — don't bet on the representation.
    | where tostring(ResultType) in ("0", "Success")
    | summarize
        TokenIssuances = count(),
        IPs            = make_set(IPAddress, 20),
        FirstToken     = min(TimeGenerated),
        LastToken      = max(TimeGenerated)
      by AppId, ServicePrincipalName;
let Baseline =
    AADServicePrincipalSignInLogs
    | where TimeGenerated between (ago(30d) .. ago(lookback))
    | where ResourceIdentity == ArmResourceId
    | where tostring(ResultType) in ("0", "Success")
    | summarize BaselineIPs = make_set(IPAddress, 200) by AppId;
Recent
| join kind=leftouter Baseline on AppId
| extend NewIPs = set_difference(IPs, coalesce(BaselineIPs, dynamic([])))
| where array_length(NewIPs) > 0
| extend NeverSeenBefore = isnull(BaselineIPs)
| project FirstToken, LastToken, ServicePrincipalName, AppId,
          TokenIssuances, NewIPs, NeverSeenBefore
| order by FirstToken desc
```

</div>
