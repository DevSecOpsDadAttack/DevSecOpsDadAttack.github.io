---
layout: page
title: Hunt Vcenter Directory Service Traffic From Unexpected Networks
subtitle: "Traffic to vCenter's directory service (vmdir) ports from networks that aren't supposed to reach it, using the appliance documentation's ports."
permalink: /kql-library/hunting/hunt-vcenter-directory-service-traffic-from-unexpected-networks/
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
  <code class="kql-lib-query-file">hunt-vcenter-directory-service-traffic-from-unexpected-networks.kql</code>
</div>

<p class="kql-lib-query-longdesc">Traffic to vCenter's directory service (vmdir) ports from networks that aren't supposed to reach it, using the appliance documentation's ports.</p>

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
    <a class="kql-lib-tag kql-lib-tag-platform" href="{{ '/kql-library/tag/vmware/' | relative_url }}">VMware</a>
    <a class="kql-lib-tag kql-lib-tag-platform" href="{{ '/kql-library/tag/network/' | relative_url }}">Network</a>
  </div>
  <div class="kql-lib-tag-row">
    <span class="kql-lib-tag-label">Data</span>
    <a class="kql-lib-tag kql-lib-tag-data" href="{{ '/kql-library/tag/commonsecuritylog/' | relative_url }}">CommonSecurityLog</a>
  </div>
  <div class="kql-lib-tag-row">
    <span class="kql-lib-tag-label">Deep Dive</span>
    <a class="kql-lib-tag kql-lib-tag-deepdive" href="{{ '/kql-library/tag/deep-dive/' | relative_url }}"><i class="fas fa-bolt" aria-hidden="true"></i>&nbsp;Deep Dive</a>
</div>
<div class="kql-lib-query-actions">
  <a class="kql-lib-deep-dive-btn" href="https://devsecopsdadattack.com/2026-12-01-KQL-Detection-of-the-Week-Lost-in-Paraphrase/" target="_blank" rel="noopener">
    <i class="fas fa-bolt" aria-hidden="true"></i>&nbsp;Deep Dive
  </a>
  <button type="button" class="kql-lib-copy-btn" data-copy-target="kql-code-hunt-vcenter-directory-service-traffic-from-unexpected-networks">
    <i class="far fa-copy" aria-hidden="true"></i>&nbsp;Copy query
  </button>
  <a class="kql-lib-download-btn" href="{{ '/assets/kql/hunting/hunt-vcenter-directory-service-traffic-from-unexpected-networks.kql' | relative_url }}" download="hunt-vcenter-directory-service-traffic-from-unexpected-networks.kql">
    <i class="fas fa-download" aria-hidden="true"></i>&nbsp;Download .kql
  </a>
</div>

<div id="kql-code-hunt-vcenter-directory-service-traffic-from-unexpected-networks" markdown="1">

```kusto
// Author: Ian D. Hanley (DevSecOpsDad) | linkedin.com/in/ianhanley | devsecopsdad.com | devsecopsdadattack.com
// Traffic to vCenter's directory service (vmdir) ports from networks that aren't supposed to reach it,
// using the appliance documentation's ports.
// Source: KQL Detection of the Week: Lost in Paraphrase (2026-12-01) — https://devsecopsdadattack.com/2026-12-01-KQL-Detection-of-the-Week-Lost-in-Paraphrase/
// Tactics: Initial Access
// Techniques: T1190
// Platforms: VMware, Network
// Data: CommonSecurityLog

// Your vCenter appliances. Better: _GetWatchlist('vCenterAppliances') | project SearchKey
let VcsaIPs = dynamic(["10.20.30.11", "10.20.30.12"]);
// Networks that are SUPPOSED to reach the directory service: management
// jump hosts, backup, and the vCenters themselves (linked mode uses these ports).
let AllowedSourceRanges = dynamic(["10.20.30.0/24", "10.99.0.0/24"]);
// vmdir on the appliance: LDAP 389, LDAPS 636, DCE/RPC 2012 (Act I's port).
let VmdirPorts = dynamic([389, 636, 2012]);
CommonSecurityLog
| where TimeGenerated >= ago(7d)
| where DestinationIP in (VcsaIPs) and DestinationPort in (VmdirPorts)
| where isnotempty(SourceIP)
// Vendor action strings vary: deny, denied, Drop, blocked, reset-both.
// Match substrings. An exact !in~ list misses "denied".
| where not(DeviceAction matches regex @"(?i)den(y|ied)|drop|block|reject|reset")
// ipv4_is_in_any_range() returns null for an IPv6 source, and not(null)
// is null, which would silently DROP the row. Default to "not allowed".
| where not(coalesce(ipv4_is_in_any_range(SourceIP, AllowedSourceRanges), false))
| summarize
    Connections = count(),
    Ports       = make_set(DestinationPort),
    FirstSeen   = min(TimeGenerated),
    LastSeen    = max(TimeGenerated),
    Reporters   = make_set(strcat(DeviceVendor, " ", DeviceProduct), 3)
  by SourceIP, DestinationIP
| extend SourceType = case(
      isnull(ipv4_is_private(SourceIP)), "NonIPv4",
      ipv4_is_private(SourceIP),         "Internal",
                                         "External")
// External first, then anything that isn't IPv4, then internal.
| extend SortKey = case(SourceType == "External", 0, SourceType == "NonIPv4", 1, 2)
| order by SortKey asc, Connections desc
| project-away SortKey
```

</div>
