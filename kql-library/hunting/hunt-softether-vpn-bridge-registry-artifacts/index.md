---
layout: page
title: Hunt Softether Vpn Bridge Registry Artifacts
subtitle: "SoftEther VPN bridge artifacts that survive a rebrand: the SEVPNBRIDGE service and SoftEther registry paths, with the service binary read from ImagePath."
permalink: /kql-library/hunting/hunt-softether-vpn-bridge-registry-artifacts/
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
  <code class="kql-lib-query-file">hunt-softether-vpn-bridge-registry-artifacts.kql</code>
</div>

<p class="kql-lib-query-longdesc">SoftEther VPN bridge artifacts that survive a rebrand: the SEVPNBRIDGE service and SoftEther registry paths, with the service binary read from ImagePath.</p>

<div class="kql-lib-tags-block">
  <div class="kql-lib-tag-row">
    <span class="kql-lib-tag-label">Tactics</span>
    <a class="kql-lib-tag kql-lib-tag-tactic" href="{{ '/kql-library/tag/persistence/' | relative_url }}">Persistence</a>
  </div>
  <div class="kql-lib-tag-row">
    <span class="kql-lib-tag-label">Techniques</span>
    <a class="kql-lib-tag kql-lib-tag-technique" href="{{ '/kql-library/tag/t1543-003/' | relative_url }}">T1543.003</a>
  </div>
  <div class="kql-lib-tag-row">
    <span class="kql-lib-tag-label">Actors</span>
    <a class="kql-lib-tag kql-lib-tag-actor" href="{{ '/kql-library/tag/webworm/' | relative_url }}">Webworm</a>
  </div>
  <div class="kql-lib-tag-row">
    <span class="kql-lib-tag-label">Platforms</span>
    <a class="kql-lib-tag kql-lib-tag-platform" href="{{ '/kql-library/tag/windows/' | relative_url }}">Windows</a>
  </div>
  <div class="kql-lib-tag-row">
    <span class="kql-lib-tag-label">Data</span>
    <a class="kql-lib-tag kql-lib-tag-data" href="{{ '/kql-library/tag/deviceregistryevents/' | relative_url }}">DeviceRegistryEvents</a>
  </div>
  <div class="kql-lib-tag-row">
    <span class="kql-lib-tag-label">Deep Dive</span>
    <a class="kql-lib-tag kql-lib-tag-deepdive" href="{{ '/kql-library/tag/deep-dive/' | relative_url }}"><i class="fas fa-bolt" aria-hidden="true"></i>&nbsp;Deep Dive</a>
</div>
<div class="kql-lib-query-actions">
  <a class="kql-lib-deep-dive-btn" href="https://devsecopsdadattack.com/2026-12-01-KQL-Detection-of-the-Week-Lost-in-Paraphrase/" target="_blank" rel="noopener">
    <i class="fas fa-bolt" aria-hidden="true"></i>&nbsp;Deep Dive
  </a>
  <button type="button" class="kql-lib-copy-btn" data-copy-target="kql-code-hunt-softether-vpn-bridge-registry-artifacts">
    <i class="far fa-copy" aria-hidden="true"></i>&nbsp;Copy query
  </button>
  <a class="kql-lib-download-btn" href="{{ '/assets/kql/hunting/hunt-softether-vpn-bridge-registry-artifacts.kql' | relative_url }}" download="hunt-softether-vpn-bridge-registry-artifacts.kql">
    <i class="fas fa-download" aria-hidden="true"></i>&nbsp;Download .kql
  </a>
</div>

<div id="kql-code-hunt-softether-vpn-bridge-registry-artifacts" markdown="1">

```kusto
// Author: Ian D. Hanley (DevSecOpsDad) | linkedin.com/in/ianhanley | devsecopsdad.com | devsecopsdadattack.com
// SoftEther VPN bridge artifacts that survive a rebrand: the SEVPNBRIDGE service and SoftEther
// registry paths, with the service binary read from ImagePath.
// Source: KQL Detection of the Week: Lost in Paraphrase (2026-12-01) — https://devsecopsdadattack.com/2026-12-01-KQL-Detection-of-the-Week-Lost-in-Paraphrase/
// Tactics: Persistence
// Techniques: T1543.003
// Actors: Webworm
// Platforms: Windows
// Data: DeviceRegistryEvents

DeviceRegistryEvents
| where Timestamp >= ago(30d)
| where RegistryKey has_any ("SEVPNBRIDGE", "SoftEther")
// services.exe writes the service key, so the binary is in ImagePath,
// not in InitiatingProcessFileName.
| extend ServiceBinary = iff(RegistryValueName =~ "ImagePath", RegistryValueData, "")
| summarize
    FirstSeen       = min(Timestamp),
    Keys            = make_set(RegistryKey, 10),
    ServiceBinaries = make_set_if(ServiceBinary, isnotempty(ServiceBinary), 5),
    Writers         = make_set(InitiatingProcessFolderPath, 10)
  by DeviceId, DeviceName
```

</div>
