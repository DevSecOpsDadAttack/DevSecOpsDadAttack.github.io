---
layout: page
title: Hunt Screenconnect Client To Unsanctioned Relay
subtitle: "ScreenConnect guest clients connecting to a relay host that isn't your sanctioned instance, read from the client's own invocation parameters instead of an installer or folder name."
permalink: /kql-library/hunting/hunt-screenconnect-client-to-unsanctioned-relay/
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
  <code class="kql-lib-query-file">hunt-screenconnect-client-to-unsanctioned-relay.kql</code>
</div>

<p class="kql-lib-query-longdesc">ScreenConnect guest clients connecting to a relay host that isn't your sanctioned instance, read from the client's own invocation parameters instead of an installer or folder name.</p>

<div class="kql-lib-tags-block">
  <div class="kql-lib-tag-row">
    <span class="kql-lib-tag-label">Tactics</span>
    <a class="kql-lib-tag kql-lib-tag-tactic" href="{{ '/kql-library/tag/command-and-control/' | relative_url }}">Command and Control</a>
  </div>
  <div class="kql-lib-tag-row">
    <span class="kql-lib-tag-label">Techniques</span>
    <a class="kql-lib-tag kql-lib-tag-technique" href="{{ '/kql-library/tag/t1219/' | relative_url }}">T1219</a>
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
  <a class="kql-lib-deep-dive-btn" href="https://devsecopsdadattack.com/2026-10-06-KQL-Detection-of-the-Week-The-Activity-Log-Is-Not-The-Activity/" target="_blank" rel="noopener">
    <i class="fas fa-bolt" aria-hidden="true"></i>&nbsp;Deep Dive
  </a>
  <button type="button" class="kql-lib-copy-btn" data-copy-target="kql-code-hunt-screenconnect-client-to-unsanctioned-relay">
    <i class="far fa-copy" aria-hidden="true"></i>&nbsp;Copy query
  </button>
  <a class="kql-lib-download-btn" href="{{ '/assets/kql/hunting/hunt-screenconnect-client-to-unsanctioned-relay.kql' | relative_url }}" download="hunt-screenconnect-client-to-unsanctioned-relay.kql">
    <i class="fas fa-download" aria-hidden="true"></i>&nbsp;Download .kql
  </a>
</div>

<div id="kql-code-hunt-screenconnect-client-to-unsanctioned-relay" markdown="1">

```kusto
// Author: Ian D. Hanley (DevSecOpsDad) | linkedin.com/in/ianhanley | devsecopsdad.com | devsecopsdadattack.com
// ScreenConnect guest clients connecting to a relay host that isn't your sanctioned instance, read
// from the client's own invocation parameters instead of an installer or folder name.
// Source: KQL Detection of the Week: The Activity Log Is Not the Activity (2026-10-06) — https://devsecopsdadattack.com/2026-10-06-KQL-Detection-of-the-Week-The-Activity-Log-Is-Not-The-Activity/
// Tactics: Command and Control
// Techniques: T1219
// Platforms: Windows
// Data: DeviceProcessEvents

let lookback = 1d;
let baseline = 30d;
// Your sanctioned ScreenConnect instance(s). Everything else
// is someone else's server.
let ApprovedRelays = dynamic(["instance-yourco-relay.screenconnect.com"]);
DeviceProcessEvents
| where Timestamp >= ago(baseline)
// Guest participant + a relay host. The session type (e=) is
// extracted, not filtered: Access (unattended) and Support
// (ad hoc) are both abused, and the attacker picks which.
| where ProcessCommandLine contains "y=Guest"
| extend RelayHost   = tolower(extract(@"[?&]h=([^&\s""]+)", 1, ProcessCommandLine)),
         RelayPort   = extract(@"[?&]p=(\d+)", 1, ProcessCommandLine),
         SessionType = extract(@"[?&]e=([A-Za-z]+)", 1, ProcessCommandLine)
| where isnotempty(RelayHost)
| summarize
    FirstSeen = min(Timestamp),
    LastSeen  = max(Timestamp),
    Images    = make_set(FileName, 5),
    Paths     = make_set(FolderPath, 5),
    Parents   = make_set(InitiatingProcessFileName, 5),
    SHA256s   = make_set(SHA256, 5),
    SessionTypes = make_set(SessionType, 5)
  by DeviceId, DeviceName, RelayHost, RelayPort
// THE ACTUAL "WITHOUT PRIOR INSTALLATION RECORD":
// this device + relay pair did not exist in the prior 29 days.
| where FirstSeen >= ago(lookback)
| extend Approved      = RelayHost in~ (ApprovedRelays)
| extend RenamedClient = tostring(Images) !contains "screenconnect"
| where not(Approved)
| project FirstSeen, LastSeen, DeviceName, RelayHost, RelayPort,
          SessionTypes, RenamedClient, Images, Paths, Parents, SHA256s
| order by FirstSeen desc
```

</div>
