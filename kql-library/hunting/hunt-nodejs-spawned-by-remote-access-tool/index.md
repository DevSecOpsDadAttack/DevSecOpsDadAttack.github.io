---
layout: page
title: Hunt Nodejs Spawned By Remote Access Tool
subtitle: "Node.js started under a remote-access tool parent, followed to its outbound connections by process instance (DeviceId + ProcessUniqueId), not by DeviceName alone."
permalink: /kql-library/hunting/hunt-nodejs-spawned-by-remote-access-tool/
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
  <code class="kql-lib-query-file">hunt-nodejs-spawned-by-remote-access-tool.kql</code>
</div>

<p class="kql-lib-query-longdesc">Node.js started under a remote-access tool parent, followed to its outbound connections by process instance (DeviceId + ProcessUniqueId), not by DeviceName alone.</p>

<div class="kql-lib-tags-block">
  <div class="kql-lib-tag-row">
    <span class="kql-lib-tag-label">Tactics</span>
    <a class="kql-lib-tag kql-lib-tag-tactic" href="{{ '/kql-library/tag/command-and-control/' | relative_url }}">Command and Control</a>
    <a class="kql-lib-tag kql-lib-tag-tactic" href="{{ '/kql-library/tag/execution/' | relative_url }}">Execution</a>
  </div>
  <div class="kql-lib-tag-row">
    <span class="kql-lib-tag-label">Techniques</span>
    <a class="kql-lib-tag kql-lib-tag-technique" href="{{ '/kql-library/tag/t1219/' | relative_url }}">T1219</a>
    <a class="kql-lib-tag kql-lib-tag-technique" href="{{ '/kql-library/tag/t1059/' | relative_url }}">T1059</a>
  </div>
  <div class="kql-lib-tag-row">
    <span class="kql-lib-tag-label">Platforms</span>
    <a class="kql-lib-tag kql-lib-tag-platform" href="{{ '/kql-library/tag/windows/' | relative_url }}">Windows</a>
  </div>
  <div class="kql-lib-tag-row">
    <span class="kql-lib-tag-label">Data</span>
    <a class="kql-lib-tag kql-lib-tag-data" href="{{ '/kql-library/tag/deviceprocessevents/' | relative_url }}">DeviceProcessEvents</a>
    <a class="kql-lib-tag kql-lib-tag-data" href="{{ '/kql-library/tag/devicenetworkevents/' | relative_url }}">DeviceNetworkEvents</a>
  </div>
  <div class="kql-lib-tag-row">
    <span class="kql-lib-tag-label">Deep Dive</span>
    <a class="kql-lib-tag kql-lib-tag-deepdive" href="{{ '/kql-library/tag/deep-dive/' | relative_url }}"><i class="fas fa-bolt" aria-hidden="true"></i>&nbsp;Deep Dive</a>
</div>
<div class="kql-lib-query-actions">
  <a class="kql-lib-deep-dive-btn" href="https://devsecopsdadattack.com/2026-09-08-KQL-Detection-of-the-Week-The-Character-Is-Not-The-Payload/" target="_blank" rel="noopener">
    <i class="fas fa-bolt" aria-hidden="true"></i>&nbsp;Deep Dive
  </a>
  <button type="button" class="kql-lib-copy-btn" data-copy-target="kql-code-hunt-nodejs-spawned-by-remote-access-tool">
    <i class="far fa-copy" aria-hidden="true"></i>&nbsp;Copy query
  </button>
  <a class="kql-lib-download-btn" href="{{ '/assets/kql/hunting/hunt-nodejs-spawned-by-remote-access-tool.kql' | relative_url }}" download="hunt-nodejs-spawned-by-remote-access-tool.kql">
    <i class="fas fa-download" aria-hidden="true"></i>&nbsp;Download .kql
  </a>
</div>

<div id="kql-code-hunt-nodejs-spawned-by-remote-access-tool" markdown="1">

```kusto
// Author: Ian D. Hanley (DevSecOpsDad) | linkedin.com/in/ianhanley | devsecopsdad.com | devsecopsdadattack.com
// Node.js started under a remote-access tool parent, followed to its outbound connections by process
// instance (DeviceId + ProcessUniqueId), not by DeviceName alone.
// Source: KQL Detection of the Week: The Character Is Not the Payload (2026-09-08) — https://devsecopsdadattack.com/2026-09-08-KQL-Detection-of-the-Week-The-Character-Is-Not-The-Payload/
// Tactics: Command and Control, Execution
// Techniques: T1219, T1059
// Platforms: Windows
// Data: DeviceProcessEvents, DeviceNetworkEvents

let lookback = 1d;
let networkWindow = 5min;
let RemoteAccessParents = dynamic([
    "quickassist.exe", "msra.exe", "anydesk.exe", "teamviewer.exe",
    "screenconnect.exe", "rustdesk.exe", "atera_agent.exe", "splashtop.exe"
]);
// ============================================================
// STEP 1: NODE STARTED UNDER A REMOTE-ACCESS PARENT.
//
// in~ is the exact-membership operator. has_any would match
// on file names that CONTAIN those tokens as terms, which is
// the operator error the source query inherited from Sunday
// last week. Same fix, one act later.
//
// ProcessUniqueId is the join key — a stable per-instance
// identifier (the Windows Process Start Key), not a PID that
// gets recycled and whose type varies by table/schema version.
// Filtering it non-empty here drops the rare rows where an
// older sensor version hasn't populated it; see the fallback
// note below for those.
// ============================================================
let NodeStarts =
    DeviceProcessEvents
    | where Timestamp >= ago(lookback)
    | where FileName =~ "node.exe"
    | where InitiatingProcessFileName in~ (RemoteAccessParents)
    | where isnotempty(ProcessUniqueId)
    | project
        NodeStartTime          = Timestamp,
        DeviceId, DeviceName, AccountName,
        NodeProcessId          = ProcessId,
        NodeProcessUniqueId    = ProcessUniqueId,
        NodeCommandLine        = ProcessCommandLine,
        NodeFolderPath         = FolderPath,
        NodeSHA256             = SHA256,
        RemoteAccessParent     = InitiatingProcessFileName,
        RemoteAccessParentPid  = InitiatingProcessId;
// ============================================================
// STEP 2: OUTBOUND CONNECTIONS FROM THAT SAME NODE INSTANCE.
//
// THE FIX: join on DeviceId AND ProcessUniqueId, not on
// DeviceName alone and not on a recast PID. Matching
// InitiatingProcessUniqueId asserts THIS node.exe made the
// connection, not SOME node.exe within a five-minute window —
// and it does so without the tolong()/coalesce dance the
// source query needed to paper over PID type differences.
// ============================================================
let NodeConnections =
    DeviceNetworkEvents
    | where Timestamp >= ago(lookback)
    | where ActionType == "ConnectionSuccess"
    | where InitiatingProcessFileName =~ "node.exe"
    | where isnotempty(InitiatingProcessUniqueId)
    | where not(ipv4_is_private(RemoteIP)) and isnotempty(RemoteIP)
    | project
        ConnTime = Timestamp,
        DeviceId, RemoteIP, RemoteUrl, RemotePort,
        NodeProcessUniqueId = InitiatingProcessUniqueId;
NodeStarts
| join kind=inner NodeConnections on DeviceId, NodeProcessUniqueId
| where ConnTime between (NodeStartTime .. (NodeStartTime + networkWindow))
// ============================================================
// STEP 3: AGGREGATE BY THE PROCESS INSTANCE. One row per
// (Device, NodeProcessUniqueId) — this specific node.exe
// started by a remote-access tool and its first five minutes
// of outbound connections.
// ============================================================
| summarize
    FirstConnTime  = min(ConnTime),
    LastConnTime   = max(ConnTime),
    ConnectionCount = count(),
    RemoteIPs      = make_set(RemoteIP, 20),
    RemoteUrls     = make_set(RemoteUrl, 20),
    RemotePorts    = make_set(RemotePort, 20)
  by NodeStartTime, DeviceId, DeviceName, AccountName,
     NodeProcessId, NodeProcessUniqueId, NodeCommandLine,
     NodeFolderPath, NodeSHA256, RemoteAccessParent, RemoteAccessParentPid
| extend TimeToFirstConn = FirstConnTime - NodeStartTime
| order by NodeStartTime desc
```

</div>
