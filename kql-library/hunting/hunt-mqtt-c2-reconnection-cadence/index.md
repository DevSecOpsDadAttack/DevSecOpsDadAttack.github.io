---
layout: page
title: Hunt Mqtt C2 Reconnection Cadence
subtitle: "Periodic reconnection to external brokers (the MQTT C2 shape) measured by the regularity of the reconnect interval, not by port 1883/8883 alone — the port is not the protocol."
permalink: /kql-library/hunting/hunt-mqtt-c2-reconnection-cadence/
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
  <code class="kql-lib-query-file">hunt-mqtt-c2-reconnection-cadence.kql</code>
</div>

<p class="kql-lib-query-longdesc">Periodic reconnection to external brokers (the MQTT C2 shape) measured by the regularity of the reconnect interval, not by port 1883/8883 alone — the port is not the protocol.</p>

<div class="kql-lib-tags-block">
  <div class="kql-lib-tag-row">
    <span class="kql-lib-tag-label">Tactics</span>
    <a class="kql-lib-tag kql-lib-tag-tactic" href="{{ '/kql-library/tag/command-and-control/' | relative_url }}">Command and Control</a>
  </div>
  <div class="kql-lib-tag-row">
    <span class="kql-lib-tag-label">Techniques</span>
    <a class="kql-lib-tag kql-lib-tag-technique" href="{{ '/kql-library/tag/t1071/' | relative_url }}">T1071</a>
    <a class="kql-lib-tag kql-lib-tag-technique" href="{{ '/kql-library/tag/t1090/' | relative_url }}">T1090</a>
  </div>
  <div class="kql-lib-tag-row">
    <span class="kql-lib-tag-label">Platforms</span>
    <a class="kql-lib-tag kql-lib-tag-platform" href="{{ '/kql-library/tag/windows/' | relative_url }}">Windows</a>
    <a class="kql-lib-tag kql-lib-tag-platform" href="{{ '/kql-library/tag/linux/' | relative_url }}">Linux</a>
  </div>
  <div class="kql-lib-tag-row">
    <span class="kql-lib-tag-label">Data</span>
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
  <button type="button" class="kql-lib-copy-btn" data-copy-target="kql-code-hunt-mqtt-c2-reconnection-cadence">
    <i class="far fa-copy" aria-hidden="true"></i>&nbsp;Copy query
  </button>
  <a class="kql-lib-download-btn" href="{{ '/assets/kql/hunting/hunt-mqtt-c2-reconnection-cadence.kql' | relative_url }}" download="hunt-mqtt-c2-reconnection-cadence.kql">
    <i class="fas fa-download" aria-hidden="true"></i>&nbsp;Download .kql
  </a>
</div>

<div id="kql-code-hunt-mqtt-c2-reconnection-cadence" markdown="1">

```kusto
// Author: Ian D. Hanley (DevSecOpsDad) | linkedin.com/in/ianhanley | devsecopsdad.com | devsecopsdadattack.com
// Periodic reconnection to external brokers (the MQTT C2 shape) measured by the regularity of the
// reconnect interval, not by port 1883/8883 alone — the port is not the protocol.
// Source: KQL Detection of the Week: The Character Is Not the Payload (2026-09-08) — https://devsecopsdadattack.com/2026-09-08-KQL-Detection-of-the-Week-The-Character-Is-Not-The-Payload/
// Tactics: Command and Control
// Techniques: T1071, T1090
// Platforms: Windows, Linux
// Data: DeviceNetworkEvents

let lookback = 7d;
// ============================================================
// This measures RECONNECTION cadence, not MQTT's own keep-alive
// mechanism — DeviceNetworkEvents logs TCP connection
// establishment (ConnectionSuccess), not packets inside an
// already-open connection, so a persistent MQTT session with
// in-band PINGREQ/PINGRESP is invisible here by construction.
// The bins below (30/60/120s) are chosen because they're
// MQTT's common keep-alive intervals and therefore a plausible
// reconnect period for a client enforcing one, not because this
// query can see the keep-alive packets themselves.
// ============================================================
let MinConnectionsPerHour = 10;
let MaxCadenceStdDev      = 5.0;   // seconds
DeviceNetworkEvents
| where Timestamp >= ago(lookback)
| where ActionType == "ConnectionSuccess"
// NOT filtering by port. Port hint below is kept for
// context/scoring, not as a gate. An MQTT client on 443 is
// exactly the case the source query missed.
| extend PortHint = case(
      RemotePort in (1883, 8883),               "MqttDefault",
      RemotePort in (443, 8443),                "TlsOrWebsocket",
      RemotePort == 80,                         "PlainHttp",
                                                "Other")
| where not(ipv4_is_private(RemoteIP))
    and RemoteIP != "127.0.0.1"
// Group by connection tuple so we measure the cadence of a
// single logical connection, not aggregated cross-destination
// noise. AccountName kept for triage context.
| summarize
    Connections     = count(),
    ConnectionTimes = make_list(Timestamp, 5000),
    RemotePorts     = make_set(RemotePort, 5),
    PortHints       = make_set(PortHint, 5),
    AccountName     = take_any(InitiatingProcessAccountName),
    FirstSeen       = min(Timestamp),
    LastSeen        = max(Timestamp),
    DurationHours   = (max(Timestamp) - min(Timestamp)) / 1h
  by DeviceName, InitiatingProcessFileName,
     InitiatingProcessCommandLine, RemoteIP
| where DurationHours >= 1
    and Connections >= MinConnectionsPerHour
// ============================================================
// CADENCE — the actual signal, properly named.
//
// Sort timestamps, compute pairwise deltas in seconds, then
// take the mean and stddev. A stable interval (low stddev) is
// a periodic-reconnection signature — it does not confirm MQTT
// or any other specific protocol, only that this device is
// re-establishing a connection to this destination on a
// regular clock. A messy stddev is normal, ad hoc traffic.
// ============================================================
| mv-apply ConnectionTimes on (
    extend ConnTime = todatetime(ConnectionTimes)
    | order by ConnTime asc
    // prev() takes a column, not an expression: materialize the cast first.
    | extend PrevTime = prev(ConnTime, 1)
    | extend DeltaSec = datetime_diff('second', ConnTime, PrevTime)
    | where isnotnull(PrevTime) and DeltaSec > 0
    | summarize MeanDeltaSec = avg(DeltaSec),
                StdDevDeltaSec = stdev(DeltaSec),
                DeltaSamples = count())
| where DeltaSamples >= 5
| extend CadenceBucket = case(
      MeanDeltaSec between (25 .. 35),  "~30s",
      MeanDeltaSec between (55 .. 65),  "~60s",
      MeanDeltaSec between (115 .. 125), "~120s",
                                        "Other")
| extend Verdict = case(
      CadenceBucket != "Other" and StdDevDeltaSec <= MaxCadenceStdDev,
          "PeriodicReconnect",
      StdDevDeltaSec <= MaxCadenceStdDev and DurationHours >= 4,
          "StableLongLived",
                                            "IrregularOrShort")
| where Verdict != "IrregularOrShort"
| project FirstSeen, LastSeen, DurationHours, Verdict, CadenceBucket,
          MeanDeltaSec, StdDevDeltaSec, Connections, PortHints, RemotePorts,
          DeviceName, AccountName, InitiatingProcessFileName,
          InitiatingProcessCommandLine, RemoteIP
| order by DurationHours desc, StdDevDeltaSec asc
```

</div>
