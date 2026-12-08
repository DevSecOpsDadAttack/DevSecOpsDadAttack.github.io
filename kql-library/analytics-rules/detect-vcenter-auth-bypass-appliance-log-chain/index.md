---
layout: page
title: Detect Vcenter Auth Bypass Appliance Log Chain
subtitle: "vCenter CVE-2026-123890 from the appliance's own logs in Syslog: the grant, what followed it, and the chain even when its first link is missing."
permalink: /kql-library/analytics-rules/detect-vcenter-auth-bypass-appliance-log-chain/
js:
  - "/assets/js/kql-library.js"
---

<p class="kql-lib-crumbs">
  <a href="{{ '/kql-library/' | relative_url }}">KQL Library</a>
  &nbsp;/&nbsp;
  <a href="{{ '/kql-library/analytics-rules/' | relative_url }}">Analytics Rules</a>
</p>

<div class="kql-lib-query-header">
  <span class="attack-badge attack-badge-lib"><i class="fas fa-shield-halved" aria-hidden="true"></i>&nbsp;Analytics Rules</span>
  <code class="kql-lib-query-file">detect-vcenter-auth-bypass-appliance-log-chain.kql</code>
</div>

<p class="kql-lib-query-longdesc">vCenter CVE-2026-123890 from the appliance's own logs in Syslog: the grant, what followed it, and the chain even when its first link is missing.</p>

<div class="kql-lib-tags-block">
  <div class="kql-lib-tag-row">
    <span class="kql-lib-tag-label">Tactics</span>
    <a class="kql-lib-tag kql-lib-tag-tactic" href="{{ '/kql-library/tag/initial-access/' | relative_url }}">Initial Access</a>
    <a class="kql-lib-tag kql-lib-tag-tactic" href="{{ '/kql-library/tag/persistence/' | relative_url }}">Persistence</a>
    <a class="kql-lib-tag kql-lib-tag-tactic" href="{{ '/kql-library/tag/privilege-escalation/' | relative_url }}">Privilege Escalation</a>
  </div>
  <div class="kql-lib-tag-row">
    <span class="kql-lib-tag-label">Techniques</span>
    <a class="kql-lib-tag kql-lib-tag-technique" href="{{ '/kql-library/tag/t1190/' | relative_url }}">T1190</a>
    <a class="kql-lib-tag kql-lib-tag-technique" href="{{ '/kql-library/tag/t1136-001/' | relative_url }}">T1136.001</a>
    <a class="kql-lib-tag kql-lib-tag-technique" href="{{ '/kql-library/tag/t1548-003/' | relative_url }}">T1548.003</a>
    <a class="kql-lib-tag kql-lib-tag-technique" href="{{ '/kql-library/tag/t1552-004/' | relative_url }}">T1552.004</a>
  </div>
  <div class="kql-lib-tag-row">
    <span class="kql-lib-tag-label">Platforms</span>
    <a class="kql-lib-tag kql-lib-tag-platform" href="{{ '/kql-library/tag/vmware/' | relative_url }}">VMware</a>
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
  <button type="button" class="kql-lib-copy-btn" data-copy-target="kql-code-detect-vcenter-auth-bypass-appliance-log-chain">
    <i class="far fa-copy" aria-hidden="true"></i>&nbsp;Copy query
  </button>
  <a class="kql-lib-download-btn" href="{{ '/assets/kql/analytics-rules/detect-vcenter-auth-bypass-appliance-log-chain.kql' | relative_url }}" download="detect-vcenter-auth-bypass-appliance-log-chain.kql">
    <i class="fas fa-download" aria-hidden="true"></i>&nbsp;Download .kql
  </a>
</div>

<div id="kql-code-detect-vcenter-auth-bypass-appliance-log-chain" markdown="1">

```kusto
// Author: Ian D. Hanley (DevSecOpsDad) | linkedin.com/in/ianhanley | devsecopsdad.com | devsecopsdadattack.com
// vCenter CVE-2026-123890 from the appliance's own logs in Syslog: the grant, what followed it, and
// the chain even when its first link is missing.
// Source: KQL Detection of the Week: Lost in Paraphrase (2026-12-01) — https://devsecopsdadattack.com/2026-12-01-KQL-Detection-of-the-Week-Lost-in-Paraphrase/
// Tactics: Initial Access, Persistence, Privilege Escalation
// Techniques: T1190, T1136.001, T1548.003, T1552.004
// Platforms: VMware
// Data: Syslog

let lookback       = 7d;
let SequenceWindow = 24h;
// ============================================================
// STAGE 1: THE APPLIANCE'S OWN RECORD.
// Each signal is a step Rapid7 recorded in its CVE-2026-123890
// lab, read from the log file that recorded it. None of them is a
// Windows event, and none of them is "a login".
// ============================================================
let VcsaSignals =
    Syslog
    | where TimeGenerated >= ago(lookback)
    // Cheap term prefilter before the per-row case().
    | where SyslogMessage has_any ("data.mdb", "local-accounts", "appliance", "superAdmin", "bash")
    | extend Signal = case(
          // vmdird-syslog.log: a remote database-copy GRANT for data.mdb,
          // which holds the STS signing key. A grant, not a confirmed transfer.
          SyslogMessage has "Remote DB transfer" and SyslogMessage has "data.mdb"
            and SyslogMessage has "granted",                                         "DirectoryDBTransferGranted",
          // endpoint-access.log: a write REQUEST against local accounts
          // (create, change, or delete; the lab deleted its account afterward).
          SyslogMessage matches regex
            @"(?i)\b(POST|PUT|PATCH|DELETE)\s+/(rest|api)/appliance/local-accounts", "LocalAccountWriteRequested",
          // endpoint-access.log: a write to the SSH or shell settings. The
          // method says "write". It doesn't say "enable", or that it worked.
          SyslogMessage matches regex
            @"(?i)\b(POST|PUT|PATCH)\s+/(rest|api)/appliance/access/(ssh|shell)",   "SSHOrShellSettingsWrite",
          // audit.log (EXECVE): an account placed in superAdmin.
          SyslogMessage has "superAdmin"
            and SyslogMessage has_any ("useradd", "usermod", "add-user", "add-user-to-group"),
                                                                                     "SuperAdminUserAddCommand",
          // sshinfo.log writes "COMMAND=/bin/bash -i". audit.log's EXECVE
          // record quotes each argument separately: a2="/bin/bash" a3="-i".
          SyslogMessage has "sudo"
            and SyslogMessage matches regex @"/bin/(ba)?sh(""\s+a\d+="")?\s*-i\b",    "InteractiveShellCommandObserved",
                                                                                     "")
    | where isnotempty(Signal)
    // coalesce() skips nulls AND empty strings, so an empty HostName falls through.
    | extend Device = coalesce(HostName, HostIP)
    | project TimeGenerated, Device, Signal, SyslogMessage;
let Grants =
    VcsaSignals
    | where Signal == "DirectoryDBTransferGranted"
    | project Device, GrantTime = TimeGenerated, GrantLine = SyslogMessage;
let FollowOns =
    VcsaSignals
    | where Signal != "DirectoryDBTransferGranted"
    | project Device, FollowTime = TimeGenerated, FollowSignal = Signal, FollowLine = SyslogMessage;
// ============================================================
// STAGE 2: WHAT CAME AFTER EACH GRANT.
// Order is checked per event, not per device: a follow-on only
// counts if it happened after THIS grant and inside the window.
// A grant with nothing after it is still kept (leftouter).
// ============================================================
let GrantSequences =
    Grants
    | join kind=leftouter FollowOns on Device
    | extend InSequence = isnotnull(FollowTime)
                          and FollowTime between (GrantTime .. (GrantTime + SequenceWindow))
    | summarize
        FollowOnSignals = make_set_if(FollowSignal, InSequence),
        FirstFollowOn   = minif(FollowTime, InSequence),
        FollowOnLines   = make_set_if(FollowLine, InSequence, 10)
      by Device, GrantTime, GrantLine
    | extend Verdict = case(
          set_has_element(FollowOnSignals, "InteractiveShellCommandObserved")
            or set_has_element(FollowOnSignals, "SuperAdminUserAddCommand"), "DBTransferGrantThenRootPathCommands",
          set_has_element(FollowOnSignals, "LocalAccountWriteRequested")
            or set_has_element(FollowOnSignals, "SSHOrShellSettingsWrite"),    "DBTransferGrantThenAccessSettingsWrite",
                                                                         "DBTransferGrantAlone")
    | project Device, Verdict, FirstSeen = GrantTime, FirstFollowOn, FollowOnSignals,
              Evidence = array_concat(pack_array(GrantLine), FollowOnLines);
// ============================================================
// STAGE 3: THE CHAIN WITHOUT ITS FIRST LINK.
// If vmdird's log isn't forwarded, the grant is invisible. Two or
// more DIFFERENT follow-on steps on one appliance, in one window,
// with no grant anywhere near them, still deserve a look.
// ============================================================
let OrphanChains =
    FollowOns
    | summarize
        FollowOnSignals = make_set(FollowSignal),
        FirstFollowOn   = min(FollowTime),
        LastFollowOn    = max(FollowTime),
        Evidence        = make_set(FollowLine, 10)
      by Device, Window = bin(FollowTime, SequenceWindow)
    | where array_length(FollowOnSignals) >= 2
    | join kind=leftouter (Grants | project Device, GrantTime) on Device
    | summarize
        GrantsNearby   = countif(GrantTime between ((FirstFollowOn - SequenceWindow) .. LastFollowOn)),
        FollowOnSignals = take_any(FollowOnSignals),
        Evidence        = take_any(Evidence)
      by Device, Window, FirstFollowOn
    | where GrantsNearby == 0
    | project Device, Verdict = "AccessSettingsWritesNoGrantObserved", FirstSeen = FirstFollowOn,
              FirstFollowOn, FollowOnSignals, Evidence;
// ============================================================
// THE VERDICT.
// ============================================================
union GrantSequences, OrphanChains
| extend Severity = case(
      Verdict == "DBTransferGrantThenRootPathCommands",                  1,
      Verdict == "DBTransferGrantThenAccessSettingsWrite",     1,
      Verdict == "AccessSettingsWritesNoGrantObserved", 2,
                                                          3)
| project Severity, Verdict, Device, FirstSeen, FirstFollowOn, FollowOnSignals, Evidence
| order by Severity asc, FirstSeen desc
```

</div>
