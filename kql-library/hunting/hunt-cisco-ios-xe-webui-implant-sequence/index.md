---
layout: page
title: Hunt Cisco Ios Xe Webui Implant Sequence
subtitle: "Cisco IOS XE web UI implant stages from device syslog: privilege configuration, web UI login, and an unexpected file installed through the web UI."
permalink: /kql-library/hunting/hunt-cisco-ios-xe-webui-implant-sequence/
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
  <code class="kql-lib-query-file">hunt-cisco-ios-xe-webui-implant-sequence.kql</code>
</div>

<p class="kql-lib-query-longdesc">Cisco IOS XE web UI implant stages from device syslog: privilege configuration, web UI login, and an unexpected file installed through the web UI.</p>

<div class="kql-lib-tags-block">
  <div class="kql-lib-tag-row">
    <span class="kql-lib-tag-label">Tactics</span>
    <a class="kql-lib-tag kql-lib-tag-tactic" href="{{ '/kql-library/tag/initial-access/' | relative_url }}">Initial Access</a>
    <a class="kql-lib-tag kql-lib-tag-tactic" href="{{ '/kql-library/tag/persistence/' | relative_url }}">Persistence</a>
  </div>
  <div class="kql-lib-tag-row">
    <span class="kql-lib-tag-label">Techniques</span>
    <a class="kql-lib-tag kql-lib-tag-technique" href="{{ '/kql-library/tag/t1190/' | relative_url }}">T1190</a>
    <a class="kql-lib-tag kql-lib-tag-technique" href="{{ '/kql-library/tag/t1505-003/' | relative_url }}">T1505.003</a>
  </div>
  <div class="kql-lib-tag-row">
    <span class="kql-lib-tag-label">Platforms</span>
    <a class="kql-lib-tag kql-lib-tag-platform" href="{{ '/kql-library/tag/network/' | relative_url }}">Network</a>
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
  <a class="kql-lib-deep-dive-btn" href="https://devsecopsdadattack.com/2026-11-12-KQL-Detection-of-the-Week-Two-Things-Called-SharePoint/" target="_blank" rel="noopener">
    <i class="fas fa-bolt" aria-hidden="true"></i>&nbsp;Deep Dive
  </a>
  <button type="button" class="kql-lib-copy-btn" data-copy-target="kql-code-hunt-cisco-ios-xe-webui-implant-sequence">
    <i class="far fa-copy" aria-hidden="true"></i>&nbsp;Copy query
  </button>
  <a class="kql-lib-download-btn" href="{{ '/assets/kql/hunting/hunt-cisco-ios-xe-webui-implant-sequence.kql' | relative_url }}" download="hunt-cisco-ios-xe-webui-implant-sequence.kql">
    <i class="fas fa-download" aria-hidden="true"></i>&nbsp;Download .kql
  </a>
</div>

<div id="kql-code-hunt-cisco-ios-xe-webui-implant-sequence" markdown="1">

```kusto
// Author: Ian D. Hanley (DevSecOpsDad) | linkedin.com/in/ianhanley | devsecopsdad.com | devsecopsdadattack.com
// Cisco IOS XE web UI implant stages from device syslog: privilege configuration, web UI login, and an
// unexpected file installed through the web UI.
// Source: KQL Detection of the Week: Two Things Called SharePoint (2026-11-12) — https://devsecopsdadattack.com/2026-11-12-KQL-Detection-of-the-Week-Two-Things-Called-SharePoint/
// Tactics: Initial Access, Persistence
// Techniques: T1190, T1505.003
// Platforms: Network
// Data: Syslog

let lookback = 7d;
Syslog
| where TimeGenerated >= ago(lookback)
| where SyslogMessage matches regex
    @"%(SYS-5-CONFIG_P|SEC_LOGIN-5-WEBLOGIN_SUCCESS|WEBUI-6-INSTALL_OPERATION_INFO)"
| extend Signal = case(
      SyslogMessage contains "SEP_webui_wsma_http",    "ConfiguredViaWebUI",
      SyslogMessage contains "WEBLOGIN_SUCCESS",       "WebUILogin",
      SyslogMessage contains "INSTALL_OPERATION_INFO", "WebUIInstallOperation",
                                                       "")
| where isnotempty(Signal)
| extend WebUser     = extract(@"\[user:\s*([^\]]+)\]", 1, SyslogMessage),
         WebSource   = extract(@"\[Source:\s*([^\]]+)\]", 1, SyslogMessage),
         InstallFile = extract(@"Install Operation:\s*ADD\s+(\S+)", 1, SyslogMessage),
         // coalesce() only skips nulls. An empty HostName would win.
         Device      = iff(isnotempty(HostName), HostName, HostIP)
| summarize
    FirstSeen      = min(TimeGenerated),
    LastSeen       = max(TimeGenerated),
    Events         = count(),
    Signals        = make_set(Signal),
    WebUsers       = make_set_if(WebUser, isnotempty(WebUser), 10),
    WebSources     = make_set_if(WebSource, isnotempty(WebSource), 10),
    InstalledFiles = make_set_if(InstallFile, isnotempty(InstallFile), 10)
  by Device
// These verdicts say which messages were OBSERVED in the window,
// not in what order. A login and a config push could be days apart.
| extend Verdict = case(
      array_length(InstalledFiles) > 0,                  "WebUIInstallAddObserved",
      set_has_element(Signals, "WebUIInstallOperation"), "WebUIInstallOperationOther",
      set_has_element(Signals, "ConfiguredViaWebUI")
        and set_has_element(Signals, "WebUILogin"),      "WebUILoginAndProgrammaticConfigObserved",
      set_has_element(Signals, "ConfiguredViaWebUI"),    "ProgrammaticConfigViaWebUI",
                                                         "WebUILoginOnly")
| order by FirstSeen desc
```

</div>
