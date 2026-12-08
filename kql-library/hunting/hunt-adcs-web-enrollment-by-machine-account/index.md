---
layout: page
title: Hunt Adcs Web Enrollment By Machine Account
subtitle: "Machine accounts posting to AD CS web enrollment (/certsrv/) — consistent with ESC8 NTLM relay, from the CA's own IIS log."
permalink: /kql-library/hunting/hunt-adcs-web-enrollment-by-machine-account/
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
  <code class="kql-lib-query-file">hunt-adcs-web-enrollment-by-machine-account.kql</code>
</div>

<p class="kql-lib-query-longdesc">Machine accounts posting to AD CS web enrollment (/certsrv/) — consistent with ESC8 NTLM relay, from the CA's own IIS log.</p>

<div class="kql-lib-tags-block">
  <div class="kql-lib-tag-row">
    <span class="kql-lib-tag-label">Tactics</span>
    <a class="kql-lib-tag kql-lib-tag-tactic" href="{{ '/kql-library/tag/credential-access/' | relative_url }}">Credential Access</a>
  </div>
  <div class="kql-lib-tag-row">
    <span class="kql-lib-tag-label">Techniques</span>
    <a class="kql-lib-tag kql-lib-tag-technique" href="{{ '/kql-library/tag/t1649/' | relative_url }}">T1649</a>
  </div>
  <div class="kql-lib-tag-row">
    <span class="kql-lib-tag-label">Platforms</span>
    <a class="kql-lib-tag kql-lib-tag-platform" href="{{ '/kql-library/tag/windows/' | relative_url }}">Windows</a>
  </div>
  <div class="kql-lib-tag-row">
    <span class="kql-lib-tag-label">Data</span>
    <a class="kql-lib-tag kql-lib-tag-data" href="{{ '/kql-library/tag/w3ciislog/' | relative_url }}">W3CIISLog</a>
  </div>
  <div class="kql-lib-tag-row">
    <span class="kql-lib-tag-label">Deep Dive</span>
    <a class="kql-lib-tag kql-lib-tag-deepdive" href="{{ '/kql-library/tag/deep-dive/' | relative_url }}"><i class="fas fa-bolt" aria-hidden="true"></i>&nbsp;Deep Dive</a>
</div>
<div class="kql-lib-query-actions">
  <a class="kql-lib-deep-dive-btn" href="https://devsecopsdadattack.com/2026-11-12-KQL-Detection-of-the-Week-Two-Things-Called-SharePoint/" target="_blank" rel="noopener">
    <i class="fas fa-bolt" aria-hidden="true"></i>&nbsp;Deep Dive
  </a>
  <button type="button" class="kql-lib-copy-btn" data-copy-target="kql-code-hunt-adcs-web-enrollment-by-machine-account">
    <i class="far fa-copy" aria-hidden="true"></i>&nbsp;Copy query
  </button>
  <a class="kql-lib-download-btn" href="{{ '/assets/kql/hunting/hunt-adcs-web-enrollment-by-machine-account.kql' | relative_url }}" download="hunt-adcs-web-enrollment-by-machine-account.kql">
    <i class="fas fa-download" aria-hidden="true"></i>&nbsp;Download .kql
  </a>
</div>

<div id="kql-code-hunt-adcs-web-enrollment-by-machine-account" markdown="1">

```kusto
// Author: Ian D. Hanley (DevSecOpsDad) | linkedin.com/in/ianhanley | devsecopsdad.com | devsecopsdadattack.com
// Machine accounts posting to AD CS web enrollment (/certsrv/) — consistent with ESC8 NTLM relay, from
// the CA's own IIS log.
// Source: KQL Detection of the Week: Two Things Called SharePoint (2026-11-12) — https://devsecopsdadattack.com/2026-11-12-KQL-Detection-of-the-Week-Two-Things-Called-SharePoint/
// Tactics: Credential Access
// Techniques: T1649
// Platforms: Windows
// Data: W3CIISLog

W3CIISLog
| where TimeGenerated >= ago(7d)
| where csUriStem startswith "/certsrv/" and csMethod == "POST"
// Web enrollment is mostly for people. A machine account (DC01$)
// submitting a request here is consistent with ESC8 relay, and
// worth a look. It isn't proof: some legitimate automation enrolls
// through web enrollment too.
| where csUserName endswith "$"
| summarize Requests = count(), Pages = make_set(csUriStem, 5)
    by Computer, csUserName, cIP, bin(TimeGenerated, 5m)
```

</div>
