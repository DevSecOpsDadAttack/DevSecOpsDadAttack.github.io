---
layout: page
title: Hunt Adcs Certificate Requests From Event Xml
subtitle: "AD CS certificate requests (4886/4887) with Requester, Subject and template read from the event XML, not from the rendered message text."
permalink: /kql-library/hunting/hunt-adcs-certificate-requests-from-event-xml/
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
  <code class="kql-lib-query-file">hunt-adcs-certificate-requests-from-event-xml.kql</code>
</div>

<p class="kql-lib-query-longdesc">AD CS certificate requests (4886/4887) with Requester, Subject and template read from the event XML, not from the rendered message text.</p>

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
    <a class="kql-lib-tag kql-lib-tag-data" href="{{ '/kql-library/tag/securityevent/' | relative_url }}">SecurityEvent</a>
  </div>
  <div class="kql-lib-tag-row">
    <span class="kql-lib-tag-label">Deep Dive</span>
    <a class="kql-lib-tag kql-lib-tag-deepdive" href="{{ '/kql-library/tag/deep-dive/' | relative_url }}"><i class="fas fa-bolt" aria-hidden="true"></i>&nbsp;Deep Dive</a>
</div>
<div class="kql-lib-query-actions">
  <a class="kql-lib-deep-dive-btn" href="https://devsecopsdadattack.com/2026-11-02-KQL-Detection-of-the-Week-Your-Detection-Is-Looking-For-a-Process-That-Never-Existed/" target="_blank" rel="noopener">
    <i class="fas fa-bolt" aria-hidden="true"></i>&nbsp;Deep Dive
  </a>
  <button type="button" class="kql-lib-copy-btn" data-copy-target="kql-code-hunt-adcs-certificate-requests-from-event-xml">
    <i class="far fa-copy" aria-hidden="true"></i>&nbsp;Copy query
  </button>
  <a class="kql-lib-download-btn" href="{{ '/assets/kql/hunting/hunt-adcs-certificate-requests-from-event-xml.kql' | relative_url }}" download="hunt-adcs-certificate-requests-from-event-xml.kql">
    <i class="fas fa-download" aria-hidden="true"></i>&nbsp;Download .kql
  </a>
</div>

<div id="kql-code-hunt-adcs-certificate-requests-from-event-xml" markdown="1">

```kusto
// Author: Ian D. Hanley (DevSecOpsDad) | linkedin.com/in/ianhanley | devsecopsdad.com | devsecopsdadattack.com
// AD CS certificate requests (4886/4887) with Requester, Subject and template read from the event XML,
// not from the rendered message text.
// Source: KQL Detection of the Week: Your Detection Is Looking For a Process That Never Existed (2026-11-02) — https://devsecopsdadattack.com/2026-11-02-KQL-Detection-of-the-Week-Your-Detection-Is-Looking-For-a-Process-That-Never-Existed/
// Tactics: Credential Access
// Techniques: T1649
// Platforms: Windows
// Data: SecurityEvent

SecurityEvent
| where TimeGenerated >= ago(2d)
| where EventID in (4886, 4887)
| extend Data = parse_xml(EventData).EventData.Data
| mv-apply d = Data on (
    summarize Fields = make_bag(bag_pack(tostring(d["@Name"]), tostring(d["#text"])))
  )
| extend Requester  = tostring(Fields.Requester),
         Subject    = tostring(Fields.Subject),
         Attributes = tostring(Fields.Attributes),
         RequestId  = tostring(Fields.RequestId)
// No dedicated template-name field in these events. When the
// requester supplies one, it shows up inside Attributes.
| extend TemplateFromAttributes = extract(@"(?i)CertificateTemplate:([^\r\n]+)", 1, Attributes)
| project TimeGenerated, Computer, EventID, RequestId, Requester, Subject,
          TemplateFromAttributes, Attributes
```

</div>
