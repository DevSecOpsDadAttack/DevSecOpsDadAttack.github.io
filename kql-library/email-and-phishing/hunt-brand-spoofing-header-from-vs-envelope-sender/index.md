---
layout: page
title: Hunt Brand Spoofing Header From Vs Envelope Sender
subtitle: "Brand spoofing where the sender the user sees (header From, P2) names a protected brand but the authenticated envelope sender (P1) doesn't."
permalink: /kql-library/email-and-phishing/hunt-brand-spoofing-header-from-vs-envelope-sender/
js:
  - "/assets/js/kql-library.js"
---

<p class="kql-lib-crumbs">
  <a href="{{ '/kql-library/' | relative_url }}">KQL Library</a>
  &nbsp;/&nbsp;
  <a href="{{ '/kql-library/email-and-phishing/' | relative_url }}">Email &amp; Phishing</a>
</p>

<div class="kql-lib-query-header">
  <span class="attack-badge attack-badge-lib"><i class="fas fa-envelope-open-text" aria-hidden="true"></i>&nbsp;Email &amp; Phishing</span>
  <code class="kql-lib-query-file">hunt-brand-spoofing-header-from-vs-envelope-sender.kql</code>
</div>

<p class="kql-lib-query-longdesc">Brand spoofing where the sender the user sees (header From, P2) names a protected brand but the authenticated envelope sender (P1) doesn't.</p>

<div class="kql-lib-tags-block">
  <div class="kql-lib-tag-row">
    <span class="kql-lib-tag-label">Tactics</span>
    <a class="kql-lib-tag kql-lib-tag-tactic" href="{{ '/kql-library/tag/defense-evasion/' | relative_url }}">Defense Evasion</a>
  </div>
  <div class="kql-lib-tag-row">
    <span class="kql-lib-tag-label">Techniques</span>
    <a class="kql-lib-tag kql-lib-tag-technique" href="{{ '/kql-library/tag/t1656/' | relative_url }}">T1656</a>
  </div>
  <div class="kql-lib-tag-row">
    <span class="kql-lib-tag-label">Platforms</span>
    <a class="kql-lib-tag kql-lib-tag-platform" href="{{ '/kql-library/tag/office-365/' | relative_url }}">Office 365</a>
  </div>
  <div class="kql-lib-tag-row">
    <span class="kql-lib-tag-label">Data</span>
    <a class="kql-lib-tag kql-lib-tag-data" href="{{ '/kql-library/tag/emailevents/' | relative_url }}">EmailEvents</a>
  </div>
  <div class="kql-lib-tag-row">
    <span class="kql-lib-tag-label">Deep Dive</span>
    <a class="kql-lib-tag kql-lib-tag-deepdive" href="{{ '/kql-library/tag/deep-dive/' | relative_url }}"><i class="fas fa-bolt" aria-hidden="true"></i>&nbsp;Deep Dive</a>
</div>
<div class="kql-lib-query-actions">
  <a class="kql-lib-deep-dive-btn" href="https://devsecopsdadattack.com/2026-11-12-KQL-Detection-of-the-Week-Two-Things-Called-SharePoint/" target="_blank" rel="noopener">
    <i class="fas fa-bolt" aria-hidden="true"></i>&nbsp;Deep Dive
  </a>
  <button type="button" class="kql-lib-copy-btn" data-copy-target="kql-code-hunt-brand-spoofing-header-from-vs-envelope-sender">
    <i class="far fa-copy" aria-hidden="true"></i>&nbsp;Copy query
  </button>
  <a class="kql-lib-download-btn" href="{{ '/assets/kql/email-and-phishing/hunt-brand-spoofing-header-from-vs-envelope-sender.kql' | relative_url }}" download="hunt-brand-spoofing-header-from-vs-envelope-sender.kql">
    <i class="fas fa-download" aria-hidden="true"></i>&nbsp;Download .kql
  </a>
</div>

<div id="kql-code-hunt-brand-spoofing-header-from-vs-envelope-sender" markdown="1">

```kusto
// Author: Ian D. Hanley (DevSecOpsDad) | linkedin.com/in/ianhanley | devsecopsdad.com | devsecopsdadattack.com
// Brand spoofing where the sender the user sees (header From, P2) names a protected brand but the
// authenticated envelope sender (P1) doesn't.
// Source: KQL Detection of the Week: Two Things Called SharePoint (2026-11-12) — https://devsecopsdadattack.com/2026-11-12-KQL-Detection-of-the-Week-Two-Things-Called-SharePoint/
// Tactics: Defense Evasion
// Techniques: T1656
// Platforms: Office 365
// Data: EmailEvents

// The brands the brief is about. Filter on what the user SEES (P2).
let ProtectedDomains = dynamic(["docusign.net", "docusign.com", "adobe.com",
                                "dropbox.com", "paypal.com", "zoom.us"]);
EmailEvents
| where Timestamp >= ago(1d)
| where DeliveryAction == "Delivered"
| extend Auth = parse_json(AuthenticationDetails)
| where tostring(Auth.DMARC) =~ "fail"
// What the user sees (P2) vs. what the server authenticated (P1).
| extend FromDomain = tolower(SenderFromDomain)
| where FromDomain != tolower(SenderMailFromDomain)
// A domain matches a protected entry if it IS that domain, or ends
// with "." + that domain (a true subdomain). Rows that match no
// entry are dropped by mv-apply.
| extend Protected = ProtectedDomains
| mv-apply ProtectedDomain = Protected to typeof(string) on (
    where FromDomain == ProtectedDomain
       or FromDomain endswith strcat(".", ProtectedDomain)
    | take 1
  )
| project Timestamp, ProtectedDomain, SenderFromDomain, SenderMailFromDomain,
          SenderFromAddress, RecipientEmailAddress, Subject, Auth, NetworkMessageId
```

</div>
