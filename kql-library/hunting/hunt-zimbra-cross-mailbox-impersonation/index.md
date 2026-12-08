---
layout: page
title: Hunt Zimbra Cross Mailbox Impersonation
subtitle: "Zimbra cross-mailbox activity where the authenticated account (aname=) differs from the mailbox acted on (name=). Relies on aname= being logged; confirm in a lab first."
permalink: /kql-library/hunting/hunt-zimbra-cross-mailbox-impersonation/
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
  <code class="kql-lib-query-file">hunt-zimbra-cross-mailbox-impersonation.kql</code>
</div>

<p class="kql-lib-query-longdesc">Zimbra cross-mailbox activity where the authenticated account (aname=) differs from the mailbox acted on (name=). Relies on aname= being logged; confirm in a lab first.</p>

<div class="kql-lib-tags-block">
  <div class="kql-lib-tag-row">
    <span class="kql-lib-tag-label">Tactics</span>
    <a class="kql-lib-tag kql-lib-tag-tactic" href="{{ '/kql-library/tag/initial-access/' | relative_url }}">Initial Access</a>
  </div>
  <div class="kql-lib-tag-row">
    <span class="kql-lib-tag-label">Techniques</span>
    <a class="kql-lib-tag kql-lib-tag-technique" href="{{ '/kql-library/tag/t1656/' | relative_url }}">T1656</a>
  </div>
  <div class="kql-lib-tag-row">
    <span class="kql-lib-tag-label">Platforms</span>
    <a class="kql-lib-tag kql-lib-tag-platform" href="{{ '/kql-library/tag/linux/' | relative_url }}">Linux</a>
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
  <button type="button" class="kql-lib-copy-btn" data-copy-target="kql-code-hunt-zimbra-cross-mailbox-impersonation">
    <i class="far fa-copy" aria-hidden="true"></i>&nbsp;Copy query
  </button>
  <a class="kql-lib-download-btn" href="{{ '/assets/kql/hunting/hunt-zimbra-cross-mailbox-impersonation.kql' | relative_url }}" download="hunt-zimbra-cross-mailbox-impersonation.kql">
    <i class="fas fa-download" aria-hidden="true"></i>&nbsp;Download .kql
  </a>
</div>

<div id="kql-code-hunt-zimbra-cross-mailbox-impersonation" markdown="1">

```kusto
// Author: Ian D. Hanley (DevSecOpsDad) | linkedin.com/in/ianhanley | devsecopsdad.com | devsecopsdadattack.com
// Zimbra cross-mailbox activity where the authenticated account (aname=) differs from the mailbox
// acted on (name=). Relies on aname= being logged; confirm in a lab first.
// Source: KQL Detection of the Week: Lost in Paraphrase (2026-12-01) — https://devsecopsdadattack.com/2026-12-01-KQL-Detection-of-the-Week-Lost-in-Paraphrase/
// Tactics: Initial Access
// Techniques: T1656
// Platforms: Linux
// Data: Syslog

// Zimbra mailbox.log, wherever it lands for you. Shown here in Syslog.
// If you collect it as a custom text log, change the table and column.
Syslog
| where TimeGenerated >= ago(7d)
| where SyslogMessage has_any ("SaveDraftRequest", "SendMsgRequest")
// mailbox.log context block:
// [name=<mailbox acted on>;aname=<authenticated account, when different>;ip=...;oip=...;ua=...;]
| extend MailboxName = tolower(extract(@"[\[;]name=([^;\]]+)", 1, SyslogMessage)),
         AuthName    = tolower(extract(@"[\[;]aname=([^;\]]+)", 1, SyslogMessage)),
         Oip         = extract(@"[\[;]oip=([^;\]]+)", 1, SyslogMessage),
         Ip          = extract(@"[\[;]ip=([^;\]]+)", 1, SyslogMessage),
         Request     = extract(@"(SaveDraftRequest|SendMsgRequest)", 1, SyslogMessage)
// extract() returns "" on no match. coalesce() skips empty strings too.
| extend ClientIP = coalesce(Oip, Ip)
| where isnotempty(AuthName) and isnotempty(MailboxName) and AuthName != MailboxName
// One AUTHENTICATED account, many mailboxes. Not many accounts per IP.
| summarize
    Requests         = count(),
    MailboxesActedOn = dcount(MailboxName),
    Mailboxes        = make_set(MailboxName, 20),
    RequestTypes     = make_set(Request),
    ClientIPs        = make_set(ClientIP, 10),
    FirstSeen        = min(TimeGenerated),
    LastSeen         = max(TimeGenerated)
  by AuthName, Host = HostName
| order by MailboxesActedOn desc, Requests desc
```

</div>
