---
layout: page
title: Hunt Bulk Account Creation Then Credential Issuance
subtitle: "LLM credential farming: bulk account creation from one source followed quickly by API key or credential issuance on the new accounts, covering both same-actor and handoff paths."
permalink: /kql-library/hunting/hunt-bulk-account-creation-then-credential-issuance/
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
  <code class="kql-lib-query-file">hunt-bulk-account-creation-then-credential-issuance.kql</code>
</div>

<p class="kql-lib-query-longdesc">LLM credential farming: bulk account creation from one source followed quickly by API key or credential issuance on the new accounts, covering both same-actor and handoff paths.</p>

<div class="kql-lib-tags-block">
  <div class="kql-lib-tag-row">
    <span class="kql-lib-tag-label">Tactics</span>
    <a class="kql-lib-tag kql-lib-tag-tactic" href="{{ '/kql-library/tag/persistence/' | relative_url }}">Persistence</a>
  </div>
  <div class="kql-lib-tag-row">
    <span class="kql-lib-tag-label">Techniques</span>
    <a class="kql-lib-tag kql-lib-tag-technique" href="{{ '/kql-library/tag/t1136/' | relative_url }}">T1136</a>
    <a class="kql-lib-tag kql-lib-tag-technique" href="{{ '/kql-library/tag/t1098/' | relative_url }}">T1098</a>
  </div>
  <div class="kql-lib-tag-row">
    <span class="kql-lib-tag-label">Platforms</span>
    <a class="kql-lib-tag kql-lib-tag-platform" href="{{ '/kql-library/tag/azure-ad/' | relative_url }}">Azure AD</a>
  </div>
  <div class="kql-lib-tag-row">
    <span class="kql-lib-tag-label">Data</span>
    <a class="kql-lib-tag kql-lib-tag-data" href="{{ '/kql-library/tag/auditlogs/' | relative_url }}">AuditLogs</a>
  </div>
  <div class="kql-lib-tag-row">
    <span class="kql-lib-tag-label">Deep Dive</span>
    <a class="kql-lib-tag kql-lib-tag-deepdive" href="{{ '/kql-library/tag/deep-dive/' | relative_url }}"><i class="fas fa-bolt" aria-hidden="true"></i>&nbsp;Deep Dive</a>
</div>
<div class="kql-lib-query-actions">
  <a class="kql-lib-deep-dive-btn" href="https://devsecopsdadattack.com/2026-09-14-KQL-Detection-of-the-Week-The-Stage-Is-Not-The-Chain/" target="_blank" rel="noopener">
    <i class="fas fa-bolt" aria-hidden="true"></i>&nbsp;Deep Dive
  </a>
  <button type="button" class="kql-lib-copy-btn" data-copy-target="kql-code-hunt-bulk-account-creation-then-credential-issuance">
    <i class="far fa-copy" aria-hidden="true"></i>&nbsp;Copy query
  </button>
  <a class="kql-lib-download-btn" href="{{ '/assets/kql/hunting/hunt-bulk-account-creation-then-credential-issuance.kql' | relative_url }}" download="hunt-bulk-account-creation-then-credential-issuance.kql">
    <i class="fas fa-download" aria-hidden="true"></i>&nbsp;Download .kql
  </a>
</div>

<div id="kql-code-hunt-bulk-account-creation-then-credential-issuance" markdown="1">

```kusto
// Author: Ian D. Hanley (DevSecOpsDad) | linkedin.com/in/ianhanley | devsecopsdad.com | devsecopsdadattack.com
// LLM credential farming: bulk account creation from one source followed quickly by API key or
// credential issuance on the new accounts, covering both same-actor and handoff paths.
// Source: KQL Detection of the Week: The Stage Is Not the Chain (2026-09-14) — https://devsecopsdadattack.com/2026-09-14-KQL-Detection-of-the-Week-The-Stage-Is-Not-The-Chain/
// Tactics: Persistence
// Techniques: T1136, T1098
// Platforms: Azure AD
// Data: AuditLogs

let lookback = 1d;
let creationWindow  = 30m;
let keyIssuanceWindow = 1h;
let bulkThreshold   = 3;
// ============================================================
// STAGE A: ACCOUNT CREATIONS.
//
// SourceIP pulled from InitiatedBy — user path first, app
// path as fallback. But instead of filtering out events where
// both are null, carry the creating actor identity forward.
// The join below needs the creator, not the IP, as the link.
// ============================================================
let AccountCreations =
    AuditLogs
    | where TimeGenerated > ago(lookback)
    | where OperationName has_any (
          "Add user", "Create user", "Invite external user")
    | where ResultDescription =~ "success"
          or Result =~ "success"
    | extend CreatorKey = tolower(coalesce(
          tostring(InitiatedBy.user.userPrincipalName),
          tostring(InitiatedBy.app.displayName)))
    | extend SourceIP = coalesce(
          tostring(InitiatedBy.user.ipAddress),
          tostring(InitiatedBy.app.ipAddress))
    | extend CreatedUser = tolower(
          tostring(TargetResources[0].userPrincipalName))
    | where isnotempty(CreatedUser)
    // GroupKey must match BulkCreators: IP when present,
    // CreatorKey when not. Without this, the join on
    // SourceIP == GroupKey silently misses the IP-absent
    // case — which is the exact scenario the fix is for.
    | extend GroupKey = iff(isnotempty(SourceIP), SourceIP,
                            CreatorKey)
    | extend CreationBucket = bin(TimeGenerated, creationWindow)
    | project
        CreationTime = TimeGenerated,
        CreatorKey,
        SourceIP,
        CreatedUser,
        GroupKey,
        CreationBucket;
// ============================================================
// STAGE B: CREDENTIAL ISSUANCE EVENTS.
//
// Two join paths: one where the CREATED account acts under
// its own UPN (the farming model), one where the CREATOR
// account provisions the credential on the new account's
// behalf (the privileged-session model). Both are valid; the
// source query only covered the first.
// ============================================================
let CredentialEvents =
    AuditLogs
    | where TimeGenerated > ago(lookback)
    | where OperationName has_any (
          "Add service principal credentials",
          "Update application",
          "Add application",
          "Add OAuth2PermissionGrant")
    | where ResultDescription =~ "success"
          or Result =~ "success"
    // Normalize to ActorKey — same shape as CreatorKey so the
    // join covers user-initiated AND app-initiated credential
    // operations. Without this, a service principal that both
    // creates accounts and provisions credentials is invisible
    // on this side of the join.
    | extend ActorKey = tolower(coalesce(
          tostring(InitiatedBy.user.userPrincipalName),
          tostring(InitiatedBy.app.displayName)))
    | extend TargetApp = tostring(TargetResources[0].displayName)
    | where isnotempty(ActorKey)
    | project
        KeyTime = TimeGenerated,
        ActorKey,
        CredentialOp = OperationName,
        TargetApp;
// ============================================================
// BULK CREATORS — same IP creating N+ accounts in a window.
// SourceIP may be empty; fall back to CreatorKey for grouping
// so the query still produces results when IP is absent.
// ============================================================
let BulkCreators =
    AccountCreations
    // GroupKey and CreationBucket already computed above.
    | summarize
        AccountsCreated = dcount(CreatedUser),
        CreatedUsers    = make_set(CreatedUser, 50)
      by GroupKey, CreationBucket
    | where AccountsCreated >= bulkThreshold;
// ============================================================
// THE JOIN — two paths.
//
// Path 1: created account == credential actor (farming).
// Path 2: creator account == credential actor (privileged).
// Union both and deduplicate.
// ============================================================
let FarmingPath =
    AccountCreations
    | join kind=inner BulkCreators on GroupKey, CreationBucket
    | join kind=inner CredentialEvents
        on $left.CreatedUser == $right.ActorKey
    | where KeyTime between
        (CreationTime .. (CreationTime + keyIssuanceWindow))
    | extend JoinPath = "CreatedUserActed";
let PrivilegedPath =
    AccountCreations
    | join kind=inner BulkCreators on GroupKey, CreationBucket
    | join kind=inner CredentialEvents
        on $left.CreatorKey == $right.ActorKey
    | where KeyTime between
        (CreationTime .. (CreationTime + keyIssuanceWindow))
    | extend JoinPath = "CreatorActed";
union FarmingPath, PrivilegedPath
| summarize
    JoinPaths     = make_set(JoinPath),
    KeyTimes      = make_set(KeyTime, 20),
    CredentialOps = make_set(CredentialOp, 20),
    TargetApps    = make_set(TargetApp, 20)
  by CreationTime, CreatorKey, SourceIP, CreatedUser,
     AccountsCreated
| project
    CreationTime, CreatorKey, SourceIP, CreatedUser,
    AccountsCreated, JoinPaths, KeyTimes,
    CredentialOps, TargetApps
| order by CreationTime desc
```

</div>
