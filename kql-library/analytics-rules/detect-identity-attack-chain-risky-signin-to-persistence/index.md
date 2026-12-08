---
layout: page
title: Detect Identity Attack Chain Risky Signin To Persistence
subtitle: "Identity attack chain scored as one row per user: a risky sign-in, then MFA/passkey registration, app consent and SharePoint access that follow it. Severity from how many branches the user reached, not three separate alerts."
permalink: /kql-library/analytics-rules/detect-identity-attack-chain-risky-signin-to-persistence/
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
  <code class="kql-lib-query-file">detect-identity-attack-chain-risky-signin-to-persistence.kql</code>
</div>

<p class="kql-lib-query-longdesc">Identity attack chain scored as one row per user: a risky sign-in, then MFA/passkey registration, app consent and SharePoint access that follow it. Severity from how many branches the user reached, not three separate alerts.</p>

<div class="kql-lib-tags-block">
  <div class="kql-lib-tag-row">
    <span class="kql-lib-tag-label">Tactics</span>
    <a class="kql-lib-tag kql-lib-tag-tactic" href="{{ '/kql-library/tag/persistence/' | relative_url }}">Persistence</a>
    <a class="kql-lib-tag kql-lib-tag-tactic" href="{{ '/kql-library/tag/discovery/' | relative_url }}">Discovery</a>
    <a class="kql-lib-tag kql-lib-tag-tactic" href="{{ '/kql-library/tag/collection/' | relative_url }}">Collection</a>
  </div>
  <div class="kql-lib-tag-row">
    <span class="kql-lib-tag-label">Techniques</span>
    <a class="kql-lib-tag kql-lib-tag-technique" href="{{ '/kql-library/tag/t1098-001/' | relative_url }}">T1098.001</a>
    <a class="kql-lib-tag kql-lib-tag-technique" href="{{ '/kql-library/tag/t1087-004/' | relative_url }}">T1087.004</a>
    <a class="kql-lib-tag kql-lib-tag-technique" href="{{ '/kql-library/tag/t1213-002/' | relative_url }}">T1213.002</a>
  </div>
  <div class="kql-lib-tag-row">
    <span class="kql-lib-tag-label">Platforms</span>
    <a class="kql-lib-tag kql-lib-tag-platform" href="{{ '/kql-library/tag/azure-ad/' | relative_url }}">Azure AD</a>
    <a class="kql-lib-tag kql-lib-tag-platform" href="{{ '/kql-library/tag/office-365/' | relative_url }}">Office 365</a>
  </div>
  <div class="kql-lib-tag-row">
    <span class="kql-lib-tag-label">Data</span>
    <a class="kql-lib-tag kql-lib-tag-data" href="{{ '/kql-library/tag/signinlogs/' | relative_url }}">SigninLogs</a>
    <a class="kql-lib-tag kql-lib-tag-data" href="{{ '/kql-library/tag/auditlogs/' | relative_url }}">AuditLogs</a>
    <a class="kql-lib-tag kql-lib-tag-data" href="{{ '/kql-library/tag/officeactivity/' | relative_url }}">OfficeActivity</a>
  </div>
  <div class="kql-lib-tag-row">
    <span class="kql-lib-tag-label">Deep Dive</span>
    <a class="kql-lib-tag kql-lib-tag-deepdive" href="{{ '/kql-library/tag/deep-dive/' | relative_url }}"><i class="fas fa-bolt" aria-hidden="true"></i>&nbsp;Deep Dive</a>
</div>
<div class="kql-lib-query-actions">
  <a class="kql-lib-deep-dive-btn" href="https://devsecopsdadattack.com/2026-09-14-KQL-Detection-of-the-Week-The-Stage-Is-Not-The-Chain/" target="_blank" rel="noopener">
    <i class="fas fa-bolt" aria-hidden="true"></i>&nbsp;Deep Dive
  </a>
  <button type="button" class="kql-lib-copy-btn" data-copy-target="kql-code-detect-identity-attack-chain-risky-signin-to-persistence">
    <i class="far fa-copy" aria-hidden="true"></i>&nbsp;Copy query
  </button>
  <a class="kql-lib-download-btn" href="{{ '/assets/kql/analytics-rules/detect-identity-attack-chain-risky-signin-to-persistence.kql' | relative_url }}" download="detect-identity-attack-chain-risky-signin-to-persistence.kql">
    <i class="fas fa-download" aria-hidden="true"></i>&nbsp;Download .kql
  </a>
</div>

<div id="kql-code-detect-identity-attack-chain-risky-signin-to-persistence" markdown="1">

```kusto
// Author: Ian D. Hanley (DevSecOpsDad) | linkedin.com/in/ianhanley | devsecopsdad.com | devsecopsdadattack.com
// Identity attack chain scored as one row per user: a risky sign-in, then MFA/passkey registration,
// app consent and SharePoint access that follow it. Severity from how many branches the user reached,
// not three separate alerts.
// Source: KQL Detection of the Week: The Stage Is Not the Chain (2026-09-14) — https://devsecopsdadattack.com/2026-09-14-KQL-Detection-of-the-Week-The-Stage-Is-Not-The-Chain/
// Tactics: Persistence, Discovery, Collection
// Techniques: T1098.001, T1087.004, T1213.002
// Platforms: Azure AD, Office 365
// Data: SigninLogs, AuditLogs, OfficeActivity

let lookback = 2d;
// ============================================================
// STAGE 1: RISKY SIGN-IN — the anchor.
//
// arg_max picks the highest-severity event per user instead of
// max(), because max() on risk-level strings is lexicographic
// and 'medium' > 'high' — see the bonus round.
// ============================================================
let RiskySignIns =
    SigninLogs
    | where TimeGenerated >= ago(lookback)
    | where RiskLevelDuringSignIn in ('high', 'medium')
    | where ResultType == '0'
    | extend RiskOrdinal = case(
          RiskLevelDuringSignIn == "high",   2,
          RiskLevelDuringSignIn == "medium", 1,
                                             0)
    | summarize arg_max(RiskOrdinal, TimeGenerated, IPAddress,
                         RiskLevelDuringSignIn, AppDisplayName,
                         UserAgent)
               by UserPrincipalName
    | project
        NormalizedUPN   = tolower(UserPrincipalName),
        SignInTime      = TimeGenerated,
        SignInIP        = IPAddress,
        SignInRiskLevel = RiskLevelDuringSignIn,
        SignInApp       = AppDisplayName;
// ============================================================
// STAGE CTEs — NOT PRE-COLLAPSED BY IDENTITY.
//
// Each downstream stage retains all candidate events — or,
// for bulk access, all qualifying behavioral windows — until
// correlation with the anchor sign-in. The time-window
// constraint is applied AFTER correlating with the anchor,
// not before. This matters: pre-collapsing first (e.g.
// min(MFATime) across the entire lookback) can select a
// legitimate event from yesterday instead of the attacker's
// event from today, and the time filter then rejects the
// row — silently dropping the identity instead of reporting
// it at a lower chain score.
//
// The principle: correlate → constrain → collapse.
// ============================================================
let RegistrationWindow = 60m;
let MFAOperations = dynamic([
    'User registered security info',
    'User registered all required security info',
    'Admin registered security info for user',
    'User changed default security info',
    'User deleted security info'
]);
let MFARaw =
    AuditLogs
    | where TimeGenerated >= ago(lookback)
    | where Category in ('UserManagement', 'Authentication')
    | where OperationName in (MFAOperations)
    | extend NormalizedUPN = tolower(coalesce(
          tostring(TargetResources[0].userPrincipalName),
          tostring(InitiatedBy.user.userPrincipalName)))
    | where isnotempty(NormalizedUPN)
    | extend MFARegistrationIP = tostring(InitiatedBy.user.ipAddress)
    | project MFATime = TimeGenerated, NormalizedUPN,
             MFAOperation = OperationName, MFARegistrationIP;
let BulkAccessThreshold = 50;
let BulkAccessWindow    = 30m;
let TargetOperations = dynamic([
    'FileDownloaded', 'FileAccessed', 'FileSyncDownloadedFull',
    'MailItemsAccessed', 'FileAccessedExtended'
]);
let BulkRaw =
    OfficeActivity
    | where TimeGenerated >= ago(lookback)
    | where OfficeWorkload in ('SharePoint', 'OneDrive', 'Exchange')
    | where Operation in (TargetOperations)
    | where ResultStatus =~ 'Succeeded'
    | extend NormalizedUPN = tolower(UserId)
    | summarize
        AccessCount       = count(),
        EarliestAccess    = min(TimeGenerated),
        LatestAccess      = max(TimeGenerated),
        WorkloadsAccessed = make_set(OfficeWorkload),
        UniqueClientIPs   = dcount(ClientIP),
        ClientIPList      = make_set(ClientIP, 10)
      by NormalizedUPN, bin(TimeGenerated, BulkAccessWindow)
    | where AccessCount >= BulkAccessThreshold;
let GraphRaw =
    SigninLogs
    | where TimeGenerated >= ago(lookback)
    | where ResourceDisplayName =~ 'Microsoft Graph'
    | where ResultType == '0'
    | extend NormalizedUPN = tolower(UserPrincipalName)
    | project GraphTime = TimeGenerated, NormalizedUPN,
             GraphApp = AppDisplayName, GraphIP = IPAddress;
// ============================================================
// CORRELATE → CONSTRAIN → COLLAPSE.
//
// Each stage is joined to the anchor FIRST, then filtered by
// the time window, then collapsed to one row per identity.
// arg_min picks the earliest qualifying MFA event so that the
// timestamp, operation, and IP describe ONE coherent event.
// arg_max picks the highest-volume qualifying bulk-access bin.
// Graph events are aggregated to first/last/count after the
// time filter has excluded pre-sign-in activity.
//
// Because the constraint happens BEFORE the collapse, a
// legitimate MFA change from yesterday is excluded by the
// time window — not selected by a blind min() and then
// rejected, which would drop the identity entirely.
// ============================================================
let BulkCorrelationWindow  = 2h;
let GraphCorrelationWindow = 24h;
let CorrelatedMFA =
    RiskySignIns
    | join kind=inner MFARaw on NormalizedUPN
    | where MFATime between (SignInTime .. (SignInTime + RegistrationWindow))
    | summarize arg_min(MFATime, MFAOperation, MFARegistrationIP)
               by NormalizedUPN;
let CorrelatedBulk =
    RiskySignIns
    | join kind=inner BulkRaw on NormalizedUPN
    | where EarliestAccess between
        (SignInTime .. (SignInTime + BulkCorrelationWindow))
    | summarize arg_max(AccessCount, EarliestAccess, LatestAccess,
                         WorkloadsAccessed, UniqueClientIPs,
                         ClientIPList)
               by NormalizedUPN;
let CorrelatedGraph =
    RiskySignIns
    | join kind=inner GraphRaw on NormalizedUPN
    | where GraphTime between
        (SignInTime .. (SignInTime + GraphCorrelationWindow))
    | summarize
        GraphFirstSeen   = min(GraphTime),
        GraphLastSeen    = max(GraphTime),
        GraphSignInCount = count(),
        GraphApps        = make_set(GraphApp, 10),
        GraphIPs         = make_set(GraphIP, 10)
      by NormalizedUPN;
// ============================================================
// THE CHAIN.
//
// Three leftouter joins, no row multiplication — each
// Correlated* CTE is already one row per identity.
// ============================================================
RiskySignIns
| join kind=leftouter CorrelatedMFA   on NormalizedUPN
| join kind=leftouter CorrelatedBulk  on NormalizedUPN
| join kind=leftouter CorrelatedGraph on NormalizedUPN
// ============================================================
// THE VERDICT — the lines that do the work.
//
// The attack is a DAG, not a pipeline:
//
//   Risky sign-in
//         ↓
//   MFA persistence
//      ↙       ↘
//   Bulk        Graph
//   access      recon
//
// Boolean flags preserve that shape. ChainScore counts how
// many post-persistence activities fired. Verdict names the
// combination. "The verdict is the finding. Everything else
// is evidence."
// ============================================================
| extend HasPersistence = isnotempty(MFATime)
| extend HasBulkAccess  = isnotempty(EarliestAccess)
| extend HasGraphRecon  = isnotempty(GraphFirstSeen)
| extend ChainScore = toint(HasPersistence)
                    + toint(HasBulkAccess)
                    + toint(HasGraphRecon)
| extend Verdict = case(
      HasPersistence and HasBulkAccess and HasGraphRecon,
          "FullChain",
      HasPersistence and HasBulkAccess,
          "PersistenceAndExfiltration",
      HasPersistence and HasGraphRecon,
          "PersistenceAndRecon",
      HasPersistence,
          "PersistenceOnly",
          "RiskySignInOnly")
| where HasPersistence
| project
    SignInTime, SignInIP, SignInRiskLevel,
    MFATime, MFAOperation, MFARegistrationIP,
    EarliestAccess, LatestAccess, AccessCount,
    WorkloadsAccessed, UniqueClientIPs, ClientIPList,
    GraphFirstSeen, GraphLastSeen, GraphSignInCount,
    GraphApps, GraphIPs,
    HasPersistence, HasBulkAccess, HasGraphRecon,
    ChainScore, Verdict, NormalizedUPN
| order by ChainScore desc, SignInTime desc
```

</div>
