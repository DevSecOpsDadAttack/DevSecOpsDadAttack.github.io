---
layout: page
title: Detect Password Spray Then Primary Auth Success
subtitle: "Password spray against Entra ID followed by sign-ins that got past primary authentication, bucketed by what the result codes actually mean and joined on the account rather than the rotating IP."
permalink: /kql-library/analytics-rules/detect-password-spray-then-primary-auth-success/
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
  <code class="kql-lib-query-file">detect-password-spray-then-primary-auth-success.kql</code>
</div>

<p class="kql-lib-query-longdesc">Password spray against Entra ID followed by sign-ins that got past primary authentication, bucketed by what the result codes actually mean and joined on the account rather than the rotating IP.</p>

<div class="kql-lib-tags-block">
  <div class="kql-lib-tag-row">
    <span class="kql-lib-tag-label">Tactics</span>
    <a class="kql-lib-tag kql-lib-tag-tactic" href="{{ '/kql-library/tag/credential-access/' | relative_url }}">Credential Access</a>
    <a class="kql-lib-tag kql-lib-tag-tactic" href="{{ '/kql-library/tag/initial-access/' | relative_url }}">Initial Access</a>
  </div>
  <div class="kql-lib-tag-row">
    <span class="kql-lib-tag-label">Techniques</span>
    <a class="kql-lib-tag kql-lib-tag-technique" href="{{ '/kql-library/tag/t1110-003/' | relative_url }}">T1110.003</a>
    <a class="kql-lib-tag kql-lib-tag-technique" href="{{ '/kql-library/tag/t1078-004/' | relative_url }}">T1078.004</a>
  </div>
  <div class="kql-lib-tag-row">
    <span class="kql-lib-tag-label">Platforms</span>
    <a class="kql-lib-tag kql-lib-tag-platform" href="{{ '/kql-library/tag/azure-ad/' | relative_url }}">Azure AD</a>
  </div>
  <div class="kql-lib-tag-row">
    <span class="kql-lib-tag-label">Data</span>
    <a class="kql-lib-tag kql-lib-tag-data" href="{{ '/kql-library/tag/signinlogs/' | relative_url }}">SigninLogs</a>
  </div>
  <div class="kql-lib-tag-row">
    <span class="kql-lib-tag-label">Deep Dive</span>
    <a class="kql-lib-tag kql-lib-tag-deepdive" href="{{ '/kql-library/tag/deep-dive/' | relative_url }}"><i class="fas fa-bolt" aria-hidden="true"></i>&nbsp;Deep Dive</a>
</div>
<div class="kql-lib-query-actions">
  <a class="kql-lib-deep-dive-btn" href="https://devsecopsdadattack.com/2026-12-01-KQL-Detection-of-the-Week-Lost-in-Paraphrase/" target="_blank" rel="noopener">
    <i class="fas fa-bolt" aria-hidden="true"></i>&nbsp;Deep Dive
  </a>
  <button type="button" class="kql-lib-copy-btn" data-copy-target="kql-code-detect-password-spray-then-primary-auth-success">
    <i class="far fa-copy" aria-hidden="true"></i>&nbsp;Copy query
  </button>
  <a class="kql-lib-download-btn" href="{{ '/assets/kql/analytics-rules/detect-password-spray-then-primary-auth-success.kql' | relative_url }}" download="detect-password-spray-then-primary-auth-success.kql">
    <i class="fas fa-download" aria-hidden="true"></i>&nbsp;Download .kql
  </a>
</div>

<div id="kql-code-detect-password-spray-then-primary-auth-success" markdown="1">

```kusto
// Author: Ian D. Hanley (DevSecOpsDad) | linkedin.com/in/ianhanley | devsecopsdad.com | devsecopsdadattack.com
// Password spray against Entra ID followed by sign-ins that got past primary authentication, bucketed
// by what the result codes actually mean and joined on the account rather than the rotating IP.
// Source: KQL Detection of the Week: Lost in Paraphrase (2026-12-01) — https://devsecopsdadattack.com/2026-12-01-KQL-Detection-of-the-Week-Lost-in-Paraphrase/
// Tactics: Credential Access, Initial Access
// Techniques: T1110.003, T1078.004
// Platforms: Azure AD
// Data: SigninLogs

let DetectionStart  = ago(1d);
let BaselineStart   = ago(15d);
let HitWindow       = 12h;  // how long after the last miss a hit still counts
let MinSprayBreadth = 5;    // a source must miss against this many accounts to count as a sprayer
let MinMissSources  = 3;    // OR an account must be missed from this many sources
// ResultType is a string in SigninLogs. Compare it to strings.
// The guess was WRONG, or the account doesn't exist.
let PasswordMiss = dynamic(["50126", "50034"]);
// The sign-in got PAST primary authentication and was then stopped or
// interrupted: MFA required, MFA registration required, MFA not
// completed, Conditional Access (enforced after first-factor
// authentication), an external challenge, an expired password.
// What satisfied the primary step is in AuthenticationDetails, read below.
let PostPrimaryAuthInterrupt = dynamic(["50074", "50076", "50072", "50079", "500121", "53003", "50158", "50055"]);
let Recent =
    SigninLogs
    | where TimeGenerated >= DetectionStart
    | where isnotempty(UserPrincipalName) and isnotempty(IPAddress)
    | extend UPN = tolower(UserPrincipalName)
    | extend Outcome = case(
          ResultType == "0",                        "Success",
          ResultType in (PostPrimaryAuthInterrupt), "PostPrimaryAuthInterrupt",
          ResultType in (PasswordMiss),             "PasswordMiss",
                                                    "Other")
    // "Other" includes 50140 and the rest of the interrupts that
    // inflate a != 0 count without saying anything about the account.
    | where Outcome != "Other"
    | project TimeGenerated, UPN, IPAddress, ResultType, Outcome, AppDisplayName,
              UserAgent, AuthenticationDetails;
// ============================================================
// STAGE 1: WHO WAS SPRAYED, AND FROM WHEN.
// ============================================================
let SpraySources =
    Recent
    | where Outcome == "PasswordMiss"
    | summarize SprayBreadth = dcount(UPN) by IPAddress
    | where SprayBreadth >= MinSprayBreadth;
let MissesByOrigin =
    Recent
    | where Outcome == "PasswordMiss"
    | lookup kind=leftouter SpraySources on IPAddress
    | summarize
        FirstMissFromIP = min(TimeGenerated),
        LastMissFromIP  = max(TimeGenerated),
        MissCount       = count(),
        SprayerMisses   = countif(isnotnull(SprayBreadth))
      by UPN, IPAddress;
let Targeted =
    MissesByOrigin
    | summarize
        FirstMiss          = min(FirstMissFromIP),
        LastMiss           = max(LastMissFromIP),
        Misses             = sum(MissCount),
        MissSources        = count(),
        MissesFromSprayers = sum(SprayerMisses),
        // Path 1: the first miss that came FROM a spray source. The
        // user's own typo earlier in the day doesn't start the clock.
        SprayEvidenceAt    = minif(FirstMissFromIP, SprayerMisses > 0),
        SourceArrivals     = make_list(FirstMissFromIP),
        SampleMissIPs      = make_set(IPAddress, 10)
      by UPN
    // Path 2: the moment the Nth distinct source first missed. Before
    // that moment, there was no rotation to see.
    | extend RotationEvidenceAt = iff(MissSources >= MinMissSources,
          todatetime(array_sort_asc(SourceArrivals)[MinMissSources - 1]), datetime(null))
    | extend EvidenceAt = case(
          isnull(SprayEvidenceAt),              RotationEvidenceAt,
          isnull(RotationEvidenceAt),           SprayEvidenceAt,
          SprayEvidenceAt < RotationEvidenceAt, SprayEvidenceAt,
                                                RotationEvidenceAt)
    | where isnotnull(EvidenceAt)
    | project-away SourceArrivals;
// Where each account normally signs in successfully from.
let KnownOrigins =
    SigninLogs
    | where TimeGenerated between (BaselineStart .. DetectionStart)
    | where ResultType == "0"
    | extend UPN = tolower(UserPrincipalName)
    | distinct UPN, IPAddress;
// ============================================================
// STAGE 2: PAST PRIMARY AUTHENTICATION, AFTER THE SPRAY STARTED.
// Joined on the ACCOUNT, not the IP. An agent that rotates after
// being blocked will land its hit from somewhere new.
// ============================================================
let Hits =
    Recent
    | where Outcome in ("Success", "PostPrimaryAuthInterrupt")
    | join kind=inner (Targeted | project UPN, EvidenceAt, LastMiss) on UPN
    | where TimeGenerated between (EvidenceAt .. (LastMiss + HitWindow))
    | join kind=leftanti KnownOrigins on UPN, IPAddress
    // What satisfied primary authentication? Only a successful Password
    // step lets the verdict say anything about the password.
    | extend AuthSteps = todynamic(AuthenticationDetails)
    | mv-apply Step = AuthSteps on (
          summarize PasswordSteps = countif(tostring(Step.authenticationMethod) =~ "Password"
                                            and tobool(Step.succeeded))
      )
    | lookup kind=leftouter SpraySources on IPAddress
    | summarize
        FirstHit             = min(TimeGenerated),
        Successes            = countif(Outcome == "Success"),
        PasswordVerifiedHits = countif(Outcome == "PostPrimaryAuthInterrupt" and PasswordSteps > 0),
        MfaNotCompleted      = countif(ResultType == "500121"),
        Interrupts           = countif(Outcome == "PostPrimaryAuthInterrupt"),
        HitCodes             = make_set(ResultType, 10),
        HitIPs               = make_set(IPAddress, 10),
        HitsFromSprayers     = countif(isnotnull(SprayBreadth)),
        Apps                 = make_set(AppDisplayName, 10),
        // Context, not a filter: ARTEX's default user agents, which
        // Microsoft notes are often changed to evade simple rules.
        DefaultArtexUA       = countif(UserAgent has_any ("artex-enrich", "norma"))
      by UPN;
// ============================================================
// THE VERDICT.
// Each name says what the rows show, and no more.
// ============================================================
Hits
| lookup kind=inner Targeted on UPN
| extend MinutesFromEvidence = datetime_diff('minute', FirstHit, EvidenceAt)
| extend Verdict = case(
      Successes > 0,            "SprayedThenSignedInFromNewOrigin",
      PasswordVerifiedHits > 0, "SprayedThenPasswordVerifiedThenInterrupted",
      MfaNotCompleted > 0,      "SprayedThenMFANotCompleted",
                                "SprayedThenAuthControlInterrupted")
| extend Severity = case(
      Verdict == "SprayedThenSignedInFromNewOrigin",           1,
      Verdict == "SprayedThenPasswordVerifiedThenInterrupted", 1,
      Verdict == "SprayedThenMFANotCompleted",                 2,
                                                               3)
| project
    Severity, Verdict, UPN, EvidenceAt, FirstHit, MinutesFromEvidence,
    HitCodes, HitIPs, HitsFromSprayers, Misses, MissSources, MissesFromSprayers,
    SampleMissIPs, Successes, PasswordVerifiedHits, MfaNotCompleted, Interrupts, Apps, DefaultArtexUA
| order by Severity asc, FirstHit desc
```

</div>
