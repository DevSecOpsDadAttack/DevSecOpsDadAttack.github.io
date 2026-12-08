---
layout: page
title: Hunt Ascii Smuggling Unicode Tag Block Email Subject
subtitle: "ASCII smuggling and invisible-character obfuscation in inbound email subjects, classified by Unicode code-point range instead of a character list, with hidden tag-block text decoded back to readable ASCII."
permalink: /kql-library/hunting/hunt-ascii-smuggling-unicode-tag-block-email-subject/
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
  <code class="kql-lib-query-file">hunt-ascii-smuggling-unicode-tag-block-email-subject.kql</code>
</div>

<p class="kql-lib-query-longdesc">ASCII smuggling and invisible-character obfuscation in inbound email subjects, classified by Unicode code-point range instead of a character list, with hidden tag-block text decoded back to readable ASCII.</p>

<div class="kql-lib-tags-block">
  <div class="kql-lib-tag-row">
    <span class="kql-lib-tag-label">Tactics</span>
    <a class="kql-lib-tag kql-lib-tag-tactic" href="{{ '/kql-library/tag/defense-evasion/' | relative_url }}">Defense Evasion</a>
  </div>
  <div class="kql-lib-tag-row">
    <span class="kql-lib-tag-label">Techniques</span>
    <a class="kql-lib-tag kql-lib-tag-technique" href="{{ '/kql-library/tag/t1027/' | relative_url }}">T1027</a>
  </div>
  <div class="kql-lib-tag-row">
    <span class="kql-lib-tag-label">Platforms</span>
    <a class="kql-lib-tag kql-lib-tag-platform" href="{{ '/kql-library/tag/office-365/' | relative_url }}">Office 365</a>
  </div>
  <div class="kql-lib-tag-row">
    <span class="kql-lib-tag-label">Data</span>
    <a class="kql-lib-tag kql-lib-tag-data" href="{{ '/kql-library/tag/officeactivity/' | relative_url }}">OfficeActivity</a>
  </div>
  <div class="kql-lib-tag-row">
    <span class="kql-lib-tag-label">Deep Dive</span>
    <a class="kql-lib-tag kql-lib-tag-deepdive" href="{{ '/kql-library/tag/deep-dive/' | relative_url }}"><i class="fas fa-bolt" aria-hidden="true"></i>&nbsp;Deep Dive</a>
</div>
<div class="kql-lib-query-actions">
  <a class="kql-lib-deep-dive-btn" href="https://devsecopsdadattack.com/2026-09-08-KQL-Detection-of-the-Week-The-Character-Is-Not-The-Payload/" target="_blank" rel="noopener">
    <i class="fas fa-bolt" aria-hidden="true"></i>&nbsp;Deep Dive
  </a>
  <button type="button" class="kql-lib-copy-btn" data-copy-target="kql-code-hunt-ascii-smuggling-unicode-tag-block-email-subject">
    <i class="far fa-copy" aria-hidden="true"></i>&nbsp;Copy query
  </button>
  <a class="kql-lib-download-btn" href="{{ '/assets/kql/hunting/hunt-ascii-smuggling-unicode-tag-block-email-subject.kql' | relative_url }}" download="hunt-ascii-smuggling-unicode-tag-block-email-subject.kql">
    <i class="fas fa-download" aria-hidden="true"></i>&nbsp;Download .kql
  </a>
</div>

<div id="kql-code-hunt-ascii-smuggling-unicode-tag-block-email-subject" markdown="1">

```kusto
// Author: Ian D. Hanley (DevSecOpsDad) | linkedin.com/in/ianhanley | devsecopsdad.com | devsecopsdadattack.com
// ASCII smuggling and invisible-character obfuscation in inbound email subjects, classified by Unicode
// code-point range instead of a character list, with hidden tag-block text decoded back to readable
// ASCII.
// Source: KQL Detection of the Week: The Character Is Not the Payload (2026-09-08) — https://devsecopsdadattack.com/2026-09-08-KQL-Detection-of-the-Week-The-Character-Is-Not-The-Payload/
// Tactics: Defense Evasion
// Techniques: T1027
// Platforms: Office 365
// Data: OfficeActivity

let lookback = 1d;
// ============================================================
// INVISIBLE / FORMATTING CODEPOINT RANGES.
//
// The three briefs enumerated code points as strings. This
// query enumerates them as integer ranges. Every value below
// is a range boundary, not a literal — the query never has
// to type an invisible character or a supplementary-plane
// escape, which is the whole reason the tag block is
// reachable here and was not reachable in the source queries.
//
// TagBlockLow/TagBlockHigh are the payload-bearing range
// (U+E0000–U+E007F). Everything else is either invisible in
// most fonts, a formatting override, or a zero-width joiner
// commonly abused for kerning-based obfuscation.
// ============================================================
let TagBlockLow  = tolong(0xE0000);
let TagBlockHigh = tolong(0xE007F);
// ============================================================
// STEP 1: BASE SET.
//
// OfficeActivity Subject is the layer this article's fixes
// address, and — see VALIDATION below — it's also the only
// layer reachable through advanced hunting at all. Neither
// OfficeActivity nor EmailEvents exposes body text in the
// advanced hunting schema, so there's no CTE swap that gets
// this fold running against the body the campaign actually
// uses. Keeping the subject query self-contained here so it
// can ship on its own merits rather than waiting on a body
// layer that isn't queryable this way.
// ============================================================
let SubjectRows =
    OfficeActivity
    | where TimeGenerated >= ago(lookback)
    | where OfficeWorkload == "Exchange"
    | where RecordType in ("ExchangeItem", "ExchangeItemGroup")
    | where Operation in ("MessageReceived", "MessageBind", "Create", "Send")
    // Subject isn't in OfficeActivity's documented schema. column_ifexists()
    // keeps the query compiling where it's absent; run the validation query
    // from the article to see whether your tenant populates it.
    | extend Subject = tostring(column_ifexists("Subject", ""))
    | where isnotempty(Subject)
    | project TimeGenerated, MailboxOwnerUPN, UserId, ClientIP,
              SenderMailFromAddress = coalesce(
                  column_ifexists("SenderMailFromAddress", ""),
                  column_ifexists("SenderAddress", "")),
              RecipientEmailAddress = coalesce(
                  column_ifexists("RecipientEmailAddress", ""),
                  column_ifexists("RecipientAddress", "")),
              InternetMessageId = column_ifexists("InternetMessageId", ""),
              Operation, Subject;
// ============================================================
// STEP 2: STRING → CODEPOINTS.
//
// unicode_codepoints_from_string returns a dynamic array of
// long values, one per character. From here on "is this an
// invisible character?" is an integer comparison, not a
// substring search. SubjectLength is preserved for the ratio
// in STEP 4 — three tag characters in a two-word subject is
// a different signal from three in a marketing newsletter.
// ============================================================
let Codepoints =
    SubjectRows
    | extend Codepoints = unicode_codepoints_from_string(Subject)
    | extend SubjectLength = array_length(Codepoints)
    | mv-expand with_itemindex = Position Codepoint = Codepoints to typeof(long);
// ============================================================
// STEP 3: RANGE-BASED CLASSIFICATION.
//
// Five bins covering the invisible-Unicode surface that
// matters for smuggling. Each is arithmetic, not a string
// list, so extending coverage is a range edit. The tag block
// bin is the one none of the three source queries could reach.
// ============================================================
let Classified =
    Codepoints
    | extend InvisibleClass = case(
          Codepoint between (TagBlockLow .. TagBlockHigh),   "TagBlock",
          Codepoint between (tolong(0x200B) .. tolong(0x200F)), "ZeroWidthOrBidi",
          Codepoint between (tolong(0x2060) .. tolong(0x206F)), "InvisibleOperators",
          Codepoint between (tolong(0xFE00) .. tolong(0xFE0F)), "VariationSelector",
          Codepoint in (tolong(0x00AD), tolong(0xFEFF),
                        tolong(0x180E), tolong(0x2028),
                        tolong(0x2029)),                     "OtherInvisible",
                                                             "Visible")
    // Only carry rows we care about downstream. This drops
    // the "Visible" bulk before aggregation, which is where
    // the mv-expand gets expensive.
    | where InvisibleClass != "Visible";
// ============================================================
// STEP 4: AGGREGATE + DECODE.
//
// THE LINE THAT DOES THE WORK: DecodedTagAscii.
// For every codepoint that fell in the tag block, subtract
// the block base (0xE0000) to recover the ASCII byte the
// attacker encoded. Feed the resulting array to
// unicode_codepoints_to_string() and you have the payload
// back as plain text — the same thing the LLM or downstream
// parser would have seen.
//
// The serialize + order by is not cosmetic: make_list() does
// not guarantee input-order preservation, and a scrambled
// tag-byte list decodes to noise instead of a payload. See
// the bonus round at the end of the article for the mechanic.
// ============================================================
Classified
| serialize
| order by TimeGenerated asc, InternetMessageId asc, Position asc
| summarize
    InvisibleCount       = count(),
    TagBlockCount        = countif(InvisibleClass == "TagBlock"),
    DistinctClasses      = dcount(InvisibleClass),
    ClassesSeen          = make_set(InvisibleClass),
    TagAsciiBytes        = make_list_if(Codepoint - TagBlockLow,
                                        InvisibleClass == "TagBlock")
    by TimeGenerated, MailboxOwnerUPN, UserId, ClientIP,
       SenderMailFromAddress, RecipientEmailAddress,
       InternetMessageId, Operation, Subject, SubjectLength
| extend DecodedTagAscii = iff(TagBlockCount > 0,
                               unicode_codepoints_to_string(TagAsciiBytes),
                               "")
| extend InvisibleRatio  = todouble(InvisibleCount) / todouble(SubjectLength)
// ============================================================
// STEP 5: VERDICT.
//
// Tag-block characters are a finding on their own — no
// legitimate email subject contains U+E0000–U+E007F. The
// non-tag classes need a threshold because BOM, ZWJ, and
// soft hyphens appear in legitimate marketing and
// multilingual mail; the ratio is the discriminant.
// ============================================================
| extend Verdict = case(
      TagBlockCount > 0,                            "TagBlockSmuggling",
      InvisibleCount >= 5 and InvisibleRatio > 0.1, "HighDensityInvisible",
      DistinctClasses >= 3,                         "MixedInvisibleClasses",
                                                    "LowDensityInvisible")
| where Verdict != "LowDensityInvisible"
| project TimeGenerated, Verdict, TagBlockCount, InvisibleCount,
          InvisibleRatio, ClassesSeen, DecodedTagAscii,
          SenderMailFromAddress, RecipientEmailAddress,
          MailboxOwnerUPN, Subject, InternetMessageId, Operation
| order by TimeGenerated desc
```

</div>
