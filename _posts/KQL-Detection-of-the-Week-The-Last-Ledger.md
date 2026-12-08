---
layout: post
title: "KQL Detection of the Week: The Last Ledger"
subtitle: "Nineteen Editions, One Ladder, and Why the Next Fix Belongs Upstream"
date: 2026-12-07
author: DevSecOpsDad
tags:
  - KQL Detection of the Week
  - kql
---

![The Last Ledger](/assets/img/LastLedger/Hero.png)

This is the last KQL Detection of the Week.

No new attacks to cover this week, and no week-at-a-glance table. There's no pipeline output to audit, either. This edition explains what the series was, what it found, and why the right time to stop is the moment the findings stopped being about KQL. If you've been reading since June, thank you. You deserve an ending rather than an empty slot where the next post should be.

The short version: the Daily Detection Engineering Brief pipeline is shutting down, and the weekly articles go with it. The archive stays up and so does the [KQL Library](https://devsecopsdadattack.com/kql-library/). The rest of this post explains why.

<br/>

## 🥇 Act I: A Pipeline Built From Spare Parts

DevSecOpsDadAttack started as a fun experiment in typical DevSecOpsDad fashion: old hardware I had lying around, an n8n instance, and a question. *How much of a threat intel analyst's morning could a pipeline do on its own?*

The first version just read the news. It pulled threat reports, summarized them, and published a daily Threat Intelligence Brief. Then it took the obvious next step: if it can summarize an attack, it can propose a detection for it. By the time DevSecOpsDadAttack.com went live on May 26, 2026, it published both briefs every day. The Detection Engineering Brief turned fresh threat intel into detection candidates: KQL for Sentinel and Defender XDR, ATT&CK mappings, telemetry requirements, triage notes, and a readiness call.

Then came the part that turned into this series. Every Sunday I read the past week's briefs, picked the queries worth arguing with, and wrote down what I'd change and why. The first edition, [Argamal Beaconing](https://devsecopsdadattack.com/2026-06-05-Kql-of-the-Week_-Argamal-Beaconing/), went up on June 5. It was mostly a celebration: out of 23 candidates, two queries were built on primitives worth stealing. One counted *rhythm* instead of volume, and the other detected *absence*. The pipeline was the source material, and the KQL was the subject.

That framing lasted about two months.

![A Pipeline Built From Spare Parts](/assets/img/LastLedger/HumbleBeginnings.png)

<br/>

## 🥈 Act II: The Ladder

Read the archive in order and you can watch the series descend. Each edition found a problem one level beneath the last one, until the next fix no longer fit in a weekly KQL article.

| # | Edition | What it was really about |
|---|---|---|
| 1 | [Argamal Beaconing](https://devsecopsdadattack.com/2026-06-05-Kql-of-the-Week_-Argamal-Beaconing/) | Count the rhythm, not the racket |
| 2 | [Detecting Cloud Logging Suppression](https://devsecopsdadattack.com/2026-06-12-KQL-of-the-Week_-Detecting-Cloud-Logging-Suppression-T1562-008/) | Catch the attacker turning the lights off before the break-in |
| 3 | [The Attack That Stayed Under the Threshold](https://devsecopsdadattack.com/2026-06-19-KQL-of-the-Week_-The-Attack-That-Stayed-Under-the-Threshold/) | Attackers who know your thresholds live just beneath them |
| 4 | [A Name Is a Claim, Not a Fact](https://devsecopsdadattack.com/2026-06-29-KQL-Detection-of-the-Week_-A-Name-Is-a-Claim_-Not-a-Fact/) | Process names and bucket names are assertions, not evidence |
| 5 | [The Login Was Never the Point](https://devsecopsdadattack.com/2026-07-06-KQL-Detection-of-the-Week_-The-Login-Was-Never-the-Point/) | Stolen keys show up where they shouldn't |
| 6 | [Nice Costume, Wrong Address](https://devsecopsdadattack.com/2026-07-13-KQL-Detection-of-the-Week_-Nice-Costume_-Wrong-Address/) | Find the one fact the disguise can't fake |
| 7 | [The Dog That Didn't Bark](https://devsecopsdadattack.com/2026-07-20-KQL-Detection-of-the-Week_-The-Dog-That-Didn%27t-Bark/) | Detect the expected event that never happens |
| 8 | [A Meeting in 2050](https://devsecopsdadattack.com/2026-07-27-KQL-Detection-of-the-Week_-A-Meeting-in-2050-%28Detecting-Project-CAV3RN%27s-Outlook-Calendar-C2-and-DNS-AAAA-Recovery-Channel%29/) | Borrowed infrastructure: your calendar is the C2 |
| 9 | [A Heap of Trouble](https://devsecopsdadattack.com/2026-08-03-KQL-Detection-of-the-Week_-A-Heap-of-Trouble-Detecting-Spring-Boot-Heapdump-Theft-When-the-Exfiltration-Is-a-GET-Request_/) | Borrowed permission, and the fact that you can't detect a read |
| 10 | [Sins of the Grandfather](https://devsecopsdadattack.com/2026-08-12-KQL-Detection-of-the-Week-Sins-of-the-Grandfather/) | Borrowed trust; know how deep your tool's process tree goes |
| 11 | [The Query That Wrote Itself Eight Times](https://devsecopsdadattack.com/2026-08-18-KQL-Detection-of-the-Week-The-Query-That-Wrote-Itself-Eight-Times/) | Automation scales production, not judgment |
| 12 | [The Field That Wasn't There](https://devsecopsdadattack.com/2026-08-26-KQL-Detection-of-the-Week-The-Field-That-Wasnt-There/) | The schema is not the sensor; filter to enrichment |
| 13 | [The String Is Not the Thing](https://devsecopsdadattack.com/2026-09-01-KQL-Detection-of-the-Week-The-String-Is-Not-The-Thing/) | Representation versus meaning |
| 14 | [The Character Is Not the Payload](https://devsecopsdadattack.com/2026-09-08-KQL-Detection-of-the-Week-The-Character-Is-Not-The-Payload/) | Enumeration versus range |
| 15 | [The Stage Is Not the Chain](https://devsecopsdadattack.com/2026-09-14-KQL-Detection-of-the-Week-The-Stage-Is-Not-The-Chain/) | Answering the question one level below the one you have |
| 16 | [The Activity Log Is Not the Activity](https://devsecopsdadattack.com/2026-10-06-KQL-Detection-of-the-Week-The-Activity-Log-Is-Not-The-Activity/) | Does the table record this class of event at all? |
| 17 | [Your Detection Is Looking For a Process That Never Existed](https://devsecopsdadattack.com/2026-11-02-KQL-Detection-of-the-Week-Your-Detection-Is-Looking-For-a-Process-That-Never-Existed/) | The story versus the component that wrote the row |
| 18 | [Two Things Called SharePoint](https://devsecopsdadattack.com/2026-11-12-KQL-Detection-of-the-Week-Two-Things-Called-SharePoint/) | One word in the report, two things in the telemetry |
| 19 | [Lost in Paraphrase](https://devsecopsdadattack.com/2026-12-01-KQL-Detection-of-the-Week-Lost-in-Paraphrase/) | The source said one thing; the brief retold it as another |

![The Ladder - Attack, Query, Pipeline](/assets/img/LastLedger/TheLadder.png)

The first stretch, June through mid-August, is about **the attack**. The queries were often fine, and the interesting part was what the attacker borrowed: your calendar, your permissions, your dependency tree. The fixes were better detection *ideas*.

The middle stretch, late August through September, is about **the query**. The ideas were right, but the KQL asked the wrong question. It filtered on a field that might not exist, compared strings where it should have compared addresses, enumerated characters where it should have checked a range, or detected one stage of a chain. The fixes were better *operators*.

![From Initial Detection to Hardened Query](/assets/img/LastLedger/QueryHardening.png)

The last stretch, October through December, is about **the pipeline**. By then the KQL was rarely the real problem. The table couldn't record the event. The parent process came from the narrative, not the kernel. The word "SharePoint" got resolved to the wrong product. And in the most recent edition, the summary of the source didn't match the source: fourteen of seventeen intelligence contexts said something their source never said.

Notice what the Common Thread sections started doing in that last stretch. They stopped ending with a better query and started ending with a **pipeline change**. October added a telemetry contract. November added a lineage contract. Two Things Called SharePoint added a disambiguation step. Lost in Paraphrase proposed a quote check. Every one of those is a fix to the generator, not to its output.

That's the ladder. Each rung down got closer to the source of the errors. The problem goes deeper than this, into source quality, sensor design, and how you evaluate the model at all, but the pipeline is as far down as this experiment could reach.

<br/>

## 🎖 Honorable Mention: The Quote Check That Won't Ship Here

Last edition ended with four rules: every claim in an intelligence context cites the source passage it came from, verdicts never appear under a source's name, caveats get generated from the final KQL, and "this table can't record that event" means rejected. They're mechanical enough to automate. (One correction to how I sold them, though: see the ledger at the end.)

That was the obvious next upgrade, and I'm not going to build it here.

![The Unfinished Upgrade](/assets/img/LastLedger/UnfinishedUpgrade.png)

Since March, building and improving this kind of pipeline has been my day job. The problems the last few editions kept landing on (contracts, lineage, disambiguation, grounding) are the problems I now work on professionally, and I want to keep a clean line between that work and what I publish here. The next chapter of this engineering problem belongs to my day job, not a side project running on spare hardware. And the experiment has already taught me what I set out to learn.

The series has also done what it set out to do. It started by asking how good a pipeline's detections could be. Nineteen editions later, the answer is that the detections are only as good as the generator, the generator is only as good as the review sitting on top of it, and that review is the part that doesn't scale for free. Once the findings stopped being about KQL and started being about pipeline architecture, the weekly KQL article had reached its end.

<br/>

## 🥊 Bonus Round: One Query to Keep

If this series leaves you with one query, I'd want it to be this one. Not a detection, but the check that runs *before* a detection. It comes out of [The Field That Wasn't There](https://devsecopsdadattack.com/2026-08-26-KQL-Detection-of-the-Week-The-Field-That-Wasnt-There/) and generalizes it: instead of checking the one field you're worried about, it reports how well-populated every column in a table actually is in *your* workspace.

```kql
// How populated is every column in this table, in this workspace?
// Swap the table name; sort ascending to see what your detections can't rely on.
DeviceNetworkEvents
| where Timestamp > ago(1d)
| take 10000
| project Row = pack_all(false)   // false = keep null/empty columns; the count depends on them
| mv-expand kind=array Field = Row
| extend Column = tostring(Field[0]), Value = tostring(Field[1])
| summarize Rows = count(), Populated = countif(isnotempty(Value) and Value !in ("{}", "[]")) by Column
| extend PctPopulated = round(100.0 * Populated / Rows, 1)
| order by PctPopulated asc
```

`pack_all(false)` turns each row into a property bag and keeps the empty columns, which are the whole point here. `mv-expand kind=array` breaks the bag into `[column, value]` pairs. From there it's one `countif()` per column, and empty `{}` and `[]` don't count as populated, so dynamic columns like `AdditionalFields` don't flatter themselves.

A few honest limits. `take` returns whatever rows come back first, not a random sample, so treat a low percentage as a question to investigate, not a verdict. A table with no rows at all returns nothing, not a page of zeroes, so an empty result is itself the finding. And **being populated is a prerequisite for detection, not proof of telemetry quality, correctness, or coverage.** A column can be 100% populated with the wrong thing.

Run it before you deploy a rule that filters on a column. Run it again after an agent upgrade. A column that's 0% populated looks exactly like a quiet week, and that's the failure mode this whole series kept running into, one way or another.

Same note as always: this has been checked against the documented behavior of the operators it uses, not run against live tenant data. Validate it in your own environment.

<br/>

## 🪡 The Common Thread

Back in August, [The Query That Wrote Itself Eight Times](https://devsecopsdadattack.com/2026-08-18-KQL-Detection-of-the-Week-The-Query-That-Wrote-Itself-Eight-Times/) included a line that turned out to be the thesis of the whole series: *automation scales the production of detections. It does not scale the judgment about which ones to keep.*

The pipeline was fast. It turned a morning's reading into a dozen detections before I'd finished my coffee, and on a good day most of them were reasonable. But AI gives you throughput, and throughput works in both directions. A pipeline that writes thirty detections a week also writes thirty detections' worth of assumptions a week: missing fields, borrowed verdicts, the wrong SharePoint. Without someone reading the output, it doesn't make fewer mistakes. It makes them faster, with confident formatting.

That's what the Sunday review was. Every edition was a human reading the machine's work against the evidence, and the drafting ledgers were that review done in public, including when the mistake was mine. Watching that review push further upstream every month is the most useful thing this experiment produced. You start by fixing the output, then you fix the check on the output, and eventually you realize the check belongs inside the generator. At that point it's an engineering problem, not a weekly column.

![Moving Judgment Upstream](/assets/img/LastLedger/Upstream.png)

**Supervise the output until you understand the failures well enough to move the supervision upstream.** That's the lesson I'd take from nineteen editions of this, and it's why I'm stopping here.

<br/>

## What Stays and What Stops

- **Stops:** the Daily Detection Engineering Brief and this weekly series. This is the final edition.
- **Stops:** the daily Threat Intelligence Brief, in its current form. It was a proof of concept running on hardware I had lying around, and it served that purpose. If it comes back, it'll be on infrastructure that suits it better.
- **Stays:** the full archive. Every edition, and the briefs they were built from, remains published.
- **Stays:** the [KQL Library](https://devsecopsdadattack.com/kql-library/). Over a hundred queries, analytics rules, and hunts, each with a note on when to reach for it. It isn't going anywhere.

<br/>

### The last ledger

Every edition published the changes made while drafting it, so the last edition gets one too. This one covers the series itself:

- **A KQL claim went three editions without being checked.** The `coalesce()` explanation was wrong in [Sins of the Grandfather](https://devsecopsdadattack.com/2026-08-12-KQL-Detection-of-the-Week-Sins-of-the-Grandfather/), was repeated in [Two Things Called SharePoint](https://devsecopsdadattack.com/2026-11-12-KQL-Detection-of-the-Week-Two-Things-Called-SharePoint/) (inside a correction, no less), and wasn't caught until [Lost in Paraphrase](https://devsecopsdadattack.com/2026-12-01-KQL-Detection-of-the-Week-Lost-in-Paraphrase/). Once a claim appears in a ledger, it reads as already verified. That's the same trust problem the series kept finding in the pipeline, and the human reviewer had it too.
- **Premises repeated.** At least one first draft turned out, after checking the archive, to be an earlier edition's argument in new clothes. Checking each new premise against the archive became part of the process for exactly that reason.
- **The titles fell into a rut.** Four editions in a row were titled "The X Is Not the Y." Each title fit its edition, but four in a row is a formula. This one deliberately breaks it.
- **The last edition oversold its own fix.** Lost in Paraphrase said the quote check's first rule would have caught all fourteen misquotes. That's only true if something checks that the cited passage actually supports the claim. A real quote attached to an unsupported conclusion is just a better-dressed misquote. A citation field isn't a verifier. It took writing the finale to notice the finale's predecessor made the very mistake it was about.
- **The pipeline wasn't the only thing that improved.** I wrote better KQL in December than in June, and a lot of that came from arguing with the briefs every week. The pipeline was the subject of the series, and it was also a very patient sparring partner.

![The Library Stays Open](/assets/img/LastLedger/TheLibrary.png)

<br/>

Thank you for reading along, week after week. Writing in public every week made me a better detection engineer. I hope reading it did something similar for you.

The KQL Library stays open. Go run that population check.

— Ian

<br/>

---

<br/>

# 📚 Want to go deeper?

Anyone can aggregate threat intel.
Very few teams can prove why they acted—or why they didn't.

The below books are about closing that gap; turning curated signal into defensible decisions across KQL, PowerShell, and the Microsoft security stack.

<br/><br/>

<div style="text-align:center; margin: 2.5em 0;">
  <a href="https://a.co/d/hZ1TVpO" target="_blank" rel="noopener noreferrer">
    <img 
      src="/assets/img/KQL Toolbox Cover.jpg"
      alt="KQL Toolbox: Turning Logs into Decisions in Microsoft Sentinel"
      style="width: 215px; margin: 0 auto; box-shadow: 0 16px 40px rgba(0,0,0,.45); border-radius: 8px;"
    />
  </a>
  <p style="margin-top: 0.75em; font-size: 0.95em; opacity: 0.85;">
    🛠️ <strong>KQL Toolbox:</strong> Turning Logs into Decisions in Microsoft Sentinel
  </p>
</div>

<br/>

<div style="text-align:center; margin: 2.5em 0;">
  <a href="https://a.co/d/ifIo6eT" target="_blank" rel="noopener noreferrer">
    <img 
      src="/assets/img/PowerShell-Cover.jpg"
      alt="PowerShell Toolbox: Hands-On Automation for Auditing and Defense"
      style="width: 215px; margin: 0 auto; box-shadow: 0 16px 40px rgba(0,0,0,.45); border-radius: 8px;"
    />
  </a>
  <p style="margin-top: 0.75em; font-size: 0.95em; opacity: 0.85;">
    🧰 <strong>PowerShell Toolbox:</strong> Hands-On Automation for Auditing and Defense
  </p>
</div>

<br/>

<div style="text-align:center; margin: 2.5em 0;">
  <a href="https://a.co/d/4vveVCI" target="_blank" rel="noopener noreferrer">
    <img 
      src="/assets/img/Ultimate%20XDR%20for%20Full%20Spectrum%20Cyber%20Defense/cover11.jpg"
      alt="Ultimate Microsoft XDR for Full Spectrum Cyber Defense"
      style="max-width: 340px; box-shadow: 0 16px 40px rgba(0,0,0,.45); border-radius: 8px;"
    />
  </a>
  <p style="margin-top: 0.75em; font-size: 0.95em; opacity: 0.85;">
    📖 <strong>Ultimate Microsoft XDR for Full Spectrum Cyber Defense</strong><br/>
    Real-world detections, Sentinel, Defender XDR, and Entra ID — end to end.
  </p>
</div>

<br/>
