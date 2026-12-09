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

No new attacks to cover this week, and no week-at-a-glance table. There's no pipeline output to audit, either. This edition explains what the series was, what it found, and why the right time to stop is when KQL stopped being the subject and became the vehicle. If you've been reading since June, thank you. You deserve an ending rather than an empty slot where the next post should be.

The short version: the Daily Detection Engineering Brief pipeline is shutting down, and the weekly articles go with it. The archive stays up and so does the [KQL Library](https://devsecopsdadattack.com/kql-library/). The rest of this post explains why.

<br/>

## 🥇 Act I: A Pipeline Built From Spare Parts

DevSecOpsDadAttack started as a fun experiment in typical DevSecOpsDad fashion: old hardware I had lying around, an n8n instance, and a question. *[How much of a threat intel analyst's morning could a pipeline do on its own?](https://www.hanley.cloud/2026-04-28-From-RSS-Noise-to-CISO-Signal-Automating-Cyber-Threat-Intelligence-That-Actually-Matters/)* 

The first version just read the news. It pulled threat reports, summarized them, and published a daily Threat Intelligence Brief. Then it took the obvious next step: if it can summarize an attack, it can propose a detection for it. By the time DevSecOpsDadAttack.com went live on May 26, 2026, it published both briefs every day. The Detection Engineering Brief turned fresh threat intel into detection candidates: KQL for Sentinel and Defender XDR, ATT&CK mappings, telemetry requirements, triage notes, and a readiness call.

That opening question had a trap in it, and it took me a while to see it. An analyst's morning has two parts. One is the reading: pulling the reports, extracting the technique, mapping it to ATT&CK, sketching the query. The other is the judgment: deciding whether that query belongs anywhere near production, whether the table it reads actually records the event, whether the report said what the summary says it said. The first part automates beautifully. The second part is what makes the first part worth anything. The pipeline was built to answer the question about the reading. The series ended up being about the judgment.

Then came the part that turned into this series. Every Sunday I read the past week's briefs, picked the queries worth arguing with, and wrote down what I'd change and why. The first edition, [Argamal Beaconing](https://devsecopsdadattack.com/2026-06-05-Kql-of-the-Week_-Argamal-Beaconing/), went up on June 5. It was mostly a celebration: out of 23 candidates, two queries were built on primitives worth stealing. One counted *rhythm* instead of volume, and the other detected *absence*. The pipeline was the source material, and the KQL was the subject.

Looking back, those early editions graded the pipeline on a curve. The question each Sunday was "is there a good idea in here?" With twenty to thirty candidates a week, the answer was almost always yes. That's a fair test for a proof of concept, and the pipeline passed it. It's the wrong test for something you'd let near a production SIEM. There, the question isn't whether a good detection exists somewhere in the pile. It's whether each one that ships deserves to. A proof of concept has to work some of the time. A production system has to be trustworthy every time it claims to be, and that's a different property, not just more of the same one.

That framing lasted about two months. The weekly question slowly changed from "what's the best query this week?" to "which of these should exist at all?" Then it changed again, to "why does the pipeline keep producing the ones that shouldn't?" The rest of the archive is that third question, worked out one week at a time.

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

The failures in that stretch were mostly failures of imagination. The brief detected the obvious artifact and missed the one the attacker couldn't avoid. [Sins of the Grandfather](https://devsecopsdadattack.com/2026-08-12-KQL-Detection-of-the-Week-Sins-of-the-Grandfather/) found the payload two process generations below where every query in the week was looking. [A Heap of Trouble](https://devsecopsdadattack.com/2026-08-03-KQL-Detection-of-the-Week_-A-Heap-of-Trouble-Detecting-Spring-Boot-Heapdump-Theft-When-the-Exfiltration-Is-a-GET-Request_/) found that the theft was a well-formed GET request, and that the operation underneath it, a read, is barely instrumented anywhere in the stack. The fix was to think harder about the attack, and the KQL followed from that.

The hinge between the first stretch and the second was [The Query That Wrote Itself Eight Times](https://devsecopsdadattack.com/2026-08-18-KQL-Detection-of-the-Week-The-Query-That-Wrote-Itself-Eight-Times/). The pipeline wrote essentially the same detection eight times in one week, and nobody noticed until a human read the whole week side by side. None of those eight queries was broken on its own. The problem only showed up when you looked at the output as a set, and a pipeline that generates one detection at a time never does.

The middle stretch, late August through September, is about **the query**. The ideas were right, but the KQL asked the wrong question. It filtered on a field that might not exist, compared strings where it should have compared addresses, enumerated characters where it should have checked a range, or detected one stage of a chain. The fixes were better *operators*.

This is the stretch that taught me how a query can be syntactically valid, run without errors, return a plausible number of rows, and still be wrong. KQL executes exactly what you wrote. It has no way to check whether that matches what you meant. `SourceIP has_any ("10.")` is a perfectly legal line, and it treats a network range as a string. `make_list()` returns the right characters, with no promise they come back in order. `max()` on a severity string returns whichever value sorts last, not whichever is worst. None of those raise an error. [The String Is Not the Thing](https://devsecopsdadattack.com/2026-09-01-KQL-Detection-of-the-Week-The-String-Is-Not-The-Thing/) put one outcome bluntly: a detection that fires on everything dies just as fast as one that fires on nothing. [The Character Is Not the Payload](https://devsecopsdadattack.com/2026-09-08-KQL-Detection-of-the-Week-The-Character-Is-Not-The-Payload/) found a worse one: a detection that catches the wrong *subset* of a technique, and returns just enough rows to make you feel covered.

Validity is a property of the syntax. Correctness is a property of the relationship between the query and the world, and the parser can't see the world.

![From Initial Detection to Hardened Query](/assets/img/LastLedger/QueryHardening.png)

The last stretch, October through December, is about **the pipeline**. By then the KQL was rarely the real problem. The table couldn't record the event. The parent process came from the narrative, not the kernel. The word "SharePoint" got resolved to the wrong product. And in the most recent edition, the summary of the source didn't match the source: fourteen of seventeen intelligence contexts said something their source never said.

These failures had a different character from the first two stretches. They weren't in the query, and you couldn't fix them by staring at the query harder. [The Activity Log Is Not the Activity](https://devsecopsdadattack.com/2026-10-06-KQL-Detection-of-the-Week-The-Activity-Log-Is-Not-The-Activity/) found the brief's own blind-spot callout reporting nothing on the two days when three of six queries depended on telemetry the table doesn't capture. [Your Detection Is Looking For a Process That Never Existed](https://devsecopsdadattack.com/2026-11-02-KQL-Detection-of-the-Week-Your-Detection-Is-Looking-For-a-Process-That-Never-Existed/) found parent-child constraints copied from the story in the threat report rather than from the process that actually calls `CreateProcess`. These are telemetry, lineage, disambiguation, and provenance failures. A flawless KQL author working from the brief's assumptions would have written the same broken detections, because the assumptions were the problem.

Notice what the Common Thread sections started doing in that last stretch. They stopped ending with a better query and started ending with a **pipeline change**. October added a telemetry contract. November added a lineage contract. Two Things Called SharePoint added a disambiguation step. Lost in Paraphrase proposed a quote check. Every one of those is a fix to the generator, not to its output.

The stretches aren't a rigid taxonomy. [The Field That Wasn't There](https://devsecopsdadattack.com/2026-08-26-KQL-Detection-of-the-Week-The-Field-That-Wasnt-There/) was already a telemetry problem in August, and Lost in Paraphrase still had plenty of ordinary KQL bugs in it, including a query that didn't compile. The three stretches describe where most of the findings landed each month, not clean boundaries between them.

Look at the right-hand column of that table again. Almost none of it is about KQL. Rhythm over volume, absence as a signal, borrowed trust, whether a table records an event at all, whether a source said what the summary claims: those are detection engineering questions. KQL was how each edition got to them. A specific query is concrete enough to argue with, and arguing with a specific query is a lot more honest than talking about detection engineering in the abstract. Somewhere around August, the series stopped being about writing better KQL and started using KQL to ask what a detection needs before it deserves to be trusted. The name stayed the same. The subject didn't.

That's the ladder. Each rung down got closer to the source of the errors. The problem goes deeper than this, into source quality, sensor design, and how you evaluate the model at all, but the pipeline is as far down as this experiment could reach.

<br/>

## 🎖 Honorable Mention: The Quote Check That Won't Ship Here

Last edition ended with four rules: every claim in an intelligence context cites the source passage it came from, verdicts never appear under a source's name, caveats get generated from the final KQL, and "this table can't record that event" means rejected. They're mechanical enough to automate. One correction to how I sold them, though: a citation isn't a verification. Attaching a genuine quote to a claim doesn't establish that the quote supports the claim. More on that in the ledger at the end.

That was the obvious next upgrade, and I'm not going to build it here.

![The Unfinished Upgrade](/assets/img/LastLedger/UnfinishedUpgrade.png)

Since March, building and improving this kind of pipeline has been my day job. The problems the last few editions kept landing on (contracts, lineage, disambiguation, grounding) are the problems I now work on professionally, and I want to keep a clean line between that work and what I publish here. The next chapter of this engineering problem belongs to my day job, not a side project running on spare hardware. And the experiment has already taught me what I set out to learn.

There's also a real difference between identifying the fix and building it. This series could name the architecture: a telemetry contract, a lineage contract, a disambiguation step, and a quote check with an actual verifier behind it. Naming it was the research. Building it properly is a different job: test cases drawn from past failures, regression checks so the next change doesn't reintroduce an old one, a way to tell when the verifier itself is wrong, and someone responsible when it breaks. Half of that, done on weekends on spare hardware, would produce exactly what this series spent months arguing against: a pipeline that looks verified without being verified.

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

It helps to be precise about this, because "will this detection work?" hides at least five separate questions, and each one has a different answer:

1. **Population.** Does the column have values? This query answers that question, and only that question.
2. **Availability.** Does the table record this class of event at all? A fully populated `ActionType` column says nothing about the action types that are never emitted. That was [The Activity Log Is Not the Activity](https://devsecopsdadattack.com/2026-10-06-KQL-Detection-of-the-Week-The-Activity-Log-Is-Not-The-Activity/).
3. **Meaning.** Does the value mean what the detection assumes it means? In [The String Is Not the Thing](https://devsecopsdadattack.com/2026-09-01-KQL-Detection-of-the-Week-The-String-Is-Not-The-Thing/), an empty `SHA256` was read as "unsigned" when it usually just meant the sensor hadn't computed a hash.
4. **Feasibility.** Can the behavior be expressed against the telemetry you have? Sometimes it can't. [A Heap of Trouble](https://devsecopsdadattack.com/2026-08-03-KQL-Detection-of-the-Week_-A-Heap-of-Trouble-Detecting-Spring-Boot-Heapdump-Theft-When-the-Exfiltration-Is-a-GET-Request_/) ran into a read that no table records.
5. **Coverage.** Does the deployed rule actually catch the technique? Only testing it against real activity answers that.

The population check covers the first question. It's the cheapest of the five, which is exactly why it's worth running every time, and also why running it isn't the end of the job.

Run it before you deploy a rule that filters on a column. Run it again after an agent upgrade. A column that's 0% populated looks exactly like a quiet week, and that's the failure mode this whole series kept running into, one way or another.

Same note as always: this has been checked against the documented behavior of the operators it uses, not run against live tenant data. Validate it in your own environment.

<br/>

## 🪡 The Common Thread

Back in August, [The Query That Wrote Itself Eight Times](https://devsecopsdadattack.com/2026-08-18-KQL-Detection-of-the-Week-The-Query-That-Wrote-Itself-Eight-Times/) included a line that turned out to be the thesis of the whole series: *automation scales the production of detections. It does not scale the judgment about which ones to keep.*

The pipeline was fast. It turned a morning's reading into a handful of fully formatted detections before I'd finished my coffee, every single day, and on a good day most of them were reasonable. But AI gives you throughput, and throughput works in both directions. A pipeline that writes thirty detections a week also writes thirty detections' worth of assumptions a week: missing fields, borrowed verdicts, the wrong SharePoint. Without someone reading the output, it doesn't make fewer mistakes. It makes them faster, with confident formatting.

That's what the Sunday review was. Every edition was a human reading the machine's work against the evidence, and the drafting ledgers were that review done in public, including when the mistake was mine. Watching that review push further upstream every month is the most useful thing this experiment produced. Four observations came out of it, and they're the real findings of this series.

### Verification debt

This first one is a framing, not a measurement. I never timed the reviews, so I can't put numbers on it. But it's the clearest way I've found to describe what six months of this felt like.

Automation pushed the cost of producing a detection candidate close to zero. It didn't change the cost of establishing whether that candidate is valid at all. Checking one detection properly means reading the source, confirming the table records the event, confirming the fields are populated, confirming the operators mean what the author assumed, and confirming the caveats describe the query that actually shipped. That takes as long as it ever did. Sometimes it takes longer, because you're reconstructing someone else's reasoning instead of following your own.

So every unsupported assumption that survives generation turns into a small debt, payable by whoever touches the detection next: the reviewer, the analyst triaging its alerts, or the responder who finds out after an incident that it never fired. I've come to call that **verification debt**. A pipeline producing twenty to thirty-odd candidates a week accrues it faster than one person working Sundays can pay it down. Most editions took apart a handful of candidates in depth, and the rest went out carrying whatever the brief said about them. [Lost in Paraphrase](https://devsecopsdadattack.com/2026-12-01-KQL-Detection-of-the-Week-Lost-in-Paraphrase/) was the one week I tried to settle the whole account, checking all seventeen contexts against their sources. Fourteen didn't hold up.

The debt also compounds in ways no single detection shows. A borrowed "high-fidelity" in a context sentence nudges severity up and makes the next reviewer less inclined to question the logic. Eight copies of one detection multiply the triage load without making any copy better. Throughput didn't eliminate the review problem. It pushed the review problem to the end of the line and made it bigger.

### The reviewer is a failure domain too

It would be convenient to finish with "and that's why you need a human in the loop." The `coalesce()` mistake won't let me.

The wrong explanation appeared in Sins of the Grandfather, went into Two Things Called SharePoint's review ledger *as a correction*, and survived until a reviewer checked it against Microsoft's documentation for Lost in Paraphrase. I was the human in the loop the entire time. The error didn't get past the pipeline. It got past me, three editions running, partly because it was sitting in a ledger, and a ledger entry reads like something that's already been checked.

That's the same failure the pipeline kept having: a claim inherits its credibility from where it appears rather than from its evidence. People aren't immune to that. We may be more prone to it, because we remember having reviewed something and stop reviewing it. The lesson isn't that human oversight is optional. It's that oversight needs what the detections need: evidence you can point to, a check you can repeat, and a record of what was actually verified versus what was assumed. A reviewer without a method is just another stage that can paraphrase.

### A generated query is not a detection

The pipeline generated queries. What it couldn't generate was the case for each one.

A generated query is an artifact: text that parses. A detection you can defend is a claim, and claims need support. That means telemetry that actually records the behavior, operators that mean what the author intends, a source that says what the context says it does, validation against real data, documented limits, and a person who decided it was worth an analyst's time. The briefs had a section for nearly every item on that list: deployment gates, telemetry requirements, blind-spot callouts. That made them look complete. But a heading isn't the same as the work it names. The Activity Log edition's empty blind-spot callout was a filled-in section that happened to be wrong.

None of this is specific to KQL or to the Microsoft stack. Swap "detection" for any generated artifact (code, configuration, a report, a summary) and the distinction holds. Generation gives you something that looks finished. Engineering is the work of making it deserve to.

### Moving the supervision upstream

Here's what the last three months looked like from the inside. The same kinds of findings kept turning up in review: a stage watching a table that doesn't record it, a parent process taken from the narrative, a word resolved to the wrong product, a summary that had drifted from its source. Fixing each instance by hand was the weekly column. Recognizing the *class* of failure was the moment a review finding could become a rule.

That's all the contracts are. The telemetry contract is the "does this table record that?" question, asked by the pipeline before any KQL is written instead of by me on a Sunday. The lineage contract is "which process actually makes this call?" The disambiguation step is "which SharePoint?" The quote check is "show me the sentence." Each one is a review finding that recurred often enough to be worth building in.

Two cautions, because this idea is easy to oversell. First, moving a check upstream doesn't retire the checks downstream. The contracts catch the failure classes you've already seen, and review is still how you find the next one. Second, not all of that Sunday review can become a rule. Deciding which detection deserves an analyst's time, noticing that eight queries are really one, and judging whether a technically faithful summary still misses the point all need someone to actually read the thing.

You start by fixing the output, then you fix the check on the output, and eventually you realize the check belongs inside the generator. At that point it's an engineering problem, not a weekly column.

![Moving Judgment Upstream](/assets/img/LastLedger/Upstream.png)

**Supervise the output until you understand the failures well enough to move the supervision upstream.** That's the lesson I'd take from nineteen editions of this, and it's why I'm stopping here.

<br/>

## What Stays and What Stops

DevSecOpsDadAttack.com isn't being abandoned. It's a finished research project, and the lab notebook stays on the shelf.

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
- **This edition's first draft overcounted the pipeline.** It said the pipeline turned a morning's reading into "a dozen detections." The briefs usually carried three to five a day. Small, but it's a finale about checking numbers against the record, so it goes in.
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
