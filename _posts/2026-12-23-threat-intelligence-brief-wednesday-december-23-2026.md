---
layout: post
title: "Threat Intelligence Brief - Wednesday, December 23, 2026"
subtitle: "Operational threat reporting for defenders who need signal, not noise."
date: 2026-12-23
author: DevSecOpsDad
categories:
  - threat-intelligence
tags:
  - Cyber-Security-News
  - T1566.002
  - T1598.003
  - T1190
  - T1056.004
  - T1078.004
  - T1098.004
  - T1059
  - Microsoft-Teams
  - Microsoft
  - i-entry
  - Scala-Communications
---

## Threat Radar

- **IMMEDIATE:** ServiceNow AI Platform has an actively exploited zero-day enabling unauthenticated remote code execution via sandbox escape — CISA has issued urgent patching guidance. Treat this as P1 today.

- Voya Financial confirmed attackers accessed two advisor portals in October, exfiltrating Social Security numbers and PII for thousands of financial advisors — regulatory notification obligations are likely already in motion.

- A third-party vendor breach at Scala Communications exposed up to 27.57 million records belonging to Sompo. The entry point was a peripheral customer survey system, not core infrastructure.

- Active iOS exploit chains (DarkSword and Coruna) are being served from nine compromised news websites across six countries, targeting iPhone users to steal passwords, messages, and crypto wallets.

- Two major financial sector breaches disclosed on the same day, both involving portal or third-party access rather than core infrastructure compromise — a pattern worth tracking.

<br/>
---
<br/>

## Immediate Action Required

- **ServiceNow AI Platform — Patch Now:** An unauthenticated RCE zero-day (sandbox escape, T1190, T1059) is actively exploited in the wild. ServiceNow and CISA have both issued urgent guidance. Confirm patch status across all instances immediately. If patching cannot be completed today, assess whether internet-facing exposure can be reduced in the interim. Assign to IT operations, cloud security, and application security leads.

<br/>
---
<br/>

## High-Impact Developments

### ServiceNow AI Platform Zero-Day Actively Exploited — CISA Issues Urgent Patching Directive

- **What happened:** A critical zero-day in the ServiceNow AI Platform allows remote, unauthenticated attackers to escape the sandbox and execute arbitrary code. Both ServiceNow and CISA confirmed active exploitation and called for immediate patching.

- **Why it matters:** ServiceNow is deeply embedded in enterprise IT operations, ITSM workflows, and automation pipelines. Unauthenticated RCE means an attacker needs no credentials to gain a foothold — exposure is determined entirely by whether the instance is reachable, not by access controls.

- **Who should care:** IT operations, cloud security, application security, vulnerability management, and executive leadership at any organization running ServiceNow.

- **Recommended action:** Identify all ServiceNow AI Platform instances. Apply vendor patches immediately per CISA guidance. Validate that no instances are unnecessarily internet-exposed. Review recent access logs on affected instances for anomalous activity.

- **Confidence:** High — confirmed exploitation, dual vendor and CISA advisories.

- **Search metadata:** T1190, T1059 — ServiceNow AI Platform

**Intelligence Context**
- [ServiceNow warns of AI Platform zero-day exploited in attacks — Bleeping Computer](https://www.bleepingcomputer.com/news/security/servicenow-warns-of-ai-platform-zero-day-exploited-in-attacks/)
  - Context: ServiceNow's direct customer advisory confirming active exploitation and calling for immediate patching of the critical zero-day.

- [CISA Calls for Urgent Patching of ServiceNow Flaw Exploited as Zero-Day — SecurityWeek](https://www.securityweek.com/cisa-calls-for-urgent-patching-of-servicenow-flaw-exploited-as-zero-day/)
  - Context: CISA's independent confirmation that the sandbox escape enables unauthenticated RCE, elevating this to a federal-level urgent patching directive.

<br/>
---
<br/>

### Voya Financial Portal Breach Exposes Advisor SSNs and PII

- **What happened:** Attackers breached two Voya Financial online portals in October, stealing personal information — including Social Security numbers — belonging to thousands of financial advisors. Voya disclosed the incident this week.

- **Why it matters:** SSN exposure for financial advisors creates direct fraud and identity theft risk for affected individuals and triggers regulatory notification obligations under state and federal law. The two-month gap between the October breach and this week's disclosure warrants scrutiny.

- **Who should care:** Financial services security and privacy teams, compliance and legal, executive leadership, and any organization with business relationships with Voya Financial.

- **Recommended action:** Financial services peers should review portal authentication controls and access logging. Organizations with Voya relationships should assess whether any shared data or integrations were in scope. Monitor for downstream fraud indicators tied to exposed advisor identities.

- **Confidence:** High — disclosed by Voya Financial, corroborated by multiple sources.

- **Search metadata:** PII, data breach — Voya Financial portals

**Intelligence Context**
- [Voya Financial Discloses Data Breach Impacting Thousands — SecurityWeek](https://www.securityweek.com/voya-financial-discloses-data-breach-impacting-thousands/)
  - Context: Confirms attackers accessed two portals in October and exfiltrated financial advisor PII including Social Security numbers.

- [Financial services giant Voya discloses data breach affecting advisors — Bleeping Computer](https://www.bleepingcomputer.com/news/security/voya-financial-discloses-data-breach-exposing-financial-advisors-info/)
  - Context: Provides additional detail on the scope of the breach and the nature of the stolen advisor personal information.

<br/>
---
<br/>

### Third-Party Vendor Breach Exposes Up to 27.57 Million Sompo Records

- **What happened:** Attackers breached i-entry, a customer survey platform operated by third-party vendor Scala Communications, exposing up to 27.57 million records belonging to Sompo.

- **Why it matters:** The breach did not originate within Sompo's own infrastructure — it came through a peripheral survey system. A low-visibility vendor holding high-volume customer data became the path of least resistance.

- **Who should care:** Third-party risk management, privacy and compliance teams, insurance sector peers, and any organization relying on third-party survey or data collection vendors.

- **Recommended action:** Audit third-party vendors that handle customer data but fall outside core security controls. Confirm data minimization practices and contractual security obligations for survey and ancillary data processors.

- **Confidence:** High — reported by SecurityWeek with specific vendor and record count attribution.

- **Search metadata:** Data breach — i-entry, Scala Communications, Sompo

**Intelligence Context**
- [Vendor Breach Puts Up to 27.57 Million Sompo Records at Risk — SecurityWeek](https://www.securityweek.com/vendor-breach-puts-up-to-27-57-million-sompo-records-at-risk/)
  - Context: Details the breach of Scala Communications' i-entry survey system and the resulting exposure of tens of millions of Sompo customer records.

<br/>
---
<br/>

### DarkSword and Coruna iOS Exploit Chains Deployed via Compromised News Sites

- **What happened:** Nine news websites across the UAE, Turkey, Argentina, Venezuela, Nigeria, and Georgia — including Khaleej Times — were found serving two active iOS exploit chains, DarkSword and Coruna. The chains target iPhone users to steal passwords, messages, and crypto wallet contents.

- **Why it matters:** Watering hole attacks via legitimate, high-traffic news sites are effective because users have no reason to distrust the source. Executives and high-value targets reading international or regional news on corporate or personal iPhones are directly in scope. Credential and message theft from a compromised device can cascade into enterprise access.

- **Who should care:** Mobile security teams, identity and access management, executive protection programs, and any organization with employees traveling to or operating in the affected regions.

- **Recommended action:** Ensure iOS devices used for corporate access are running the latest available iOS version. Reinforce MDM policies. Brief security-aware staff on watering hole risk. Restrict access to corporate resources from unmanaged personal devices where policy allows.

- **Confidence:** High — active exploitation confirmed, specific sites and malware families identified.

- **Search metadata:** T1190, T1056.004 — DarkSword, Coruna, iOS, iPhone

**Intelligence Context**
- [Hackers Deploy DarkSword on News Sites to Steal iPhone Passwords, Messages and Crypto Wallets — The Hacker News](https://thehackernews.com/2026/12/hackers-deploy-darksword-on-news-sites.html)
  - Context: Identifies the nine compromised news sites, the two exploit chains in use, and the specific data targeted — passwords, messages, and crypto wallets — from iPhone users.

<br/>
---
<br/>

## Monitor Only

- Two simultaneous financial sector breach disclosures (Voya Financial and Sompo/Scala Communications) may reflect a coordinated disclosure period or increased attacker focus on financial and insurance sector portal infrastructure — track for pattern confirmation over the next 30 days. **Source:** Vendor Breach Puts Up to 27.57 Million Sompo Records at Risk — [https://www.securityweek.com/vendor-breach-puts-up-to-27-57-million-sompo-records-at-risk/](https://www.securityweek.com/vendor-breach-puts-up-to-27-57-million-sompo-records-at-risk/)

<br/>
---
<br/>

## Analyst Observation

Three of today's four stories involve data that was accessed — not encrypted, not ransomed — reflecting a continued attacker preference for quiet exfiltration over disruptive operations. The Voya and Sompo breaches both point to portal and third-party system access as the entry vector, not sophisticated exploitation. That is a controls problem: organizations that have not audited what data their ancillary vendors hold, or what authentication protects their advisor-facing portals, are carrying the same exposure today. The ServiceNow zero-day is the genuine emergency on this brief — unauthenticated RCE with confirmed active exploitation demands same-day response, not a patch cycle. The iOS watering hole campaign warrants close attention; DarkSword and Coruna targeting high-traffic international news sites points to a threat actor with patience and geographic breadth, oriented toward credential harvesting at scale rather than opportunistic device compromise.

<br/>
---
<br/>

## Source Links

- ServiceNow warns of AI Platform zero-day exploited in attacks — [https://www.bleepingcomputer.com/news/security/servicenow-warns-of-ai-platform-zero-day-exploited-in-attacks/](https://www.bleepingcomputer.com/news/security/servicenow-warns-of-ai-platform-zero-day-exploited-in-attacks/)

- CISA Calls for Urgent Patching of ServiceNow Flaw Exploited as Zero-Day — [https://www.securityweek.com/cisa-calls-for-urgent-patching-of-servicenow-flaw-exploited-as-zero-day/](https://www.securityweek.com/cisa-calls-for-urgent-patching-of-servicenow-flaw-exploited-as-zero-day/)

- Voya Financial Discloses Data Breach Impacting Thousands — [https://www.securityweek.com/voya-financial-discloses-data-breach-impacting-thousands/](https://www.securityweek.com/voya-financial-discloses-data-breach-impacting-thousands/)

- Financial services giant Voya discloses data breach affecting advisors — [https://www.bleepingcomputer.com/news/security/voya-financial-discloses-data-breach-exposing-financial-advisors-info/](https://www.bleepingcomputer.com/news/security/voya-financial-discloses-data-breach-exposing-financial-advisors-info/)

- Vendor Breach Puts Up to 27.57 Million Sompo Records at Risk — [https://www.securityweek.com/vendor-breach-puts-up-to-27-57-million-sompo-records-at-risk/](https://www.securityweek.com/vendor-breach-puts-up-to-27-57-million-sompo-records-at-risk/)

- Hackers Deploy DarkSword on News Sites to Steal iPhone Passwords, Messages and Crypto Wallets — [https://thehackernews.com/2026/12/hackers-deploy-darksword-on-news-sites.html](https://thehackernews.com/2026/12/hackers-deploy-darksword-on-news-sites.html)

<br/>
---
<br/>

_Generated by DevSecOpsDadAttack cyber threat intelligence._
