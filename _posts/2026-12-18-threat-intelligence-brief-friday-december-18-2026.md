---
layout: post
title: "Threat Intelligence Brief - Friday, December 18, 2026"
subtitle: "Operational threat reporting for defenders who need signal, not noise."
date: 2026-12-18
author: DevSecOpsDad
categories:
  - threat-intelligence
tags:
  - Cyber-Security-News
  - CVE-2026-154269
  - CVE-2026-151754
  - T1190
  - T1059
  - T1548
  - T1070
  - Palo-Alto-Networks
  - Ping-Identity
  - PingAM
  - privilege_escalation
  - Barracuda-Networks
---

## Threat Radar

- Barracuda ESG has seen **three actively exploited vulnerabilities since November**, with the latest (CVE-2026-151754) enabling root access, log deletion, and persistent file implantation — a pattern consistent with targeted, dwell-time-focused intrusion.

- SonicWall SMA 1000 is under active attack via a critical authentication bypass requiring zero credentials, with confirmed potential for full OS takeover and configuration exposure.

- A critical improper validation flaw in Ping Identity PingAM is being actively exploited against default, unhardened self-hosted deployments, putting identity and access management infrastructure directly in the crosshairs.

- Drupal's JSON:API module (CVE-2026-154269) is under active exploitation, allowing unauthenticated data exfiltration from public-facing web applications — the second Drupal flaw under attack in recent weeks.

- Today's activity reflects concentrated targeting of perimeter appliances and identity infrastructure — the exact systems organizations rely on to detect and prevent intrusions.

<br/>
---
<br/>

## Immediate Action Required

- **Barracuda ESG (CVE-2026-151754):** Apply vendor patches immediately. Audit appliances for unauthorized persistent files and review log integrity. Treat any unpatched ESG with internet exposure since November as potentially compromised.

- **SonicWall SMA 1000:** Apply this week's patch without delay. Treat any unpatched appliance as potentially compromised; review configuration data for unauthorized access and audit active sessions.

- **Ping Identity PingAM:** Inventory all self-hosted PingAM deployments running default, unhardened configurations. Apply vendor hardening guidance immediately and audit for privilege escalation indicators.

- **Drupal JSON:API (CVE-2026-154269):** Patch all Drupal instances using the JSON:API module. Audit access logs on public-facing Drupal sites for anomalous unauthenticated API queries.

<br/>
---
<br/>

## High-Impact Developments

### Barracuda ESG: Third Exploited Vulnerability Since November — Root Access, Persistence, and Log Deletion Confirmed

- **What happened:** Barracuda Networks patched a new Email Security Gateway vulnerability (CVE-2026-151754) actively exploited via command injection. Attackers achieved root access, deleted logs to hinder forensics, and planted persistent files. This is the third ESG vulnerability exploited in active attacks since November.

- **Why it matters:** The combination of root access, log deletion (T1070), and persistence (T1548) on an email security appliance is operationally severe. Attackers with root on an ESG can intercept email traffic, exfiltrate credentials, and maintain long-term footholds while actively destroying evidence. Three exploited vulnerabilities on the same platform in under two months indicates sustained, targeted interest — not opportunistic scanning.

- **Who should care:** CISOs and infrastructure teams running Barracuda ESG appliances; SOC teams responsible for email security monitoring; incident response leads assessing whether prior ESG compromises were fully remediated.

- **Recommended action:** Patch immediately. Conduct forensic review of all ESG appliances for persistent files and log gaps. If log continuity cannot be verified, treat the appliance as compromised and initiate IR procedures. Revisit the scope of any prior ESG incidents since November.

- **Confidence:** High — active exploitation confirmed by vendor and corroborated by multiple sources.

- **Search metadata:** CVE-2026-151754, T1059, T1548, T1070, Barracuda Networks, Email Security Gateway

**Intelligence Context**
- [Barracuda Warns of Third Exploited ESG Vulnerability Since November — SecurityWeek](https://www.securityweek.com/barracuda-warns-of-third-exploited-esg-vulnerability-since-november/)
  - Context: Confirms CVE-2026-151754 exploitation resulting in root access, log deletion, and persistent file implantation; establishes this as the third ESG vulnerability exploited since November, indicating a sustained campaign.

- [New Barracuda ESG vulnerability exploited in zero-day attacks — Bleeping Computer](https://www.bleepingcomputer.com/news/security/barracuda-patches-security-gateway-zero-day-exploited-in-attacks/)
  - Context: Confirms zero-day command injection exploitation and Barracuda's patch release, corroborating active in-the-wild exploitation prior to patch availability.

<br/>
---
<br/>

### SonicWall SMA 1000: Unauthenticated Authentication Bypass Enables Full OS Takeover

- **What happened:** SonicWall patched a critical authentication bypass in the SMA 1000 remote access appliance. The flaw allows unauthenticated attackers to read the appliance's full configuration and take over the operating system. Active exploitation has been confirmed.

- **Why it matters:** Remote access appliances broker internal network access from the perimeter. An unauthenticated bypass yielding OS-level control and exposing configuration data — including credentials, network topology, and VPN policies — provides a direct pivot point into internal environments. No credentials required lowers the exploitation bar significantly.

- **Who should care:** Security architects and infrastructure teams managing SonicWall SMA 1000 deployments; SOC teams monitoring remote access infrastructure; vulnerability management leads responsible for perimeter appliance patching cadence.

- **Recommended action:** Apply the patch immediately. Review appliance configuration data for signs of unauthorized access. Audit active and recent VPN sessions for anomalies. If patching cannot be completed immediately, restrict management access or take the appliance offline.

- **Confidence:** High — active exploitation confirmed by vendor advisory and corroborated by multiple sources.

- **Search metadata:** T1190, SonicWall, SMA 1000, authentication_bypass, privilege_escalation

**Intelligence Context**
- [SonicWall warns of critical SMA1000 flaw targeted in attacks — Bleeping Computer](https://www.bleepingcomputer.com/news/security/sonicwall-warns-of-critical-sma1000-flaw-targeted-in-attacks/)
  - Context: SonicWall's direct customer warning confirms active targeting of the authentication bypass flaw and urges immediate patch application.

- [SonicWall Fixes SMA 1000 Flaw After Suspected Attacks — SecurityWeek](https://www.securityweek.com/sonicwall-fixes-sma-1000-flaw-after-suspected-attacks/)
  - Context: Provides technical detail on the bypass enabling unauthenticated configuration read and OS takeover, confirming the full scope of potential compromise.

<br/>
---
<br/>

### Ping Identity PingAM: Active Exploitation of Default Unhardened Deployments

- **What happened:** A critical improper validation vulnerability in self-hosted PingAM installations running default, unhardened configurations is being actively exploited. Successful exploitation allows attackers to gain elevated access within the identity platform.

- **Why it matters:** PingAM is an access management platform — compromising it can undermine authentication decisions enterprise-wide, enabling session forgery, privilege escalation, or access control bypass for downstream applications. Targeting of default configurations points to opportunistic scanning for misconfigured deployments.

- **Who should care:** Identity and access management teams; CISOs with self-hosted PingAM in their environment; security architects responsible for IAM hardening standards.

- **Recommended action:** Inventory all self-hosted PingAM deployments immediately. Identify any running default configurations and apply Ping Identity's hardening guidance. Review access logs for anomalous privilege escalation activity. No CVE was assigned at time of reporting — monitor Ping Identity's advisory channel for updates.

- **Confidence:** High — active exploitation confirmed; CVE not yet assigned at time of reporting.

- **Search metadata:** T1190, Ping Identity, PingAM, privilege_escalation

**Intelligence Context**
- [Critical Ping Identity Vulnerability Exploited in Attacks — SecurityWeek](https://www.securityweek.com/critical-ping-identity-vulnerability-exploited-in-attacks/)
  - Context: Confirms active exploitation of the improper validation flaw in default PingAM installations and identifies privilege escalation as the primary impact.

<br/>
---
<br/>

### Drupal JSON:API Module Under Active Exploitation — CVE-2026-154269

- **What happened:** CVE-2026-154269 in Drupal's JSON:API module is being actively exploited, allowing unauthenticated attackers to read restricted data. This is the second Drupal vulnerability exploited in recent weeks.

- **Why it matters:** Unauthenticated access to restricted content on public-facing Drupal sites can expose user records, internal content, and configuration details with no authentication requirement. Two exploited Drupal flaws in a short window indicates active attacker focus on the platform and warrants a broader review of Drupal deployments.

- **Who should care:** Application security and web operations teams managing Drupal-based sites; security operations teams monitoring public-facing web applications.

- **Recommended action:** Patch Drupal to the version addressing CVE-2026-154269. Audit JSON:API endpoint access logs for unauthenticated queries to restricted resources. Confirm the previously exploited Drupal vulnerability was fully remediated.

- **Confidence:** High — active exploitation confirmed.

- **Search metadata:** CVE-2026-154269, T1190, Drupal, JSON:API, information_disclosure

**Intelligence Context**
- [Second Anthropic-Found Drupal Flaw Comes Under Attack — SecurityWeek](https://www.securityweek.com/second-anthropic-found-drupal-flaw-comes-under-attack/)
  - Context: Confirms active exploitation of CVE-2026-154269 via the JSON:API module and notes this is the second Drupal vulnerability under attack in the recent period, indicating sustained attacker focus on the platform.

<br/>
---
<br/>

## Monitor Only

- No additional monitor-only items were identified from today's reporting. All four clusters met the threshold for immediate action.

<br/>
---
<br/>

## Analyst Observation

Today's brief is unusually concentrated: every story involves confirmed, active exploitation — no theoretical risks, no proof-of-concept disclosures, no vendor advisories without in-the-wild evidence. The targeting pattern is also notable. Attackers are hitting perimeter security appliances (Barracuda ESG, SonicWall SMA 1000), identity infrastructure (PingAM), and public-facing web platforms (Drupal) in the same reporting cycle. These are the systems that sit between attackers and internal environments, and they are being worked systematically. The Barracuda ESG situation warrants a harder conversation: three exploited vulnerabilities on the same platform in under two months is a signal that continued reliance on that appliance requires a clear compensating control strategy or a credible replacement timeline. Vulnerability management leads should treat all four items as P1 today.

<br/>
---
<br/>

## Source Links

- New Barracuda ESG vulnerability exploited in zero-day attacks — Bleeping Computer — [https://www.bleepingcomputer.com/news/security/barracuda-patches-security-gateway-zero-day-exploited-in-attacks/](https://www.bleepingcomputer.com/news/security/barracuda-patches-security-gateway-zero-day-exploited-in-attacks/)

- Barracuda Warns of Third Exploited ESG Vulnerability Since November — SecurityWeek — [https://www.securityweek.com/barracuda-warns-of-third-exploited-esg-vulnerability-since-november/](https://www.securityweek.com/barracuda-warns-of-third-exploited-esg-vulnerability-since-november/)

- SonicWall warns of critical SMA1000 flaw targeted in attacks — Bleeping Computer — [https://www.bleepingcomputer.com/news/security/sonicwall-warns-of-critical-sma1000-flaw-targeted-in-attacks/](https://www.bleepingcomputer.com/news/security/sonicwall-warns-of-critical-sma1000-flaw-targeted-in-attacks/)

- SonicWall Fixes SMA 1000 Flaw After Suspected Attacks — SecurityWeek — [https://www.securityweek.com/sonicwall-fixes-sma-1000-flaw-after-suspected-attacks/](https://www.securityweek.com/sonicwall-fixes-sma-1000-flaw-after-suspected-attacks/)

- Second Anthropic-Found Drupal Flaw Comes Under Attack — SecurityWeek — [https://www.securityweek.com/second-anthropic-found-drupal-flaw-comes-under-attack/](https://www.securityweek.com/second-anthropic-found-drupal-flaw-comes-under-attack/)

- Critical Ping Identity Vulnerability Exploited in Attacks — SecurityWeek — [https://www.securityweek.com/critical-ping-identity-vulnerability-exploited-in-attacks/](https://www.securityweek.com/critical-ping-identity-vulnerability-exploited-in-attacks/)

<br/>
---
<br/>

_Generated by DevSecOpsDadAttack cyber threat intelligence._
