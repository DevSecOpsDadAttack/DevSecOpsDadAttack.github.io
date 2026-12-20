---
layout: post
title: "Threat Intelligence Brief - Sunday, December 20, 2026"
subtitle: "Operational threat reporting for defenders who need signal, not noise."
date: 2026-12-20
author: DevSecOpsDad
categories:
  - threat-intelligence
tags:
  - Cyber-Security-News
  - T1566.002
  - T1059.001
  - T1548
  - T1190
  - T1589.001
  - Google-Project-Zero
  - Windows
  - Linux
  - Linux-kernel
  - MiCollab
  - Mitel
---

## Threat Radar

- CISA added eight actively exploited Mitel MiCollab vulnerabilities to its KEV catalog, mandating federal civilian agencies patch within three days — non-federal organizations running MiCollab should treat this with equivalent urgency.

- Two high-severity privilege escalation flaws in the Acronis Backup plugin for cPanel and WHM are under active, targeted exploitation against Linux hosting servers, with CISA KEV confirmation signaling real-world attacker interest.

- Google Project Zero demonstrated that a critical Linux kernel TCP flaw is triggerable over a standard TCP connection — the assumption that disabling Multipath TCP provides protection is now invalidated, expanding the exposure surface significantly.

- Threat actors are poisoning GitHub issue threads for OpenAI Codex and Anthropic Claude Code repositories with fake bug fixes that execute malicious PowerShell commands — engineering teams using AI coding tools are the direct target.

- Five counterfeit Meta Muse apps on Apple's App Store are actively hijacking Facebook accounts and bypassing 2FA, demonstrating that app-store vetting controls remain insufficient against credential-harvesting campaigns.

<br/>
---
<br/>

## Immediate Action Required

- **Mitel MiCollab — Patch Now:** Eight vulnerabilities are confirmed exploited in the wild. CISA's three-day federal mandate sets the operational tempo. Identify all MiCollab deployments, validate patch status, and escalate to IT operations immediately. Do not wait for a scheduled maintenance window.

- **Acronis cPanel Backup Plugin — Patch Now:** Two high-severity local privilege escalation flaws (T1548) are under active, targeted exploitation on Linux hosting infrastructure. Hosting providers and managed service operators should treat this as an emergency patch item. Downstream tenant compromise is a realistic outcome if left unpatched.

- **Linux Kernel TCP Flaw — Patch This Week:** Google Project Zero's research eliminates the Multipath TCP disabled mitigation assumption. No confirmed in-the-wild exploitation yet, but the attack surface is broad. Linux administrators and cloud operations teams should prioritize kernel patching cycles this week.

<br/>
---
<br/>

## High-Impact Developments

### Eight Mitel MiCollab Vulnerabilities Actively Exploited — CISA Issues Emergency Directive

- **What happened:** CISA added eight Mitel MiCollab vulnerabilities to its Known Exploited Vulnerabilities catalog following confirmed active exploitation. Federal civilian agencies were directed to patch within three days.

- **Why it matters:** MiCollab is widely deployed communications infrastructure. Eight simultaneous KEV additions from a single product indicates a sustained, deliberate targeting campaign — not opportunistic scanning. The three-day patch window reflects CISA's assessment of exploitation severity.

- **Who should care:** IT operations, security operations, and vulnerability management teams at any organization running Mitel MiCollab — not just federal agencies.

- **Recommended action:** Immediately inventory MiCollab deployments, apply available patches, and validate remediation. If patching cannot be completed within 72 hours, assess compensating controls and escalate to leadership.

- **Confidence:** High — CISA KEV inclusion with confirmed exploitation.

- **Search metadata:** Mitel, MiCollab, CISA KEV, active exploitation

**Intelligence Context**
- [Mitel Details Eight Exploited MiCollab Flaws as CISA Sounds Alarm — SecurityWeek](https://www.securityweek.com/mitel-details-eight-exploited-micollab-flaws-as-cisa-sounds-alarm/)
  - Context: SecurityWeek reports CISA added all eight MiCollab defects to the KEV catalog and issued a three-day patch directive to federal civilian agencies, confirming active exploitation across the vulnerability set.

<br/>
---
<br/>

### Acronis cPanel Backup Plugin Privilege Escalation Flaws Exploited in Targeted Attacks

- **What happened:** Two high-severity local privilege escalation vulnerabilities in the Acronis Backup plugin for cPanel and WebHost Manager (WHM) are being actively exploited in targeted attacks against Linux hosting servers. CISA added both to the KEV catalog.

- **Why it matters:** Hosting infrastructure is a high-value target because compromise enables lateral movement into tenant environments. Privilege escalation on a shared hosting server can cascade into multi-tenant exposure, data access, and persistent footholds that are difficult to detect and remediate.

- **Who should care:** Hosting providers, managed service providers, and any organization running Acronis Backup plugin for cPanel or WHM on Linux infrastructure.

- **Recommended action:** Patch immediately. Audit privilege levels on affected systems and review for indicators of unauthorized escalation. Notify downstream tenants if compromise is suspected.

- **Confidence:** High — dual-source confirmation with CISA KEV inclusion.

- **Search metadata:** Acronis, cPanel, WHM, Linux, T1548, CISA KEV, privilege escalation

**Intelligence Context**
- [Fresh Acronis cPanel Backup Plugin Flaws Exploited in Attacks — SecurityWeek](https://www.securityweek.com/fresh-acronis-cpanel-backup-plugin-flaws-exploited-in-attacks/)
  - Context: Acronis confirmed two high-severity local privilege escalation flaws are being exploited in limited, targeted attacks, with SecurityWeek noting the attacks are focused on hosting provider infrastructure.

- [Hackers Exploit Two Acronis Backup Plugin Flaws Threatening Linux Hosting Servers — The Hacker News](https://thehackernews.com/2026/12/hackers-exploit-two-acronis-backup.html)
  - Context: The Hacker News confirmed CISA's KEV catalog addition for both Acronis Backup plugin for cPanel and WHM vulnerabilities, corroborating active exploitation reports from multiple sources.

<br/>
---
<br/>

### Critical Linux Kernel TCP Flaw Triggerable Without Multipath TCP

- **What happened:** Google Project Zero researcher Jann Horn demonstrated that a critical Linux kernel TCP vulnerability can be triggered over a single ordinary TCP connection, invalidating the previously assumed protection of disabling Multipath TCP. No confirmed in-the-wild exploitation has been reported.

- **Why it matters:** The assumption that disabling Multipath TCP provided meaningful protection was a widely held mitigation rationale. That assumption is now demonstrably false. The flaw's reach extends to any Linux system accepting TCP connections — which describes the majority of server infrastructure in most environments.

- **Who should care:** Linux administrators, cloud operations teams, and security architects responsible for server and container infrastructure.

- **Recommended action:** Prioritize Linux kernel patching this week. Do not rely on Multipath TCP disabled status as a compensating control. Track for exploitation reports that would elevate this to immediate action.

- **Confidence:** Medium — research-confirmed triggering mechanism, exploitation status unknown.

- **Search metadata:** Linux kernel, TCP, T1190, Google Project Zero, critical vulnerability

**Intelligence Context**
- [Google Finds New Way to Trigger Critical Linux Kernel Flaw Without Multipath TCP — The Hacker News](https://thehackernews.com/2026/12/google-finds-new-way-to-trigger.html)
  - Context: The Hacker News reports Google Project Zero's Jann Horn demonstrated the flaw is triggerable over a standard TCP connection in a lab environment, directly undermining the Multipath TCP disabled mitigation assumption.

<br/>
---
<br/>

### Malware Distributed via Fake Bug Fixes in AI Developer GitHub Repositories

- **What happened:** Threat actors are posting fake bug fix comments in GitHub issue threads for OpenAI Codex and Anthropic Claude Code repositories, among dozens of other projects. The fake fixes instruct developers to run malicious PowerShell commands that install malware.

- **Why it matters:** This attack exploits the trust developers place in GitHub issue workflows and the credibility of AI tool repositories. Engineering teams actively troubleshooting AI coding tools are the precise target — they are primed to follow technical instructions from what appears to be a helpful community response.

- **Who should care:** Software development teams, AppSec leads, and security operations teams monitoring developer endpoint activity.

- **Recommended action:** Brief engineering teams on this specific technique immediately. Reinforce that no GitHub issue comment should prompt execution of PowerShell commands without independent verification. Review endpoint telemetry for anomalous PowerShell execution originating from developer workstations.

- **Confidence:** High — active campaign with confirmed malicious activity across multiple repositories.

- **Search metadata:** GitHub, OpenAI Codex, Anthropic Claude Code, PowerShell, T1566.002, T1059.001, Windows, social engineering

**Intelligence Context**
- [Fake fixes in OpenAI Codex, Claude Code GitHub Issues push malware — Bleeping Computer](https://www.bleepingcomputer.com/news/security/fake-fixes-in-openai-codex-claude-code-github-issues-push-malware/)
  - Context: Bleeping Computer reports threat actors are specifically targeting AI developer tool repositories with tailored fake fixes, using PowerShell execution as the malware delivery mechanism across dozens of affected GitHub projects.

<br/>
---
<br/>

## Monitor Only

- Five counterfeit Meta Muse apps on Apple's App Store are actively hijacking Facebook accounts and bypassing 2FA (T1589.001) — organizations with employees using Meta platforms for business communications or advertising should issue user awareness guidance and review identity protection posture. **Source:** [Five Fake Meta Muse Apps on Apple's App Store Hijack Facebook Accounts Despite 2FA — The Hacker News](https://thehackernews.com/2026/12/five-fake-meta-muse-apps-on-apples-app.html)

<br/>
---
<br/>

## Analyst Observation

This brief reflects a threat environment where CISA's KEV catalog is doing real work — three separate KEV additions across two product families in a 48-hour window is not routine noise, it is a signal that attackers are actively working through enterprise infrastructure targets. The Mitel and Acronis situations are operationally urgent and should not be treated as standard patch cycle items. The Linux kernel TCP finding is the sleeper story: the research community has just eliminated a widely assumed mitigation, and the window before weaponization is uncertain. The GitHub AI repository campaign is a meaningful evolution in developer-targeted social engineering — it is not sophisticated in technique, but it is precise in targeting, and developers troubleshooting broken AI tools are exactly the population most likely to execute an unfamiliar command without scrutiny.

<br/>
---
<br/>

## Source Links

- Mitel Details Eight Exploited MiCollab Flaws as CISA Sounds Alarm — [https://www.securityweek.com/mitel-details-eight-exploited-micollab-flaws-as-cisa-sounds-alarm/](https://www.securityweek.com/mitel-details-eight-exploited-micollab-flaws-as-cisa-sounds-alarm/)

- Fresh Acronis cPanel Backup Plugin Flaws Exploited in Attacks — [https://www.securityweek.com/fresh-acronis-cpanel-backup-plugin-flaws-exploited-in-attacks/](https://www.securityweek.com/fresh-acronis-cpanel-backup-plugin-flaws-exploited-in-attacks/)

- Hackers Exploit Two Acronis Backup Plugin Flaws Threatening Linux Hosting Servers — [https://thehackernews.com/2026/12/hackers-exploit-two-acronis-backup.html](https://thehackernews.com/2026/12/hackers-exploit-two-acronis-backup.html)

- Google Finds New Way to Trigger Critical Linux Kernel Flaw Without Multipath TCP — [https://thehackernews.com/2026/12/google-finds-new-way-to-trigger.html](https://thehackernews.com/2026/12/google-finds-new-way-to-trigger.html)

- Five Fake Meta Muse Apps on Apple's App Store Hijack Facebook Accounts Despite 2FA — [https://thehackernews.com/2026/12/five-fake-meta-muse-apps-on-apples-app.html](https://thehackernews.com/2026/12/five-fake-meta-muse-apps-on-apples-app.html)

- Fake fixes in OpenAI Codex, Claude Code GitHub Issues push malware — [https://www.bleepingcomputer.com/news/security/fake-fixes-in-openai-codex-claude-code-github-issues-push-malware/](https://www.bleepingcomputer.com/news/security/fake-fixes-in-openai-codex-claude-code-github-issues-push-malware/)

<br/>
---
<br/>

_Generated by DevSecOpsDadAttack cyber threat intelligence._
