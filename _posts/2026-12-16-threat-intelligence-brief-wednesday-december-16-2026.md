---
layout: post
title: "Threat Intelligence Brief - Wednesday, December 16, 2026"
subtitle: "Operational threat reporting for defenders who need signal, not noise."
date: 2026-12-16
author: DevSecOpsDad
categories:
  - threat-intelligence
tags:
  - Cyber-Security-News
  - CVE-2026-151084
  - CVE-2026-120017
  - T1190
  - T1059
  - T1078
  - Microsoft
  - Windows
  - Windows-Hello
  - Trend-Micro
  - NemesIIS
  - IIS
---

## Threat Radar

- **SAP NetWeaver is under active attack.** CVE-2026-120017 (CVSS 10.0) allows unauthenticated full system compromise and is being exploited in the wild to target privileged accounts — patch immediately.

- **Three major US insurers disclosed breaches in a single week.** MetLife, Athene, and Allstate all reported incidents involving data exposure and service disruption, suggesting coordinated sector-wide targeting of financial services.

- **Trend Micro's partner portal was compromised** via the NemesIIS IIS vulnerability, exposing partner usernames, passwords, and contact details — downstream fraud and supply-chain risk is live.

- **GitLab has patched a critical code-execution flaw** (CVE-2026-151084) in the Image::ExifTool library affecting both CE and EE. Exploitation status is unknown but the attack surface is broad across DevOps environments.

- **Allstate attributed month-long service disruptions to AI-driven cyberattacks**, a notable public attribution that, while light on technical detail, signals evolving adversary tooling in the financial sector.

<br/>
---
<br/>

## Immediate Action Required

- **SAP NetWeaver — Patch Now (CVE-2026-120017):** Active exploitation is confirmed. Unauthenticated attackers can fully compromise SAP NetWeaver AS ABAP and ABAP Platform and are specifically targeting privileged accounts. SAP administrators must apply available patches immediately. Identity and access teams should audit privileged SAP account activity for signs of unauthorized use (T1078).

- **GitLab — Patch This Week (CVE-2026-151084):** A critical arbitrary code execution flaw in the Image::ExifTool library affects GitLab CE and EE. Exploitation has not been confirmed in the wild, but exposure to source code, CI/CD pipelines, and build credentials warrants urgent patching. DevOps and AppSec teams should prioritize this update.

- **Trend Micro Partner Portal — Credential Review:** If your organization participates in the Trend Micro partner ecosystem, treat portal credentials as compromised. Rotate passwords, check for reuse across other systems, and monitor for phishing or fraud attempts using exposed contact data.

<br/>
---
<br/>

## High-Impact Developments

### SAP NetWeaver Max-Severity Authentication Bypass Actively Exploited

- **What happened:** Threat actors are actively exploiting CVE-2026-120017, a CVSS 10.0 missing authentication vulnerability in SAP NetWeaver AS ABAP and ABAP Platform. Exploitation is confirmed and specifically targets privileged accounts, enabling full unauthenticated system compromise.

- **Why it matters:** SAP NetWeaver underpins core ERP, finance, and business operations for large enterprises. Unauthenticated access at this severity level means attackers can move laterally, exfiltrate sensitive data, and compromise privileged identity paths without any credential requirement.

- **Who should care:** SAP administrators, identity and access management teams, enterprise IT, and vulnerability management leads running any SAP NetWeaver AS ABAP or ABAP Platform deployment.

- **Recommended action:** Apply SAP's security patches for CVE-2026-120017 immediately. Audit privileged SAP account activity for anomalous access. Validate network-level controls limiting external access to SAP systems while patching is in progress.

- **Confidence:** High — active exploitation confirmed by multiple sources including Onapsis.

- **Search metadata:** CVE-2026-120017, T1078, SAP NetWeaver, SAP NetWeaver AS ABAP, SAP ABAP Platform, CVSS 10.0

**Intelligence Context**
- [Max-Severity SAP NetWeaver Vulnerability Exploited in Attacks](https://www.securityweek.com/max-severity-sap-netweaver-vulnerability-exploited-in-attacks/) — SecurityWeek
  - Context: Confirms active exploitation of CVE-2026-120017 and characterizes the flaw as a missing authentication bug enabling full unauthenticated system compromise.

- [Hackers Exploit CVSS 10.0 SAP NetWeaver Flaw to Target Privileged Accounts](https://thehackernews.com/2026/12/hackers-exploit-cvss-100-sap-netweaver.html) — The Hacker News
  - Context: Adds Onapsis attribution and specifies that active exploitation is focused on privileged account targeting, elevating the lateral movement and enterprise-wide compromise risk.

<br/>
---
<br/>

### Coordinated Cyberattack Wave Hits US Insurance Sector

- **What happened:** MetLife, Athene, and Allstate each disclosed cyberattack incidents within the same week. MetLife and Athene reported data exposure from intrusions; Allstate attributed service disruptions beginning in mid-November to AI-driven cyberattacks.

- **Why it matters:** Three simultaneous disclosures from major US insurers is not coincidental. The pattern indicates deliberate sector-wide targeting, with confirmed data exposure at two firms and sustained operational disruption at a third. Financial services organizations holding sensitive customer data face elevated risk of follow-on fraud and regulatory scrutiny.

- **Who should care:** Security and risk leadership at insurance and broader financial services organizations, incident response teams, and executive leadership responsible for breach notification obligations.

- **Recommended action:** Financial services security teams should pull threat intelligence for indicators tied to these incidents as they become available, assess exposure of customer PII and financial data, and validate breach notification timelines in incident response playbooks. Peer organizations in the sector should heighten monitoring.

- **Confidence:** Medium — breach disclosures are confirmed; attack methods and threat actor attribution remain publicly unspecified.

- **Search metadata:** MetLife, Athene, Allstate, insurance, data breach, service disruption, AI-driven attack

**Intelligence Context**
- [Cyberattack Wave Hits US Insurers as MetLife, Athene, Allstate Disclose Incidents](https://www.securityweek.com/cyberattack-wave-hits-us-insurers-as-metlife-athene-allstate-come-forward/) — SecurityWeek
  - Context: Consolidates all three insurer disclosures and frames the simultaneous timing as indicative of coordinated sector-wide targeting, with MetLife and Athene confirming data exposure.

- [Allstate blames service disruptions on AI-driven cyberattacks](https://www.bleepingcomputer.com/news/security/allstate-blames-service-disruptions-on-ai-driven-cyberattacks/) — Bleeping Computer
  - Context: Provides additional detail on Allstate's specific attribution of month-long service disruptions to AI-driven attack methods, though technical specifics remain limited.

<br/>
---
<br/>

### Trend Micro Partner Portal Breached via NemesIIS Exploitation

- **What happened:** Attackers exploited the NemesIIS vulnerability against a Trend Micro IIS server, exfiltrating partner portal usernames, passwords, and contact details.

- **Why it matters:** Vendor portal breaches create immediate downstream risk. Stolen partner credentials can be weaponized for phishing, business email compromise, and supply-chain intrusion attempts against organizations in the Trend Micro partner ecosystem. Active use of NemesIIS against an IIS-hosted portal confirms this tool is being deployed against Windows web infrastructure.

- **Who should care:** Organizations in the Trend Micro partner ecosystem, identity and access teams, and security architects responsible for third-party vendor risk and IIS-hosted web applications.

- **Recommended action:** Trend Micro partners should immediately rotate portal credentials and treat any exposed contact information as a phishing risk. Organizations running IIS should assess exposure to the NemesIIS vulnerability. Review third-party vendor portal access hygiene broadly.

- **Confidence:** High — breach confirmed by Trend Micro via SecurityWeek reporting.

- **Search metadata:** T1190, NemesIIS, IIS, Trend Micro partner portal, Windows, credential theft

**Intelligence Context**
- [Trend Micro Hacked via NemesIIS Vulnerability](https://www.securityweek.com/trend-micro-hacked-via-nemesiis-vulnerability/) — SecurityWeek
  - Context: Confirms the breach mechanism (NemesIIS exploitation on an IIS server) and the specific data stolen, including partner portal credentials and contact details.

<br/>
---
<br/>

### GitLab Patches Critical ExifTool Code Execution Flaw

- **What happened:** GitLab released security updates for Community Edition and Enterprise Edition addressing CVE-2026-151084, a critical flaw in the Image::ExifTool library (versions from 13.20) that allows arbitrary Perl code execution via crafted image files.

- **Why it matters:** GitLab is deeply embedded in software development and CI/CD pipelines. A code execution vulnerability exploitable via image upload can compromise source code repositories, build secrets, and deployment credentials. Exploitation has not been confirmed, but the attack surface is wide and the impact potential is severe.

- **Who should care:** DevOps teams, application security leads, and security architects responsible for GitLab CE or EE deployments, as well as any organization using Image::ExifTool independently.

- **Recommended action:** Apply GitLab security updates for CE and EE immediately. Validate that self-hosted GitLab instances are patched. Organizations using Image::ExifTool outside of GitLab should assess version exposure against CVE-2026-151084.

- **Confidence:** High — patch confirmed; exploitation status unknown.

- **Search metadata:** CVE-2026-151084, T1059, GitLab Community Edition, GitLab Enterprise Edition, Image::ExifTool, code execution

**Intelligence Context**
- [GitLab Patches Critical ExifTool Flaw That Could Enable Code Execution via Crafted Images](https://thehackernews.com/2026/12/gitlab-patches-critical-exiftool-flaw.html) — The Hacker News
  - Context: Details the vulnerability in Image::ExifTool versions from 13.20, the arbitrary Perl code execution mechanism via crafted images, and confirms GitLab has released patches for both CE and EE.

<br/>
---
<br/>

## Monitor Only

- Allstate's public attribution of sustained service disruptions to "AI-driven cyberattacks" beginning mid-November is notable as a disclosure posture, but lacks technical specifics sufficient for defensive action at this time — monitor for follow-on reporting with indicators. **Source:** Allstate blames service disruptions on AI-driven cyberattacks — [https://www.bleepingcomputer.com/news/security/allstate-blames-service-disruptions-on-ai-driven-cyberattacks/](https://www.bleepingcomputer.com/news/security/allstate-blames-service-disruptions-on-ai-driven-cyberattacks/)

<br/>
---
<br/>

## Analyst Observation

SAP NetWeaver at CVSS 10.0 with confirmed active exploitation is the clearest emergency in this brief. Any organization running NetWeaver AS ABAP that hasn't patched is operating with an open door. The insurance sector clustering warrants close attention: three simultaneous disclosures in a single week is not noise, and the absence of shared technical indicators in public reporting suggests either early-stage investigation or deliberate non-disclosure — neither is reassuring. The Trend Micro partner portal breach is a reminder that vendor ecosystems remain a reliable lateral entry point, and partner credential hygiene is consistently underinvested. GitLab's ExifTool patch should be treated as urgent given the CI/CD blast radius, even without confirmed exploitation — that window tends to close quickly once a critical CVE is public.

<br/>
---
<br/>

## Source Links

- Max-Severity SAP NetWeaver Vulnerability Exploited in Attacks — [https://www.securityweek.com/max-severity-sap-netweaver-vulnerability-exploited-in-attacks/](https://www.securityweek.com/max-severity-sap-netweaver-vulnerability-exploited-in-attacks/)

- Hackers Exploit CVSS 10.0 SAP NetWeaver Flaw to Target Privileged Accounts — [https://thehackernews.com/2026/12/hackers-exploit-cvss-100-sap-netweaver.html](https://thehackernews.com/2026/12/hackers-exploit-cvss-100-sap-netweaver.html)

- Cyberattack Wave Hits US Insurers as MetLife, Athene, Allstate Disclose Incidents — [https://www.securityweek.com/cyberattack-wave-hits-us-insurers-as-metlife-athene-allstate-come-forward/](https://www.securityweek.com/cyberattack-wave-hits-us-insurers-as-metlife-athene-allstate-come-forward/)

- Allstate blames service disruptions on AI-driven cyberattacks — [https://www.bleepingcomputer.com/news/security/allstate-blames-service-disruptions-on-ai-driven-cyberattacks/](https://www.bleepingcomputer.com/news/security/allstate-blames-service-disruptions-on-ai-driven-cyberattacks/)

- Trend Micro Hacked via NemesIIS Vulnerability — [https://www.securityweek.com/trend-micro-hacked-via-nemesiis-vulnerability/](https://www.securityweek.com/trend-micro-hacked-via-nemesiis-vulnerability/)

- GitLab Patches Critical ExifTool Flaw That Could Enable Code Execution via Crafted Images — [https://thehackernews.com/2026/12/gitlab-patches-critical-exiftool-flaw.html](https://thehackernews.com/2026/12/gitlab-patches-critical-exiftool-flaw.html)

<br/>
---
<br/>

_Generated by DevSecOpsDadAttack cyber threat intelligence._
