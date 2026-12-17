---
layout: post
title: "Threat Intelligence Brief - Thursday, December 17, 2026"
subtitle: "Operational threat reporting for defenders who need signal, not noise."
date: 2026-12-17
author: DevSecOpsDad
categories:
  - threat-intelligence
tags:
  - Cyber-Security-News
  - CVE-2026-145705
  - CVE-2026-131524
  - T1190
  - T1059
  - T1548
  - T1070
  - Microsoft
  - Cisco
  - Google
  - Windows
  - NemesIIS
---

## Threat Radar

- **Perimeter under siege:** Three actively exploited vulnerabilities — in Cisco ASA/FTD firewalls, Microsoft Windows HTTP.sys, and Barracuda Email Security Gateways — are being weaponized simultaneously, creating compounding exposure across network, OS, and email security layers.

- **Federal breach via IIS variant:** The DOJ's crisis communications system was compromised through a NemesIIS vulnerability, with backups of eight databases exfiltrated. IIS-adjacent attack surface is under active, targeted exploitation.

- **Windows kernel driver actively exploited:** CVE-2026-145705 (IIS2Bleed) allows unauthenticated remote attackers to read privileged process memory from internet-facing Windows systems. Microsoft has confirmed in-the-wild exploitation. A patch exists and must be applied now.

- **Cisco firewall RCE confirmed in the wild:** CVE-2026-131524 grants root-level code execution on Cisco ASA and FTD appliances remotely. Successful exploitation gives attackers direct network access and lateral movement capability from the perimeter inward.

- **Healthcare breach scale warrants board attention:** Abbott is notifying 14.5 million individuals following a cyberattack on its Cancer Diagnostics business. The scale triggers mandatory regulatory obligations and sets a precedent for peer organizations.

- **Email security appliance compromise with log erasure:** Attackers exploiting Barracuda ESG are gaining root access, installing persistent malware, and actively erasing logs — complicating forensic response and extending dwell time.

<br/>
---
<br/>

## Immediate Action Required

- **Cisco ASA/FTD — CVE-2026-131524:** Apply the available patch immediately. Unauthenticated root RCE on perimeter firewalls is a worst-case scenario. Validate all internet-exposed ASA and FTD appliances and review for indicators of compromise.

- **Microsoft Windows HTTP.sys — CVE-2026-145705 (IIS2Bleed):** Apply the Microsoft patch now. Any internet-facing Windows system running IIS or HTTP.sys is in scope. Prioritize externally reachable hosts and validate patch status across the estate.

- **Barracuda Email Security Gateway:** Apply the vendor-released patch immediately. Conduct a full audit for persistent malicious files and review log integrity — attackers are actively erasing evidence. Treat any appliance that was unpatched during the exposure window as potentially compromised.

- **NemesIIS exposure review:** If your organization runs NemesIIS or any IIS-adjacent web server software, assess exposure now. The DOJ breach confirms active exploitation in high-value environments. Review internet-facing IIS deployments for anomalous access patterns.

<br/>
---
<br/>

## High-Impact Developments

### US Department of Justice Breached via NemesIIS Vulnerability

- **What happened:** Threat actors exploited a vulnerability in NemesIIS to compromise the DOJ's crisis communications system, exfiltrating backups of eight databases.

- **Why it matters:** Targeting a crisis communications system is tactically deliberate — it degrades the victim's ability to coordinate incident response. Database backup theft points to bulk data exfiltration as the primary objective. This is a high-confidence signal that IIS-family software is under active, targeted exploitation.

- **Who should care:** Government agencies, defense contractors, and any organization running IIS-adjacent infrastructure. Security operations and incident response teams should treat this as a threat intelligence trigger.

- **Recommended action:** Audit all NemesIIS and IIS deployments for unauthorized access. Review web server logs for exploitation indicators aligned with T1190. Escalate to leadership given the federal context and potential for follow-on targeting of government supply chains.

- **Confidence:** High — active exploitation confirmed.

- **Search metadata:** T1190, NemesIIS, IIS, Data Breach, Government

**Intelligence Context**
- [US Justice Department Reportedly Hacked via NemesIIS Vulnerability — SecurityWeek](https://www.securityweek.com/us-justice-department-reportedly-hacked-via-nemesiis-vulnerability/)
  - Context: SecurityWeek reports confirmed exploitation of NemesIIS to breach DOJ crisis communications infrastructure, with eight database backups stolen. This is the primary and sole source for this incident.

<br/>
---
<br/>

### Microsoft IIS2Bleed (CVE-2026-145705) Actively Exploited in the Wild

- **What happened:** Microsoft confirmed active in-the-wild exploitation of CVE-2026-145705, a high-severity flaw in the Windows HTTP.sys kernel driver. The vulnerability allows remote, unauthenticated attackers to read memory from privileged processes on affected systems. A patch has been released.

- **Why it matters:** Kernel-level memory disclosure from an unauthenticated remote position is a high-value primitive — it can expose credentials, session tokens, cryptographic material, and other sensitive data in privileged process memory. The breadth of Windows IIS deployments makes this a wide-surface, high-yield target.

- **Who should care:** Windows administrators, SOC teams, and vulnerability management leads responsible for any internet-facing Windows or IIS infrastructure.

- **Recommended action:** Apply the Microsoft patch for CVE-2026-145705 without delay. Identify all internet-exposed Windows systems running HTTP.sys or IIS. Review access logs for anomalous HTTP request patterns consistent with memory probing activity.

- **Confidence:** High — Microsoft-confirmed active exploitation, corroborated by multiple sources.

- **Search metadata:** CVE-2026-145705, T1190, HTTP.sys, IIS, Windows, Microsoft, Information Disclosure

**Intelligence Context**
- [Microsoft Flags In-the-Wild Exploitation of IIS2Bleed Vulnerability — SecurityWeek](https://www.securityweek.com/microsoft-flags-in-the-wild-exploitation-of-iis2bleed-vulnerability/)
  - Context: SecurityWeek details CVE-2026-145705 as a remote unauthenticated memory disclosure flaw in HTTP.sys, with Microsoft confirming active exploitation and a patch available.

- [Microsoft: Windows IIS2Bleed flaw now exploited in attacks — Bleeping Computer](https://www.bleepingcomputer.com/news/microsoft/microsoft-flags-windows-iis2bleed-flaw-as-actively-exploited/)
  - Context: Bleeping Computer independently corroborates Microsoft's warning, confirming the HTTP.sys kernel driver flaw is under active attack and that the patch was recently released.

<br/>
---
<br/>

### Cisco Firewall RCE (CVE-2026-131524) Exploited in Active Attacks

- **What happened:** CVE-2026-131524 is being actively exploited in the wild, enabling remote attackers to execute arbitrary code with root privileges on Cisco ASA and FTD firewall appliances. A patch is available.

- **Why it matters:** Root-level RCE on a perimeter firewall gives attackers the ability to manipulate traffic, disable security controls, pivot laterally into internal networks, and establish persistent footholds — all from a position of implicit trust within the network architecture.

- **Who should care:** Network security teams, SOC leaders, and any organization with internet-exposed Cisco ASA or FTD appliances.

- **Recommended action:** Apply the Cisco patch for CVE-2026-131524 immediately. Audit ASA and FTD appliances for unauthorized access or configuration changes. Treat any unpatched appliance that was internet-exposed as potentially compromised and initiate investigation accordingly.

- **Confidence:** High — active exploitation confirmed.

- **Search metadata:** CVE-2026-131524, T1190, T1059, Cisco, ASA, FTD, Code Execution

**Intelligence Context**
- [Code Execution Flaw in Cisco Firewalls Exploited in Attacks — SecurityWeek](https://www.securityweek.com/code-execution-flaw-in-cisco-firewalls-exploited-in-attacks/)
  - Context: SecurityWeek confirms active in-the-wild exploitation of CVE-2026-131524, which grants unauthenticated root code execution on Cisco ASA and FTD appliances, with a patch available.

<br/>
---
<br/>

### Barracuda Email Security Gateway Exploited for Root Access and Log Erasure

- **What happened:** Attackers exploited a critical vulnerability in Barracuda Email Security Gateway appliances to gain root access, install persistent malware, and deliberately erase log entries. Barracuda has released a patch and identified affected customers.

- **Why it matters:** Root access combined with persistent malware and active log erasure indicates an operationally aware threat actor focused on long-term access while degrading defenders' ability to detect or scope the compromise. Email gateways process all inbound and outbound mail, making them high-value targets for credential harvesting and business email intelligence collection.

- **Who should care:** Email security teams, SOC leaders, and incident response teams at any organization running Barracuda ESG appliances. Legal and compliance teams should be aware given potential mail content exposure.

- **Recommended action:** Apply the Barracuda patch immediately. Conduct a full forensic review of ESG appliances for persistent files and backdoors. Do not rely on appliance-local logs — cross-reference with upstream network telemetry. Treat mail flow and credentials as potentially exposed during the compromise window.

- **Confidence:** High — vendor-confirmed active exploitation with patch released.

- **Search metadata:** T1548, T1070, Barracuda, Email Security Gateway, Privilege Escalation, Defense Evasion

**Intelligence Context**
- [Hackers Exploit Critical Barracuda Flaw to Hijack Email Security Gateways and Erase Logs — The Hacker News](https://thehackernews.com/2026/12/hackers-exploit-critical-barracuda-flaw.html)
  - Context: The Hacker News reports Barracuda's own disclosure of active exploitation, confirming root access, persistent malware installation, and deliberate log removal by attackers, with a patch now available.

<br/>
---
<br/>

### Abbott Healthcare Data Breach Affects 14.5 Million Individuals

- **What happened:** Abbott has begun notifying 14.5 million individuals affected by a cyberattack targeting its Cancer Diagnostics business, formerly operating as Exact Sciences. The attack vector has not been publicly disclosed.

- **Why it matters:** At 14.5 million affected individuals, this breach crosses thresholds triggering mandatory HIPAA notification obligations, potential state-level regulatory action, and significant litigation exposure. Breaches of this scale set enforcement and litigation precedents that affect peer organizations across healthcare.

- **Who should care:** Healthcare CISOs, legal and compliance teams, and executive leadership. Organizations with similar diagnostic or patient data holdings should benchmark their own notification readiness against this incident.

- **Recommended action:** Legal teams should assess whether any third-party relationships with Abbott or Exact Sciences create downstream notification obligations. Monitor for further disclosure on attack vector as details emerge.

- **Confidence:** Medium — breach confirmed, attack vector and full scope not yet publicly disclosed.

- **Search metadata:** Abbott, Cancer Diagnostics, Data Breach, healthcare

**Intelligence Context**
- [Abbott Data Breach Reportedly Impacts 14.5 Million People — SecurityWeek](https://www.securityweek.com/abbott-data-breach-reportedly-impacts-14-5-million-people/)
  - Context: SecurityWeek reports Abbott has initiated notifications to 14.5 million individuals following a cyberattack on its Cancer Diagnostics division, formerly Exact Sciences, with limited technical detail currently available.

<br/>
---
<br/>

## Monitor Only

- No additional items from today's feed cleared the threshold for Monitor Only coverage beyond those addressed above. All high-signal items have been escalated to Immediate Action or High-Impact Developments.

<br/>
---
<br/>

## Analyst Observation

Today's brief reflects a threat environment where perimeter and security appliances are the primary target class — firewalls, email gateways, and web servers all under active exploitation simultaneously. This is not coincidental. Attackers have learned that security appliances carry inconsistent patch cadences, limited EDR visibility, and privileged network positions that make them ideal initial access vectors. The DOJ breach via NemesIIS, layered on the Cisco and Barracuda incidents, indicates that IIS-family and appliance-based attack surface is being systematically worked. The Barracuda log erasure behavior is a particular operational concern: if your forensic capability depends on appliance-local logs, you have a blind spot that sophisticated actors are already exploiting.

<br/>
---
<br/>

## Source Links

- US Justice Department Reportedly Hacked via NemesIIS Vulnerability — [https://www.securityweek.com/us-justice-department-reportedly-hacked-via-nemesiis-vulnerability/](https://www.securityweek.com/us-justice-department-reportedly-hacked-via-nemesiis-vulnerability/)

- Microsoft Flags In-the-Wild Exploitation of IIS2Bleed Vulnerability — [https://www.securityweek.com/microsoft-flags-in-the-wild-exploitation-of-iis2bleed-vulnerability/](https://www.securityweek.com/microsoft-flags-in-the-wild-exploitation-of-iis2bleed-vulnerability/)

- Microsoft: Windows IIS2Bleed flaw now exploited in attacks — [https://www.bleepingcomputer.com/news/microsoft/microsoft-flags-windows-iis2bleed-flaw-as-actively-exploited/](https://www.bleepingcomputer.com/news/microsoft/microsoft-flags-windows-iis2bleed-flaw-as-actively-exploited/)

- Code Execution Flaw in Cisco Firewalls Exploited in Attacks — [https://www.securityweek.com/code-execution-flaw-in-cisco-firewalls-exploited-in-attacks/](https://www.securityweek.com/code-execution-flaw-in-cisco-firewalls-exploited-in-attacks/)

- Hackers Exploit Critical Barracuda Flaw to Hijack Email Security Gateways and Erase Logs — [https://thehackernews.com/2026/12/hackers-exploit-critical-barracuda-flaw.html](https://thehackernews.com/2026/12/hackers-exploit-critical-barracuda-flaw.html)

- Abbott Data Breach Reportedly Impacts 14.5 Million People — [https://www.securityweek.com/abbott-data-breach-reportedly-impacts-14-5-million-people/](https://www.securityweek.com/abbott-data-breach-reportedly-impacts-14-5-million-people/)

<br/>
---
<br/>

_Generated by DevSecOpsDadAttack cyber threat intelligence._
