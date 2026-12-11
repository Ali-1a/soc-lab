# SOC Lab

My hands-on work while training to become a **SOC Tier 1 Analyst**: investigations, incident reports and study notes, written in my own words.

I am working through the TryHackMe **SOC Level 1** path and practising alert triage in simulated SOC environments.

> These are personal study notes. They do not contain room answers or flags. Data in practice reports is fictional unless it comes from a public sample.

## Investigations

| Report | Summary |
|---|---|
| [FormBook malware detection](report.md) | PCAP analysis of FormBook C2 check-ins: infected host, user and C2 servers identified in Wireshark |
| [TCP handshake breakdown](task2-tcp-handshake.md) | Field-by-field breakdown of a TCP handshake from the same capture, and what the RST close says about the malware |
| [Phishing: blocked vs allowed](incident-reports/phishing-blocked-vs-allowed.md) | Two phishing clicks with different outcomes, and why only one needed escalation |

## Labs

| Lab | Summary |
|---|---|
| **[Wazuh SIEM: server + Windows & Linux agents](https://github.com/Ali-1a/wazuh-siem-lab)** *(own repo)* | Deployed a full Wazuh 4.14 stack (indexer/manager/dashboard) and enrolled a Kali and a Windows 11 endpoint, then analyzed each one's alerts, vulnerabilities, MITRE ATT&CK activity and CIS hardening score from one dashboard — with the real install failures and how I fixed them |

## Notes

| Topic | File |
|---|---|
| Splunk: The Basics | [notes/splunk-basics.md](notes/splunk-basics.md) |
| Elastic Stack: The Basics | [notes/elastic-stack-basics.md](notes/elastic-stack-basics.md) |
| EDR & SIEM fundamentals | [notes/edr-siem-fundamentals.md](notes/edr-siem-fundamentals.md) |
| Introduction to SOAR | [notes/intro-to-soar.md](notes/intro-to-soar.md) |
| Pyramid of Pain | [notes/pyramid-of-pain.md](notes/pyramid-of-pain.md) |
| Cyber Kill Chain | [notes/cyber-kill-chain.md](notes/cyber-kill-chain.md) |
| MITRE ATT&CK | [notes/mitre-attack.md](notes/mitre-attack.md) |
| Phishing analysis | [notes/phishing-analysis.md](notes/phishing-analysis.md) |
| Network Security Monitoring | [notes/network-security-monitoring.md](notes/network-security-monitoring.md) |
| Web Security Monitoring | [notes/web-security-monitoring.md](notes/web-security-monitoring.md) |
| Windows Security Monitoring | [notes/windows-security-monitoring.md](notes/windows-security-monitoring.md) |
| Cyber Threat Intelligence | [notes/cyber-threat-intel.md](notes/cyber-threat-intel.md) |
| Threat intel enrichment (file/hash/IP/domain) | [notes/threat-intel-enrichment.md](notes/threat-intel-enrichment.md) |
| Linux Security Monitoring | [notes/linux-security-monitoring.md](notes/linux-security-monitoring.md) |
| Malware Concepts for SOC | [notes/malware-concepts.md](notes/malware-concepts.md) |
| SIEM alert triage & investigation | [notes/siem-triage.md](notes/siem-triage.md) |
| SPL vs KQL cheatsheet | [cheatsheets/siem-queries.md](cheatsheets/siem-queries.md) |
| Wireshark & Snort cheatsheet | [cheatsheets/wireshark-snort.md](cheatsheets/wireshark-snort.md) |
| Linux log analysis cheatsheet | [cheatsheets/linux-log-analysis.md](cheatsheets/linux-log-analysis.md) |

## Tools

- **[IOC Triage](https://github.com/Ali-1a/ioc-triage)** *(own repo)* — extract, defang, de-duplicate and rank indicators of compromise by the Pyramid of Pain. Browser page + Python CLI, tested on real CISA IOC data.
- **[SOC Alert Report Builder](tools/soc-report-builder.html)** — a single-page form that turns triage findings into a structured incident report (5W summary, defanged IOCs, recommended next steps).

## Progress

- [x] Core SOC Solutions (SIEM, EDR, SOAR)
- [x] Splunk: The Basics
- [x] Elastic Stack: The Basics
- [x] Introduction to SOAR
- [x] Pyramid of Pain
- [x] Cyber Kill Chain
- [x] MITRE ATT&CK (tactics, techniques, Navigator, Groups, D3FEND, Mitigations)
- [x] Phishing Analysis
- [x] Network Security Monitoring (Wireshark, Snort, exfiltration & MITM detection)
- [x] Web Security Monitoring (log analysis, web shells, DDoS detection)
- [x] Windows Security Monitoring (Event IDs, Sysmon, Windows threat detection)
- [x] Threat Analysis Tools (CTI, VirusTotal, MalwareBazaar, sandbox & IP/domain enrichment)
- [x] Linux Security Monitoring (auth.log, journalctl, SSH attacks, privesc & persistence)
- [x] Malware Concepts for SOC (malware types, static vs dynamic analysis, living off the land)
- [x] SIEM Triage for SOC (alert triage, log correlation & incident timelines in Splunk/Elastic)
- [x] SOC Simulator: phishing scenario (passed, all true positives identified)
- [x] LetsDefend: live alert triage (web attack false-positive investigation)

## My triage method

1. **Read the alert** and pick one unique indicator (IP, domain, URL, email address).
2. **Search the SIEM** for that indicator across the full time range.
3. **Ask one question:** is this normal or suspicious? Use asset/identity lookups and threat intelligence.
4. **Check the outcome:** was the connection blocked or allowed? This decides escalation.
5. **Write the report:** only what I verified, with the reason behind every decision.

## Skills

`Wazuh / SIEM deployment` · `Wireshark` · `Splunk` · `Elastic Stack / Kibana` · `SPL` · `KQL` · `MITRE ATT&CK` · `Windows Event Logs / Sysmon` · `Linux log analysis` · `Web log analysis` · `Threat intelligence / CTI` · `VirusTotal / MalwareBazaar` · `Sandbox analysis` · `Malware analysis` · `Python` · `Phishing analysis` · `Alert triage` · `Incident reporting`

## License

MIT — see [LICENSE](LICENSE).
