# Threat Intelligence Enrichment — Files, Hashes, IPs & Domains

The hands-on half of the **Threat Analysis Tools** module: given a suspicious artefact (a file, a hash, an IP, a domain), use open-source threat intelligence to answer *is this malicious, and what do I do about it?* — then record it safely. The concept side is in my [Cyber Threat Intelligence note](cyber-threat-intel.md).

## File & Hash enrichment

### Generate the hash first

A filename lies; a cryptographic hash doesn't. Any byte change = a new hash, so hashes are the immutable way to identify a sample.

| Platform | Command |
|---|---|
| Windows (CMD) | `certutil -hashfile sample.exe SHA256` |
| Windows (PowerShell) | `Get-FileHash -Algorithm SHA256 sample.exe` |
| Linux | `sha256sum sample.exe` |

Analyst habits: **store hashes in lowercase**, hash both an archive *and* its extracted binary, and never record a hash without the context of where/when it was seen.

### Read a VirusTotal-style report

What to look at, and the red flags:

| Section | What it tells me | Red flag |
|---|---|---|
| **Detection score** | how many vendors flag it (e.g. 60/70) | 5+ solid vendors flag it |
| **Threat labels** | vendor family/capability names (e.g. `ransomware.akira`) | consistent family across vendors |
| **Properties** | type, size, compile timestamp | compile time at odd hours; entropy > 7.5 in a non-media file |
| **Relations** | IPs/domains/files it talks to | known-bad infrastructure, DGA-like domains |
| **Behavior** | runtime actions | registry edits, process injection, dropped files |

New malware often has **low initial detection** — recheck after 24–72h, and cross-reference other sources.

### Cross-reference MalwareBazaar

- **Family tags** (`#IcedID`, `#akira`) — a file with only 5/70 on VT but tagged a known family is still malicious.
- **YARA rules** attached to a sample — grab them for EDR/SIEM hunting.
- **Campaign/actor tags** (`#TA551`) — link an incident to a known adversary.
- Search syntax: `sha256:<hash>`.

### The timestamp lesson (learned the hard way)

A threat-intel report carries several timestamps, and the question wording decides which one answers it:

| Field | Meaning |
|---|---|
| **ITW / First Seen In The Wild** | first observed anywhere in the wild |
| **(First) Submission / Submitted** | first time the file was *uploaded to the service* |
| **Last Submission** | most recent upload |
| **(Last) Analysis / Analysed** | most recent time the service *ran* the analysis |

"When was the file **submitted**?" → the **Submission** field, **not** the Analysis field. They differ, so reading the wrong one gives a plausible-but-wrong answer.

And the **format**: services display time as ISO 8601, e.g. `2023-07-10T08:22:15Z`. A `YYYY-MM-DD HH:MM:SS` answer needs the ISO form converted:

```
2023-07-10T08:22:15Z   →   2023-07-10 08:22:15
            ↑ drop the T, use a space        ↑ drop the Z (UTC)
```

> **Lesson:** "Submission" ≠ "Analysis" ≠ "First seen", and `T`/`Z` is ISO-8601 formatting, not part of the value. Match the field to the question, and clean the format.

## Sandbox analysis (dynamic)

Static properties give identity; a **sandbox** detonates the file in a disposable, instrumented VM to show *impact* — processes, registry writes, dropped files, network calls.

| Tool | Strength |
|---|---|
| **Hybrid Analysis** | behaviour tree + clean MITRE ATT&CK heatmap — fast executive view |
| **Joe Sandbox** | deep: system calls, strings, memory dumps — for reverse/detection engineers |

As Tier 1, I use the sandbox to: **confirm execution**, **extract runtime IOCs** (domains, mutexes, dropped payloads), and read its **auto-mapped ATT&CK** techniques.

### Sandbox limitations (don't trust blindly)

- **Evasion:** malware checks for VM/sandbox artefacts or debuggers and stays dormant → false negative.
- **Limited run time (2–5 min):** multi-stage or time-delayed payloads may never fire.
- **Encrypted traffic:** many sandboxes can't decrypt TLS → blind C2.
- **Fileless / Living-off-the-Land:** PowerShell/WMI threats that never touch disk slip past file-based analysis.

A clean sandbox verdict is **not** proof of safety — cross-reference.

## IP & Domain enrichment

| Source | What it gives |
|---|---|
| **VirusTotal** | vendor verdicts, passive DNS, related files for an IP/domain |
| **AbuseIPDB** | community abuse reports + confidence score for an IP |
| **WHOIS** | registration age/owner — a domain registered yesterday is suspicious |
| **Passive DNS** | history of what resolved to an IP (fast-flux, shared hosting) |
| **URLScan.io** | detonates a URL safely, screenshots the page, shows requests |
| **Shodan** | open ports/services on an IP (is it a known C2 panel?) |

Always **defang** IPs/domains/URLs before they touch a report (`hxxp`, `[.]`) — exactly what my [IOC Triage tool](https://github.com/Ali-1a/ioc-triage) automates.

## My enrichment workflow

1. **Identify** the artefact (generate the hash if it's a file).
2. **Look it up** across sources — VT, MalwareBazaar, AbuseIPDB, sandbox.
3. **Read, don't skim** — match each field to the question; mind submission vs analysis time.
4. **Rank** by [Pyramid of Pain](pyramid-of-pain.md) — block what hurts the adversary most.
5. **Record** safely — defanged IOCs, with context, in the report.

## Takeaways

1. Hash first — the name lies, the hash doesn't.
2. One source is a data point, not a verdict — cross-reference VT + MalwareBazaar + sandbox.
3. A clean sandbox result can be evasion; context and correlation beat any single tool.
