# SIEM Alert Triage & Investigation

How a SIEM is used in the real SOC loop: detect early signs of an attack, **triage** the alert, and **correlate logs across sources into an incident timeline**. This is the applied layer above my query-basics notes — [Splunk](splunk-basics.md), [Elastic](elastic-stack-basics.md), and the [SPL vs KQL cheatsheet](../cheatsheets/siem-queries.md).

## What triage actually is

An alert is a *claim* that something might be wrong. Triage is deciding, quickly and with evidence:

1. **Is it real?** True Positive vs False Positive.
2. **How bad?** scope — one host or many, blocked or succeeded.
3. **What next?** close it, or escalate with a timeline.

The output is a **verdict + the evidence behind it**, not a gut feeling.

## My triage workflow

1. **Read the alert** — what fired, and pick one strong pivot (an IP, user, host, hash).
2. **Pivot in the SIEM** — search that indicator across the *full* time range.
3. **Scope** — how many hosts/users/events are involved? first and last seen?
4. **Build the timeline** — order the related events: initial access → actions → impact.
5. **Decide** — TP/FP, and whether the malicious action was *blocked* or *succeeded* (this sets severity).
6. **Escalate or close** — with the timeline and IOCs, defanged, in the report.

## Alert triage with Splunk (SPL)

The investigative SPL beyond a plain keyword search:

```spl
index=* sourcetype=... <indicator>          | head 100          # see raw events
... | stats count by src_ip, dest_ip, user                      # who talked to whom
... | timechart span=1h count                                   # spot the spike
... | stats earliest(_time) as first, latest(_time) as last by host   # scope a host
... | transaction user maxspan=10m                              # group a session
```

The move is **search → narrow → aggregate (`stats`/`timechart`) → pivot** on what stands out.

## Alert triage with Elastic (KQL / Kibana)

Same logic, Elastic tooling:
- **KQL** to filter: `event.action:"logon" and source.ip:"<ip>"`.
- **Kibana filters + time picker** to scope the window.
- **Visualizations / Lens** for the "count over time" spike.
- **Discover** to read the raw documents behind a hit.

(ELK = Elasticsearch + Logstash/Beats + Kibana — store, ship, visualise.)

## Building an incident timeline

The deliverable of a real investigation. Correlate across sources so the story is one ordered sequence:

| Time | Source | Event | Meaning |
|---|---|---|---|
| T0 | auth log | successful login after failures | initial access |
| T0+2m | process log | discovery commands run | recon |
| T0+10m | network log | outbound to unknown IP | possible C2 / exfil |

Correlation is the SIEM's superpower — tying a firewall block, a login and a process on *different* machines into one incident.

## The challenge rooms (ItsyBitsy / Benign)

These put the whole method together: investigate a compromised host end-to-end from its logs — start from the alert/IOC, pivot, scope, timeline, verdict. Exactly the Tier 1 job, under one scenario.

## Connections to my own work

- Builds directly on [Splunk](splunk-basics.md) and [Elastic](elastic-stack-basics.md) basics — this note is the *investigation* on top of the *queries*.
- The timeline maps attacker actions to [MITRE ATT&CK](mitre-attack.md) tactics and the [Cyber Kill Chain](cyber-kill-chain.md).
- Same "blocked vs succeeded decides escalation" rule as my [phishing case](../incident-reports/phishing-blocked-vs-allowed.md).

## Takeaways

1. Triage = **verdict + evidence**: TP/FP, scope, and blocked-vs-succeeded.
2. The method is tool-agnostic — search → narrow → aggregate → pivot — whether SPL or KQL.
3. The real product of an investigation is a **correlated timeline**, not a single matching event.
