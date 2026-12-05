# Cyber Threat Intelligence (CTI)

The discipline of turning raw data about adversaries into **evidence-based knowledge that drives a decision** — what to block, what to hunt, what to report. For a SOC analyst, CTI is what turns a lone alert into context: *who* does this, *how*, and *what they do next*.

## Data → Information → Intelligence

Not everything is "intelligence". The value climbs as context is added:

| Level | What it is | Example |
|---|---|---|
| **Data** | raw, no context | an IP address in a log |
| **Information** | data + some meaning | "this IP contacted 40 hosts in 5 minutes" |
| **Intelligence** | analysed, actionable | "this IP is a known Cobalt Strike C2 used by APT X; block it and hunt for beacons" |

The analyst's job is to climb that ladder — a bare IOC is not intelligence until it informs an action.

## The Intelligence Lifecycle

CTI is produced in a repeatable cycle:

1. **Direction** — what do we need to know? (the requirements)
2. **Collection** — gather data (OSINT, feeds, logs, sandboxes)
3. **Processing** — normalise, de-duplicate, defang, structure
4. **Analysis** — turn it into assessments and recommendations
5. **Dissemination** — deliver it to whoever acts on it, in their language
6. **Feedback** — did it help? refine the requirements

A SOC analyst mostly lives in **Collection → Processing → Analysis**.

## The three levels of CTI (know your audience)

| Level | Audience | Time horizon | Content |
|---|---|---|---|
| **Strategic** | executives, CISO | long-term | threat landscape, risk, who targets our sector |
| **Operational** | SOC leads, IR | campaign-level | adversary TTPs, tooling, infrastructure |
| **Tactical** | Tier 1/2 analysts | immediate | IOCs — hashes, IPs, domains, URLs to detect/block |

As a Tier 1 analyst, I consume **tactical** intel daily, and feed observations up to operational.

## IOCs vs IOAs

- **IOC (Indicator of Compromise):** evidence an attack *happened* — a known-bad hash, IP, domain. Reactive.
- **IOA (Indicator of Attack):** behaviour that shows an attack *in progress* — e.g. a Word document spawning PowerShell. Proactive, harder for the attacker to change.

This maps straight onto the [Pyramid of Pain](pyramid-of-pain.md): IOCs sit low (cheap to change), IOAs/TTPs sit at the top (painful to change).

## Sharing standards

Intel is only useful if it can move between tools and teams:

- **STIX** (Structured Threat Information eXpression) — a common *language/format* for describing threats (indicators, actors, TTPs).
- **TAXII** (Trusted Automated eXchange of Intelligence Information) — the *transport* that delivers STIX between parties.
- **ISACs** — sector sharing communities (finance, health, etc.).
- **Traffic Light Protocol (TLP)** — how sensitive the intel is and who it may be shared with (RED → AMBER → GREEN → CLEAR).

## Frameworks CTI leans on

| Framework | What it gives CTI | My note |
|---|---|---|
| **MITRE ATT&CK** | a shared vocabulary of techniques | [mitre-attack.md](mitre-attack.md) |
| **Cyber Kill Chain** | the 7-stage intrusion narrative | [cyber-kill-chain.md](cyber-kill-chain.md) |
| **Pyramid of Pain** | how much blocking an indicator hurts | [pyramid-of-pain.md](pyramid-of-pain.md) |
| **Diamond Model** | links adversary, capability, infrastructure, victim | — |

## Where this connects to my SOC work

- The practical enrichment side (VirusTotal, MalwareBazaar, sandboxes, IP/domain lookups) is in my [threat-intel-enrichment note](threat-intel-enrichment.md).
- Processing/defanging IOCs safely is what my [IOC Triage tool](https://github.com/Ali-1a/ioc-triage) automates.

## Takeaways

1. Intelligence = data **plus analysis plus a decision**. A raw IOC isn't intelligence yet.
2. Match the product to the audience: tactical IOCs for analysts, strategic landscape for executives.
3. STIX/TAXII let intel travel; ATT&CK lets everyone describe it the same way.
