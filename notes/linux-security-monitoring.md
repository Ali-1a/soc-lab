# Linux Security Monitoring

How Linux logging works and how I use it to detect common Linux attacks. Linux runs most servers, so reading its logs is a core SOC skill. The hands-on command reference is in my [Linux log analysis cheatsheet](../cheatsheets/linux-log-analysis.md).

## Where Linux logs live

| Source | What it records |
|---|---|
| `/var/log/auth.log` (Debian/Ubuntu) · `/var/log/secure` (RHEL) | **authentication** — SSH, sudo, user creation. The SOC workhorse |
| `/var/log/syslog` · `/var/log/messages` | general system events |
| `journalctl` (systemd journal) | unified access to all service logs |
| `~/.bash_history` | commands a user/attacker typed |
| `/var/log/` (whole dir) | per-service logs (apache, nginx, cron…) |
| `last` / `lastb` / `/var/log/wtmp`,`btmp` | successful / failed login history |

## Initial Access — SSH (Threat Detection 1)

SSH is the Linux equivalent of RDP: powerful and often poorly defended. Attackers get in two main ways — a **stolen key** or a **breached/weak password**. Maps to **ATT&CK T1021.004 (SSH)** and **T1110 (Brute Force)**.

What I look for in `auth.log`:
- **Brute force:** many `Failed password` from one IP in a short window.
- **Invalid users:** `Invalid user admin from <ip>` — scanning for accounts.
- **The breach moment:** an `Accepted password`/`Accepted publickey` from the *same IP* right after a wave of failures = likely successful compromise.

The story is the pattern — repeated failures **then** a success — not any single line.

## First actions after the breach (Threat Detection 2)

Once in, attackers do reconnaissance and escalate. The tells:
- **Discovery commands** in `.bash_history` or process logs: `whoami`, `id`, `uname -a`, `cat /etc/passwd`, `netstat`, `ps`.
- **Privilege escalation:**
  - `sudo` usage and failures in `auth.log` (`sudo: ... COMMAND=`).
  - `su` to root.
  - abuse of **SUID** binaries, or a writable `sudoers`/misconfig (GTFOBins-style).
- Maps to **Discovery (TA0007)** and **Privilege Escalation (TA0004)**.

## Persistence — staying after reboot (Threat Detection 3)

Where attackers hide so a reboot or a password reset doesn't evict them:

| Technique | Where to look |
|---|---|
| **Cron jobs** | `/etc/crontab`, `/etc/cron.*`, `crontab -l` per user |
| **systemd services/timers** | new unit files in `/etc/systemd/system/`, `.timer` units |
| **SSH authorized_keys** | an attacker's key added to `~/.ssh/authorized_keys` |
| **Shell profile** | malicious lines in `~/.bashrc`, `~/.bash_profile`, `/etc/profile` |
| **New users / groups** | `useradd`, a new UID 0 account in `/etc/passwd` |

Maps to **Persistence (TA0003)** — e.g. T1053.003 (Cron), T1098.004 (SSH authorized_keys).

## Living off the Land (Linux)

Attackers abuse built-in tools to blend in: `curl`/`wget` to download payloads, `base64` to decode, `chmod +x`, `nohup`/`&` to background a process, `python`/`bash` reverse shells. A command is normal admin activity *or* an attack — the **context and sequence** decide, not the binary.

## Connections to my own work

- Same discipline as my [SIEM work](splunk-basics.md): pick an indicator (an IP, a user), search the log across the full range, decide normal vs suspicious.
- The "repeated failures then success" SSH pattern mirrors the brute-force logic in [Windows Security Monitoring](windows-security-monitoring.md) (Event 4625 → 4624) — same idea, different OS.
- A signature/command match is **not a verdict** — the analyst confirms intent, as in my [Wireshark/Snort cheatsheet](../cheatsheets/wireshark-snort.md).

## Takeaways

1. `auth.log` / `secure` first — SSH, sudo and new accounts all surface there.
2. The attack is the **pattern over time** (failures → success → discovery → persistence), not one line.
3. Persistence hides in a known set of places (cron, systemd, authorized_keys, shell profiles) — learn to check them all.
