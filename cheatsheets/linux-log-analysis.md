# Linux Log Analysis Cheatsheet

A practical reference for investigating a Linux host from its logs. The goal is not to memorise every command — it's to know the core log sources and the *logic* to build the rest. Companion note: [Linux Security Monitoring](../notes/linux-security-monitoring.md).

## Key log files

```
/var/log/auth.log     # Debian/Ubuntu — authentication (SSH, sudo, users)
/var/log/secure       # RHEL/CentOS   — same role as auth.log
/var/log/syslog       # Debian — general system
/var/log/messages     # RHEL   — general system
~/.bash_history       # commands a user typed
/var/log/wtmp,btmp    # login history (read with last / lastb)
```

## SSH investigation (auth.log)

```bash
# Brute force: failed password attempts
grep "Failed password" /var/log/auth.log

# Who succeeded, and when (the breach moment)
grep "Accepted" /var/log/auth.log

# Scanning for accounts that don't exist
grep "Invalid user" /var/log/auth.log

# Rank attacking IPs: extract IP, count, sort
grep "Failed password" /var/log/auth.log \
  | grep -oE "([0-9]{1,3}\.){3}[0-9]{1,3}" | sort | uniq -c | sort -nr
```

## Logins and sessions

```bash
last            # successful logins (from wtmp)
lastb           # FAILED logins (from btmp) — brute-force overview
who             # who is logged in right now
w               # logged-in users + what they're running
```

## Privilege escalation

```bash
grep "sudo" /var/log/auth.log            # sudo usage and failures
grep "COMMAND=" /var/log/auth.log        # what was run via sudo
find / -perm -4000 -type f 2>/dev/null   # SUID binaries (escalation paths)
```

## Persistence — where attackers hide

```bash
# Cron
cat /etc/crontab; ls -la /etc/cron.*; crontab -l

# systemd services / timers (look for unfamiliar units)
ls -la /etc/systemd/system/; systemctl list-timers

# SSH keys added for backdoor access
cat ~/.ssh/authorized_keys

# Malicious lines in shell startup files
cat ~/.bashrc ~/.bash_profile /etc/profile

# New or UID-0 accounts
awk -F: '$3==0 {print $1}' /etc/passwd    # anyone with root UID
```

## journalctl (systemd journal)

```bash
journalctl -u ssh --no-pager        # one service's logs
journalctl --since "1 hour ago"     # by time window
journalctl -p err                   # only errors
journalctl -f                       # live tail
```

## Reading a host's activity

| I want to know… | Do this |
|---|---|
| Who brute-forced SSH | `grep "Failed password"` → rank IPs |
| Did anyone get in | `grep "Accepted"` after the failures |
| What they did next | read `~/.bash_history`, `sudo` entries |
| How they persist | check cron, systemd, authorized_keys, .bashrc |
| Failed logins overview | `lastb` |

## The logic (so you never memorise the whole list)

- Start from the **question** ("did anyone log in successfully?"), then pick the keyword (`Accepted`).
- A log line is a sentence: **date · service · event · user · from · IP**. Read it as one.
- The attack is a **pattern over time** (failures → success → discovery → persistence), not one line.
- A command appearing in a log is **not a verdict** — confirm intent from context.
