# Wazuh honeypot lab

A SIEM that watches real attackers. [Wazuh](https://wazuh.com) runs in Docker, pulls events from an isolated [Cowrie](https://github.com/cowrie/cowrie) SSH honeypot, and raises alerts with custom rules mapped to MITRE ATT&CK.

![One address logging in about every 62 seconds and running "echo xsec" each time](docs/slow-guesser.png)

## What the alerts taught

### The attacker who was too slow to notice

The first alert said "10 logins in 2 minutes" from one address. That was wrong. The logins were about 65 seconds apart and had taken 11 minutes. They only looked fast because Wazuh had just loaded a backlog and read them all at once.

There were two problems to fix:

- **Wrong clock.** Wazuh times events by when it reads them. The log copier now marks anything older than five minutes as `late`, and the fast rule (100203) ignores those events.
- **A real gap.** One login a minute never trips a two-minute rule. A second rule (100204) looks back 30 minutes instead.

Nineteen minutes after the first alert, the new rule caught the same address, still logging in about once a minute and running `echo xsec` each time.

### The visitor who kept changing address

![Two files dropped and flagged, with their SHA-256 hashes](docs/files-dropped.png)

The same two files have been dropped on four separate visits. Every visit came through Tor, so blocking the IP address would achieve nothing. The files are harmless programs that print "Hello, world!", one 64-bit and one 32-bit, and probably test whether the machine can run what comes next.

The address changes but the files don't, so rule 100222 matches their hashes. It caught the fourth visit from a brand new address.

Two more visits logged in and left without sending anything. Those only share the SSH client's fingerprint (HASSH), so rule 100223 matches that. A HASSH describes software, not a person, so it scores lower than the files.

### The restart that doubled every alert

After a computer restart, every alert in the dashboard appeared twice. Filebeat recognizes a log file partly by its disk's device number, and Docker had given the disk a new one. It took the alert file for a new file and sent it all again.

`config/3-alert-storage` now stores each alert under its own Wazuh id, so a second read replaces the same alerts instead of adding copies. `config/repair_alerts.py` cleaned up the ones already doubled.

### Attacks while the SIEM was off

The honeypot keeps recording when the SIEM is off, and the missed events are read in one go later. The dashboard then showed a whole night of attacks as one spike. Honeypot alerts are now placed at the time of the attack. The time Wazuh read them is kept in `data.read_at`.

## How it works

```
honeypot (Cowrie)  <-- honeypot-sync asks for new log lines every minute, over SSH
honeypot-sync      --> keeps known fields only, and writes a JSON feed
Wazuh manager      --> applies config/cowrie_rules.xml
Wazuh dashboard    --> https://localhost, reachable only from the same computer
```

Everything in the feed was typed by an attacker, so the design assumes the honeypot can't be trusted:

- **The honeypot never connects out to the SIEM.** The SIEM pulls. There is no Wazuh agent on the honeypot.
- **The SSH key can do two things:** list Cowrie's logs and read them. A forced command refuses anything else.
- **Fields are filtered.** Only expected fields are kept, control characters are removed and long values are cut.

## Detections

| Rule | Level | What it catches | ATT&CK |
|---|---|---|---|
| 100201, 100202 | 3 | Each login | T1110.001 |
| 100203 | 10 | Fast guessing: 10 logins in 2 minutes from one address | T1110 |
| 100204 | 9 | Slow guessing: 10 logins in 30 minutes from one address | T1110 |
| 100210 | 6 | Any command | T1059.004 |
| 100211 | 7 | System discovery (`uname`, `nproc`) | T1082 |
| 100212 | 10 | Download tools (`wget`, `curl`, `scp`) | T1105 |
| 100213 | 11 | Clearing history or logs | T1070 |
| 100214 | 12 | Planting an SSH key | T1098.004 |
| 100215 | 12 | Cron jobs and services | T1053.003 |
| 100220 | 12 | Any file dropped on the honeypot | T1105 |
| 100221 | 14 | A file matching malware already identified | T1105 |
| 100222 | 12 | The repeat visitor's test files | T1105 |
| 100223 | 10 | The repeat visitor's SSH fingerprint | T1090.003 |
| 100230 | 6 | Using the honeypot as a proxy | T1090 |

Cowrie accepts almost any password on purpose, so an accepted login is not a breach.

`python tests/check_rules.py` feeds 34 sample events to the running manager and checks that each one hits the right rule.

## Setup

You need Docker with about 6 GB of memory to spare, and a machine running Cowrie 3 in `/opt/cowrie` with its logs readable by a `cowrie` group. The setup script is for Windows with Docker Desktop.

1. Clone this repository, and put the honeypot's address in `honeypot.env`.
2. In PowerShell, from the repository folder:

   ```powershell
   powershell -ExecutionPolicy Bypass -File setup.ps1
   ```

   It makes the certificates, starts everything, and prints a `sudo bash setup.sh '...'` line.
3. Copy the `honeypot-host` folder to the honeypot, and run that line from inside it. It should end with `ALL GOOD`.
4. Open https://localhost and accept the self-signed certificate. Log in with `admin` / `SecretPassword`.
5. Go to **Threat Hunting**, then **Events**, and search `rule.groups: cowrie`.

These are Wazuh's published default passwords. The dashboard only listens on the local computer. Change them before opening it to anything else.

After changing a rule, run `docker compose restart wazuh.manager`. To check the connection to the honeypot, run `docker compose logs honeypot-sync`.

## Credits

The Compose file and Wazuh configuration are adapted from [wazuh-docker](https://github.com/wazuh/wazuh-docker), so this repository uses the same license, GPLv2. The honeypot is [Cowrie](https://github.com/cowrie/cowrie).

By [Oakly Herrington](https://oaklyherrington.wahoo-bonytongue.ts.net)
