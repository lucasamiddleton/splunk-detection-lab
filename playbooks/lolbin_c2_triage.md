
---

### 2. Replace `playbooks/lolbin_c2_triage.md`
Open `playbooks/lolbin_c2_triage.md` in VS Code (`code playbooks/lolbin_c2_triage.md`), select all (`Ctrl + A`), and paste this:

```markdown
# Playbook: Suspicious LOLBin Execution & C2 DNS Beaconing Triage

- **Related Detections:** `detections/suspicious_lolbin_exec.spl`, `detections/dns_beaconing_anomaly.spl`
- **MITRE ATT&CK:** T1218 (System Binary Proxy Execution), T1105 (Ingress Tool Transfer), T1071.004 (DNS)
- **Severity:** High / Critical

## 1. Process Lineage Review
1. Inspect `parent_image` -> `image` -> `command_line` on the affected endpoint (`workstation-14`).
2. Flag high-risk parent-child chains such as `winword.exe` -> `cmd.exe` -> `certutil.exe` or `explorer.exe` -> `mshta.exe`.
3. Check for payload drop paths (`C:\Users\Public\update.dll`) and subsequent loader execution (`rundll32.exe`).

## 2. Network & DNS Correlation
1. Query `index=sec_lab event_type=dns` for the affected host (`10.10.20.44`) to identify high-frequency `TXT` or `A` record beacons to newly observed domains (`updates-cdn-check.net`).
2. Enrich any extracted payload URLs or C2 IPs (`198.51.100.42`, `203.0.113.88`).

## 3. Containment & Eradication
1. Network-isolate the endpoint (`workstation-14`) via EDR (e.g., CrowdStrike Falcon host containment).
2. Sinkhole or block the C2 domains and remote payload IPs at DNS/firewall egress.
3. Collect dropped artifacts (`update.dll`) for hash analysis and reset credentials for affected users (`jdoe`, `asmith`).
