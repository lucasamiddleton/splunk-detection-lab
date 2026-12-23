# Playbook: Brute-Force Authentication & Follow-On Compromise Triage

- **Related Detection:** \detections/brute_force_auth.spl\ (\sigma_rules/brute_force_auth.yml\)
- **MITRE ATT&CK:** Credential Access - T1110.001 (Password Guessing)
- **Severity:** High (Escalates to **Critical** if \successful_logins > 0\)

## 1. Initial Triage & Scope
1. Confirm the \src_ip\, \	argeted_users\, \	arget_hosts\, and total \ailed_attempts\ in Splunk.
2. Check whether \src_ip\ belongs to a known corporate NAT gateway, VPN concentrator, or authorized vulnerability scanner.

## 2. Threat Intelligence Enrichment
- For external source IPs (e.g., \185.220.101.45\), enrich reputation and abuse history via VirusTotal and AbuseIPDB (automatable with \soc-ioc-triage-bot\):
  - Command: \python triage.py --ip 185.220.101.45\

## 3. Compromise Verification
1. Inspect \successful_logins\ from the same \src_ip\ within +/- 30 minutes of the failure burst.
2. If an authentication succeeded (such as \deploy_svc\ on \web-prod-01\), pivot to process creation, SSH session commands, and lateral movement logs on the target host.

## 4. Containment & Remediation
- **If Blocked (\successful_logins == 0\):** Block \src_ip\ at the perimeter firewall/WAF if malicious reputation is confirmed.
- **If Compromised (\successful_logins > 0\):**
  1. Disable or rotate credentials/SSH keys for the compromised account (\deploy_svc\) immediately.
  2. Terminate active sessions and isolate \web-prod-01\ if unauthorized post-auth activity is observed.
  3. Escalate to Tier-2 Incident Response with the Splunk event timeline and IOC enrichment report.
