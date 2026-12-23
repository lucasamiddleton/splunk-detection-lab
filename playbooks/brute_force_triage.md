# Playbook: Brute-Force Authentication & Follow-On Compromise Triage

- **Related Detection:** `detections/brute_force_auth.spl` (`sigma_rules/brute_force_auth.yml`)
- **MITRE ATT&CK:** Credential Access - T1110.001 (Password Guessing)
- **Severity:** High (Escalates to **Critical** if `successful_logins > 0`)

## 1. Initial Triage & Scope
1. Confirm the `src_ip`, `targeted_users`, `target_hosts`, and total `failed_attempts` in Splunk.
2. Check whether `src_ip` belongs to a known corporate NAT gateway, VPN concentrator, or authorized vulnerability scanner.

## 2. Threat Intelligence Enrichment
- For external source IPs (e.g., `185.220.101.45`), enrich reputation and abuse history via VirusTotal and AbuseIPDB (automatable with `soc-ioc-triage-bot`):
  ```bash
  python triage.py --ip 185.220.101.45
