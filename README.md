# Splunk Detection Engineering Lab

A hands-on **Detection-as-Code** and **SIEM Threat Hunting** portfolio project built in Splunk Enterprise. This repository demonstrates end-to-end detection engineering: authoring vendor-neutral **Sigma** rules, translating them into production **Splunk SPL** queries, validating detections against simulated attack telemetry, building a **SOC Triage Dashboard**, and documenting **Tier-1 Incident Response Playbooks**.

![SOC Detection & Triage Overview Dashboard](images/soc_dashboard_overview.png)

---

## Detection Coverage Matrix

| Detection Rule | MITRE ATT&CK | Sigma Blueprint | Splunk SPL | Sample Output | Triage Playbook |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **SSH Brute-Force & Follow-On Compromise** | Credential Access (\T1110.001\) | [\rute_force_auth.yml\](sigma_rules/brute_force_auth.yml) | [\rute_force_auth.spl\](detections/brute_force_auth.spl) | [\
ule1_brute_force_sample.csv\](samples/rule1_brute_force_sample.csv) | [\rute_force_triage.md\](playbooks/brute_force_triage.md) |
| **Suspicious LOLBin Execution (\certutil\, \mshta\, \
undll32\)** | Defense Evasion / Execution (\T1218\, \T1105\) | [\suspicious_lolbin_exec.yml\](sigma_rules/suspicious_lolbin_exec.yml) | [\suspicious_lolbin_exec.spl\](detections/suspicious_lolbin_exec.spl) | [\
ule2_lolbin_sample.csv\](samples/rule2_lolbin_sample.csv) | [\lolbin_c2_triage.md\](playbooks/lolbin_c2_triage.md) |
| **Outbound DNS Beaconing Anomaly** | Command & Control (\T1071.004\) | [\dns_beaconing_anomaly.yml\](sigma_rules/dns_beaconing_anomaly.yml) | [\dns_beaconing_anomaly.spl\](detections/dns_beaconing_anomaly.spl) | [\
ule3_dns_beaconing_sample.csv\](samples/rule3_dns_beaconing_sample.csv) | [\lolbin_c2_triage.md\](playbooks/lolbin_c2_triage.md) |

---

## Detection Validation Proof

### 1. Brute-Force Authentication Spike + Compromise Correlation (\T1110.001\)
Flags external IP \185.220.101.45\ generating 12 failed SSH logins within 5 minutes followed by a successful login on \deploy_svc\.
![Brute Force Detection Hit](images/rule1_brute_force_hit.png)

### 2. Living-off-the-Land Binary (LOLBin) Execution (\T1218\ / \T1105\)
Detects \winword.exe -> cmd.exe -> certutil.exe\ payload staging, \mshta.exe\ remote script execution, and \
undll32.exe\ DLL execution on \workstation-14\.
![LOLBin Detection Hit](images/rule2_lolbin_hit.png)

### 3. High-Frequency Outbound DNS Beaconing (\T1071.004\)
Detects internal host \10.10.20.44\ issuing 75 \TXT\ record queries concentrated across 2 C2 domains (\updates-cdn-check.net\).
![DNS Beaconing Detection Hit](images/rule3_dns_beaconing_hit.png)

---

## Repository Structure

- \README.md\ - Project overview, ATT&CK coverage, and validation proof
- \generate_logs.py\ - Reproducible Python telemetry generator (94 events)
- \dashboards/soc_triage_dashboard.xml\ - Portable Splunk Simple XML dashboard source
- \detections/\ - Splunk SPL rules with MITRE ATT&CK and false-positive metadata
- \sigma_rules/\ - Vendor-neutral Sigma detection blueprints
- \playbooks/\ - Tier-1 SOC investigation and containment workflows
- \samples/\ - Exported Splunk detection result CSV samples
- \images/\ - Dashboard overview and rule validation screenshots

---

## Architecture & Portability Notes

* **Detection-as-Code Workflow:** Rules are authored in standard Sigma YAML (\sigma_rules/\) and compiled/tuned into Splunk SPL (\detections/\) using \sigma-cli\ and \pysigma-backend-splunk\.
* **Splunk Free License Compatibility:** All SPL searches, field extractions (\_json\), and Simple XML dashboards (\dashboards/soc_triage_dashboard.xml\) run natively on the perpetual **Splunk Free** license (up to 500 MB/day), ensuring the lab remains reproducible without trial expiration constraints.
* **SOC Automation Integration:** External malicious IPs surfaced by these detections integrate directly with [\soc-ioc-triage-bot\](https://github.com/lucasamiddleton/soc-ioc-triage-bot) for automated VirusTotal v3 and AbuseIPDB v2 enrichment.
