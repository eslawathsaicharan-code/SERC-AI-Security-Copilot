# Incident Summary  
A failed interactive logon (Logon Type 2) was recorded on **ProjectSchool-Windows**. The logon attempt for user **ManiTeja** was rejected with “unknown user name or bad password.” The request originated from the local loopback address **127.0.0.1** and was issued by the reported caller process **C:\Windows\System32\svchost.exe**.

---

## Observed Evidence  

| Item | Value |
|------|-------|
| **Agent** | ProjectSchool-Windows (ID 001) |
| **Rule ID** | 60122 |
| **Rule Level** | 5 |
| **Timestamp** | 2026‑12‑04T09:50:36.539Z |
| **Log Details** | Logon failure – unknown user or bad password for account ManiTeja; source IP 127.0.0.1. |
| **MITRE information reported by Wazuh** | Technique: **Account Access Removal** (ID T1531), Tactic: **Impact** |
| **Compliance references reported by Wazuh** | PCI DSS 10.2.4, 10.2.5; HIPAA 164.312.b; TSC CC6.1, CC6.8, CC7.2, CC7.3; NIST 800‑53 AU.14, AC.7; GDPR IV_35.7.d, IV_32.2; GPG13 7.1 |

---

## Assessment  

*The alert indicates a single unsuccessful interactive logon attempt using credentials that do not match any known account on the host.*  
- This demonstrates that a credential validation failure occurred; it does **not** prove that an attacker is present, that a brute‑force campaign is underway, or that any account was altered or removed.  
- Because the source address is the loopback interface, the request originated locally, but the alert does not reveal **why** the local process attempted the logon (e.g., a service, script, or user action).  
- Further verification is required to determine whether this is an isolated mis‑typed credential, a legitimate service misconfiguration, or part of a broader malicious activity.

---

## Recommended Actions  

1. **Validate Wazuh agent health** – confirm the agent on ProjectSchool-Windows is running, up‑to‑date, and reporting correctly.  
2. **Check host connectivity** – ensure the system’s network stack is functioning and that no unexpected listeners are bound to the loopback address.  
3. **Collect surrounding Windows events** – query the Security log for Event 4625 (failed logons) and Event 4624 (successful logons) on the host for ± 5 minutes around the timestamp.  
4. **Correlate with other sources** – search Wazuh, SIEM, or endpoint logs for additional failed‑logon events from the same source IP, same target account, or the same caller process.  
5. **Determine the nature of the request** – investigate why **svchost.exe** initiated the logon (e.g., service start, scheduled task, or script). Review the service configuration and any recent changes.  
6. **Assess account status** – verify that the account **ManiTeja** exists, its password policy, and whether it is locked out after repeated failures.  
7. **If malicious intent is confirmed** – consider disabling the affected account, resetting its password, and reviewing privilege assignments.  
8. **Document findings** – record all investigative steps, evidence gathered, and any remediation actions taken.

*Only proceed to containment or remediation after confirming malicious intent.*

---

## NIST CSF Alignment  

| NIST CSF Function | Relevant Recommendation |
|-------------------|--------------------------|
| **DETECT** | Steps 3‑4 (collect and correlate log events) enhance continuous monitoring of authentication failures. |
| **RESPOND** | Steps 5‑7 (investigate the caller process, assess account status, apply containment if needed) align with Incident Analysis and Mitigation. |
| **RECOVER** | Step 8 (document findings and restore normal account access) supports Incident Recovery planning. |

---

## MITRE ATT&CK Context  

| Technique ID | Technique Name | Fits Evidence? | Reason | Source |
|--------------|----------------|----------------|--------|--------|
| T1531 | Account Access Removal | **Does not fit** | The alert shows a *failed* logon, not removal, disabling, or alteration of an account. | Reported by Wazuh |
| T1110 | Brute Force | **Does not fit** | Only a single failure is observed; brute‑force requires multiple attempts or a pattern of repeated failures. | Retrieved context |
| T1110.001 | Password Guessing | **Does not fit** | No evidence of systematic password guessing; the event is a solitary failure. | Retrieved context |

*The technique reported by Wazuh (T1531) does not align with the observed failed‑logon event.*

---

## Verification  

- [ ] Confirm the Wazuh agent on **ProjectSchool-Windows** is online and sending logs.  
- [ ] Verify no additional failed‑logon events for the same account or source IP in the surrounding time window.  
- [ ] Ensure the **ManiTeja** account is in the expected state (enabled/disabled, password unchanged).  
- [ ] Validate that the service or script invoking **svchost.exe** is authorized and correctly configured.  
- [ ] Document any remediation steps taken and re‑monitor for repeat occurrences.  