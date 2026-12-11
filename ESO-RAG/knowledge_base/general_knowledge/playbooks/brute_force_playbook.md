# Brute Force / Failed Logon Playbook

## Detection
- Windows Security event ID 4625 (failed logon).
- Status 0xc000006d / sub-status 0xc000006a: unknown user name or bad password.
- Repeated failures from one source IP or against one account.

## Triage
1. Confirm the target account and source IP.
2. Check for a successful logon (event 4624) after the failures.
3. Check whether the account is privileged.

## Response
1. Block or rate-limit the source IP if the activity is external or unexpected.
2. Reset the password and review MFA for the targeted account.
3. Check for lockout events (4740) and related activity.

## MITRE ATT&CK
- T1110.001 Password Guessing
- T1110.003 Password Spraying
