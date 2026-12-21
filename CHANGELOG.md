# Changelog

## 1.5.4

- Reports have an EN/RU switch in the top right corner. Commands, value names, event IDs and status codes stay in English. The browser remembers the choice. Search works in both languages.
- The translation is the `$script:ReportLang` block: English text on the left, Russian on the right. A text without a translation is shown in English. Keep both scripts in UTF-8 with BOM.
- A `WindowsDefaults.ps1 -WhatIf` report says that nothing was changed. Before, it said that hardening was removed.

## 1.5.3

- DEF-002...005: a policy value under `HKLM\SOFTWARE\Policies\Microsoft\Windows Defender` overrides `Set-MpPreference` without an error. The report now names such a value, and Apply backs it up and corrects it. If a domain GPO sets it, change the GPO: it will write the value back.
- `WindowsDefaults.ps1` removes the same policy values.

## 1.5.2

- SYS-028 (BitLocker) is an optional recommendation with its own panel in the report. It is outside the score.
- VeraCrypt system encryption is detected. The report then says that BitLocker is not needed, and warns about feature updates and Secure Boot.
- 32-bit registry keys are labelled in the report.

## 1.5.1

- Audit policy can be read on non-English Windows. v1.5 reported `CheckError` for every subcategory there. If the `auditpol` output is unusable, the script asks the Windows API.
- CRED-003 and CRED-012 are N/A while Secure Boot is off. Windows would ignore the policy.
- SYS-019 accepts unset values that patched Windows already enforces, and is now MEDIUM.
- The report shows the full build number, whether Remote Desktop is on, failing values first, the key path when one name occurs several times, and flag values in hex.

## 1.5

**Wrong results in v1.4, fixed**

- AUD-001...027: "No Auditing" was read as "Success and Failure". Disabled auditing got PASS and was never turned on.
- SYS-004: NLA was written to `UserAuthenticationRequired`, which Windows ignores. The right value is `UserAuthentication`.
- CRED-008: CredSSP values 1 (Mitigated) and 2 (Vulnerable) were swapped.
- SYS-001: the Windows default UAC level got PASS.
- CRED-006: the NTLMv2 session flag was missing, and correct values were overwritten.
- AUD-002: used the GUID of Handle Manipulation instead of Process Termination.
- CRED-009: got PASS even when RC4 was still allowed.
- SYS-006: archive mode could not be verified.

**Safety**

- The backup is written before each change, not at the end. No writable backup file means no changes.
- Every changed value is recorded. Nine controls in v1.4 changed values that were missing from the backup.
- `-WhatIf` really changes nothing.
- Transcripts are no longer readable by ordinary users.
- Server profiles no longer skip the whole Credentials section.
- Domain controllers keep the null-session pipes and SAM access they need.
- `Defaults` no longer turns SMBv1 and PowerShell 2.0 on, and no longer clears the whole audit policy.
- An unreadable setting is an error, never a pass.
- The HTML report loads nothing from the internet.

**New:** Accounts, Defender and Domain controller sections; Windows 11 26H2 and Server 2025 support; `-Strict`, `-Only`, `-Exclude`, `-UefiLock`, `-ArchiveLogs`; automatic role detection; exit codes.

**Changed IDs:** SYS-009 was a duplicate of NET-001 and is gone. WPAD hardening no longer disables the `WinHttpAutoProxySvc` service.
