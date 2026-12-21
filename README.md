# ZavetSec-Harden

[![PowerShell](https://img.shields.io/badge/PowerShell-5.1-0078d4?style=flat-square&logo=powershell)](https://docs.microsoft.com/powershell)
[![Windows](https://img.shields.io/badge/Windows-10%2F11%20%7C%20Server%202016--2025-0078d4?style=flat-square&logo=windows)](https://microsoft.com/windows)
[![CIS](https://img.shields.io/badge/Based%20on-CIS%20%7C%20DISA%20STIG%20%7C%20MS%20Baseline-00b4d8?style=flat-square)](https://cisecurity.org)
[![License](https://img.shields.io/badge/License-MIT-30d158?style=flat-square)](LICENSE)
[![Version](https://img.shields.io/badge/Version-1.5.4-ff6b00?style=flat-square)](CHANGELOG.md)
[![lint](https://github.com/zavetsec/ZavetSec-Harden/actions/workflows/lint.yml/badge.svg)](https://github.com/zavetsec/ZavetSec-Harden/actions/workflows/lint.yml)

**Windows ships with insecure defaults. This fixes them, and can put them back.**

**130+ controls across Network · Credentials · Audit Policy · PowerShell · Accounts · Defender · System · Domain Controller. One script. No modules. No internet.**

> **Used v1.4? Re-audit with v1.5.** v1.4 reported PASS for audit policy that was switched off, wrote NLA to a value Windows ignores, and swapped two CredSSP values. Its reports cannot be trusted. Details in [CHANGELOG.md](CHANGELOG.md).

---

## `>_ in 30 seconds`

```
1. Audit           → HTML report, nothing changed
2. Apply -WhatIf   → list of what would change, nothing changed
3. Apply           → prior value saved before each change, each change verified
4. Rollback        → everything, or one control at a time
```

✔ No install &nbsp;·&nbsp; No internet &nbsp;·&nbsp; No AD needed &nbsp;·&nbsp; Workstations, member servers and domain controllers

---

## `>_ the problem`

A fresh Windows answers LLMNR and NetBIOS name queries from anyone on the LAN,
lets its own programs elevate without a UAC prompt, keeps a 20 MB Security log
that fills in hours, and logs almost nothing an investigator needs.
These are not misconfigurations. **They ship this way.**

`ZavetSec-Harden` reads the current state, applies a baseline drawn from the
**CIS Benchmarks**, **DISA STIG** and **Microsoft Security Baselines**, and writes
an HTML report you can attach to a ticket. It covers a selected part of those
baselines; it is not a certified CIS or STIG scan.

---

## `>_ who this is for`

- **SOC analysts** running quick host assessments
- **DFIR / IR teams** hardening hosts after an incident
- **Sysadmins** without AD or GPO control: workgroups, cloud-joined, standalone
- **Red teamers** checking baseline weaknesses before an engagement
- **Anyone** who needs to show what a machine's settings are

---

## `>_ quick start`

Run in an elevated 64-bit PowerShell:

```powershell
.\ZavetSec-Harden.ps1
```
```
  [1]  Audit     - Check current state, no changes made
  [2]  Apply     - Harden the system (backup created first)
  [3]  Rollback  - Revert from a backup file
  [4]  Defaults  - Reset to Windows defaults (when no backup exists)
```

Or with parameters:

```powershell
.\ZavetSec-Harden.ps1 -Mode Audit                      # look, change nothing
.\ZavetSec-Harden.ps1 -Mode Apply -WhatIf              # list changes, change nothing
.\ZavetSec-Harden.ps1 -Mode Apply                      # harden, then reboot
.\ZavetSec-Harden.ps1 -Mode Rollback                   # pick a backup from a list
.\ZavetSec-Harden.ps1 -Mode Apply -Exclude NET-015,SYS-022   # leave single controls out
```

The role (workstation, member server, domain controller) is detected from Windows,
and the profile is chosen from it. See [profiles](#_-device-profiles).

<img width="945" height="469" alt="image" src="https://github.com/user-attachments/assets/f55659a5-41ab-4c90-b2cb-66c122852035" />

---

## `>_ how it works`

```
  Audit      read state ──────────────────────────────► HTML report
  Apply      read ─► backup this control ─► change ─► read again ─► report
  Rollback   backup file ─► restore each value ─► check it came back
  Defaults   Windows shipped values for this role and build (own undo file)
```

- **Backup first, every time.** The prior value of a setting is written to the backup file before the setting changes. No writable backup file means no changes.
- **Verified.** After a change the control is checked again. `Applied-NotVerified` means something (a GPO, tamper protection, another tool) holds the old value.
- **Idempotent.** A second Apply changes nothing.
- **Unreadable is never PASS.** A setting that cannot be read is reported as `CheckError` and is not touched.
- **Any Windows language.** Audit policy is read by GUID, with the Windows API as a fallback.
- **Self-contained report.** The HTML loads nothing from the internet. EN/RU switch in the top right corner.

---

## `>_ what attacks does this stop`

| Threat | MITRE | Controls |
|---|---|---|
| 🔴 Responder / NTLM relay | T1557.001 | LLMNR, NBT-NS, mDNS, WPAD off · SMB signing required · insecure guest logons blocked · LDAP signing on DCs |
| 🔴 LSASS dumping (Mimikatz) | T1003.001 | WDigest off · LSA protection · Credential Guard (Enterprise/Education) · ASR rule for LSASS |
| 🔴 Pass-the-hash | T1550.002 | NTLMv2 only · local admins denied network logon (domain) · remote UAC token filtering |
| 🔴 EternalBlue / WannaCry | T1210 | SMBv1 server and client driver off |
| 🔴 Malicious documents, ransomware | T1566, T1486 | ASR rules (standard ones in Block, others in Audit, Block with `-Strict`) · Office internet macros blocked |
| 🟠 Kerberoasting, RC4 tickets | T1558.003 | AES-only Kerberos (checks every DC first) · KDC default without RC4 |
| 🟠 Pre-auth RDP exploits | T1021.001 | NLA and TLS required · High encryption · Remote Credential Guard |
| 🟠 PrintNightmare | T1068 | Driver install for admins only · redirection guard · no remote spooler · Spooler off on DCs |
| 🟠 UAC bypass, EDR killing | T1548, T1562 | UAC always prompts · vulnerable driver blocklist · tamper protection check |
| 🟠 PowerShell abuse | T1059.001 | Script Block + Module logging · protected transcripts · PSv2 removed |
| 🟡 Blind spots | — | 38 audit subcategories · command line in 4688 · Security log 1 GB · NTLM audit · firewall drop log |
| 🟡 Unpatched or unsupported Windows | T1190 | Last update date · end of support for the build |

---

## `>_ coverage`

| Section | Controls | What it covers |
|---|---|---|
| 🌐 Network | 17 | LLMNR, mDNS, WPAD, NetBIOS, SMBv1, SMB signing, guest logons, anonymous enumeration, remote SAM, null sessions, UNC hardening |
| 🔑 Credentials | 13 | WDigest, LSA protection, Credential Guard, memory integrity, NTLM, CredSSP, Kerberos AES, Netlogon |
| 🐚 PowerShell | 5 | Script Block and Module logging, transcripts readable only by admins, PSv2, execution policy |
| 📋 Audit policy | 40 | 38 subcategories by GUID, command line in 4688, subcategory override |
| 👤 Accounts | 8 | Lockout, password policy, Guest, local admin network logon, remote UAC, LAPS check |
| 🛡️ Defender | 10 | Real-time protection, cloud, PUA, network protection, tamper protection, signatures, ASR rules |
| 🖥️ System | 32 | UAC, AutoRun, firewall, RDP, DEP, log sizes, PrintNightmare, TLS, SmartScreen, driver blocklist, Office macros, Secure Boot, updates |
| 🏛️ Domain controller | 7 | LDAP signing and channel binding, KDC encryption, NTLM audit, krbtgt age, machine account quota |

Which ones apply depends on role, edition, build and hardware.

**Reported, never changed** (`ManualAction`): Windows LAPS, Secure Boot and its 2023 certificates, tamper protection, application control, missing updates, end of support, automatic logon, krbtgt age, machine account quota.

**Optional:** BitLocker on the system drive. Shown as a recommendation in its own panel, outside the score. VeraCrypt system encryption is detected, and the report then says BitLocker is not needed.

**Not covered:** firewall rule design, segmentation, admin tiering, MFA, AD CS, AD delegation and ACLs, application settings of Exchange/SQL/IIS, browsers, backup. A high score does not mean a host cannot be compromised.

---

## `>_ output: HTML report`

- **Compliance score** with a breakdown by severity and category
- **Every check:** ID, severity, result, status, current values, reference, manual fix, reboot flag
- **Filters:** FAIL only, CRITICAL, HIGH, Strict, Manual, Optional, free text
- **Backup path and rollback command** pre-filled
- **EN / RU switch.** Commands, value names and event IDs stay in English

<img width="1315" height="879" alt="image" src="https://github.com/user-attachments/assets/8d8a342a-bc6a-4e3e-8bec-5213d099a08c" />

---

## `>_ device profiles`

| Profile | What is different |
|---|---|
| `Auto` | Default. Picks a profile from the detected role and services |
| `Workstation` | Adds network protection, SmartScreen, memory integrity, disk encryption advice |
| `MemberServer`, `FileServer`, `RDS`, `SQL` | All member-server controls, including Credentials |
| `DomainController` | Adds LDAP, KDC and AD checks. No Credential Guard, no restriction of SAM calls or null-session pipes |
| `Exchange` | No Credential Guard, no transcription, Remote Registry kept. Adds the web shell rule |
| `PrintServer` | Print Spooler and printer sharing stay on |
| `All` | Everything, including STRICT controls. For lab use |
| `Custom` | Role-based controls plus your own `-Skip*` switches |

A profile that does not fit the detected role is refused unless you add `-Force`.

---

## `>_ safe to run: read this first`

> ⚠️ **Audit first. Test Apply on one VM per role before deploying at scale.**

### STRICT controls

They close important attack paths but regularly break old systems. Always audited, changed only with `-Strict`. Apply them one at a time:

```powershell
.\ZavetSec-Harden.ps1 -Mode Apply -Strict -Only DC-002
```

| ID | Control | Check first |
|---|---|---|
| DC-002, DC-003 | LDAP signing and channel binding | Events 2889 and 3039 (DC-001 turns them on) |
| DC-004, CRED-009 | No RC4 in Kerberos | Events KDCSVC 201-209 on each DC |
| CRED-004 on a DC | NTLMv2 only for the domain | RADIUS/NPS with MS-CHAPv2, old devices |
| DEF-010 | ASR rules in Block mode | Event 1122 for two weeks (DEF-009 turns on Audit mode) |
| SYS-024 | SSL 3.0, TLS 1.0, TLS 1.1 off | Old SQL clients, .NET programs, printers |
| SYS-008 on a DC | Print Spooler off | Printing from the DC |
| SYS-003, SYS-017 on a server | Firewall on, inbound blocked | Applications without a firewall rule |
| CRED-012 on a server | Memory integrity | Old drivers |
| ACC-005 | No RDP for local accounts | Admins using LAPS accounts over RDP |
| ACC-006, ACC-007 in a workgroup | Remote UAC | Remote admin with local accounts |

### What can break without `-Strict`

| ID | Effect |
|---|---|
| NET-005, NET-006 | Devices that cannot sign SMB (old NAS, scan-to-folder printers) lose access |
| NET-004, NET-015 | SMBv1-only devices and open guest shares stop working |
| ACC-004 | Tools that connect with a **local** admin account stop working. Domain-joined hosts only |
| CRED-003 | MS-CHAPv2 single sign-on (Wi-Fi, VPN) and CredSSP live migration stop working |
| CRED-002 | Unsigned smart-card or password-filter plug-ins are not loaded |
| SYS-001 | Admins get a UAC prompt for every elevation |
| SYS-019, SYS-020 | Only admins install printer drivers; the host cannot share printers |
| SYS-022 | Screens lock after 15 minutes. Exclude on kiosks |
| SYS-035 | Office macros in files from the internet are blocked |
| DEF-003 | File metadata goes to the Microsoft cloud. Exclude where not allowed |

In a domain, GPO settings win over this script. If the report shows `Applied-NotVerified`, look for a GPO first.

---

## `>_ deployment`

`psexec -c` cannot start a `.ps1` file directly. Copy the folder and call PowerShell:

```powershell
robocopy .\ZavetSec-Harden \\TARGET\C$\Windows\Temp\ZavetSec
psexec \\TARGET -s powershell.exe -NoProfile -ExecutionPolicy Bypass -File C:\Windows\Temp\ZavetSec\ZavetSec-Harden.ps1 -Mode Apply -NonInteractive
```

Connect with a domain account: ACC-004 blocks network logons by local administrators. Collect the report and backup from the same folder and keep the backup where only administrators can read it.

```
Day 0     Audit a representative sample. Read the reports.
Day 1-7   Fix dependencies (SMBv1 devices, NTLMv1, RC4). Apply, reboot and roll back on a lab VM.
Day 7     Apply to a pilot group of 5-10 machines. Watch for a week.
Day 14+   Roll out in batches. Reboot.
Day 30    Audit everything again and compare.
```

| Exit code | Meaning |
|---|---|
| 0 | Done, everything applicable is compliant |
| 1 | Could not run. Nothing was changed |
| 2 | Non-compliant items remain |
| 3 | A change failed, or a check could not be read |
| 3010 | Changes applied, reboot required |

---

## `>_ rollback and emergency reset`

```
Something broke after Apply
        |
        +-- Backup file exists?
        |       YES -> .\ZavetSec-Harden.ps1 -Mode Rollback [-Only <ID>]
        |              restores this machine's own prior values
        |
        +-- No backup, or hardened by another tool?
                YES -> .\ZavetSec-Harden.ps1 -Mode Defaults
                       Windows shipped values for this role and build,
                       saves its own undo file first
```

```powershell
# One control only
.\ZavetSec-Harden.ps1 -Mode Rollback -BackupPath .\HardeningBackup_20261218_122737.json -Only SYS-022
```

- Several backups from several runs: restore the newest first.
- Rollback refuses a backup file that ordinary users can modify, or one made on another host. Override with `-Force` after inspecting the file.
- v1.4 backups work. Values v1.4 did not record return to Windows defaults.
- With `-UefiLock` (always used by v1.4), Credential Guard, memory integrity and LSA protection stay on until the firmware variables are cleared at the machine. Before build 22621 with Secure Boot, LSA protection is always stored in firmware.
- `Defaults` does not bring back SMBv1 or PowerShell 2.0 and does not turn off the firewall, Defender or NLA.

---

## `>_ parameters`

| Parameter | Description |
|---|---|
| `-Mode` | `Audit`, `Apply`, `Rollback`, `Defaults`. Omit for the menu |
| `-DeviceProfile` | See profiles. Default: `Auto` |
| `-Strict` | Also apply STRICT controls |
| `-Only`, `-Exclude` | Comma-separated control IDs |
| `-WhatIf` | Show changes without making them |
| `-BackupPath`, `-OutputPath` | Backup and report files. Default: script folder |
| `-UefiLock` | Store VBS and LSA settings in firmware |
| `-ArchiveLogs` | Archive full logs instead of overwriting. Watch free disk space |
| `-EnablePrintSpoolerDisable` | Disable the Print Spooler |
| `-SkipAuditPolicy`, `-SkipNetworkHardening`, `-SkipPowerShell`, `-SkipCredentialProtection`, `-SkipAccounts`, `-SkipDefender` | Skip a section |
| `-Force` | Accept a mismatched profile or an untrusted backup |
| `-NonInteractive` | No prompts |

Requires 64-bit Windows PowerShell 5.1 and administrator rights. Keep both scripts in **UTF-8 with BOM** (the report translation contains Cyrillic); `.gitattributes` stops Git from changing them.

---

## `>_ tested`

| Environment | Audit | Apply | Rollback |
|---|---|---|---|
| Simulated Windows: Win10/11 workstation, Server 2016-2025 member, file, print, SQL, Exchange, DC (10 combinations) | ✅ | ✅ | ✅ |
| Windows 11 Pro 23H2, workgroup, Russian, real hardware | ✅ | ✅ | not yet |
| Real servers and domain controllers | not yet | not yet | not yet |

The simulation checks that every write is in the backup before it happens, that a second Apply changes nothing, that rollback returns the exact prior state, and that an interrupted run can be rolled back. Run your own lab test before production.

---

## `>_ antivirus`

EDR products may flag a script that changes security settings. Review the source, then allow it by file hash. Do not exclude a folder.

---

## `>_ part of the ZavetSec DFIR toolkit`

`ZavetSec-Harden` is one module in the **ZavetSec** open-source SOC/DFIR toolkit:
standalone PowerShell tools for live triage, artifact collection, threat intel enrichment,
network discovery, lateral movement detection, credential exposure analysis, and hardening
with compliance reporting.

**→ [github.com/zavetsec](https://github.com/zavetsec)**

If this saved you time during an audit or incident, consider starring the repo.

---

## `>_ disclaimer`

> This script changes security-relevant system settings. Run Audit first and test
> Apply in a non-production environment before deploying at scale. Provided under
> the MIT license, without warranty. The author is not responsible for instability,
> application breakage or data loss resulting from its use.

<div align="center">

**[ZavetSec](https://github.com/zavetsec)**: security tooling for those who read logs at 2 AM

</div>
