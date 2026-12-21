#Requires -Version 5.1
<#
.SYNOPSIS
    ZavetSec-Harden - Windows security hardening baseline by ZavetSec.
.DESCRIPTION
    Audits and applies a Windows hardening baseline for workstations, member servers
    and domain controllers. Every change is written to a backup file BEFORE it is made.

    Sections: Network, Credentials, PowerShell, Audit policy, Accounts, Defender,
              System, Domain controller.

    Controls that commonly break legacy systems are marked STRICT. They are always
    audited and reported, but changed only with -Strict.
.PARAMETER Mode
    Audit    - check and report only. Never changes the system.
    Apply    - harden. Backup is written before each change.
    Rollback - restore from a backup file (v1.5 and v1.4 formats).
    Defaults - reset to Windows defaults with WindowsDefaults.ps1.
.PARAMETER DeviceProfile
    Auto (default), Workstation, MemberServer, FileServer, DomainController, RDS, SQL,
    Exchange, PrintServer, All, Custom. A profile that contradicts the detected role
    is refused unless -Force is given.
.PARAMETER Strict
    Also apply STRICT controls (TLS 1.0/1.1 off, LDAP signing enforcement, ASR rules in
    Block mode, RC4 removal on the KDC, and others). Read the audit report first.
.PARAMETER UefiLock
    Store Credential Guard, memory integrity and LSA protection in firmware. Stronger, but
    rollback then needs physical presence at the machine. Default: no lock.
.PARAMETER Only
    Comma-separated control IDs to process. Works in Audit, Apply and Rollback.
.PARAMETER Exclude
    Comma-separated control IDs to leave unchanged. They still appear in the report.
.PARAMETER ArchiveLogs
    Archive full event logs instead of overwriting them. Needs disk monitoring.
.PARAMETER EnablePrintSpoolerDisable
    Also disable the Print Spooler service. Ignored on PrintServer.
.PARAMETER Force
    Accept a mismatched profile, or a backup file that fails the trust or host check.
.PARAMETER NonInteractive
    No prompts. For PsExec, scheduled tasks and deployment tools.
.EXAMPLE
    .\ZavetSec-Harden.ps1 -Mode Audit
.EXAMPLE
    .\ZavetSec-Harden.ps1 -Mode Apply -WhatIf
.EXAMPLE
    .\ZavetSec-Harden.ps1 -Mode Apply -DeviceProfile MemberServer -NonInteractive
.EXAMPLE
    .\ZavetSec-Harden.ps1 -Mode Apply -Strict -Exclude SYS-024,CRED-009
.EXAMPLE
    .\ZavetSec-Harden.ps1 -Mode Rollback -BackupPath .\HardeningBackup_20261218_101500.json
.NOTES
    ZavetSec | https://github.com/zavetsec | MIT License
    Version  : 1.5.4
    Requires : PowerShell 5.1+ (64-bit), local administrator
    Exit code: 0 = done / fully compliant   1 = could not run
               2 = non-compliant items remain   3 = one or more changes failed
               3010 = changes applied, reboot required
#>
[CmdletBinding(SupportsShouldProcess)]
param(
    [ValidateSet('Audit','Apply','Rollback','Defaults','')]
    [string]$Mode = '',
    [string]$BackupPath = '',
    [string]$OutputPath = '',
    [ValidateSet('Auto','Workstation','MemberServer','FileServer','DomainController','RDS','SQL','Exchange','PrintServer','All','Custom','')]
    [string]$DeviceProfile = '',
    [switch]$Strict,
    [switch]$UefiLock,
    [switch]$ArchiveLogs,
    [string[]]$Only = @(),
    [string[]]$Exclude = @(),
    [switch]$SkipAuditPolicy,
    [switch]$SkipNetworkHardening,
    [switch]$SkipPowerShell,
    [switch]$SkipCredentialProtection,
    [switch]$SkipAccounts,
    [switch]$SkipDefender,
    [switch]$EnablePrintSpoolerDisable,
    [switch]$Force,
    [switch]$NonInteractive
)

# -WhatIf is handled by this script itself: native tools (auditpol, bcdedit, secedit)
# do not honour PowerShell's WhatIf, so nothing may be delegated to it.
$script:WhatIfRun = [bool]$WhatIfPreference
$WhatIfPreference = $false

Set-StrictMode -Off
$ErrorActionPreference = 'Stop'
$script:Version   = '1.5.4'
$script:StartTime = Get-Date
$Only    = @($Only    | ForEach-Object { $_ -split ',' } | ForEach-Object { $_.Trim().ToUpperInvariant() } | Where-Object { $_ })
$Exclude = @($Exclude | ForEach-Object { $_ -split ',' } | ForEach-Object { $_.Trim().ToUpperInvariant() } | Where-Object { $_ })

# ===========================================================
# REGION: CONSOLE HELPERS
# ===========================================================
function Write-Phase { param([string]$T) Write-Host ''; Write-Host "  [>>] $T" -ForegroundColor Cyan }
function Write-Pass  { param([string]$M) Write-Host "  [OK] $M" -ForegroundColor Green }
function Write-Fail  { param([string]$M) Write-Host "  [!!] $M" -ForegroundColor Yellow }
function Write-Err   { param([string]$M) Write-Host "  [XX] $M" -ForegroundColor Red }
function Write-Info  { param([string]$M) Write-Host "  [..] $M" -ForegroundColor DarkGray }
function Read-Answer {
    # A closed input stream would otherwise loop the menus forever.
    $l = [Console]::ReadLine()
    if ($null -eq $l) { Write-Err 'No console input. Use -NonInteractive with -Mode.'; exit 1 }
    return [string]$l
}
function Wait-Enter  {
    if (-not $NonInteractive) {
        Write-Host '  Press ENTER to exit...' -ForegroundColor DarkGray
        $null = [Console]::ReadLine()
    }
}

# #PRIMITIVES-BEGIN
# ===========================================================
# REGION: SYSTEM PRIMITIVES
# Every read/write of the operating system goes through this region.
# Functions throw on failure -- callers decide what a failure means.
# ===========================================================
function Invoke-Native {
    # Runs a native tool without letting its stderr become a terminating error.
    param([string]$File, [string[]]$Arguments)
    $ErrorActionPreference = 'Continue'
    $exe = Join-Path $env:SystemRoot "System32\$File"
    $out = & $exe @Arguments 2>&1 | ForEach-Object { [string]$_ }
    return @{ Code = $LASTEXITCODE; Out = @($out) }
}

function Split-RegPath {
    param([string]$Path)
    $i = $Path.IndexOf('\')
    $hive = $Path.Substring(0, $i)
    switch ($hive) {
        'HKLM' { $h = [Microsoft.Win32.RegistryHive]::LocalMachine }
        'HKU'  { $h = [Microsoft.Win32.RegistryHive]::Users }
        default { throw "Unsupported registry hive: $hive" }
    }
    return @{ Hive = $h; Sub = $Path.Substring($i + 1) }
}

function Open-RegKey {
    param([string]$Path, [bool]$Writable, [bool]$Create)
    $p = Split-RegPath $Path
    $base = [Microsoft.Win32.RegistryKey]::OpenBaseKey($p.Hive, [Microsoft.Win32.RegistryView]::Registry64)
    if ($Create) { return $base.CreateSubKey($p.Sub) }
    return $base.OpenSubKey($p.Sub, $Writable)
}

function Test-RegKey {
    param([string]$Path)
    $k = Open-RegKey $Path $false $false
    if ($null -eq $k) { return $false }
    $k.Close(); return $true
}

function Get-RegSubKeys {
    param([string]$Path)
    $k = Open-RegKey $Path $false $false
    if ($null -eq $k) { return @() }
    $n = $k.GetSubKeyNames(); $k.Close()
    return @($n)
}

function Get-RegState {
    # Value is read literally: no wildcard expansion, no %VAR% expansion, with its type.
    param([string]$Path, [string]$Name)
    $k = Open-RegKey $Path $false $false
    if ($null -eq $k) { return @{ KeyExists = $false; Exists = $false; Kind = ''; Value = $null } }
    try {
        if (@($k.GetValueNames()) -notcontains $Name) {
            return @{ KeyExists = $true; Exists = $false; Kind = ''; Value = $null }
        }
        $v = $k.GetValue($Name, $null, [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
        return @{ KeyExists = $true; Exists = $true; Kind = $k.GetValueKind($Name).ToString(); Value = $v }
    } finally { $k.Close() }
}

function Set-RegValue {
    param([string]$Path, [string]$Name, $Value, [string]$Kind = 'DWord')
    $typed = ConvertTo-RegType $Value $Kind
    $k = Open-RegKey $Path $true $true
    if ($null -eq $k) { throw "Cannot open $Path for writing" }
    try { $k.SetValue($Name, $typed, [Microsoft.Win32.RegistryValueKind]$Kind) } finally { $k.Close() }
}

function Remove-RegValue {
    param([string]$Path, [string]$Name)
    $k = Open-RegKey $Path $true $false
    if ($null -eq $k) { return }
    try { $k.DeleteValue($Name, $false) } finally { $k.Close() }
}

function Remove-RegKeyIfEmpty {
    param([string]$Path)
    $k = Open-RegKey $Path $false $false
    if ($null -eq $k) { return $true }
    $empty = ($k.ValueCount -eq 0) -and ($k.SubKeyCount -eq 0)
    $k.Close()
    if (-not $empty) { return $false }
    $p = Split-RegPath $Path
    $base = [Microsoft.Win32.RegistryKey]::OpenBaseKey($p.Hive, [Microsoft.Win32.RegistryView]::Registry64)
    $base.DeleteSubKey($p.Sub, $false)
    return $true
}

function Get-ServiceState {
    param([string]$Name)
    $s = Get-Service -Name $Name -ErrorAction SilentlyContinue
    if (-not $s) { return @{ Exists = $false; Start = ''; Status = '' } }
    return @{ Exists = $true; Start = $s.StartType.ToString(); Status = $s.Status.ToString() }
}

function Set-ServiceState {
    param([string]$Name, [string]$Start, [string]$Status)
    Set-Service -Name $Name -StartupType $Start -ErrorAction Stop
    if ($Status -eq 'Stopped') { Stop-Service  -Name $Name -Force -ErrorAction Stop }
    if ($Status -eq 'Running') { Start-Service -Name $Name -ErrorAction Stop }
}

function Get-FeatureState {
    param([string]$Name)
    $f = $null
    try { $f = Get-WindowsOptionalFeature -Online -FeatureName $Name -ErrorAction Stop } catch { $f = $null }
    if (-not $f) { return 'NotPresent' }
    return $f.State.ToString()
}

function Set-FeatureState {
    param([string]$Name, [bool]$Enable)
    if ($Enable) { $null = Enable-WindowsOptionalFeature  -Online -FeatureName $Name -All -NoRestart -ErrorAction Stop -WarningAction SilentlyContinue }
    else         { $null = Disable-WindowsOptionalFeature -Online -FeatureName $Name -NoRestart -ErrorAction Stop -WarningAction SilentlyContinue }
}

function Read-AuditPolicy {
    # "auditpol /backup" emits a numeric "Setting Value" column (0 none, 1 success,
    # 2 failure, 3 both). Unlike "/get /r" it does not depend on the Windows language.
    $tmp = Join-Path $env:TEMP ("zh_aud_{0}.csv" -f [guid]::NewGuid().ToString('N'))
    try {
        $r = Invoke-Native 'auditpol.exe' @('/backup', "/file:$tmp")
        if ($r.Code -ne 0 -or -not (Test-Path -LiteralPath $tmp)) { throw "auditpol /backup failed: $($r.Out -join ' ')" }
        return (ConvertFrom-ToolBytes ([IO.File]::ReadAllBytes($tmp)))
    } finally { Remove-Item -LiteralPath $tmp -Force -ErrorAction SilentlyContinue }
}

function Read-AuditPolicyApi {
    # Fallback: asks Windows directly (AuditQuerySystemPolicy). No text, no language.
    param([string]$Guid)
    if (-not ('ZavetSec.AuditApi' -as [type])) {
        Add-Type -TypeDefinition @'
using System;
using System.ComponentModel;
using System.Runtime.InteropServices;
namespace ZavetSec {
    public static class AuditApi {
        [StructLayout(LayoutKind.Sequential)]
        struct Info { public Guid Sub; public uint Flags; public Guid Cat; }
        [DllImport("advapi32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.U1)]
        static extern bool AuditQuerySystemPolicy(Guid[] ids, uint count, out IntPtr policy);
        [DllImport("advapi32.dll")]
        static extern void AuditFree(IntPtr buffer);
        public static int Query(Guid id) {
            IntPtr p;
            if (!AuditQuerySystemPolicy(new Guid[] { id }, 1, out p)) throw new Win32Exception(Marshal.GetLastWin32Error());
            try {
                Info i = (Info)Marshal.PtrToStructure(p, typeof(Info));
                if (i.Sub != id) throw new InvalidOperationException("unexpected answer from AuditQuerySystemPolicy");
                return (int)(i.Flags & 3);
            } finally { AuditFree(p); }
        }
    }
}
'@
    }
    return [ZavetSec.AuditApi]::Query([guid]$Guid)
}

function Write-AuditPolicy {
    param([string]$Guid, [int]$Value)
    $s = 'disable'; if ($Value -band 1) { $s = 'enable' }
    $f = 'disable'; if ($Value -band 2) { $f = 'enable' }
    $r = Invoke-Native 'auditpol.exe' @('/set', "/subcategory:$Guid", "/success:$s", "/failure:$f")
    if ($r.Code -ne 0) { throw "auditpol /set failed: $($r.Out -join ' ')" }
}

function Read-SecurityPolicy {
    $tmp = Join-Path $env:TEMP ("zh_sec_{0}.inf" -f [guid]::NewGuid().ToString('N'))
    try {
        $r = Invoke-Native 'secedit.exe' @('/export', '/cfg', $tmp, '/areas', 'SECURITYPOLICY', 'USER_RIGHTS', '/quiet')
        if (-not (Test-Path -LiteralPath $tmp)) { throw "secedit /export failed (exit $($r.Code))" }
        return @(Get-Content -LiteralPath $tmp)
    } finally { Remove-Item -LiteralPath $tmp -Force -ErrorAction SilentlyContinue }
}

function Write-SecurityPolicy {
    # Applies only the listed keys: a fresh database contains nothing else.
    param([string]$Section, [System.Collections.IDictionary]$Values)
    $id  = [guid]::NewGuid().ToString('N')
    $inf = Join-Path $env:TEMP "zh_$id.inf"
    $sdb = Join-Path $env:TEMP "zh_$id.sdb"
    $area = 'SECURITYPOLICY'; if ($Section -eq 'Privilege Rights') { $area = 'USER_RIGHTS' }
    $lines = @('[Unicode]', 'Unicode=yes', '[Version]', 'signature="$CHICAGO$"', 'Revision=1', "[$Section]")
    foreach ($k in $Values.Keys) { $lines += "$k = $($Values[$k])" }
    try {
        [IO.File]::WriteAllLines($inf, [string[]]$lines, [Text.Encoding]::Unicode)
        $r = Invoke-Native 'secedit.exe' @('/configure', '/db', $sdb, '/cfg', $inf, '/areas', $area, '/quiet')
        if ($r.Code -ne 0 -and $r.Code -ne 3) { throw "secedit /configure failed (exit $($r.Code))" }
    } finally {
        Get-ChildItem -Path $env:TEMP -Filter "zh_$id*" -ErrorAction SilentlyContinue | Remove-Item -Force -ErrorAction SilentlyContinue
    }
}

function Get-FirewallState {
    param([string]$Store = 'ActiveStore')
    return @(Get-NetFirewallProfile -PolicyStore $Store -ErrorAction Stop | ForEach-Object {
        [pscustomobject]@{
            Name = [string]$_.Name; Enabled = [string]$_.Enabled; DefaultInboundAction = [string]$_.DefaultInboundAction
            LogBlocked = [string]$_.LogBlocked; LogMaxSizeKilobytes = [string]$_.LogMaxSizeKilobytes
        }
    })
}

function Set-FirewallState {
    param([string]$Name, [hashtable]$Values)
    Set-NetFirewallProfile -Name $Name @Values -ErrorAction Stop
}

function Get-DepPolicy {
    $r = Invoke-Native 'bcdedit.exe' @('/enum', '{current}')
    if ($r.Code -ne 0) { throw "bcdedit failed: $($r.Out -join ' ')" }
    foreach ($l in $r.Out) { if ($l -match '^\s*nx\s+(\S+)') { return $Matches[1] } }
    return 'NotSet'
}

function Set-DepPolicy {
    param([string]$Value)
    if ($Value -eq 'NotSet') { $r = Invoke-Native 'bcdedit.exe' @('/deletevalue', '{current}', 'nx') }
    else                     { $r = Invoke-Native 'bcdedit.exe' @('/set', '{current}', 'nx', $Value) }
    if ($r.Code -ne 0) { throw "bcdedit failed: $($r.Out -join ' ')" }
}

function Get-LogState {
    param([string]$Log)
    $l = Get-WinEvent -ListLog $Log -ErrorAction Stop
    return @{ Size = [long]$l.MaximumSizeInBytes; Mode = $l.LogMode.ToString(); Enabled = [bool]$l.IsEnabled }
}

function Set-LogState {
    param([string]$Log, [long]$Size, [string]$Mode, [bool]$Enabled = $true)
    $rt = 'false'; if ($Mode -ne 'Circular')   { $rt = 'true' }
    $ab = 'false'; if ($Mode -eq 'AutoBackup') { $ab = 'true' }
    $r = Invoke-Native 'wevtutil.exe' @('sl', $Log, "/ms:$Size", "/rt:$rt", "/ab:$ab")
    if ($r.Code -ne 0) { throw "wevtutil failed: $($r.Out -join ' ')" }
    $en = 'false'; if ($Enabled) { $en = 'true' }
    if ((Get-LogState $Log).Enabled -ne $Enabled) { $null = Invoke-Native 'wevtutil.exe' @('sl', $Log, "/e:$en", '/q:true') }
}

function Get-DefenderState {
    # $null = Defender is not installed or its service does not answer.
    try {
        $s = Get-MpComputerStatus -ErrorAction Stop
        $p = Get-MpPreference -ErrorAction Stop
    } catch { return $null }
    $asr = @{}
    $ids = @($p.AttackSurfaceReductionRules_Ids); $act = @($p.AttackSurfaceReductionRules_Actions)
    for ($i = 0; $i -lt $ids.Count; $i++) { if ($ids[$i]) { $asr[([string]$ids[$i]).ToLowerInvariant()] = [int]$act[$i] } }
    $pref = @{}
    foreach ($n in 'DisableRealtimeMonitoring','DisableBehaviorMonitoring','DisableIOAVProtection','DisableScriptScanning',
                   'MAPSReporting','CloudBlockLevel','PUAProtection','EnableNetworkProtection') { $pref[$n] = [int]$p.$n }
    return @{
        Active = ([bool]$s.AntivirusEnabled -and ([string]$s.AMRunningMode -notmatch 'Passive'))
        RunningMode = [string]$s.AMRunningMode; Tamper = [bool]$s.IsTamperProtected
        SignatureAge = [int]$s.AntivirusSignatureAge; Pref = $pref; Asr = $asr
    }
}

function Set-DefenderPref {
    param([string]$Name, [int]$Value)
    $v = $Value; if ($Name -like 'Disable*') { $v = [bool]$Value }
    $h = @{ $Name = $v }
    Set-MpPreference @h -ErrorAction Stop
}

function Set-AsrRule {
    # -1 removes the rule from the local configuration.
    param([string]$Id, [int]$Action)
    if ($Action -lt 0) { Remove-MpPreference -AttackSurfaceReductionRules_Ids $Id -ErrorAction Stop; return }
    $name = @{ 0 = 'Disabled'; 1 = 'Enabled'; 2 = 'AuditMode'; 5 = 'NotConfigured'; 6 = 'Warn' }[$Action]
    Add-MpPreference -AttackSurfaceReductionRules_Ids $Id -AttackSurfaceReductionRules_Actions $name -ErrorAction Stop
}

function Get-OtherAntivirus {
    try {
        return @(Get-CimInstance -Namespace 'root/SecurityCenter2' -ClassName AntiVirusProduct -ErrorAction Stop |
                 Where-Object { $_.displayName -notmatch 'Defender' } | ForEach-Object { [string]$_.displayName })
    } catch { return @() }
}

function Get-DeviceGuardState {
    try { $d = Get-CimInstance -Namespace 'root/Microsoft/Windows/DeviceGuard' -ClassName Win32_DeviceGuard -ErrorAction Stop }
    catch { return $null }
    return @{
        Available = @($d.AvailableSecurityProperties | ForEach-Object { [int]$_ })
        Running   = @($d.SecurityServicesRunning     | ForEach-Object { [int]$_ })
        CiUser    = [int]$d.UsermodeCodeIntegrityPolicyEnforcementStatus
    }
}

function Get-SmbEffective {
    # Effective signing requirement; covers OS versions that require it by default.
    param([string]$Side)
    try {
        if ($Side -eq 'Client') { return [bool](Get-SmbClientConfiguration -ErrorAction Stop).RequireSecuritySignature }
        return [bool](Get-SmbServerConfiguration -ErrorAction Stop).RequireSecuritySignature
    } catch { return $null }
}

function Sync-SmbLive {
    # Registry values under Lanman* are read at service start; push them to the running service too.
    param([string]$Path, [string]$Name, $Value)
    $b = [bool]$Value
    try {
        if ($Path -match 'LanmanServer\\Parameters$') {
            if ($Name -eq 'RequireSecuritySignature') { Set-SmbServerConfiguration -RequireSecuritySignature $b -Force -Confirm:$false -ErrorAction Stop }
            if ($Name -eq 'SMB1')                     { Set-SmbServerConfiguration -EnableSMB1Protocol $b -Force -Confirm:$false -ErrorAction Stop }
        }
        if ($Path -match 'LanmanWorkstation\\Parameters$' -and $Name -eq 'RequireSecuritySignature') {
            Set-SmbClientConfiguration -RequireSecuritySignature $b -Force -Confirm:$false -ErrorAction Stop
        }
    } catch { Write-Info "  Live SMB update skipped ($($_.Exception.Message)); applies after reboot" }
}

function Get-SharedPrinterCount {
    return @(Get-CimInstance -ClassName Win32_Printer -Filter 'Shared=TRUE' -ErrorAction SilentlyContinue).Count
}

function Get-BitLockerState {
    try { $v = Get-BitLockerVolume -MountPoint $env:SystemDrive -ErrorAction Stop } catch { return 'Unknown' }
    return $v.ProtectionStatus.ToString()
}

function Get-LastPatchDate {
    $d = $null
    foreach ($h in @(Get-CimInstance -ClassName Win32_QuickFixEngineering -ErrorAction SilentlyContinue)) {
        try { $x = [datetime]$h.InstalledOn; if ($null -eq $d -or $x -gt $d) { $d = $x } } catch { continue }
    }
    return $d
}

function Get-AppLockerActive {
    $svc = Get-Service -Name AppIDSvc -ErrorAction SilentlyContinue
    if (-not $svc -or $svc.Status -ne 'Running') { return $false }
    try { [xml]$x = Get-AppLockerPolicy -Effective -Xml -ErrorAction Stop } catch { return $false }
    foreach ($c in @($x.AppLockerPolicy.RuleCollection)) {
        if ($c -and $c.Type -eq 'Exe' -and $c.EnforcementMode -eq 'Enabled' -and $c.HasChildNodes) { return $true }
    }
    return $false
}

function Get-LoadedUserSids {
    return @([Microsoft.Win32.Registry]::Users.GetSubKeyNames() | Where-Object { $_ -match '^S-1-(5-21|12-1)-[\d-]+$' })
}

function Get-DomainEncTypes {
    # msDS-SupportedEncryptionTypes of every domain controller, through ADSI (no RSAT needed).
    $s = [adsisearcher]'(&(objectCategory=computer)(userAccountControl:1.2.840.113556.1.4.803:=8192))'
    $s.PageSize = 100
    $null = $s.PropertiesToLoad.AddRange(@('dnshostname','name','msds-supportedencryptiontypes'))
    $res = $s.FindAll(); $list = @()
    foreach ($r in $res) {
        $n = ''; $e = 0
        if ($r.Properties['name'].Count)        { $n = [string]$r.Properties['name'][0] }
        if ($r.Properties['dnshostname'].Count) { $n = [string]$r.Properties['dnshostname'][0] }
        if ($r.Properties['msds-supportedencryptiontypes'].Count) { $e = [int]$r.Properties['msds-supportedencryptiontypes'][0] }
        $list += @{ Name = $n; Enc = $e }
    }
    $res.Dispose()
    return $list
}

function Get-KrbtgtAgeDays {
    $s = [adsisearcher]'(&(objectCategory=person)(sAMAccountName=krbtgt))'
    $null = $s.PropertiesToLoad.Add('pwdlastset')
    $r = $s.FindOne()
    if (-not $r) { throw 'krbtgt account not found via LDAP' }
    return [int]((Get-Date) - [datetime]::FromFileTime([long]$r.Properties['pwdlastset'][0])).TotalDays
}

function Get-MachineAccountQuota {
    $root = [adsi]'LDAP://RootDSE'
    $dom  = [adsi]("LDAP://" + [string]$root.defaultNamingContext)
    return [int]$dom.Properties['ms-DS-MachineAccountQuota'].Value
}

function Get-TranscriptDirState {
    # Missing | Secure | Exposed -- Exposed means ordinary users can read transcripts.
    param([string]$Dir)
    if (-not (Test-Path -LiteralPath $Dir)) { return 'Missing' }
    $acl = Get-Acl -LiteralPath $Dir
    $broad = @('S-1-1-0','S-1-5-11','S-1-5-32-545','S-1-5-4')
    $read  = [int][System.Security.AccessControl.FileSystemRights]::ReadData
    foreach ($r in $acl.GetAccessRules($true, $true, [System.Security.Principal.SecurityIdentifier])) {
        if ($r.AccessControlType -eq 'Allow' -and $broad -contains $r.IdentityReference.Value -and (([int]$r.FileSystemRights) -band $read)) { return 'Exposed' }
    }
    return 'Secure'
}

function Protect-TranscriptDir {
    # Administrators and SYSTEM: full. Everyone: may create and append, cannot read.
    param([string]$Dir)
    if (-not (Test-Path -LiteralPath $Dir)) { $null = New-Item -Path $Dir -ItemType Directory -Force }
    $item = Get-Item -LiteralPath $Dir -Force
    if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw "$Dir is a junction or symbolic link; refusing to use it" }
    $sid = { param($s) New-Object System.Security.Principal.SecurityIdentifier($s) }
    $inh = [System.Security.AccessControl.InheritanceFlags]'ContainerInherit,ObjectInherit'
    $acl = New-Object System.Security.AccessControl.DirectorySecurity
    $acl.SetAccessRuleProtection($true, $false)
    $acl.SetOwner((& $sid 'S-1-5-32-544'))
    foreach ($s in 'S-1-5-32-544','S-1-5-18') {
        $acl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule((& $sid $s), 'FullControl', $inh, 'None', 'Allow')))
    }
    $acl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule((& $sid 'S-1-1-0'), 'Write,ReadAttributes', $inh, 'None', 'Allow')))
    Set-Acl -LiteralPath $Dir -AclObject $acl
    $null = Invoke-Native 'icacls.exe' @("$Dir\*", '/reset', '/T', '/C', '/Q')
}

function Protect-AdminFile {
    # Only Administrators and SYSTEM may read or change the file.
    param([string]$Path)
    $acl = New-Object System.Security.AccessControl.FileSecurity
    $acl.SetAccessRuleProtection($true, $false)
    $acl.SetOwner((New-Object System.Security.Principal.SecurityIdentifier('S-1-5-32-544')))
    foreach ($s in 'S-1-5-32-544','S-1-5-18') {
        $id = New-Object System.Security.Principal.SecurityIdentifier($s)
        $acl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule($id, 'FullControl', 'Allow')))
    }
    Set-Acl -LiteralPath $Path -AclObject $acl
}

function Get-FileTrustProblem {
    # Returns '' when only administrators can own or modify the file, otherwise the reason.
    param([string]$Path)
    $acl  = Get-Acl -LiteralPath $Path -ErrorAction Stop
    $sidT = [System.Security.Principal.SecurityIdentifier]
    $me   = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
    $ok   = { param($s) ($s -in @('S-1-5-32-544','S-1-5-18','S-1-3-0',$me)) -or ($s -match '^S-1-5-80-') -or ($s -match '^S-1-5-21-.*-(500|512|519)$') }
    $owner = $acl.GetOwner($sidT).Value
    if (-not (& $ok $owner)) { return "owner is $owner, not an administrator" }
    $write = [int][System.Security.AccessControl.FileSystemRights]'WriteData,AppendData,Delete,ChangePermissions,TakeOwnership'
    foreach ($r in $acl.GetAccessRules($true, $true, $sidT)) {
        if ($r.AccessControlType -eq 'Allow' -and (([int]$r.FileSystemRights) -band $write) -and -not (& $ok $r.IdentityReference.Value)) {
            return "$($r.IdentityReference.Value) can modify the file"
        }
    }
    return ''
}

function Test-IsAdmin {
    $p = [Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
    return $p.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Test-IsLocalAccount {
    # True when running as a local (non-domain, non-SYSTEM) account.
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    if ($id.User.Value -notmatch '^S-1-5-21-') { return $false }
    return ($id.Name.Split('\')[0] -eq $env:COMPUTERNAME)
}

function Get-HostInfo {
    $os = Get-CimInstance -ClassName Win32_OperatingSystem -ErrorAction Stop
    $cs = Get-CimInstance -ClassName Win32_ComputerSystem  -ErrorAction Stop
    $ed = (Get-RegState 'HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion' 'EditionID').Value
    $ubr = (Get-RegState 'HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion' 'UBR').Value
    $ts = 0
    try { $ts = [int](Get-CimInstance -Namespace 'root/cimv2/TerminalServices' -ClassName Win32_TerminalServiceSetting -ErrorAction Stop).TerminalServerMode } catch { $ts = 0 }
    $role = switch ([int]$os.ProductType) { 1 { 'Workstation' } 2 { 'DC' } default { 'Server' } }
    $svc = @(Get-Service -ErrorAction SilentlyContinue | ForEach-Object { $_.Name })
    return @{
        Role = $role; Caption = [string]$os.Caption; Build = [int]$os.BuildNumber; Edition = [string]$ed; Ubr = [string]$ubr
        DomainJoined = [bool]$cs.PartOfDomain
        EntraJoined  = (@(Get-RegSubKeys 'HKLM\SYSTEM\CurrentControlSet\Control\CloudDomainJoin\JoinInfo').Count -gt 0)
        IsRds = ($role -eq 'Server' -and $ts -eq 1)
        HasExchange = ($svc -contains 'MSExchangeServiceHost')
        HasSql      = (@($svc | Where-Object { $_ -eq 'MSSQLSERVER' -or $_ -like 'MSSQL$*' }).Count -gt 0)
        HasCluster  = ($svc -contains 'ClusSvc')
        HasNps      = ($svc -contains 'IAS')
        HasSccm     = ($svc -contains 'CcmExec')
    }
}
# #PRIMITIVES-END

# ===========================================================
# REGION: PURE HELPERS
# ===========================================================
function Get-BootEncryption {
    # Third-party encryption of the system drive. VeraCrypt: its driver starts with the boot
    # loader AND filters the disk stack. Containers and data partitions do not do that.
    $svc = Get-RegState 'HKLM\SYSTEM\CurrentControlSet\Services\veracrypt' 'Start'
    $flt = Get-RegState 'HKLM\SYSTEM\CurrentControlSet\Control\Class\{4d36e967-e325-11ce-bfc1-08002be10318}' 'UpperFilters'
    if ($svc.Exists -and $svc.Value -eq 0 -and @($flt.Value) -contains 'veracrypt') { return 'VeraCrypt' }
    return ''
}

function ConvertTo-RegType {
    param($Value, [string]$Kind)
    switch ($Kind) {
        'DWord' {
            $l = [long]$Value
            if ($l -gt 2147483647) { $l = $l - 4294967296 }
            return [int]$l
        }
        'QWord'       { return [long]$Value }
        'MultiString' { return ,([string[]]@($Value | Where-Object { $null -ne $_ })) }
        'Binary'      { return ,([byte[]]@($Value)) }
        'None'        { return ,([byte[]]@($Value)) }
        default       { return [string]$Value }
    }
}

function ConvertFrom-ToolBytes {
    # Tools write UTF-16, UTF-8 or the ANSI code page, with or without a BOM.
    param([byte[]]$Bytes)
    if (-not $Bytes -or $Bytes.Length -lt 2) { return @() }
    $enc = [Text.Encoding]::Default
    if ($Bytes[0] -eq 0xFF -and $Bytes[1] -eq 0xFE)     { $enc = [Text.Encoding]::Unicode }
    elseif ($Bytes[0] -eq 0xEF -and $Bytes[1] -eq 0xBB) { $enc = [Text.Encoding]::UTF8 }
    else {
        $zero = 0; $n = [Math]::Min($Bytes.Length, 400)
        for ($i = 0; $i -lt $n; $i++) { if ($Bytes[$i] -eq 0) { $zero++ } }
        if ($zero -gt $n / 10) { $enc = [Text.Encoding]::Unicode }
    }
    return @($enc.GetString($Bytes).TrimStart([char]0xFEFF) -split "`r?`n")
}

function ConvertFrom-AuditCsv {
    # Only the GUID and the numeric last column are used: every other column is translated.
    param([string[]]$Lines)
    $map = @{}
    foreach ($l in $Lines) {
        $c = $l -split ','
        # Machine, Target, Subcategory, GUID, Inclusion, Exclusion, Value
        if ($c.Count -ge 7 -and $l -match '(\{[0-9A-Fa-f]{8}-[0-9A-Fa-f-]{27}\})') {
            $g = $Matches[1].ToUpperInvariant(); $n = 0
            # The second column is "System" (translated) or, in per-user rows, an account.
            $target = $c[1].Trim().Trim('"')
            if ($target -match '^S-1-' -or $target.Contains('\')) { continue }
            if (-not $map.ContainsKey($g) -and [int]::TryParse($c[$c.Count - 1].Trim(), [ref]$n) -and $n -ge 0 -and $n -le 3) { $map[$g] = $n }
        }
    }
    return $map
}

function ConvertFrom-SecurityInf {
    param([string[]]$Lines)
    $map = @{}; $sec = ''
    foreach ($l in $Lines) {
        if ($l -match '^\s*\[(.+)\]\s*$') { $sec = $Matches[1]; continue }
        if ($l -match '^\s*([^=]+?)\s*=\s*(.*?)\s*$') { $map["$sec|$($Matches[1])"] = $Matches[2] }
    }
    return $map
}

$script:AuditCache = $null
$script:SecCache   = $null
function Get-AuditValue {
    param([string]$Guid)
    if ($null -eq $script:AuditCache) { $script:AuditCache = ConvertFrom-AuditCsv (Read-AuditPolicy) }
    $g = $Guid.ToUpperInvariant()
    if (-not $script:AuditCache.ContainsKey($g)) {
        try { $script:AuditCache[$g] = [int](Read-AuditPolicyApi $g) }
        catch { throw "audit subcategory ${g}: not in the auditpol output, and the Windows API failed: $($_.Exception.Message)" }
    }
    return [int]$script:AuditCache[$g]
}
function Set-AuditValue {
    param([string]$Guid, [int]$Value)
    Write-AuditPolicy $Guid $Value
    $script:AuditCache = $null
}
function Get-SecValue {
    param([string]$Section, [string]$Key)
    if ($null -eq $script:SecCache) { $script:SecCache = ConvertFrom-SecurityInf (Read-SecurityPolicy) }
    $k = "$Section|$Key"
    if ($script:SecCache.ContainsKey($k)) { return [string]$script:SecCache[$k] }
    return $null
}
function Set-SecValues {
    param([string]$Section, [System.Collections.IDictionary]$Values)
    Write-SecurityPolicy $Section $Values
    $script:SecCache = $null
}

# ===========================================================
# REGION: UNDO OPERATIONS (backup schema 2)
# One operation = the complete prior state of one thing.
# ===========================================================
function New-RegOp {
    param([string]$Path, [string]$Name)
    $s = Get-RegState $Path $Name
    $newRoot = ''
    if (-not $s.KeyExists) {
        # Remember the topmost key that does not exist yet, so rollback can remove it.
        $parts = $Path.Split('\'); $cur = $parts[0]
        for ($i = 1; $i -lt $parts.Count; $i++) {
            $cur = "$cur\$($parts[$i])"
            if (-not (Test-RegKey $cur)) { $newRoot = $cur; break }
        }
    }
    $val = $s.Value
    if ($s.Kind -in @('MultiString','Binary','None')) { $val = [object[]]@($s.Value) }
    return [ordered]@{ t = 'Reg'; path = $Path; name = $Name; existed = $s.Exists; kind = $s.Kind; value = $val; newRoot = $newRoot }
}
function New-ServiceOp { param([string]$Name) $s = Get-ServiceState $Name; return [ordered]@{ t='Service'; name=$Name; existed=$s.Exists; start=$s.Start; status=$s.Status } }
function New-FeatureOp { param([string]$Name) return [ordered]@{ t='Feature'; name=$Name; state=(Get-FeatureState $Name) } }
function New-AuditOp   { param([string]$Guid) return [ordered]@{ t='Audit'; guid=$Guid; value=(Get-AuditValue $Guid) } }
function New-DepOp     { return [ordered]@{ t='Dep'; value=(Get-DepPolicy) } }
function New-LogOp     { param([string]$Log) $s = Get-LogState $Log; return [ordered]@{ t='Log'; log=$Log; size=$s.Size; mode=$s.Mode; enabled=$s.Enabled } }
function New-PrefOp    { param([string]$Name, [int]$Value) return [ordered]@{ t='MpPref'; name=$Name; value=$Value } }
function New-AsrOp     { param([string]$Id, [int]$Action) return [ordered]@{ t='Asr'; id=$Id; action=$Action } }
function New-FirewallOp {
    param([string[]]$Fields)
    $ops = @()
    foreach ($p in (Get-FirewallState 'PersistentStore')) {
        $v = [ordered]@{}
        foreach ($f in $Fields) { $v[$f] = $p.$f }
        $ops += [ordered]@{ t='Firewall'; name=$p.Name; values=$v }
    }
    return $ops
}
function New-SecOp {
    param([string]$Section, [string[]]$Keys)
    $v = [ordered]@{}
    foreach ($k in $Keys) {
        $cur = Get-SecValue $Section $k
        # A missing user right means "nobody": restore it as an empty list.
        if ($null -eq $cur -and $Section -eq 'Privilege Rights') { $cur = '' }
        if ($null -ne $cur) { $v[$k] = $cur }
    }
    return [ordered]@{ t='SecPol'; section=$Section; values=$v }
}

function Get-OpProp { param($Op, [string]$Name)
    if ($Op -is [System.Collections.IDictionary]) { return $Op[$Name] }
    $p = $Op.PSObject.Properties[$Name]
    if ($p) { return $p.Value }
    return $null
}
function Get-OpMap { param($Obj)
    $h = [ordered]@{}
    if ($Obj -is [System.Collections.IDictionary]) { foreach ($k in $Obj.Keys) { $h[$k] = $Obj[$k] } }
    elseif ($Obj) { foreach ($p in $Obj.PSObject.Properties) { $h[$p.Name] = $p.Value } }
    return $h
}

function Test-SameRegValue { param($A, $B, [string]$Kind)
    $x = ConvertTo-RegType $A $Kind; $y = ConvertTo-RegType $B $Kind
    return ((@($x) -join "`0") -ceq (@($y) -join "`0"))
}

function Invoke-UndoOp {
    # Restores one operation and confirms it. Throws when the prior state was not reached.
    param($Op)
    switch (Get-OpProp $Op 't') {
        'Reg' {
            $path = [string](Get-OpProp $Op 'path'); $name = [string](Get-OpProp $Op 'name')
            if ($path -notmatch '^(HKLM\\(SOFTWARE|SYSTEM)\\|HKU\\S-1-(5-21|12-1)-[\d-]+\\SOFTWARE\\Policies\\)') { throw "refusing registry path outside the managed area: $path" }
            if (Get-OpProp $Op 'existed') {
                $kind = [string](Get-OpProp $Op 'kind'); $val = Get-OpProp $Op 'value'
                # Windows PowerShell 5.1 may serialize an array as { value, Count }.
                if ($val -is [pscustomobject] -and $val.PSObject.Properties['value'] -and $val.PSObject.Properties['Count']) { $val = $val.value }
                Set-RegValue $path $name $val $kind
                Sync-SmbLive $path $name $val
                $now = Get-RegState $path $name
                if (-not $now.Exists -or -not (Test-SameRegValue $now.Value $val $kind)) { throw "$path\$name did not return to its prior value" }
            } else {
                Remove-RegValue $path $name
                if ((Get-RegState $path $name).Exists) { throw "$path\$name is still present" }
                $root = [string](Get-OpProp $Op 'newRoot')
                if ($root) {
                    $cur = $path
                    while ($cur.Length -ge $root.Length) {
                        if (-not (Remove-RegKeyIfEmpty $cur)) { break }
                        $cur = $cur.Substring(0, $cur.LastIndexOf('\'))
                    }
                }
            }
        }
        'Service'  { if (Get-OpProp $Op 'existed') { Set-ServiceState (Get-OpProp $Op 'name') (Get-OpProp $Op 'start') (Get-OpProp $Op 'status') } }
        'Feature'  { if ([string](Get-OpProp $Op 'state') -like 'Enable*') { Set-FeatureState (Get-OpProp $Op 'name') $true } }
        'Audit'    {
            $g = [string](Get-OpProp $Op 'guid'); $v = [int](Get-OpProp $Op 'value')
            Set-AuditValue $g $v
            if ((Get-AuditValue $g) -ne $v) { throw "audit subcategory $g did not return to $v" }
        }
        'Dep'      { Set-DepPolicy ([string](Get-OpProp $Op 'value')) }
        'Log'      { Set-LogState (Get-OpProp $Op 'log') ([long](Get-OpProp $Op 'size')) ([string](Get-OpProp $Op 'mode')) ([bool](Get-OpProp $Op 'enabled')) }
        'MpPref'   { Set-DefenderPref (Get-OpProp $Op 'name') ([int](Get-OpProp $Op 'value')) }
        'Asr'      { Set-AsrRule (Get-OpProp $Op 'id') ([int](Get-OpProp $Op 'action')) }
        'Firewall' { $h = @{}; $m = Get-OpMap (Get-OpProp $Op 'values'); foreach ($k in $m.Keys) { $h[$k] = $m[$k] }; Set-FirewallState (Get-OpProp $Op 'name') $h }
        'SecPol'   { $m = Get-OpMap (Get-OpProp $Op 'values'); if ($m.Count) { Set-SecValues (Get-OpProp $Op 'section') $m } }
        default    { throw "unknown operation type '$(Get-OpProp $Op 't')'" }
    }
}

function Save-BackupFile {
    # Atomic: a crash leaves either the previous complete file or the new complete file.
    param([string]$Path, $Data)
    $tmp = "$Path.tmp"
    [IO.File]::WriteAllText($tmp, '')
    Protect-AdminFile $tmp
    [IO.File]::WriteAllText($tmp, ($Data | ConvertTo-Json -Depth 12), (New-Object System.Text.UTF8Encoding($false)))
    if (Test-Path -LiteralPath $Path) {
        try { [IO.File]::Replace($tmp, $Path, [NullString]::Value); return } catch { Write-Info "  Atomic replace not available: $($_.Exception.Message)" }
    }
    Move-Item -LiteralPath $tmp -Destination $Path -Force
}

# ===========================================================
# REGION: HTML REPORT
# ===========================================================
$script:ReportCss = @'
*{box-sizing:border-box;margin:0;padding:0}
body{
  background:#0a0d10;
  color:#c9d1d9;
  font-family:'Segoe UI',sans-serif;
  font-size:14px;
  line-height:1.6;
  min-height:100vh;
  overflow-x:hidden;
}
body::before{
  content:'';
  position:fixed;
  top:0;left:0;right:0;bottom:0;
  background:repeating-linear-gradient(0deg,transparent,transparent 2px,rgba(0,255,136,0.015) 2px,rgba(0,255,136,0.015) 4px);
  pointer-events:none;
  z-index:0;
}
body::after{
  content:'';
  position:fixed;
  top:0;left:0;right:0;bottom:0;
  background:radial-gradient(ellipse at 50% 0%,rgba(0,255,136,0.07) 0%,transparent 65%);
  pointer-events:none;
  z-index:0;
}
.wrap{position:relative;z-index:1}
header{
  background:linear-gradient(180deg,#0d1117 0%,#0a0d10 100%);
  border-bottom:1px solid rgba(0,255,136,0.18);
  padding:22px 40px;
  display:flex;
  align-items:center;
  gap:24px;
}
.logo-block{display:flex;flex-direction:column;gap:2px}
.logo-name{
  font-family:'JetBrains Mono',Consolas,monospace;
  font-size:11px;
  font-weight:700;
  color:#00ff88;
  letter-spacing:3px;
  text-transform:uppercase;
}
.logo-title{
  font-family:Consolas,monospace;
  font-size:22px;
  font-weight:400;
  color:#e6edf3;
  letter-spacing:2px;
}
.logo-title span{color:#00ff88}
.logo-cursor{
  color:#00ff88;
  animation:cur 1s step-end infinite;
}
@keyframes cur{0%,100%{opacity:1}50%{opacity:0}}
.header-meta{
  font-family:'JetBrains Mono',Consolas,monospace;
  font-size:11px;
  color:#8b949e;
  margin-top:4px;
}
.header-right{
  margin-left:auto;
  text-align:right;
  font-family:'JetBrains Mono',Consolas,monospace;
  font-size:10px;
  color:#8b949e;
  line-height:1.9;
}
.header-right .brand{color:#00ff88;font-weight:700;font-size:12px;letter-spacing:2px}
.dot-anim{display:inline-flex;gap:4px;vertical-align:middle;margin-left:6px}
.dot-anim span{
  width:5px;height:5px;border-radius:50%;
  background:#00ff88;
  animation:pulse 1.4s ease-in-out infinite;
}
.dot-anim span:nth-child(2){animation-delay:.2s}
.dot-anim span:nth-child(3){animation-delay:.4s}
@keyframes pulse{0%,80%,100%{opacity:.2;transform:scale(.8)}40%{opacity:1;transform:scale(1)}}
.main{padding:28px 40px;max-width:1820px;margin:0 auto}

/* -- SECTION HEADER -- */
.sec-hdr{
  display:flex;align-items:center;gap:10px;
  font-family:'JetBrains Mono',Consolas,monospace;
  font-size:10px;font-weight:700;
  color:#00ff88;
  text-transform:uppercase;
  letter-spacing:2px;
  margin-bottom:14px;
  margin-top:28px;
  padding-bottom:7px;
  border-bottom:1px solid rgba(0,255,136,0.15);
}
.sec-num{
  background:rgba(0,255,136,0.12);
  border:1px solid rgba(0,255,136,0.3);
  color:#00ff88;
  padding:1px 7px;
  border-radius:3px;
  font-size:9px;
}

/* -- SCORE PANEL -- */
.score-panel{
  background:#0d1117;
  border:1px solid rgba(0,255,136,0.2);
  border-radius:10px;
  padding:24px 32px;
  margin-bottom:20px;
  display:flex;
  align-items:center;
  gap:32px;
  position:relative;
  overflow:hidden;
}
.score-panel::before{
  content:'';
  position:absolute;
  top:-60px;left:-60px;
  width:220px;height:220px;
  background:radial-gradient(circle,rgba(0,255,136,0.06) 0%,transparent 70%);
  pointer-events:none;
}
.gauge{flex:0 0 150px;height:150px;position:relative}
.gauge-pct{
  position:absolute;top:50%;left:50%;
  transform:translate(-50%,-50%);
  font-family:'JetBrains Mono',Consolas,monospace;
  font-size:24px;font-weight:700;
  text-align:center;
  line-height:1.2;
}
.gauge-sub{font-size:9px;color:#8b949e;letter-spacing:1px;text-transform:uppercase}
.score-info{}
.score-label{
  font-family:'JetBrains Mono',Consolas,monospace;
  font-size:9px;font-weight:700;
  color:#8b949e;
  text-transform:uppercase;
  letter-spacing:2px;
  margin-bottom:4px;
}
.score-big{
  font-family:'JetBrains Mono',Consolas,monospace;
  font-size:52px;font-weight:700;
  line-height:1;
  letter-spacing:-2px;
}
.score-sub{color:#8b949e;font-family:'JetBrains Mono',Consolas,monospace;font-size:11px;margin-top:6px}
.sev-grid{
  margin-left:auto;
  font-family:'JetBrains Mono',Consolas,monospace;
  font-size:11px;
  color:#8b949e;
  line-height:2.1;
  text-align:right;
}
.sev-row{display:flex;align-items:center;justify-content:flex-end;gap:8px}
.sev-val{font-weight:700;font-size:13px;min-width:20px;text-align:right}

/* -- STAT CARDS -- */
.stats{display:grid;grid-template-columns:repeat(8,1fr);gap:10px;margin-bottom:20px}
.sc{
  background:#0d1117;
  border:1px solid #21262d;
  border-radius:8px;
  padding:14px 12px;
  position:relative;
  overflow:hidden;
  transition:border-color .2s;
}
.sc:hover{border-color:rgba(0,255,136,0.3)}
.sc::after{
  content:'';
  position:absolute;
  top:0;left:0;right:0;
  height:2px;
  background:linear-gradient(90deg,transparent,rgba(0,255,136,0.3),transparent);
}
.sc .n{
  font-family:'JetBrains Mono',Consolas,monospace;
  font-size:24px;font-weight:700;
  line-height:1.1;
}
.sc .l{
  font-family:'Segoe UI',sans-serif;
  font-size:9px;color:#8b949e;
  text-transform:uppercase;letter-spacing:1px;
  margin-top:4px;font-weight:600;
}

/* -- TWO-COL GRID -- */
.grid2{display:grid;grid-template-columns:3fr 2fr;gap:14px;margin-bottom:20px}
.panel{
  background:#0d1117;
  border:1px solid #21262d;
  border-radius:8px;
  padding:14px 18px;
}
.panel-title{
  font-family:'JetBrains Mono',Consolas,monospace;
  font-size:9px;font-weight:700;
  color:#8b949e;
  text-transform:uppercase;letter-spacing:1.5px;
  margin-bottom:10px;padding-bottom:6px;
  border-bottom:1px solid #21262d;
}

/* -- TABLES -- */
table{
  width:100%;border-collapse:collapse;
  background:#0d1117;
  border-radius:8px;overflow:hidden;
  border:1px solid #21262d;
  font-size:12px;
}
.tbl{width:100%;border-collapse:collapse;font-size:11px}
th{
  background:#010409;
  color:#8b949e;
  font-family:'JetBrains Mono',Consolas,monospace;
  font-size:9px;text-transform:uppercase;
  letter-spacing:1.2px;
  padding:9px 10px;
  text-align:left;font-weight:700;
  white-space:nowrap;
  border-bottom:1px solid rgba(0,255,136,0.12);
}
td{
  padding:8px 10px;
  border-top:1px solid #21262d;
  vertical-align:top;
  font-family:'Segoe UI',sans-serif;
}
tr:hover td{background:#0d1117;transition:background .15s}

/* -- BADGES -- */
.badge{
  display:inline-block;
  padding:2px 8px;
  border-radius:3px;
  font-family:'JetBrains Mono',Consolas,monospace;
  font-size:9px;font-weight:700;
  letter-spacing:.8px;
  color:#fff;
  white-space:nowrap;
}
.mode-badge{
  padding:2px 10px;border-radius:4px;
  font-family:'JetBrains Mono',Consolas,monospace;
  font-size:9px;font-weight:700;
  letter-spacing:1px;
  color:#000;
}

/* -- ALERT BOX -- */
.alert-box{
  background:rgba(255,45,85,0.08);
  border:1px solid rgba(255,45,85,0.35);
  border-radius:6px;
  padding:10px 16px;
  font-family:'JetBrains Mono',Consolas,monospace;
  font-size:11px;
  color:#ff2d55;
  margin-bottom:16px;
}
.alert-box.warn{
  background:rgba(255,107,0,0.08);
  border-color:rgba(255,107,0,0.35);
  color:#ff6b00;
}

/* -- SEARCH BAR -- */
.search-bar{
  background:#0d1117;
  border:1px solid #21262d;
  border-radius:8px;
  padding:10px 14px;
  margin-bottom:12px;
  display:flex;gap:8px;
  align-items:center;flex-wrap:wrap;
}
.search-bar input{
  background:#010409;
  border:1px solid #30363d;
  border-radius:5px;
  color:#c9d1d9;
  padding:6px 12px;
  font-family:'JetBrains Mono',Consolas,monospace;
  font-size:11px;
  flex:1;min-width:200px;
  outline:none;
  transition:border-color .2s;
}
.search-bar input:focus{border-color:rgba(0,255,136,0.4)}
.fbtn{
  background:#161b22;
  border:1px solid #30363d;
  border-radius:5px;
  color:#8b949e;
  padding:5px 12px;
  font-family:'JetBrains Mono',Consolas,monospace;
  font-size:10px;
  font-weight:700;
  cursor:pointer;
  letter-spacing:.5px;
  transition:all .15s;
}
.fbtn:hover{background:#21262d;color:#00ff88;border-color:rgba(0,255,136,0.3)}
.fbtn.active{background:rgba(0,255,136,0.1);border-color:rgba(0,255,136,0.4);color:#00ff88}

/* -- REMEDIATION CODE -- */
.rem-code{
  font-family:'JetBrains Mono',Consolas,monospace;
  color:#7eb8ff;
  font-size:9px;
  max-width:220px;
  word-break:break-all;
  line-height:1.5;
  background:rgba(126,184,255,0.05);
  border-radius:3px;
  padding:2px 4px;
}

/* -- FOOTER -- */
footer{
  margin-top:40px;
  padding:16px 40px;
  border-top:1px solid rgba(0,255,136,0.1);
  color:#8b949e;
  font-family:'JetBrains Mono',Consolas,monospace;
  font-size:10px;
  text-align:center;
  letter-spacing:.5px;
}

/* -- LANGUAGE SWITCH -- */
.zs-lang{display:inline-flex;border:1px solid rgba(0,255,136,0.4);border-radius:5px;overflow:hidden;margin-bottom:8px}
.zs-lang button{background:#0d1117;border:0;color:#8b949e;padding:6px 14px;font-family:'JetBrains Mono',Consolas,monospace;font-size:12px;font-weight:700;letter-spacing:1px;cursor:pointer}
.zs-lang button:hover{color:#00ff88}
.zs-lang button:focus-visible{outline:2px solid #00ff88;outline-offset:-3px}
.zs-lang button[aria-pressed=true]{background:#00ff88;color:#0a0d10}
.zs-sub{display:none;color:#8b949e;font-family:'Segoe UI',sans-serif;font-size:11px;line-height:1.4;margin-top:2px}
html[lang=ru] .zs-sub{display:block}
@media print{.zs-lang{display:none}}

'@

# Russian view of the report (EN/RU switch). This is the only non-ASCII text in the file:
# keep the file in UTF-8 with BOM. A single-quoted here-string cannot break the script.
$script:ReportLang = @'
/* Russian view of the report. Key = the English text exactly as the report shows it.
   A text without a translation stays in English. Commands, value names and status codes are not translated. */
var ZS_RU = {
/* --- page --- */
'Overview': 'Обзор',
'Categories': 'Категории',
'By category': 'По категориям',
'Summary': 'Итог',
'Run': 'Запуск',
'compliant': 'соответствие',
'Compliance with this baseline': 'Соответствие этому набору требований',
'applicable checks passed. The score counts settings; it does not measure resistance to attack.': 'применимых проверок пройдено. Оценка считает настройки, а не устойчивость к атаке.',
'Category': 'Категория',
'Pass': 'Пройдено',
'Fail': 'Не пройдено',
'Severity': 'Важность',
'Check': 'Проверка',
'Description': 'Описание',
'Result': 'Результат',
'Status': 'Статус',
'Current state': 'Текущее состояние',
'Reference': 'Источник',
'Manual fix': 'Как исправить вручную',
'Reboot': 'Перезагрузка',
'Item': 'Параметр',
'Note': 'Примечание',
'Yes': 'Да',
'No': 'Нет',
'n/a': 'н/д',
'Network': 'Сеть',
'Credentials': 'Учётные данные',
'AuditPolicy': 'Политика аудита',
'Audit policy': 'Политика аудита',
'Accounts': 'Учётные записи',
'System': 'Система',
'DomainController': 'Контроллер домена',
'Domain controller': 'Контроллер домена',
'[checked]': '[проверено]',
'[not run]': '[не запускалось]',
'FAIL only': 'Только FAIL',
'Manual': 'Вручную',
'Optional': 'Необязательные',
'Clear': 'Сбросить',
'Filter by ID, name, category, severity...': 'Поиск по ID, названию, категории, важности...',
'Apply (WhatIf, nothing is changed)': 'Apply (WhatIf, ничего не изменено)',
/* --- disk encryption panel --- */
'ENCRYPTED': 'ЗАШИФРОВАН',
'OPTIONAL': 'НЕОБЯЗАТЕЛЬНО',
'NOT CHECKED': 'НЕ ПРОВЕРЕНО',
'Disk encryption': 'Шифрование диска',
'BitLocker is': 'BitLocker',
'not needed': 'не нужен',
'Recommendation: encrypt the system drive with BitLocker': 'Рекомендация: зашифруйте системный диск с помощью BitLocker',
'BitLocker is off and no other full-disk encryption was detected. Anyone who takes this computer or its disk can read the files.': 'BitLocker выключен, другое полное шифрование диска не обнаружено. Любой, кто заберёт компьютер или его диск, сможет прочитать файлы.',
'Skip this': 'Пропустите этот пункт',
'if VeraCrypt or another product already encrypts the whole system drive. Do not use two products on one drive. Save the recovery key outside this computer before you start. This item does not affect the score.': ', если весь системный диск уже шифрует VeraCrypt или другая программа. Не используйте две программы на одном диске. До начала сохраните ключ восстановления вне этого компьютера. На оценку этот пункт не влияет.',
/* --- network --- */
'Disable LLMNR': 'LLMNR отключён',
'LLMNR answers let an attacker on the LAN capture credentials (Responder).': 'Поддельные ответы LLMNR позволяют атакующему в локальной сети перехватить учётные данные (Responder).',
'Disable mDNS': 'mDNS отключён',
'mDNS can be spoofed like LLMNR. Wireless displays and some printers are discovered through mDNS.': 'mDNS можно подделать так же, как LLMNR. Через mDNS находятся беспроводные экраны и некоторые принтеры.',
'Disable WPAD auto-detection': 'Автопоиск прокси WPAD отключён',
'A forged WPAD answer sends HTTP traffic through an attacker proxy. The WinHttpAutoProxySvc service is left alone: since Windows 10 1709 manual proxies depend on it as well.': 'Поддельный ответ WPAD направляет HTTP-трафик через прокси атакующего. Служба WinHttpAutoProxySvc не меняется: начиная с Windows 10 1709 от неё зависит и прокси, заданный вручную.',
'SMBv1 disabled': 'SMBv1 отключён',
'SMBv1 is exploitable by EternalBlue (WannaCry, NotPetya). Passes when the feature is absent.': 'SMBv1 уязвим для EternalBlue (WannaCry, NotPetya). Если компонента нет, проверка пройдена.',
'Require SMB signing (Server)': 'Подпись SMB обязательна (сервер)',
'Require SMB signing (Client)': 'Подпись SMB обязательна (клиент)',
'Required signing stops NTLM relay to SMB. Devices that cannot sign (old NAS, scanners) lose access.': 'Обязательная подпись останавливает NTLM relay на SMB. Устройства, которые не умеют подписывать (старые NAS, сканеры), потеряют доступ.',
'Disable NetBIOS over TCP/IP on all adapters': 'NetBIOS через TCP/IP отключён на всех адаптерах',
'NBT-NS answers are forged by Responder. Re-run after adding a network adapter: new adapters start with the default.': 'Ответы NBT-NS подделывает Responder. После добавления сетевого адаптера запустите скрипт снова: у нового адаптера будут стандартные настройки.',
'Disable LMHOSTS lookup': 'Поиск имён в LMHOSTS отключён',
'Legacy name resolution, not needed.': 'Устаревший способ разрешения имён, не нужен.',
'Restrict anonymous enumeration of SAM accounts and shares': 'Анонимный просмотр учётных записей SAM и общих папок запрещён',
'Blocks unauthenticated listing of users, groups and shares.': 'Без входа в систему нельзя получить список пользователей, групп и общих папок.',
'Disable Remote Registry service': 'Служба Remote Registry отключена',
'Remote registry access widens the attack surface. Some monitoring agents (often on SQL servers) use it.': 'Удалённый доступ к реестру расширяет поверхность атаки. Его используют некоторые агенты мониторинга, часто на серверах SQL.',
'Restrict remote SAM calls to administrators': 'Удалённые запросы к SAM разрешены только администраторам',
'Stops ordinary domain users from listing local accounts and admins remotely. Not used on domain controllers: applications query the domain through SAM there.': 'Обычные пользователи домена не смогут удалённо получить список локальных учётных записей и администраторов. На контроллерах домена не применяется: там приложения обращаются к домену через SAM.',
'No null-session pipes or shares': 'Нет каналов и общих папок, доступных без пароля (null session)',
'Removes pipes and shares reachable without a password. Domain controllers need netlogon, samr and lsarpc and are excluded.': 'Убирает именованные каналы и общие папки, доступные без пароля. Контроллерам домена нужны netlogon, samr и lsarpc, поэтому они исключены.',
'Disable IP source routing (IPv4 + IPv6)': 'IP source routing отключён (IPv4 + IPv6)',
'Source routing lets a sender choose the path and bypass filtering.': 'Source routing позволяет отправителю самому выбрать маршрут и обойти фильтрацию.',
'Ignore ICMP redirects': 'ICMP redirect игнорируется',
'Forged ICMP redirects change routes.': 'Поддельные ICMP redirect меняют маршруты.',
'Block insecure SMB guest logons': 'Небезопасный гостевой вход по SMB запрещён',
'Guest sessions are unsigned and unauthenticated. Home NAS devices with open shares stop working.': 'Гостевые сеансы идут без подписи и проверки подлинности. Домашние NAS с открытыми папками перестанут работать.',
'Hardened UNC paths for SYSVOL and NETLOGON': 'Защищённые UNC-пути для SYSVOL и NETLOGON',
'Without this an attacker in the middle can feed the host a forged Group Policy or logon script.': 'Без этого атакующий посередине может подсунуть компьютеру поддельную групповую политику или сценарий входа.',
'LDAP client negotiates signing': 'Клиент LDAP согласовывает подпись',
'Protects LDAP queries from tampering in transit.': 'Защищает запросы LDAP от подмены в пути.',
/* --- credentials --- */
'WDigest does not cache plaintext passwords': 'WDigest не хранит пароли открытым текстом',
'With WDigest on, Mimikatz reads passwords in clear text from LSASS.': 'При включённом WDigest Mimikatz читает пароли из LSASS открытым текстом.',
'LSA protection (RunAsPPL)': 'Защита LSA (RunAsPPL)',
'LSASS runs as a protected process. Smart-card or password-filter plug-ins must be Microsoft-signed. On builds before 22621 with Secure Boot, the setting is stored in firmware and cannot be undone from Windows.': 'LSASS работает как защищённый процесс. Модули смарт-карт и фильтров паролей должны быть подписаны Microsoft. На сборках до 22621 с Secure Boot настройка записывается в прошивку, и отменить её из Windows нельзя.',
'Credential Guard running': 'Credential Guard работает',
'Keeps NTLM hashes and Kerberos tickets outside the reach of the OS kernel. Passes only when the service is really running. Breaks CredSSP-based live migration and MS-CHAPv2 single sign-on (Wi-Fi, VPN). Microsoft does not support it on Exchange and advises against it on domain controllers.': 'Хранит хэши NTLM и билеты Kerberos там, куда не дотягивается ядро ОС. Проверка пройдена, только если служба действительно работает. Ломает live migration через CredSSP и единый вход по MS-CHAPv2 (Wi-Fi, VPN). Microsoft не поддерживает его на Exchange и не советует на контроллерах домена.',
'NTLMv2 only, refuse LM and NTLMv1': 'Только NTLMv2, LM и NTLMv1 отклоняются',
'NTLMv1 responses can be cracked to the NT hash.': 'Из ответа NTLMv1 можно восстановить NT-хэш.',
'Do not store LM hashes': 'LM-хэши не сохраняются',
'LM hashes are cracked in seconds.': 'LM-хэши взламываются за секунды.',
'NTLM sessions need NTLMv2 and 128-bit encryption': 'Сеансы NTLM требуют NTLMv2 и 128-битного шифрования',
'Both flags for client and server: 0x20080000.': 'Оба флага для клиента и сервера: 0x20080000.',
'SEHOP enabled': 'SEHOP включён',
'Validates the exception-handler chain. Unset means enabled on supported Windows.': 'Проверяет цепочку обработчиков исключений. Если значение не задано, на поддерживаемых Windows SEHOP включён.',
'CredSSP encryption oracle remediation': 'Исправление CredSSP encryption oracle',
'Values: 0 = Force Updated Clients, 1 = Mitigated, 2 = VULNERABLE. 0 and 1 pass. 0 is written: every peer patched since May 2018 is compatible.': 'Значения: 0 = Force Updated Clients, 1 = Mitigated, 2 = УЯЗВИМО. Подходят 0 и 1. Записывается 0: он совместим со всеми системами, обновлёнными после мая 2018 года.',
'Kerberos: AES only, no RC4 or DES': 'Kerberos: только AES, без RC4 и DES',
'Removes RC4 on this host. It does not stop Kerberoasting by itself: service accounts also need long passwords or gMSA. Before the change every DC must advertise AES-128 and AES-256.': 'Убирает RC4 на этом компьютере. Само по себе Kerberoasting не останавливает: сервисным учётным записям нужны ещё длинные пароли или gMSA. До изменения каждый контроллер домена должен объявлять AES-128 и AES-256.',
'RDP host accepts Remote Credential Guard': 'Компьютер принимает RDP с Remote Credential Guard',
'Lets administrators connect to this host without leaving credentials on it (mstsc /remoteGuard). It also permits Restricted Admin mode, so keep CRED-003 and ACC-004 in place.': 'Администраторы смогут подключаться, не оставляя здесь своих учётных данных (mstsc /remoteGuard). Заодно разрешается режим Restricted Admin, поэтому не отключайте CRED-003 и ACC-004.',
'Netlogon secure channel signed and sealed': 'Защищённый канал Netlogon подписан и зашифрован',
'Protects the machine-to-DC channel. Machine password rotation stays on.': 'Защищает канал между компьютером и контроллером домена. Смена пароля компьютера остаётся включённой.',
'Memory integrity (HVCI) running': 'Целостность памяти (HVCI) работает',
'Blocks unsigned kernel code. Old drivers may be refused.': 'Не пускает неподписанный код в ядро. Старые драйверы могут не загрузиться.',
'Block NTLMv1-derived single sign-on credentials': 'Единый вход на основе NTLMv1 запрещён',
'Windows blocks these by default since the October 2026 update; setting it explicitly covers hosts that are behind. Affects PEAP-MSCHAPv2 Wi-Fi and VPN with single sign-on.': 'С обновления за октябрь 2026 года Windows запрещает его сама; явная настройка защищает компьютеры, которые отстали. Затрагивает Wi-Fi и VPN с PEAP-MSCHAPv2 и единым входом.',
/* --- powershell --- */
'Script Block Logging (4104)': 'Script Block Logging (4104) включён',
'Records decoded script text. Start/stop events (4105/4106) stay off: they flood the log.': 'Записывает расшифрованный текст скриптов. События запуска и остановки (4105/4106) выключены: они забивают журнал.',
'Module Logging (4103) for all modules': 'Module Logging (4103) для всех модулей',
'Records pipeline execution details.': 'Записывает подробности выполнения команд.',
'Transcription to a directory users cannot read': 'Транскрипты пишутся в папку, закрытую от пользователей',
'Transcripts can contain passwords. In C:\\ProgramData\\PSTranscripts only administrators may read; everyone may write their own. An existing custom directory is kept. Rollback leaves the protected permissions in place. Plan rotation on busy hosts.': 'В транскриптах могут быть пароли. В C:\\ProgramData\\PSTranscripts читать могут только администраторы, а записывать свои файлы могут все. Если уже задана другая папка, она сохраняется. Откат оставляет защищённые права. На нагруженных компьютерах продумайте очистку.',
'PowerShell 2.0 engine removed': 'PowerShell 2.0 удалён',
'Version 2 has no logging and no AMSI. Passes when Windows no longer contains it.': 'В версии 2 нет ни журналов, ни AMSI. Если в Windows её уже нет, проверка пройдена.',
'Execution policy RemoteSigned': 'Execution policy: RemoteSigned',
'Prevents accidental runs of downloaded scripts. This is not a security boundary: an attacker bypasses it with one switch.': 'Защищает от случайного запуска скачанных скриптов. Это не граница безопасности: атакующий обходит её одним ключом.',
/* --- audit policy --- */
'4688 process creation': '4688: создание процесса',
'4689 process exit': '4689: завершение процесса',
'4624/4625 logon': '4624/4625: вход в систему',
'4634/4647 logoff': '4634/4647: выход из системы',
'4625 logon to a locked account': '4625: вход в заблокированную учётную запись',
'4672 administrator logon': '4672: вход администратора',
'4768/4771 TGT requests, password spraying': '4768/4771: запросы TGT, password spraying',
'4769 service tickets, Kerberoasting': '4769: сервисные билеты, Kerberoasting',
'4776 NTLM validation': '4776: проверка учётных данных NTLM',
'4720-4726, 4738, 4740 account changes and lockouts': '4720-4726, 4738, 4740: изменения и блокировки учётных записей',
'4728/4732/4756 group membership': '4728/4732/4756: состав групп',
'4719 audit policy changed': '4719: изменение политики аудита',
'4706/4713 trust and Kerberos policy': '4706/4713: доверие между доменами и политика Kerberos',
'4612/4615/5038 integrity violations': '4612/4615/5038: нарушения целостности',
'4697 service installed, 4610/4614 auth packages': '4697: установка службы, 4610/4614: пакеты аутентификации',
'4663, only for objects with a SACL': '4663, только для объектов с SACL',
'4657, only for keys with a SACL': '4657, только для ключей с SACL',
'4673/4674 privilege use': '4673/4674: использование привилегий',
'4698/4702 scheduled tasks': '4698/4702: запланированные задания',
'4663 removable media': '4663: съёмные носители',
'4692/4693 DPAPI': '4692/4693: DPAPI',
'5712 RPC': '5712: RPC',
'4608/4616 startup, time change': '4608/4616: запуск системы, смена времени',
'5024/5025/5030 firewall service': '5024/5025/5030: служба брандмауэра',
'5157 blocked connections': '5157: заблокированные подключения',
'5145 denied share access': '5145: отказ в доступе к общей папке',
'6272/6273 RADIUS': '6272/6273: RADIUS',
'6416 new device': '6416: новое устройство',
'4627 group list at logon': '4627: список групп при входе',
'5140/5142 share access and creation': '5140/5142: доступ к общим папкам и их создание',
'4778/4779 RDP reconnect, 4800/4801 lock': '4778/4779: переподключение RDP, 4800/4801: блокировка экрана',
'4946-4948 firewall rules': '4946-4948: правила брандмауэра',
'other policy changes': 'прочие изменения политик',
'4703/4704 user rights': '4703/4704: права пользователей',
'4741-4743 computer accounts': '4741-4743: учётные записи компьютеров',
'4782 password hash access': '4782: доступ к хэшу пароля',
'4662 DCSync detection (needs SACL)': '4662: обнаружение DCSync (нужен SACL)',
'5136/5137 AD object changes': '5136/5137: изменения объектов AD',
'Command line in event 4688': 'Командная строка в событии 4688',
'Without it certutil, mshta or rundll32 abuse is invisible. Passwords typed on a command line will appear in the Security log.': 'Без неё не видно злоупотребления certutil, mshta или rundll32. Пароли, введённые в командной строке, попадут в журнал Security.',
'Subcategory settings override legacy audit policy': 'Настройки подкатегорий важнее старой политики аудита',
'Otherwise a legacy category policy from a GPO silently replaces everything above.': 'Иначе старая политика категорий из GPO незаметно заменит всё, что настроено выше.',
/* --- accounts --- */
'Lockout after 10 failed logons or fewer': 'Блокировка после 10 неудачных входов или раньше',
'Applies to local accounts. Domain accounts follow the domain policy. Passes with 1-10 attempts and at least 10 minutes.': 'Действует для локальных учётных записей. Доменные подчиняются политике домена. Подходит от 1 до 10 попыток и не менее 10 минут.',
'Local password policy: 14 characters, complexity, history': 'Локальная политика паролей: 14 символов, сложность, история',
'Applies to local accounts at the next password change. Existing passwords keep working.': 'Действует для локальных учётных записей при следующей смене пароля. Нынешние пароли продолжают работать.',
'Guest account disabled': 'Учётная запись гостя отключена',
'Guest gives access without a password.': 'Гость получает доступ без пароля.',
'Local administrators cannot log on over the network': 'Локальные администраторы не могут входить по сети',
'One stolen local administrator hash no longer opens every machine. Tools that connect with a local admin account stop working: use domain accounts. Domain-joined hosts only.': 'Один украденный хэш локального администратора больше не откроет все компьютеры. Инструменты, которые подключаются под локальным администратором, перестанут работать: используйте доменные учётные записи. Только для компьютеров в домене.',
'Local accounts cannot use Remote Desktop': 'Локальные учётные записи не могут подключаться по RDP',
'Domain-joined hosts only.': 'Только для компьютеров в домене.',
'Remote UAC filters local administrators': 'Удалённый UAC ограничивает локальных администраторов',
'LocalAccountTokenFilterPolicy=1 gives remote local administrators a full token and enables pass-the-hash.': 'LocalAccountTokenFilterPolicy=1 выдаёт локальным администраторам полный токен при удалённом входе и открывает путь для pass-the-hash.',
'UAC also covers the built-in Administrator': 'UAC действует и на встроенного администратора',
'Otherwise account RID 500 runs everything elevated and is exempt from remote UAC.': 'Иначе учётная запись RID 500 запускает всё с повышенными правами и не подчиняется удалённому UAC.',
'Windows LAPS manages the local administrator password': 'Паролем локального администратора управляет Windows LAPS',
'A unique rotating password per host. Not set by this script: LAPS first needs the AD schema (Update-LapsADSchema) or an Entra ID setting, then a GPO or Intune policy.': 'Свой сменяемый пароль для каждого компьютера. Скрипт это не настраивает: сначала нужна схема AD (Update-LapsADSchema) или настройка в Entra ID, затем политика GPO или Intune.',
/* --- defender --- */
'An active antivirus is present': 'Есть работающий антивирус',
'Windows reports the registered antivirus on workstations only. On servers verify another product by hand.': 'Windows сообщает о зарегистрированном антивирусе только на рабочих станциях. На серверах проверьте сторонний продукт вручную.',
'Real-time, behaviour, download and script scanning on': 'Включены проверки: в реальном времени, поведения, загрузок и скриптов',
'All four protection engines.': 'Все четыре механизма защиты.',
'Cloud protection on, blocking level High': 'Облачная защита включена, уровень блокировки High',
'Needs internet access. File metadata is sent to Microsoft; exclude this control where that is not allowed. The sample-submission setting is not changed.': 'Нужен доступ в интернет. Сведения о файлах отправляются в Microsoft; если это недопустимо, исключите этот пункт. Настройка отправки образцов не меняется.',
'Block potentially unwanted applications': 'Потенциально нежелательные программы (PUA) блокируются',
'Adware, bundlers, miners.': 'Рекламные программы, навязанные установщики, майнеры.',
'Network protection blocks malicious sites': 'Network protection блокирует вредоносные сайты',
'Extends SmartScreen to every process.': 'Распространяет SmartScreen на все процессы.',
'Tamper protection on': 'Tamper protection включена',
'Stops malware from switching Defender off. By design it cannot be enabled by a script.': 'Не даёт вредоносным программам отключить Defender. Включить её скриптом нельзя, так задумано.',
'Antivirus signatures not older than 3 days': 'Антивирусные базы не старше 3 дней',
'Old signatures miss current malware.': 'Старые базы пропускают новые угрозы.',
'ASR: standard protection rules in Block mode': 'ASR: стандартные правила защиты в режиме Block',
'The rules Microsoft recommends for everyone without long testing.': 'Правила, которые Microsoft советует включать всем без долгой проверки.',
'ASR: all other rules at least in Audit mode': 'ASR: остальные правила хотя бы в режиме Audit',
'Audit mode blocks nothing. It logs events 1122 so that you can see what Block mode would stop.': 'Режим Audit ничего не блокирует. Он пишет события 1122, по которым видно, что остановил бы режим Block.',
'ASR: other rules in Block mode': 'ASR: остальные правила в режиме Block',
'Main defence against malicious documents and ransomware. The PsExec/WMI and low-prevalence rules stay in Audit mode: they often break administration.': 'Главная защита от вредоносных документов и шифровальщиков. Правила про PsExec/WMI и редкие программы остаются в режиме Audit: они часто мешают администрированию.',
/* --- system --- */
'UAC: always prompt on the secure desktop': 'UAC: всегда запрашивать на защищённом рабочем столе',
'Windows default (5) lets its own programs elevate silently, which most UAC bypasses use. Standard users are asked for administrator credentials on the secure desktop.': 'По умолчанию (5) программы самой Windows повышают права без запроса, этим пользуется большинство обходов UAC. Обычных пользователей система попросит ввести данные администратора на защищённом рабочем столе.',
'AutoRun and AutoPlay off': 'AutoRun и AutoPlay отключены',
'Stops code starting from inserted media.': 'Код не запустится сам с подключённого носителя.',
'Firewall on for all profiles': 'Брандмауэр включён для всех профилей',
'Domain, Private and Public.': 'Domain, Private и Public.',
'RDP requires NLA and TLS': 'RDP требует NLA и TLS',
'Authentication happens before a session exists, which blocks BlueKeep-class attacks. Also deletes UserAuthenticationRequired, a value that v1.4 wrote and Windows never reads.': 'Проверка подлинности проходит до создания сеанса, это останавливает атаки класса BlueKeep. Также удаляется UserAuthenticationRequired: это значение записывала v1.4, а Windows его не читает.',
'Remote Desktop on this host: on.': 'Удалённый рабочий стол здесь включён.',
'Remote Desktop on this host: off, so this matters only if someone turns it on.': 'Удалённый рабочий стол здесь выключен, поэтому пункт важен, только если его включат.',
'DEP for all programs (OptOut or AlwaysOn)': 'DEP для всех программ (OptOut или AlwaysOn)',
'OptOut protects everything and still allows an exception for one program. 64-bit processes always have DEP.': 'OptOut защищает всё, но позволяет сделать исключение для отдельной программы. У 64-битных процессов DEP есть всегда.',
'Log size: Security 1 GB, System and Application 256 MB': 'Размер журналов: Security 1 ГБ, System и Application 256 МБ',
'Overwrites the oldest events when full. -ArchiveLogs keeps every event instead; without disk monitoring that can fill the system drive.': 'Когда журнал заполнен, старые события перезаписываются. Ключ -ArchiveLogs сохраняет все события, но без контроля места они могут заполнить системный диск.',
'Log size: PowerShell 256 MB, NTLM 64 MB': 'Размер журналов: PowerShell 256 МБ, NTLM 64 МБ',
'Event 4104 and the NTLM audit are written here, not to the Security log. The defaults last hours.': 'Событие 4104 и аудит NTLM пишутся сюда, а не в журнал Security. Стандартного размера хватает на несколько часов.',
'DNS over HTTPS allowed': 'DNS over HTTPS разрешён',
'Takes effect only when the DNS server is known to support DoH. No effect with internal AD DNS.': 'Действует, только если известно, что DNS-сервер поддерживает DoH. С внутренним DNS домена AD ничего не меняет.',
'Print Spooler disabled': 'Print Spooler отключён',
'On a domain controller the spooler lets any user force the DC to authenticate to an attacker.': 'На контроллере домена через spooler любой пользователь может заставить контроллер пройти проверку подлинности у атакующего.',
'RDP encryption level High': 'Уровень шифрования RDP: High',
'128-bit encryption. 3 = High, 4 = FIPS.': '128-битное шифрование. 3 = High, 4 = FIPS.',
'Strict Authenticode signature check': 'Строгая проверка подписи Authenticode',
'Detects data appended to a signed file. Both the 64-bit and the 32-bit key are needed. A few old installers will show as unsigned.': 'Находит данные, дописанные к подписанному файлу. Нужны оба ключа, 64-битный и 32-битный. Некоторые старые установщики будут считаться неподписанными.',
'NTLM audit, incoming and outgoing': 'Аудит NTLM, входящий и исходящий',
'Events 8001-8003 in Microsoft-Windows-NTLM/Operational show who still uses NTLM. Nothing is blocked.': 'События 8001-8003 в Microsoft-Windows-NTLM/Operational показывают, кто ещё использует NTLM. Ничего не блокируется.',
'No NULL session fallback for LocalSystem': 'LocalSystem не переходит на NULL session',
'Services do not fall back to an anonymous session.': 'Службы не переходят на анонимный сеанс.',
'Firewall blocks inbound traffic without a rule': 'Брандмауэр блокирует входящие подключения без правила',
'This is the Windows default; someone may have changed it to Allow.': 'Так Windows настроена по умолчанию, но кто-то мог сменить на Allow.',
'Firewall logs blocked connections, 16 MB': 'Брандмауэр записывает заблокированные подключения, 16 МБ',
'Evidence for scanning and lateral movement.': 'Следы сканирования и перемещения атакующего по сети.',
'PrintNightmare hardening, printing keeps working': 'Защита от PrintNightmare, печать продолжает работать',
'Only administrators install printer drivers; spooler redirection guard on; RPC privacy required. Unset driver and RPC values pass: patched Windows enforces both.': 'Драйверы принтеров ставят только администраторы; включён redirection guard для spooler; для RPC обязателен режим privacy. Незаданные значения для драйверов и RPC подходят: обновлённая Windows сама соблюдает оба.',
'Spooler accepts no remote connections': 'Spooler не принимает удалённые подключения',
'This host can print but cannot share printers.': 'Компьютер может печатать, но не может открыть общий доступ к принтерам.',
'Installers do not always run elevated': 'Установщики не всегда запускаются с повышенными правами',
'AlwaysInstallElevated gives any user SYSTEM rights through an MSI file.': 'AlwaysInstallElevated даёт любому пользователю права SYSTEM через файл MSI.',
'Session locks after 15 minutes of inactivity': 'Экран блокируется после 15 минут бездействия',
'Exclude this control on wallboards and kiosks.': 'На информационных экранах и киосках исключите этот пункт.',
'No automatic logon': 'Автоматический вход отключён',
'Automatic logon often leaves the password in the registry in clear text.': 'Автоматический вход часто оставляет пароль в реестре открытым текстом.',
'SSL 3.0, TLS 1.0 and TLS 1.1 off': 'SSL 3.0, TLS 1.0 и TLS 1.1 отключены',
'Client and server side.': 'И для клиента, и для сервера.',
'.NET applications use system TLS and strong ciphers': 'Приложения .NET используют системный TLS и стойкие шифры',
'Old .NET programs otherwise stay on TLS 1.0. Do this before SYS-024.': 'Иначе старые программы .NET остаются на TLS 1.0. Сделайте это до SYS-024.',
'SmartScreen on': 'SmartScreen включён',
'Warns about unknown downloaded programs. Set ShellSmartScreenLevel to Block to forbid bypassing.': 'Предупреждает о неизвестных скачанных программах. Чтобы предупреждение нельзя было обойти, задайте ShellSmartScreenLevel=Block.',
'Vulnerable driver blocklist on': 'Список блокировки уязвимых драйверов включён',
'Blocks known drivers that attackers load to kill EDR.': 'Блокирует известные драйверы, которые атакующие загружают, чтобы отключить EDR.',
'sudo for Windows disabled': 'sudo для Windows отключён',
'An extra elevation path that is rarely needed.': 'Лишний способ повышения прав, который редко нужен.',
'Office blocks macros in files from the internet': 'Office блокирует макросы в файлах из интернета',
'Covers users who are logged on right now. For all users deploy the same policy through GPO or Intune.': 'Действует для пользователей, которые сейчас вошли в систему. Чтобы охватить всех, разверните ту же политику через GPO или Intune.',
'System drive is encrypted (BitLocker)': 'Системный диск зашифрован (BitLocker)',
'Optional. Protects the data when a computer is stolen. Not needed when another product, such as VeraCrypt, already encrypts the whole system drive. Never use two products on one drive.': 'Необязательно. Защищает данные, если компьютер украдут. Не нужно, если весь системный диск уже шифрует другая программа, например VeraCrypt. Никогда не используйте две программы на одном диске.',
'Secure Boot on': 'Secure Boot включён',
'Needed for Credential Guard and boot-kit protection.': 'Нужен для Credential Guard и защиты от буткитов.',
'VeraCrypt found: update it to 1.26.30 or later and make a Rescue Disk first, otherwise the PC may not start.': 'Обнаружен VeraCrypt: сначала обновите его до 1.26.30 или новее и создайте Rescue Disk, иначе компьютер может не загрузиться.',
'Secure Boot uses the 2023 certificates': 'Secure Boot использует сертификаты 2023 года',
'The 2011 certificates began to expire in June 2026. Without the new ones the host gets no further boot security updates.': 'Сертификаты 2011 года начали истекать в июне 2026 года. Без новых компьютер больше не получит обновлений безопасности загрузки.',
'Windows version receives security updates': 'Версия Windows получает обновления безопасности',
'Fails when support has ended or ends within 90 days. Paid Extended Security Updates are not detected.': 'Не пройдено, если поддержка закончилась или закончится в ближайшие 90 дней. Платные Extended Security Updates скрипт не видит.',
'Windows updates installed within 45 days': 'Обновления Windows установлены за последние 45 дней',
'No registry setting replaces a patch.': 'Никакая настройка реестра не заменит обновление.',
'Application control enforced (App Control or AppLocker)': 'Действует контроль приложений (App Control или AppLocker)',
'The strongest single defence against unknown programs. It needs an inventory of allowed software, so no default policy is applied.': 'Самая сильная отдельная мера против неизвестных программ. Нужен список разрешённых программ, поэтому готовая политика не применяется.',
/* --- domain controller --- */
'Log unsigned LDAP binds': 'Подключения LDAP без подписи записываются в журнал',
'Events 2889 and 3039 in the Directory Service log name the clients that DC-002 and DC-003 would break.': 'События 2889 и 3039 в журнале Directory Service называют клиентов, которые перестанут работать после DC-002 и DC-003.',
'LDAP server requires signing': 'Сервер LDAP требует подпись',
'Stops NTLM relay to LDAP, a common path to domain takeover.': 'Останавливает NTLM relay на LDAP, частый путь к захвату домена.',
'LDAPS channel binding always required': 'Channel binding для LDAPS обязателен всегда',
'Stops relay to LDAPS.': 'Останавливает relay на LDAPS.',
'KDC default excludes RC4 and DES': 'KDC по умолчанию не использует RC4 и DES',
'When the value is not set, Windows uses AES only since the 2026 updates. An old explicit value with RC4 overrides that and is reported here.': 'Если значение не задано, после обновлений 2026 года Windows использует только AES. Старое явное значение с RC4 это отменяет, о нём и сообщает проверка.',
'Audit NTLM authentication in the domain': 'Аудит NTLM в домене',
'Event 8004 in Microsoft-Windows-NTLM/Operational. Nothing is blocked.': 'Событие 8004 в Microsoft-Windows-NTLM/Operational. Ничего не блокируется.',
'krbtgt password changed within 180 days': 'Пароль krbtgt менялся за последние 180 дней',
'An old krbtgt hash keeps a Golden Ticket valid. Change it twice with at least 10 hours in between.': 'Пока хэш krbtgt старый, Golden Ticket остаётся действительным. Смените пароль дважды с перерывом не менее 10 часов.',
'Ordinary users cannot add computers to the domain': 'Обычные пользователи не могут добавлять компьютеры в домен',
'ms-DS-MachineAccountQuota above 0 supplies the computer account that many relay and delegation attacks need. This is a domain-wide attribute, so it is not changed here.': 'Если ms-DS-MachineAccountQuota больше 0, атакующий получает учётную запись компьютера, нужную для многих атак relay и delegation. Это атрибут всего домена, поэтому скрипт его не меняет.',
/* --- manual fixes written as text --- */
'Deny access to this computer from the network: add S-1-5-114': 'Политика Deny access to this computer from the network: добавьте S-1-5-114',
'Deny log on through Remote Desktop Services: add S-1-5-113': 'Политика Deny log on through Remote Desktop Services: добавьте S-1-5-113',
'Deploy through GPO or Intune: BackupDirectory = 1 (Entra ID) or 2 (Active Directory)': 'Разверните через GPO или Intune: BackupDirectory = 1 (Entra ID) или 2 (Active Directory)',
'Windows Security > Virus & threat protection settings, or Intune / Defender portal': 'Безопасность Windows > Параметры защиты от вирусов и других угроз, либо портал Intune / Defender',
'Follow KB5068202 (AvailableUpdates=0x5944 under Control\\SecureBoot). Test firmware on one machine of each model first': 'Следуйте KB5068202 (AvailableUpdates=0x5944 в Control\\SecureBoot). Сначала проверьте прошивку на одном компьютере каждой модели',
'EnableTranscripting=1, OutputDirectory=C:\\ProgramData\\PSTranscripts, and remove read access for Users': 'EnableTranscripting=1, OutputDirectory=C:\\ProgramData\\PSTranscripts, и уберите у Users право на чтение',
'Start with an App Control for Business policy in audit mode': 'Начните с политики App Control for Business в режиме аудита',
'Enable-BitLocker. Store the recovery key outside this computer first': 'Enable-BitLocker. Сначала сохраните ключ восстановления вне этого компьютера',
'Enable Defender or install another antivirus': 'Включите Defender или установите другой антивирус',
'Upgrade Windows or enrol in Extended Security Updates': 'Обновите Windows или подключите Extended Security Updates',
'Install the current cumulative update': 'Установите последнее накопительное обновление',
'Remove AutoAdminLogon and DefaultPassword from the Winlogon key, or use Sysinternals Autologon': 'Удалите AutoAdminLogon и DefaultPassword из ключа Winlogon или используйте Sysinternals Autologon',
'Enable Secure Boot in firmware': 'Включите Secure Boot в настройках прошивки (UEFI)',
'Reset krbtgt twice, checking replication between the resets': 'Смените пароль krbtgt дважды, между сменами проверьте репликацию',
/* --- WindowsDefaults --- */
'LLMNR, mDNS, DoH policy': 'Политика LLMNR, mDNS и DoH',
'WinHttpAutoProxySvc start type (disabled by v1.4)': 'Тип запуска WinHttpAutoProxySvc (отключала v1.4)',
'SMB server signing, null-session lists (SMBv1 stays off)': 'Подпись SMB на сервере, списки null session (SMBv1 остаётся выключенным)',
'SMB client signing': 'Подпись SMB на клиенте',
'SMB guest logons policy': 'Политика гостевого входа по SMB',
'Hardened UNC paths': 'Защищённые UNC-пути',
'LMHOSTS lookup': 'Поиск имён в LMHOSTS',
'LSA settings': 'Настройки LSA',
'NTLM settings': 'Настройки NTLM',
'WDigest override': 'Настройка WDigest',
'Credential Guard and memory integrity policy': 'Политика Credential Guard и целостности памяти',
'CredSSP policy': 'Политика CredSSP',
'Kerberos encryption types': 'Типы шифрования Kerberos',
'Remote Credential Guard policy': 'Политика Remote Credential Guard',
'Netlogon secure channel': 'Защищённый канал Netlogon',
'Module Logging list': 'Список модулей Module Logging',
'Transcription (existing files are kept)': 'Транскрипты (готовые файлы сохраняются)',
'Command line in 4688': 'Командная строка в событии 4688',
'Local password and lockout policy': 'Локальная политика паролей и блокировки',
'SeDenyNetworkLogonRight: remove local accounts': 'SeDenyNetworkLogonRight: убрать локальные учётные записи',
'SeDenyRemoteInteractiveLogonRight: remove local accounts': 'SeDenyRemoteInteractiveLogonRight: убрать локальные учётные записи',
'Policy: PUA': 'Политика: PUA',
'Policy: engine': 'Политика: антивирусный модуль',
'Policy: cloud protection': 'Политика: облачная защита',
'Policy: network protection': 'Политика: Network protection',
'Policy: real-time protection': 'Политика: защита в реальном времени',
'Cloud level, PUA, network protection': 'Уровень облачной защиты, PUA, Network protection',
'Attack surface reduction rules': 'Правила Attack surface reduction (ASR)',
'UAC and session lock': 'UAC и блокировка экрана',
'RDP listener (NLA stays required)': 'Служба RDP (NLA остаётся обязательной)',
'RDP policy': 'Политика RDP',
'Print Spooler: automatic, running': 'Print Spooler: автоматический запуск, работает',
'Printer policy': 'Политика принтеров',
'Point and Print policy': 'Политика Point and Print',
'Printer RPC privacy override': 'Настройка RPC privacy для принтеров',
'Authenticode padding check': 'Проверка Authenticode на дописанные данные',
'.NET TLS settings': 'Настройки TLS для .NET',
'SmartScreen policy': 'Политика SmartScreen',
'Vulnerable driver blocklist override': 'Настройка списка уязвимых драйверов',
'sudo policy': 'Политика sudo',
'Installer elevation policy': 'Политика повышения прав установщика',
'LDAP diagnostics': 'Диагностика LDAP',
'LDAP signing and channel binding': 'Подпись LDAP и channel binding',
'KDC default encryption types': 'Типы шифрования KDC по умолчанию'
};

/* Explanation shown under a status code. */
var ZS_STATUS = {
'Applied+Verified': 'применено и проверено', 'AlreadyCompliant': 'уже настроено', 'Applied-NotVerified': 'применено, но не подтвердилось',
'PendingReboot': 'сработает после перезагрузки', 'FAILED': 'ошибка при изменении', 'CheckError': 'не удалось прочитать',
'NeedsStrict': 'нужен ключ -Strict', 'ManualAction': 'настройте вручную', 'Excluded': 'исключено при запуске', 'Optional': 'необязательно',
'NotApplicable': 'не применимо', 'WouldApply': 'было бы изменено',
'OK': 'сброшено', 'FAIL': 'не удалось', 'Unchanged': 'уже стандартное', 'WouldReset': 'было бы сброшено', 'Skipped': 'пропущено'
};

var ZS_AUD = { 'Success': 'успех', 'Failure': 'отказ', 'Success+Failure': 'успех и отказ', 'none': 'нет', 'success': 'успех', 'failure': 'отказ', 'success+failure': 'успех и отказ' };

/* Texts with numbers or names inside. The whole text must match. */
var ZS_PAT = [
[/^Audit: (.+) \((Success|Failure|Success\+Failure)\)$/, function (m, a, b) { return 'Аудит: ' + a + ' (' + ZS_AUD[b] + ')'; }],
[/^Host: [\s\S]*$/, function (m) { return m.replace(/^Host: /, 'Узел: ').replace(/ build (?=\d)/, ', сборка ').replace('// Role: ', '// Роль: ').replace('// Profile: ', '// Профиль: '); }],
[/^All checks \((\d+)\)$/, 'Все проверки ($1)'],
[/^(\d+) CRITICAL check\(s\) failed$/, 'Не пройдено проверок уровня CRITICAL: $1'],
[/^(\d+) change\(s\) failed, (\d+) applied but not confirmed, (\d+) check\(s\) could not be read$/, 'Ошибок при изменении: $1. Применено, но не подтвердилось: $2. Не удалось прочитать: $3'],
[/^(\d+) control\(s\) need -Strict\. Read their notes, then apply them one at a time with -Only\.$/, 'Требуют ключа -Strict: $1. Прочитайте примечания и применяйте их по одному через -Only.'],
[/^(\d+) finding\(s\) need manual action\. The script reports them but does not change them\.$/, 'Нужно сделать вручную: $1. Скрипт о них сообщает, но сам не меняет.'],
[/^Partial run: only (.*)\. The score covers these controls only\.$/, 'Частичный запуск: только $1. Оценка учитывает лишь эти проверки.'],
[/^Applied: (\d+) \| Failed: (\d+) \| Optional: (\d+) \| N\/A: (\d+)$/, 'Применено: $1 | Ошибок: $2 | Необязательных: $3 | Не применимо: $4'],
[/^Backup: none \(no changes\)$/, 'Бэкап: нет (ничего не менялось)'],
[/^Backup: ([\s\S]*)$/, 'Бэкап: $1'],
[/^Rollback: not needed$/, 'Откат: не нужен'],
[/^Rollback: ([\s\S]*)$/, 'Откат: $1'],
[/^System drive: (.+) full-disk encryption detected$/, 'Системный диск: обнаружено полное шифрование $1'],
[/^\. Do not turn it on for the same drive\. The script sees that (.+) starts before Windows; check in .+ itself that encryption has finished\. Before a Windows feature update or a Secure Boot change, update .+ and make a Rescue Disk\.$/, '. Не включайте его для этого же диска. Скрипт видит, что $1 запускается до Windows; в самой программе $1 проверьте, что шифрование завершено. Перед крупным обновлением Windows или изменением Secure Boot обновите $1 и создайте Rescue Disk.'],
[/^The state could not be read: ([\s\S]*)\. Encryption of the system drive with BitLocker or another full-disk product is recommended, but optional\.$/, function (m, a) { return 'Состояние прочитать не удалось: ' + zsNote(a) + '. Шифровать системный диск с помощью BitLocker или другой программы полного шифрования рекомендуется, но не обязательно.'; }],
[/^(LsaCfgFlags|HypervisorEnforcedCodeIntegrity)=([\s\S]*), then reboot$/, function (m) { return m.replace(' and ', ' и ').replace(' in HKLM', ' в HKLM').replace(', then reboot', ', затем перезагрузите'); }],
[/^Hardening removed\. Reset: (\d+) \| Would reset: (\d+) \| Already default: (\d+) \| Skipped: (\d+) \| Failed: (\d+)$/, 'Усиление снято. Сброшено: $1 | Было бы сброшено: $2 | Уже стандартные: $3 | Пропущено: $4 | Ошибок: $5'],
[/^Preview, nothing was changed\. Reset: (\d+) \| Would reset: (\d+) \| Already default: (\d+) \| Skipped: (\d+) \| Failed: (\d+)$/, 'Просмотр, ничего не изменено. Сброшено: $1 | Было бы сброшено: $2 | Уже стандартные: $3 | Пропущено: $4 | Ошибок: $5'],
[/^SMBv1 and PowerShell 2\.0 were not brought back\. Undo file: ([\s\S]*)$/, function (m, a) { return 'SMBv1 и PowerShell 2.0 не возвращены. Файл отмены: ' + (a === 'none (no changes)' ? 'нет (ничего не менялось)' : a); }],
[/^NetBIOS on (.+)$/, 'NetBIOS на $1'],
[/^Remote Registry service: (.+)$/, 'Служба Remote Registry: $1'],
[/^Audit subcategory (\{.+\}) = (\d)$/, 'Подкатегория аудита $1 = $2'],
[/^Log size: (.+)$/, 'Размер журнала: $1'],
[/^Firewall (Domain|Private|Public) \(stays on\)$/, 'Брандмауэр $1 (остаётся включённым)'],
[/^Office macro policy: (.+)$/, 'Политика макросов Office: $1']
];

/* Sentences that the script adds to the end of some descriptions. */
var ZS_TAIL = ['VeraCrypt found: update it to 1.26.30 or later and make a Rescue Disk first, otherwise the PC may not start.', 'Remote Desktop on this host: on.', 'Remote Desktop on this host: off, so this matters only if someone turns it on.'];

/* Parts of the "Current state" column. Every match is replaced, in this order. */
var ZS_NOTE = [
['services, trusts and devices that know only RC4 stop authenticating; check events KDCSVC 201-209 on the DCs first', 'службы, доверия и устройства, которые знают только RC4, не смогут пройти проверку подлинности; сначала проверьте события KDCSVC 201-209 на контроллерах домена'],
['on a DC this rejects NTLMv1 for the whole domain, including RADIUS/NPS with MS-CHAPv2', 'на контроллере домена это запретит NTLMv1 во всём домене, включая RADIUS/NPS с MS-CHAPv2'],
['incompatible drivers can prevent a server from starting', 'из-за несовместимых драйверов сервер может не загрузиться'],
['RDP with a LAPS-managed local account stops working', 'перестанет работать RDP под локальной учётной записью с паролем из LAPS'],
['on a workgroup host this is often set on purpose for WinRM or admin shares', 'на компьютере вне домена это часто включают намеренно, для WinRM или административных общих папок'],
['on a workgroup host remote administration with the built-in Administrator stops working', 'на компьютере вне домена перестанет работать удалённое администрирование под встроенным администратором'],
['can block add-ins, macros and installers; review events 1122 for two weeks first', 'может заблокировать надстройки, макросы и установщики; сначала две недели проверяйте события 1122'],
['the firewall is off on a server; turning it on can cut services without inbound rules, including your own remote session', 'на сервере брандмауэр выключен; если его включить, отключатся службы без входящих правил, в том числе ваш удалённый сеанс'],
['printing from this host stops; use -EnablePrintSpoolerDisable or -Strict', 'печать с этого компьютера прекратится; используйте -EnablePrintSpoolerDisable или -Strict'],
['server applications that have no firewall rule become unreachable', 'серверные приложения без правила брандмауэра станут недоступны'],
['old SQL clients, .NET applications, printers and scanners may need TLS 1.0', 'TLS 1.0 может быть нужен старым клиентам SQL, приложениям .NET, принтерам и сканерам'],
['applications that use simple LDAP binds without TLS stop working; check event 2889 first', 'перестанут работать приложения с простым подключением LDAP без TLS; сначала проверьте событие 2889'],
['old LDAPS clients cannot send channel binding tokens; check event 3039 first', 'старые клиенты LDAPS не умеют отправлять токены channel binding; сначала проверьте событие 3039'],
['accounts that depend on RC4 stop working; check events KDCSVC 201-209 first', 'перестанут работать учётные записи, которым нужен RC4; сначала проверьте события KDCSVC 201-209'],
['can break legacy clients or applications', 'может нарушить работу старых клиентов или приложений'],
['host is not domain-joined', 'компьютер не в домене'],
['not joined to AD or Entra ID', 'компьютер не подключён к AD или Entra ID'],
['failover cluster node: cluster management needs Remote Registry', 'узел отказоустойчивого кластера: для управления кластером нужна Remote Registry'],
['failover cluster node', 'узел отказоустойчивого кластера'],
['hardware or VM does not offer virtualization-based security', 'оборудование или виртуальная машина не поддерживает virtualization-based security'],
['Secure Boot is off; turn it on first (SYS-029)', 'Secure Boot выключен, сначала включите его (SYS-029)'],
['Secure Boot is off', 'Secure Boot выключен'],
['legacy BIOS or VM without Secure Boot', 'старый BIOS или виртуальная машина без Secure Boot'],
['Network Policy Server is not installed', 'Network Policy Server не установлен'],
['Microsoft Defender Antivirus is not available', 'Microsoft Defender Antivirus недоступен'],
['Defender is not active; verify the third-party product manually', 'Defender не активен; проверьте сторонний продукт вручную'],
[/Defender is not the active antivirus \(mode: (.*?)\)/g, 'Defender не является основным антивирусом (режим: $1)'],
['Server 2016 supports ASR only after onboarding to Defender for Endpoint', 'Server 2016 поддерживает ASR только после подключения к Defender for Endpoint'],
['Microsoft Office 2016 or later is not installed', 'Microsoft Office 2016 или новее не установлен'],
['no user is logged on; the policy is stored per user', 'никто не вошёл в систему, а политика хранится отдельно для каждого пользователя'],
['requires administrator rights to check', 'для проверки нужны права администратора'],
['running as a local account; applying this remotely would lock you out. Run as a domain administrator or SYSTEM', 'скрипт запущен под локальной учётной записью; при удалённом применении вы потеряли бы доступ. Запустите от имени администратора домена или SYSTEM'],
['running as a local account', 'скрипт запущен под локальной учётной записью'],
['no domain controller found over LDAP', 'через LDAP не найден ни один контроллер домена'],
['cannot read DC encryption types over LDAP', 'не удалось прочитать через LDAP типы шифрования контроллеров домена'],
['these DCs do not advertise AES: ', 'эти контроллеры домена не объявляют AES: '],
['Windows did not report an installation date', 'Windows не сообщила дату установки'],
['the value did not change; a GPO or other software may control it', 'значение не изменилось; возможно, им управляет GPO или другая программа'],
['no undo information was produced; change refused', 'нет данных для отмены, изменение отклонено'],
['Access is denied', 'отказано в доступе'],
[/system drive uses (.+?) full-disk encryption; BitLocker is not needed/g, 'системный диск полностью зашифрован $1; BitLocker не нужен'],
[/edition (\S+) is not licensed for Credential Guard/g, 'редакция $1 не имеет лицензии на Credential Guard'],
[/setting exists from build (\d+), this is (\d+)/g, 'настройка появилась в сборке $1, здесь $2'],
[/sudo does not exist in build (\d+)/g, 'в сборке $1 нет sudo'],
[/build (\d+) is not in the lifecycle table of v([\d.]+)/g, 'сборки $1 нет в таблице сроков поддержки v$2'],
[/this host shares (\d+) printer\(s\)/g, 'на этом компьютере есть общие принтеры: $1'],
[/not for role (\S+)/g, 'не для роли $1'],
[/excluded for profile (\S+)/g, 'исключено для профиля $1'],
[/audit subcategory (\S+): not in the auditpol output, and the Windows API failed:/g, 'подкатегория аудита $1: нет в выводе auditpol, и Windows API вернул ошибку:'],
[/support ends (\S+) \(-(\d+) days\)/g, 'поддержка закончилась $1 ($2 дн. назад)'],
[/support ends (\S+) \((\d+) days\)/g, 'поддержка до $1 (осталось $2 дн.)'],
[/last update (\S+), (\d+) days ago/g, 'последнее обновление $1, $2 дн. назад'],
[/([,;]) build (?=\d)/g, '$1 сборка '],
[/password age: (\d+) days/g, 'возраст пароля: $1 дн.'],
[/\bage: (\d+) day\(s\)/g, 'возраст: $1 дн.'],
[/\bcurrent: (success\+failure|success|failure|none)/g, function (m, a) { return 'сейчас: ' + ZS_AUD[a]; }],
[/(\d+) of (\d+) rules set/g, 'задано правил: $1 из $2'],
['; missing: ', '; не хватает: '],
['vulnerable signed drivers', 'уязвимые подписанные драйверы'], ['WMI persistence', 'закрепление через WMI'], ['LSASS credential theft', 'кража данных из LSASS'],
['Adobe Reader child processes', 'дочерние процессы Adobe Reader'], ['Office child processes', 'дочерние процессы Office'], ['Outlook child processes', 'дочерние процессы Outlook'],
['executables from e-mail', 'программы из почты'], ['obfuscated scripts', 'обфусцированные скрипты'], ['JS/VBS starting downloads', 'запуск скачанного из JS/VBS'],
['Office creating executables', 'создание программ из Office'], ['Office code injection', 'внедрение кода из Office'], ['reboot to Safe Mode', 'перезагрузка в Safe Mode'],
['untrusted files from USB', 'недоверенные файлы с USB'], ['copied system tools', 'копии системных утилит'], ['ransomware', 'шифровальщики'],
['Win32 API calls from macros', 'вызовы Win32 API из макросов'], ['web shells on Exchange', 'web shell на Exchange'], ['low-prevalence executables', 'редкие программы'],
['PsExec and WMI process creation', 'процессы через PsExec и WMI'],
['forced by policy: ', 'задано политикой: '],
['custom directory, permissions not checked', 'другая папка, права не проверялись'],
[/\benabled=(.*?); directory=(.*?); access=/g, 'включено=$1; папка=$2; доступ='],
['доступ=Secure', 'доступ=закрыт'], ['доступ=Exposed', 'доступ=открыт пользователям'], ['доступ=Missing', 'доступ=папки нет'],
[/\bthreshold=(.*?); duration=(.*?); window=/g, 'порог=$1; длительность=$2; окно='],
[/\blength=(.*?); complexity=(.*?); history=(.*?); reversible=/g, 'длина=$1; сложность=$2; история=$3; обратимое шифрование='],
[/\bregistry=(.*?); effective=/g, 'реестр=$1; действует='],
[/\bfeature=(.*?); SMB1=(.*?); client driver=/g, 'компонент=$1; SMB1=$2; драйвер клиента='],
[/\bengine=(.*?); root=/g, 'движок=$1; корневой компонент='],
[/\bstart=(\w*); status=/g, 'запуск=$1; состояние='],
['running services: ', 'работают службы: '], ['(2 = memory integrity)', '(2 = целостность памяти)'],
['Microsoft Defender is active', 'Microsoft Defender активен'], [/^registered: /g, 'зарегистрирован: '], ['tamper protection=', 'Tamper protection='],
['; clear-text password stored=', '; пароль открытым текстом='],
[/App Control user mode=(\d+) \(2 = enforced\); AppLocker EXE rules=/g, 'App Control, пользовательский режим=$1 (2 = действует); правила AppLocker для EXE='],
['; other full-disk encryption: none detected', '; другое полное шифрование: не обнаружено'],
['no Windows LAPS policy; legacy LAPS=', 'политики Windows LAPS нет; старый LAPS='], [/^quota=/g, 'квота='],
[/\bnot set\b/g, 'не задано'], ['(empty)', '(пусто)'], [/\bpolicy: /g, 'политика: '], [/\b32-bit: /g, '32-бит: ']
];

function zsNote(s) {
  for (var i = 0; i < ZS_NOTE.length; i++) {
    var f = ZS_NOTE[i][0], r = ZS_NOTE[i][1];
    s = (typeof f === 'string') ? s.split(f).join(r) : s.replace(f, r);
  }
  return s;
}
function zsText(s) {
  var k = s.trim(), r = k, i;
  if (!k) { return s; }
  if (Object.prototype.hasOwnProperty.call(ZS_RU, k)) { r = ZS_RU[k]; }
  else {
    for (i = 0; i < ZS_PAT.length; i++) { if (ZS_PAT[i][0].test(k)) { r = k.replace(ZS_PAT[i][0], ZS_PAT[i][1]); break; } }
    for (i = 0; r === k && i < ZS_TAIL.length; i++) {
      var t = ' ' + ZS_TAIL[i];
      if (k.length > t.length && k.slice(-t.length) === t) { r = zsText(k.slice(0, -t.length)) + ' ' + ZS_RU[ZS_TAIL[i]]; }
    }
  }
  var lead = s.slice(0, s.indexOf(k)), tail = s.slice(s.indexOf(k) + k.length);
  if (r.charAt(0) === ',') { lead = ''; }
  return lead + r + tail;
}
/* Collect every text once and keep both versions. */
var ZS_NODES = [];
function zsCollect() {
  var kinds = { ftb: { 0: 'skip', 1: 'skip', 5: 'skip', 6: 'status', 7: 'note', 8: 'skip' }, dftb: { 0: 'skip', 3: 'status', 4: 'note' } };
  var w = document.createTreeWalker(document.body, NodeFilter.SHOW_TEXT, null), n, list = [];
  while ((n = w.nextNode())) { list.push(n); }
  list.forEach(function (n) {
    var p = n.parentNode, kind = 'text', td;
    if (!n.nodeValue.trim() || p.closest('script,style,footer,.zs-lang')) { return; }
    td = p.closest('td');
    if (td) { var b = td.closest('tbody'); if (b && kinds[b.id]) { kind = kinds[b.id][td.cellIndex] || 'text'; } }
    if (kind === 'skip') { return; }
    if (kind === 'status') {
      var ru = ZS_STATUS[n.nodeValue.trim()];
      if (ru) { var d = document.createElement('div'); d.className = 'zs-sub'; d.textContent = ru; p.appendChild(d); }
      return;
    }
    var v = (kind === 'note') ? zsNote(n.nodeValue) : zsText(n.nodeValue);
    /* A manual fix written as text must not break inside a word; commands may. */
    if (v !== n.nodeValue && p.className === 'rem-code') { p.style.wordBreak = 'normal'; p.style.overflowWrap = 'anywhere'; }
    if (v !== n.nodeValue) { ZS_NODES.push({ n: n, en: n.nodeValue, ru: v }); }
  });
  /* Search finds a row by its English or its Russian text. */
  var rows = document.querySelectorAll('#ftb tr');
  for (var i = 0; i < rows.length; i++) { rows[i].zsFind = rows[i].textContent.toLowerCase(); }
  ZS_NODES.forEach(function (x) { var r = x.n.parentNode.closest('#ftb tr'); if (r) { r.zsFind += ' ' + x.ru.toLowerCase(); } });
}
function zsLang(l, save) {
  ZS_NODES.forEach(function (x) { x.n.nodeValue = x[l]; });
  document.documentElement.lang = l;
  var sb = document.getElementById('sb');
  if (sb) { sb.placeholder = (l === 'ru') ? ZS_RU['Filter by ID, name, category, severity...'] : 'Filter by ID, name, category, severity...'; }
  var b = document.querySelectorAll('.zs-lang button');
  for (var i = 0; i < b.length; i++) { b[i].setAttribute('aria-pressed', b[i].getAttribute('data-l') === l ? 'true' : 'false'); }
  if (save) { try { localStorage.setItem('zs-lang', l); } catch (e) { /* storage can be blocked; the choice then lasts until the page closes */ } }
}
zsCollect();
(function () { var l = 'en'; try { if (localStorage.getItem('zs-lang') === 'ru') { l = 'ru'; } } catch (e) { l = 'en'; } zsLang(l, false); })();
'@
$script:LangSwitch = '<div class="zs-lang" role="group" aria-label="Report language"><button type="button" data-l="en" aria-pressed="true" onclick="zsLang(''en'',true)">EN</button><button type="button" data-l="ru" aria-pressed="false" onclick="zsLang(''ru'',true)">RU</button></div>'

function ConvertTo-Html2 { param($T) return [System.Net.WebUtility]::HtmlEncode([string]$T) }

function Save-Report {
    param([string]$Path, [string]$Html)
    $enc = New-Object System.Text.UTF8Encoding($false)
    try {
        $dir = Split-Path $Path -Parent
        if ($dir -and -not (Test-Path -LiteralPath $dir)) { $null = New-Item -Path $dir -ItemType Directory -Force }
        [IO.File]::WriteAllText($Path, $Html, $enc)
        return $Path
    } catch {
        $alt = Join-Path $env:TEMP (Split-Path $Path -Leaf)
        [IO.File]::WriteAllText($alt, $Html, $enc)
        return $alt
    }
}

# ===========================================================
# REGION: CONTROL ENGINE
# ===========================================================
$script:Checks       = New-Object System.Collections.ArrayList
$script:BackupData   = $null
$script:Counters     = @{ Applied = 0; Failed = 0; Reboot = 0 }
$script:Detail       = ''

function RegV {
    # Registry requirement. Without -Ok the value must equal $Value.
    param([string]$Path, [string]$Name, $Value, [string]$Kind = 'DWord', [scriptblock]$Ok = $null)
    return @{ Path = $Path; Name = $Name; Value = $Value; Kind = $Kind; Ok = $Ok }
}
function RDel {
    # Registry value that must not exist.
    param([string]$Path, [string]$Name)
    return @{ Path = $Path; Name = $Name; Value = $null; Kind = 'Delete'; Ok = $null }
}
function Test-RegSpec {
    param($Spec)
    $s = Get-RegState $Spec.Path $Spec.Name
    if ($Spec.Kind -eq 'Delete') { return (-not $s.Exists) }
    $v = $null; if ($s.Exists) { $v = $s.Value }
    if ($Spec.Ok) { return [bool](& $Spec.Ok $v) }
    if (-not $s.Exists) { return $false }
    return (Test-SameRegValue $v $Spec.Value $Spec.Kind)
}
function Format-RegNow {
    param($Specs)
    # Failing values first. A name that occurs in several keys is shown with the end of its path.
    $bad = @(); $good = @()
    $dup = @($Specs | ForEach-Object { $_.Name } | Group-Object | Where-Object { $_.Count -gt 1 } | ForEach-Object { $_.Name })
    foreach ($s in $Specs) {
        $c = Get-RegState $s.Path $s.Name
        $t = 'not set'
        if ($c.Exists) {
            $t = (@($c.Value) -join ','); if ($t -eq '') { $t = '(empty)' }
            if ($c.Kind -eq 'DWord' -and [long]$c.Value -lt 0) { $t = '0x{0:X8}' -f ([long]$c.Value + 4294967296) }
        }
        $label = $s.Name
        if ($dup -contains $s.Name) {
            $p = $s.Path.Split('\'); $label = "$($p[$p.Count - 2])\$($p[$p.Count - 1])\$($s.Name)"
            if ($s.Path -match '\\Policies\\') { $label = "policy: $label" }
            if ($s.Path -match '\\Wow6432Node\\') { $label = "32-bit: $label" }
        }
        if (Test-RegSpec $s) { $good += "$label=$t" } else { $bad += "$label=$t" }
    }
    $out = @($bad) + @($good)
    if ($out.Count -gt 6) { $out = @($out[0..5]) + "... +$($out.Count - 6)" }
    return ($out -join '; ')
}
function Format-RegFix {
    param($Specs)
    $out = @()
    foreach ($s in $Specs) {
        if ($s.Kind -eq 'Delete') { $out += "reg delete `"$($s.Path)`" /v $($s.Name) /f"; continue }
        $k = @{ DWord='REG_DWORD'; String='REG_SZ'; MultiString='REG_MULTI_SZ' }[$s.Kind]
        $out += "reg add `"$($s.Path)`" /v `"$($s.Name)`" /t $k /d `"$(@($s.Value) -join '\0')`" /f"
    }
    if ($out.Count -gt 3) { $out = @($out[0..2]) + "(+$($out.Count - 3) more)" }
    return ($out -join ' ; ')
}

function Add-CheckResult {
    param($C, $Compliant, [string]$Status, [string]$Note = '')
    $null = $script:Checks.Add([pscustomobject]@{
        ID = $C.ID; Category = $C.Cat; Severity = $C.Sev; Name = $C.Name; Description = $C.Desc
        Reference = $C.Ref; Remediation = $C.Fix; Reboot = $C.Reboot; Strict = $C.Strict
        Compliant = $Compliant; Status = $Status; Note = $Note
    })
}

function Invoke-Control {
    param(
        [string]$ID, [string]$Cat, [string]$Sev, [string]$Name, [string]$Desc,
        [string]$Ref = '', [string]$Fix = '',
        [string[]]$Roles = @('Workstation','Server','DC'),
        [string[]]$NotOn = @(),
        [string]$NA = '',
        [bool]$IsStrict = $false,
        [string]$StrictWhy = 'can break legacy clients or applications',
        [switch]$AuditOnly, [switch]$Optional, [switch]$Admin, [switch]$Reboot,
        [object[]]$Reg, [scriptblock]$Check, [scriptblock]$Backup, [scriptblock]$Apply, $Ctx
    )
    if ($Only.Count -and $Only -notcontains $ID) { return }
    if ($Reg) { $Reg = @($Reg | Where-Object { $_ }) }
    if (-not $Fix -and $Reg) { $Fix = Format-RegFix $Reg }
    $c = @{ ID=$ID; Cat=$Cat; Sev=$Sev; Name=$Name; Desc=$Desc; Ref=$Ref; Fix=$Fix; Reboot=[bool]$Reboot; Strict=$IsStrict }
    $script:Detail = ''

    # --- applicability ---
    $why = $NA
    if (-not $why -and $Roles -notcontains $script:HostInfo.Role) { $why = "not for role $($script:HostInfo.Role)" }
    if (-not $why -and $NotOn -contains $DeviceProfile)           { $why = "excluded for profile $DeviceProfile" }
    if (-not $why -and $Admin -and -not $script:IsAdmin)          { $why = 'requires administrator rights to check' }
    if ($why) { Write-Info "$ID $Name [N/A: $why]"; Add-CheckResult $c $null 'NotApplicable' $why; return }

    # --- check ---
    $test = {
        if ($Reg)   { foreach ($s in $Reg) { if (-not (Test-RegSpec $s)) { return $false } } }
        if ($Check) { $r = @(& $Check $Ctx); if (-not $r.Count -or -not [bool]$r[-1]) { return $false } }
        return $true
    }
    $ok = $false
    try { $ok = [bool](& $test) }
    catch {
        $m = $_.Exception.Message
        if ($m -match '^SKIP:\s*(.*)$') { Write-Info "$ID $Name [N/A: $($Matches[1])]"; Add-CheckResult $c $null 'NotApplicable' $Matches[1]; return }
        # An unreadable state is never a pass, and is never overwritten.
        Write-Err "$ID $Name [CHECK ERROR: $m]"
        Add-CheckResult $c $false 'CheckError' $m
        return
    }
    $note = $script:Detail
    if ($Reg) { $note = (@((Format-RegNow $Reg), $note) | Where-Object { $_ }) -join ' | ' }

    if ($ok) {
        Write-Pass "$ID $Name"
        $st = ''; if ($script:IsApply) { $st = 'AlreadyCompliant' }
        Add-CheckResult $c $true $st $note
        return
    }
    if ($Optional) { Write-Host "  [??] $ID $Name [optional]" -ForegroundColor Cyan } else { Write-Fail "$ID $Name" }

    # --- optional recommendation: shown prominently, outside the score ---
    if ($Optional) { Add-CheckResult $c $null 'Optional' $note; return }

    # --- may we change it? ---
    if ($AuditOnly)                        { Add-CheckResult $c $false 'ManualAction' $note; return }
    if (-not $script:IsApply)              { $st = ''; if ($IsStrict) { $st = 'NeedsStrict' }; if ($IsStrict) { $note = "$note | STRICT: $StrictWhy" }; Add-CheckResult $c $false $st $note; return }
    if ($Exclude -contains $ID)            { Add-CheckResult $c $false 'Excluded' $note; return }
    if ($IsStrict -and -not $Strict)       { Write-Info "    not changed: needs -Strict ($StrictWhy)"; Add-CheckResult $c $false 'NeedsStrict' "$note | STRICT: $StrictWhy"; return }
    if ($script:WhatIfRun)                 { Write-Host "       would change: $note" -ForegroundColor DarkCyan; Add-CheckResult $c $false 'WouldApply' $note; return }

    # --- backup first, then change ---
    $written = $false
    try {
        $bad = @(); if ($Reg) { $bad = @($Reg | Where-Object { -not (Test-RegSpec $_) }) }
        $ops = @()
        foreach ($s in $bad) { $ops += ,(New-RegOp $s.Path $s.Name) }
        if ($Backup) { foreach ($o in @(& $Backup $Ctx)) { if ($o) { $ops += ,$o } } }
        if (-not $ops.Count) { throw 'no undo information was produced; change refused' }
        $script:BackupData.controls[$ID] = [object[]]$ops
        Save-BackupFile $BackupPath $script:BackupData
        $written = $true

        foreach ($s in $bad) {
            if ($s.Kind -eq 'Delete') { Remove-RegValue $s.Path $s.Name }
            else { Set-RegValue $s.Path $s.Name $s.Value $s.Kind; Sync-SmbLive $s.Path $s.Name $s.Value }
        }
        if ($Apply) { $null = & $Apply $Ctx }
    } catch {
        $m = $_.Exception.Message
        if ($m -match '^SKIP:\s*(.*)$') {
            $reason = $Matches[1]
            if ($script:BackupData.controls.Contains($ID)) { $script:BackupData.controls.Remove($ID); Save-BackupFile $BackupPath $script:BackupData }
            Write-Info "    skipped: $reason"; Add-CheckResult $c $null 'NotApplicable' $reason; return
        }
        # Undo data stays in the backup when a change may have been partly made.
        if (-not $written -and $script:BackupData.controls.Contains($ID)) { $script:BackupData.controls.Remove($ID) }
        Write-Err "    failed: $m"
        $script:Counters.Failed++
        Add-CheckResult $c $false 'FAILED' $m
        return
    }

    # --- verify ---
    $script:Counters.Applied++
    if ($Reboot) { $script:Counters.Reboot++ }
    $script:Detail = ''; $now = $false; $vErr = ''
    try { $now = [bool](& $test) } catch { $now = $false; $vErr = $_.Exception.Message }
    $note = $script:Detail
    if ($Reg) { $note = (@((Format-RegNow $Reg), $note) | Where-Object { $_ }) -join ' | ' }
    if ($now)        { Write-Pass '    applied and verified'; Add-CheckResult $c $true 'Applied+Verified' $note }
    elseif ($Reboot) { Write-Info '    applied; takes effect after reboot'; Add-CheckResult $c $false 'PendingReboot' "$note $vErr" }
    else             { Write-Fail '    applied, but the check still fails (reboot and audit again; a GPO, tamper protection or other software may control it)'; Add-CheckResult $c $false 'Applied-NotVerified' "$note $vErr" }
}

# ===========================================================
# REGION: ROLLBACK
# ===========================================================
function Invoke-LegacyEntry {
    # Restores one entry of a v1.4 backup file.
    param([string]$Id, $E)
    $get = { param($n) Get-OpProp $E $n }
    if ($Id -match '^AUD-' -and (& $get 'Guid')) {
        $v = 0; $s = [string](& $get 'Setting')
        if ($s -match 'Success') { $v = $v -bor 1 }
        if ($s -match 'Failure') { $v = $v -bor 2 }
        Set-AuditValue ([string](& $get 'Guid')) $v; return
    }
    if ($Id -in @('NET-010','SYS-008')) {
        $n = 'RemoteRegistry'; if ($Id -eq 'SYS-008') { $n = 'Spooler' }
        $st = [string](& $get 'StartType')
        if ($st -and $st -ne 'Absent') { Set-ServiceState $n $st ([string](& $get 'Status')) }
        return
    }
    if ($Id -eq 'SYS-003') {
        foreach ($f in @($E)) {
            if (-not (Get-OpProp $f 'Name')) { continue }
            $en = 'False'; if ([string](Get-OpProp $f 'Enabled') -in @('1','True')) { $en = 'True' }
            Set-FirewallState (Get-OpProp $f 'Name') @{ Enabled = $en }
        }
        return
    }
    if ($Id -eq 'SYS-005') {
        # v1.4 recorded "OptIn" without reading the real value. Servers ship with OptOut.
        $d = 'OptIn'; if ($script:HostInfo.Role -ne 'Workstation') { $d = 'OptOut' }
        Set-DepPolicy $d; return
    }
    if ($Id -eq 'PS-004') {
        if ([string](& $get 'PSv2RootState') -like 'Enable*') { Set-FeatureState 'MicrosoftWindowsPowerShellV2Root' $true }
        return
    }
    if ($Id -eq 'NET-007') {
        foreach ($a in @(& $get 'Adapters')) {
            if (-not $a -or -not $a.Path) { continue }
            $path = ([string]$a.Path) -replace '^.*?HKEY_LOCAL_MACHINE\\','HKLM\'
            Set-RegValue $path 'NetbiosOptions' ([int]$a.Value) 'DWord'
        }
        return
    }
    $items = @()
    if ($null -ne (& $get 'Path')) { $items = @($E) }
    else { foreach ($p in $E.PSObject.Properties) { if ($p.Value -is [pscustomobject] -and $p.Value.PSObject.Properties['Path']) { $items += $p.Value } } }
    if (-not $items.Count) { throw 'unrecognized v1.4 entry' }
    foreach ($i in $items) {
        $path = ([string]$i.Path) -replace '^HKLM:\\','HKLM\'
        if ($i.Existed -eq $false) { Remove-RegValue $path $i.Name }
        else {
            $cur = Get-RegState $path $i.Name; $kind = $cur.Kind
            if (-not $kind) { $kind = 'DWord'; if ($i.Value -is [string]) { $kind = 'String' }; if ($i.Value -is [array]) { $kind = 'MultiString' } }
            Set-RegValue $path $i.Name $i.Value $kind
        }
    }
    # Values v1.4 changed without recording them.
    $sys = 'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'
    $psk = 'HKLM\SOFTWARE\Policies\Microsoft\Windows\PowerShell'
    switch ($Id) {
        'NET-003'  { if ((Get-ServiceState 'WinHttpAutoProxySvc').Start -eq 'Disabled') { Set-RegValue 'HKLM\SYSTEM\CurrentControlSet\Services\WinHttpAutoProxySvc' 'Start' 3 } }
        'CRED-003' { Remove-RegValue 'HKLM\SOFTWARE\Policies\Microsoft\Windows\DeviceGuard' 'HVCIMATRequired' }
        'PS-001'   { Remove-RegValue "$psk\ScriptBlockLogging" 'EnableScriptBlockInvocationLogging' }
        'PS-003'   { Remove-RegValue "$psk\Transcription" 'EnableInvocationHeader'; Remove-RegValue "$psk\Transcription" 'OutputDirectory' }
        'PS-005'   { Remove-RegValue $psk 'EnableScripts' }
        'SYS-001'  { Set-RegValue $sys 'ConsentPromptBehaviorUser' 3 }
        'SYS-002'  { Remove-RegValue 'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer' 'NoAutorun' }
    }
}

function Invoke-Rollback {
    # Returns 'back', or an exit code.
    Write-Phase 'ROLLBACK'
    $file = $BackupPath
    if (-not $file) {
        $files = @(Get-ChildItem -Path $PSScriptRoot -Filter 'HardeningBackup_*.json' -File -ErrorAction SilentlyContinue | Sort-Object LastWriteTime -Descending)
        if (-not $files.Count)  { Write-Err "No backup files found in $PSScriptRoot"; return 1 }
        if ($NonInteractive)    { Write-Err 'Rollback with -NonInteractive needs -BackupPath'; return 1 }
        while (-not $file) {
            Write-Host ''; Write-Host '    Select backup file to restore:' -ForegroundColor Cyan; Write-Host ''
            for ($i = 0; $i -lt $files.Count; $i++) {
                Write-Host ("    [{0,2}]  {1}  [{2}]  {3} KB" -f ($i + 1), $files[$i].Name, $files[$i].LastWriteTime.ToString('yyyy-MM-dd HH:mm:ss'), [math]::Round($files[$i].Length / 1KB, 1)) -ForegroundColor Gray
            }
            Write-Host ''; Write-Host '    [ 0]  Back' -ForegroundColor DarkGray
            $s = (Read-Answer).Trim(); $n = 0
            if ($s -eq '0') { return 'back' }
            if ([int]::TryParse($s, [ref]$n) -and $n -ge 1 -and $n -le $files.Count) { $file = $files[$n - 1].FullName }
            else { Write-Host '  Invalid selection, try again.' -ForegroundColor Yellow }
        }
    }
    if (-not (Test-Path -LiteralPath $file)) { Write-Err "Backup file not found: $file"; return 1 }

    # A backup file is a list of registry writes executed as administrator. Do not
    # trust one that an ordinary user could have created or edited.
    $problem = ''
    try { $problem = Get-FileTrustProblem $file } catch { $problem = "cannot read its permissions ($($_.Exception.Message))" }
    if ($problem -and -not $Force) {
        Write-Err "Refusing to use this backup: $problem."
        Write-Host '  Inspect the file. If you trust it, run again with -Force.' -ForegroundColor Yellow
        return 1
    }
    try { $data = [IO.File]::ReadAllText($file, [Text.Encoding]::UTF8) | ConvertFrom-Json } catch { Write-Err "Backup is not valid JSON: $($_.Exception.Message)"; return 1 }

    $isV2 = ($null -ne $data.PSObject.Properties['_schema'])
    $entries = @()
    if ($isV2) {
        if ($data._host -and $data._host -ne $env:COMPUTERNAME -and -not $Force) { Write-Err "Backup was made on '$($data._host)', this is '$env:COMPUTERNAME'. Use -Force to override."; return 1 }
        $entries = @($data.controls.PSObject.Properties)
    } else {
        Write-Info 'Backup format: v1.4. Values that v1.4 did not record are reset to Windows defaults.'
        $entries = @($data.PSObject.Properties | Where-Object { $_.Name -notlike '_*' })
    }
    if ($Only.Count)    { $entries = @($entries | Where-Object { $Only -contains $_.Name }) }
    if ($Exclude.Count) { $entries = @($entries | Where-Object { $Exclude -notcontains $_.Name }) }
    Write-Host "  File: $file" -ForegroundColor Gray
    Write-Host "  Controls to restore: $($entries.Count)" -ForegroundColor Cyan
    if (-not $entries.Count) { return 0 }
    if ($script:WhatIfRun) { foreach ($e in $entries) { Write-Host "  would restore $($e.Name)" -ForegroundColor DarkCyan }; return 0 }
    if (-not $NonInteractive) {
        Write-Host '  Continue with rollback? [Y/N]: ' -ForegroundColor Yellow -NoNewline
        if ((Read-Answer) -notmatch '^[Yy]') { Write-Host '  Aborted.' -ForegroundColor Red; return 0 }
    }
    $good = 0; $bad = 0
    [array]::Reverse($entries)
    foreach ($e in $entries) {
        $errs = @()
        if ($isV2) {
            $ops = @($e.Value); [array]::Reverse($ops)
            foreach ($o in $ops) { try { Invoke-UndoOp $o } catch { $errs += $_.Exception.Message } }
        } else { try { Invoke-LegacyEntry $e.Name $e.Value } catch { $errs += $_.Exception.Message } }
        if ($errs.Count) { $bad++; Write-Err "$($e.Name): $($errs -join '; ')" } else { $good++; Write-Pass "$($e.Name) restored" }
    }
    Write-Host ''
    $clr = 'Green'; if ($bad) { $clr = 'Yellow' }
    Write-Host "  Rollback complete: $good restored, $bad failed. Reboot to finish." -ForegroundColor $clr
    if ($isV2 -and $data._uefiLock) { Write-Fail 'This backup was made with -UefiLock. Credential Guard, memory integrity and LSA protection stay on until the firmware variables are cleared at the machine.' }
    if (-not $isV2 -and @($entries | Where-Object { $_.Name -in @('CRED-002','CRED-003') }).Count) { Write-Fail 'v1.4 enabled these with a UEFI lock. They stay on until the firmware variables are cleared at the machine.' }
    if ($bad) { return 3 }
    return 3010
}

# ===========================================================
# REGION: START
# ===========================================================
function Write-Rule { Write-Host ('  ' + ('=' * 62)) -ForegroundColor DarkCyan }
Write-Host ''
Write-Rule
Write-Host "    ZavetSec-Harden v$($script:Version)" -ForegroundColor White
Write-Host '    Windows Security Hardening Baseline' -ForegroundColor Gray
Write-Host "    Host: $env:COMPUTERNAME    Time: $($script:StartTime.ToString('yyyy-MM-dd HH:mm:ss'))" -ForegroundColor DarkGray
Write-Rule

if ([Environment]::Is64BitOperatingSystem -and -not [Environment]::Is64BitProcess) {
    Write-Err '32-bit PowerShell on 64-bit Windows sees redirected system tools. Start 64-bit PowerShell.'
    exit 1
}
$script:IsAdmin = Test-IsAdmin
try { $hi = Get-HostInfo } catch { Write-Err "Cannot identify this system: $($_.Exception.Message)"; exit 1 }
$script:HostInfo = $hi

$autoProfile = switch ($hi.Role) {
    'Workstation' { 'Workstation' }
    'DC'          { 'DomainController' }
    default       { if ($hi.HasExchange) { 'Exchange' } elseif ($hi.IsRds) { 'RDS' } elseif ($hi.HasSql) { 'SQL' } else { 'MemberServer' } }
}
$domText = 'workgroup'; if ($hi.DomainJoined) { $domText = 'domain-joined' }; if ($hi.EntraJoined) { $domText += ', Entra-joined' }
Write-Host "  System : $($hi.Caption) (build $($hi.Build), $($hi.Edition)), $domText" -ForegroundColor Gray
Write-Host "  Role   : $($hi.Role), suggested profile: $autoProfile" -ForegroundColor Gray

function Read-ModeChoice {
    while ($true) {
        Write-Host ''; Write-Rule; Write-Host '    Select operation mode:' -ForegroundColor Cyan; Write-Rule; Write-Host ''
        Write-Host '    [1]  Audit     - check current state, no changes' -ForegroundColor White
        Write-Host '    [2]  Apply     - harden (backup is written before each change)' -ForegroundColor Yellow
        Write-Host '    [3]  Rollback  - restore from a backup file' -ForegroundColor Magenta
        Write-Host '    [4]  Defaults  - reset to Windows defaults' -ForegroundColor DarkYellow
        Write-Host '    [0]  Exit' -ForegroundColor DarkGray; Write-Host ''
        switch ((Read-Answer).Trim()) {
            '1' { return 'Audit' } '2' { return 'Apply' } '3' { return 'Rollback' } '4' { return 'Defaults' } '0' { return 'Exit' }
            default { Write-Host '  Invalid choice, try again.' -ForegroundColor Yellow }
        }
    }
}
$profileInfo = [ordered]@{
    Workstation      = 'laptops and desktops'
    MemberServer     = 'application, web, backup, Hyper-V and other member servers'
    FileServer       = 'file server'
    DomainController = 'domain controller: adds LDAP, KDC and AD checks'
    RDS              = 'terminal server; plan transcript rotation'
    SQL              = 'database server'
    Exchange         = 'no Credential Guard, transcription or Remote Registry change; adds web shell rule'
    PrintServer      = 'Print Spooler and printer sharing stay on'
    All              = 'everything including STRICT controls and Spooler off; high risk'
}
function Read-ProfileChoice {
    $names = @($profileInfo.Keys)
    while ($true) {
        Write-Host ''; Write-Rule; Write-Host '    Select device profile:' -ForegroundColor Cyan; Write-Rule; Write-Host ''
        for ($i = 0; $i -lt $names.Count; $i++) {
            $clr = 'White'; if ($names[$i] -eq $autoProfile) { $clr = 'Green' }; if ($names[$i] -eq 'All') { $clr = 'Yellow' }
            Write-Host ("    [{0}]  {1,-17} - {2}" -f ($i + 1), $names[$i], $profileInfo[$names[$i]]) -ForegroundColor $clr
        }
        Write-Host '    [0]  Back' -ForegroundColor DarkGray; Write-Host ''
        Write-Host "    ENTER = $autoProfile" -ForegroundColor Green
        $s = (Read-Answer).Trim(); $n = 0
        if ($s -eq '') { return $autoProfile }
        if ($s -eq '0') { return 'back' }
        if ([int]::TryParse($s, [ref]$n) -and $n -ge 1 -and $n -le $names.Count) { return $names[$n - 1] }
        Write-Host '  Invalid choice, try again.' -ForegroundColor Yellow
    }
}

# --- mode and profile selection; "Back" always returns to the mode menu ---
$askMode = ($Mode -eq '')
$askProfile = ($DeviceProfile -eq '')
$manualSkips = $SkipAuditPolicy -or $SkipNetworkHardening -or $SkipPowerShell -or $SkipCredentialProtection -or $SkipAccounts -or $SkipDefender
while ($true) {
    if ($askMode) {
        $choice = 'Audit'; if (-not $NonInteractive) { $choice = Read-ModeChoice }
        if ($choice -eq 'Exit') { exit 0 }
        $Mode = $choice   # ValidateSet on the parameter also guards assignments
    }
    if ($Mode -ne 'Audit' -and -not $script:IsAdmin -and -not $script:WhatIfRun) {
        Write-Err "$Mode needs administrator rights. Start PowerShell as Administrator."; Wait-Enter; exit 1
    }
    if ($Mode -eq 'Rollback') {
        $r = Invoke-Rollback
        if ($r -eq 'back') { if ($askMode) { continue }; exit 0 }
        Wait-Enter; exit ([int]$r)
    }
    if ($Mode -eq 'Defaults') {
        $f = Join-Path $PSScriptRoot 'WindowsDefaults.ps1'
        if (-not (Test-Path -LiteralPath $f)) { Write-Err "WindowsDefaults.ps1 not found in $PSScriptRoot"; Wait-Enter; exit 1 }
        $problem = ''; try { $problem = Get-FileTrustProblem $f } catch { $problem = $_.Exception.Message }
        if ($problem -and -not $Force) { Write-Err "Refusing to run WindowsDefaults.ps1: $problem. Use -Force after inspecting it."; Wait-Enter; exit 1 }
        & $f -NonInteractive:$NonInteractive -WhatIf:$script:WhatIfRun
        exit $LASTEXITCODE
    }
    if ($askProfile -and $Mode -eq 'Apply' -and -not $NonInteractive -and -not $manualSkips) {
        $choice = Read-ProfileChoice
        if ($choice -eq 'back') { if ($askMode) { continue }; exit 0 }
        $DeviceProfile = $choice
    }
    break
}
if ($DeviceProfile -in @('','Auto')) { $DeviceProfile = $autoProfile }

$expected = switch ($DeviceProfile) { 'Workstation' { 'Workstation' } 'DomainController' { 'DC' } { $_ -in @('All','Custom') } { $hi.Role } default { 'Server' } }
if ($expected -ne $hi.Role) {
    Write-Err "Profile '$DeviceProfile' does not fit this system (role: $($hi.Role))."
    if ($Mode -eq 'Apply' -and -not $Force) { Write-Host "  Use -DeviceProfile $autoProfile, or add -Force." -ForegroundColor Yellow; Wait-Enter; exit 1 }
}
if ($DeviceProfile -eq 'All') { $Strict = $true; $EnablePrintSpoolerDisable = $true }

$script:IsApply = ($Mode -eq 'Apply')
$stamp = $script:StartTime.ToString('yyyyMMdd_HHmmss')
if (-not $BackupPath) { $BackupPath = Join-Path $PSScriptRoot "HardeningBackup_$stamp.json" }
if (-not $OutputPath) { $OutputPath = Join-Path $PSScriptRoot "ZavetSecHardening_$stamp.html" }
# .NET file calls resolve relative paths against the process directory, not the PowerShell location.
$BackupPath = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($BackupPath)
$OutputPath = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($OutputPath)

$modeText = $Mode; if ($script:IsApply -and $script:WhatIfRun) { $modeText = 'Apply (WhatIf, nothing is changed)' }
Write-Host "  Mode   : $modeText" -ForegroundColor Yellow
Write-Host "  Profile: $DeviceProfile    Strict: $([bool]$Strict)" -ForegroundColor Yellow
if (-not $script:IsAdmin) { Write-Host '  No administrator rights: some checks will be N/A.' -ForegroundColor Yellow }

if ($script:IsApply -and -not $script:WhatIfRun) {
    Write-Host "  Backup : $BackupPath" -ForegroundColor Cyan
    if (-not $NonInteractive) {
        if ($DeviceProfile -eq 'All') { Write-Host '  [!!] Profile All applies every STRICT control. Test it in a lab first.' -ForegroundColor Red }
        Write-Host '  Continue? [Y/N]: ' -ForegroundColor Yellow -NoNewline
        if ((Read-Answer) -notmatch '^[Yy]') { Write-Host '  Aborted.' -ForegroundColor Red; exit 0 }
    }
    $script:BackupData = [ordered]@{
        _schema = 2; _version = $script:Version; _host = $env:COMPUTERNAME; _time = $script:StartTime.ToString('yyyy-MM-dd HH:mm:ss')
        _profile = $DeviceProfile; _strict = [bool]$Strict; _uefiLock = [bool]$UefiLock; _state = 'in progress'; controls = [ordered]@{}
    }
    # No backup file, no changes.
    try {
        if (Test-Path -LiteralPath $BackupPath) { throw 'file already exists; choose another -BackupPath' }
        $dir = Split-Path $BackupPath -Parent
        if ($dir -and -not (Test-Path -LiteralPath $dir)) { $null = New-Item -Path $dir -ItemType Directory -Force }
        Save-BackupFile $BackupPath $script:BackupData
    } catch { Write-Err "Cannot write the backup file: $($_.Exception.Message). Nothing was changed."; Wait-Enter; exit 1 }
}

# ===========================================================
# SECTION 1: NETWORK
# ===========================================================
$dnsPol  = 'HKLM\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient'
$srvPar  = 'HKLM\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters'
$wksPar  = 'HKLM\SYSTEM\CurrentControlSet\Services\LanmanWorkstation\Parameters'
$lsa     = 'HKLM\SYSTEM\CurrentControlSet\Control\Lsa'
$msv     = "$lsa\MSV1_0"
$polSys  = 'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'
$psPol   = 'HKLM\SOFTWARE\Policies\Microsoft\Windows\PowerShell'
$prnPol  = 'HKLM\SOFTWARE\Policies\Microsoft\Windows NT\Printers'
$joinedNA = ''; if (-not $hi.DomainJoined) { $joinedNA = 'host is not domain-joined' }
$isServer = ($hi.Role -ne 'Workstation')

if (-not $SkipNetworkHardening) {
Write-Phase 'NETWORK'

Invoke-Control -ID 'NET-001' -Cat 'Network' -Sev 'HIGH' -Name 'Disable LLMNR' -Ref 'CIS L1 | MITRE T1557.001' `
    -Desc 'LLMNR answers let an attacker on the LAN capture credentials (Responder).' -Reg @(RegV $dnsPol 'EnableMulticast' 0)

Invoke-Control -ID 'NET-002' -Cat 'Network' -Sev 'MEDIUM' -Name 'Disable mDNS' -Ref 'MITRE T1557.001' `
    -Desc 'mDNS can be spoofed like LLMNR. Wireless displays and some printers are discovered through mDNS.' -Reg @(RegV $dnsPol 'EnableMDNS' 0)

Invoke-Control -ID 'NET-003' -Cat 'Network' -Sev 'HIGH' -Name 'Disable WPAD auto-detection' -Ref 'MS DisableWpad | MITRE T1557' `
    -Desc 'A forged WPAD answer sends HTTP traffic through an attacker proxy. The WinHttpAutoProxySvc service is left alone: since Windows 10 1709 manual proxies depend on it as well.' `
    -Reg @(RegV 'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Internet Settings\WinHttp' 'DisableWpad' 1)

Invoke-Control -ID 'NET-004' -Cat 'Network' -Sev 'CRITICAL' -Name 'SMBv1 disabled' -Ref 'CIS L1 | MITRE T1210' -Admin -Reboot `
    -Desc 'SMBv1 is exploitable by EternalBlue (WannaCry, NotPetya). Passes when the feature is absent.' `
    -Fix 'Disable-WindowsOptionalFeature -Online -FeatureName SMB1Protocol -NoRestart' `
    -Check {
        $f = Get-FeatureState 'SMB1Protocol'; $s = (Get-RegState $srvPar 'SMB1').Value
        $d = Get-RegState 'HKLM\SYSTEM\CurrentControlSet\Services\mrxsmb10' 'Start'
        $script:Detail = "feature=$f; SMB1=$s; client driver=$($d.Value)"
        if ($f -like 'Enable*') { return $false }
        return (($null -eq $s -or $s -eq 0) -and (-not $d.Exists -or $d.Value -eq 4))
    } `
    -Backup {
        New-FeatureOp 'SMB1Protocol'; New-RegOp $srvPar 'SMB1'
        if (Test-RegKey 'HKLM\SYSTEM\CurrentControlSet\Services\mrxsmb10') { New-RegOp 'HKLM\SYSTEM\CurrentControlSet\Services\mrxsmb10' 'Start' }
    } `
    -Apply {
        Set-RegValue $srvPar 'SMB1' 0; Sync-SmbLive $srvPar 'SMB1' 0
        if (Test-RegKey 'HKLM\SYSTEM\CurrentControlSet\Services\mrxsmb10') { Set-RegValue 'HKLM\SYSTEM\CurrentControlSet\Services\mrxsmb10' 'Start' 4 }
        if ((Get-FeatureState 'SMB1Protocol') -like 'Enable*') { Set-FeatureState 'SMB1Protocol' $false }
    }

foreach ($side in @(@{ ID='NET-005'; N='Server'; P=$srvPar }, @{ ID='NET-006'; N='Client'; P=$wksPar })) {
    Invoke-Control -ID $side.ID -Cat 'Network' -Sev 'HIGH' -Name "Require SMB signing ($($side.N))" -Ref 'CIS L1 | MITRE T1557.001' -Ctx $side `
        -Desc 'Required signing stops NTLM relay to SMB. Devices that cannot sign (old NAS, scanners) lose access.' `
        -Fix "Set-Smb$($side.N)Configuration -RequireSecuritySignature `$true -Force" `
        -Check { param($x)
            $reg = (Get-RegState $x.P 'RequireSecuritySignature').Value; $eff = Get-SmbEffective $x.N
            $script:Detail = "registry=$reg; effective=$eff"
            if ($null -ne $eff) { return $eff }
            return ($reg -eq 1)
        } `
        -Backup { param($x) New-RegOp $x.P 'RequireSecuritySignature' } `
        -Apply  { param($x) Set-RegValue $x.P 'RequireSecuritySignature' 1; Sync-SmbLive $x.P 'RequireSecuritySignature' 1 }
}

$nbt = 'HKLM\SYSTEM\CurrentControlSet\Services\NetBT\Parameters'
Invoke-Control -ID 'NET-007' -Cat 'Network' -Sev 'HIGH' -Name 'Disable NetBIOS over TCP/IP on all adapters' -Ref 'MITRE T1557.001' `
    -Desc 'NBT-NS answers are forged by Responder. Re-run after adding a network adapter: new adapters start with the default.' `
    -Reg @(foreach ($i in (Get-RegSubKeys "$nbt\Interfaces")) { RegV "$nbt\Interfaces\$i" 'NetbiosOptions' 2 })

Invoke-Control -ID 'NET-008' -Cat 'Network' -Sev 'LOW' -Name 'Disable LMHOSTS lookup' -Desc 'Legacy name resolution, not needed.' -Reg @(RegV $nbt 'EnableLMHOSTS' 0)

Invoke-Control -ID 'NET-009' -Cat 'Network' -Sev 'HIGH' -Name 'Restrict anonymous enumeration of SAM accounts and shares' -Ref 'CIS L1 | MITRE T1087' `
    -Desc 'Blocks unauthenticated listing of users, groups and shares.' `
    -Reg @((RegV $lsa 'RestrictAnonymousSAM' 1), (RegV $lsa 'RestrictAnonymous' 1), (RegV $lsa 'EveryoneIncludesAnonymous' 0 -Ok { param($v) $null -eq $v -or $v -eq 0 }))

$rrNA = ''; if ($hi.HasCluster) { $rrNA = 'failover cluster node: cluster management needs Remote Registry' }
Invoke-Control -ID 'NET-010' -Cat 'Network' -Sev 'MEDIUM' -Name 'Disable Remote Registry service' -NotOn @('Exchange') -NA $rrNA -Ref 'CIS L1' `
    -Desc 'Remote registry access widens the attack surface. Some monitoring agents (often on SQL servers) use it.' `
    -Fix 'Set-Service RemoteRegistry -StartupType Disabled; Stop-Service RemoteRegistry' `
    -Check { $s = Get-ServiceState 'RemoteRegistry'; $script:Detail = "start=$($s.Start); status=$($s.Status)"; (-not $s.Exists) -or ($s.Start -eq 'Disabled' -and $s.Status -eq 'Stopped') } `
    -Backup { New-ServiceOp 'RemoteRegistry' } -Apply { Set-ServiceState 'RemoteRegistry' 'Disabled' 'Stopped' }

Invoke-Control -ID 'NET-011' -Cat 'Network' -Sev 'HIGH' -Name 'Restrict remote SAM calls to administrators' -Roles Workstation,Server -Ref 'CIS L1 (member only) | MITRE T1087.001' `
    -Desc 'Stops ordinary domain users from listing local accounts and admins remotely. Not used on domain controllers: applications query the domain through SAM there.' `
    -Reg @(RegV $lsa 'RestrictRemoteSAM' 'O:BAG:BAD:(A;;RC;;;BA)' 'String')

Invoke-Control -ID 'NET-012' -Cat 'Network' -Sev 'MEDIUM' -Name 'No null-session pipes or shares' -Roles Workstation,Server -Ref 'CIS L1 (member only)' `
    -Desc 'Removes pipes and shares reachable without a password. Domain controllers need netlogon, samr and lsarpc and are excluded.' `
    -Reg @((RegV $srvPar 'NullSessionPipes'  @() 'MultiString' -Ok { param($v) -not @($v | Where-Object { $_ }).Count }),
           (RegV $srvPar 'NullSessionShares' @() 'MultiString' -Ok { param($v) -not @($v | Where-Object { $_ }).Count }),
           (RegV $srvPar 'RestrictNullSessAccess' 1 -Ok { param($v) $null -eq $v -or $v -eq 1 }))

Invoke-Control -ID 'NET-013' -Cat 'Network' -Sev 'MEDIUM' -Name 'Disable IP source routing (IPv4 + IPv6)' -Ref 'CIS L1' -Desc 'Source routing lets a sender choose the path and bypass filtering.' `
    -Reg @((RegV 'HKLM\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters' 'DisableIPSourceRouting' 2), (RegV 'HKLM\SYSTEM\CurrentControlSet\Services\Tcpip6\Parameters' 'DisableIPSourceRouting' 2))

Invoke-Control -ID 'NET-014' -Cat 'Network' -Sev 'MEDIUM' -Name 'Ignore ICMP redirects' -Ref 'CIS L1' -Desc 'Forged ICMP redirects change routes.' `
    -Reg @(RegV 'HKLM\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters' 'EnableICMPRedirect' 0)

Invoke-Control -ID 'NET-015' -Cat 'Network' -Sev 'HIGH' -Name 'Block insecure SMB guest logons' -Ref 'CIS L1 | MS Baseline' `
    -Desc 'Guest sessions are unsigned and unauthenticated. Home NAS devices with open shares stop working.' `
    -Reg @((RegV 'HKLM\SOFTWARE\Policies\Microsoft\Windows\LanmanWorkstation' 'AllowInsecureGuestAuth' 0), (RegV $wksPar 'EnablePlainTextPassword' 0 -Ok { param($v) $null -eq $v -or $v -eq 0 }))

$unc = 'HKLM\SOFTWARE\Policies\Microsoft\Windows\NetworkProvider\HardenedPaths'
$uncOk = { param($v) ([string]$v -match 'RequireMutualAuthentication\s*=\s*1') -and ([string]$v -match 'RequireIntegrity\s*=\s*1') }
Invoke-Control -ID 'NET-016' -Cat 'Network' -Sev 'HIGH' -Name 'Hardened UNC paths for SYSVOL and NETLOGON' -NA $joinedNA -Ref 'CIS L1 | MS15-011' `
    -Desc 'Without this an attacker in the middle can feed the host a forged Group Policy or logon script.' `
    -Reg @((RegV $unc '\\*\NETLOGON' 'RequireMutualAuthentication=1, RequireIntegrity=1' 'String' -Ok $uncOk), (RegV $unc '\\*\SYSVOL' 'RequireMutualAuthentication=1, RequireIntegrity=1' 'String' -Ok $uncOk))

Invoke-Control -ID 'NET-017' -Cat 'Network' -Sev 'MEDIUM' -Name 'LDAP client negotiates signing' -Ref 'CIS L1' -Desc 'Protects LDAP queries from tampering in transit.' `
    -Reg @(RegV 'HKLM\SYSTEM\CurrentControlSet\Services\LDAP' 'LDAPClientIntegrity' 1 -Ok { param($v) $null -eq $v -or $v -ge 1 })
}

# ===========================================================
# SECTION 2: CREDENTIALS
# ===========================================================
if (-not $SkipCredentialProtection) {
Write-Phase 'CREDENTIALS'
$dgPol = 'HKLM\SOFTWARE\Policies\Microsoft\Windows\DeviceGuard'

Invoke-Control -ID 'CRED-001' -Cat 'Credentials' -Sev 'CRITICAL' -Name 'WDigest does not cache plaintext passwords' -Ref 'KB2871997 | MITRE T1003.001' `
    -Desc 'With WDigest on, Mimikatz reads passwords in clear text from LSASS.' -Reg @(RegV 'HKLM\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest' 'UseLogonCredential' 0)

# Value 2 (no UEFI lock) is honoured from build 22621; older builds know only 1.
$pplValue = 1; if ($hi.Build -ge 22621 -and -not $UefiLock) { $pplValue = 2 }
Invoke-Control -ID 'CRED-002' -Cat 'Credentials' -Sev 'CRITICAL' -Name 'LSA protection (RunAsPPL)' -Reboot -Ref 'CIS | MITRE T1003.001' `
    -Desc 'LSASS runs as a protected process. Smart-card or password-filter plug-ins must be Microsoft-signed. On builds before 22621 with Secure Boot, the setting is stored in firmware and cannot be undone from Windows.' `
    -Reg @(RegV $lsa 'RunAsPPL' $pplValue -Ok { param($v) $v -in @(1,2) })

$dg = Get-DeviceGuardState
# The policy below demands Secure Boot. Without it Windows ignores the policy, so do not promise anything.
$vbsBlock = ''
if (-not $dg -or $dg.Available -notcontains 1) { $vbsBlock = 'hardware or VM does not offer virtualization-based security' }
elseif ((Get-RegState 'HKLM\SYSTEM\CurrentControlSet\Control\SecureBoot\State' 'UEFISecureBootEnabled').Value -ne 1) { $vbsBlock = 'Secure Boot is off; turn it on first (SYS-029)' }
$cgNA = ''
$cgRunning = ($dg -and $dg.Running -contains 1)
if (-not $cgRunning) {
    if ($hi.Edition -match 'Professional|^Core') { $cgNA = "edition $($hi.Edition) is not licensed for Credential Guard" }
    else { $cgNA = $vbsBlock }
}
$cgVal = 2; if ($UefiLock) { $cgVal = 1 }
Invoke-Control -ID 'CRED-003' -Cat 'Credentials' -Sev 'HIGH' -Name 'Credential Guard running' -Roles Workstation,Server -NotOn @('Exchange') -NA $cgNA -Reboot -Ref 'MITRE T1003.001 | T1550.002' `
    -Desc 'Keeps NTLM hashes and Kerberos tickets outside the reach of the OS kernel. Passes only when the service is really running. Breaks CredSSP-based live migration and MS-CHAPv2 single sign-on (Wi-Fi, VPN). Microsoft does not support it on Exchange and advises against it on domain controllers.' `
    -Fix "LsaCfgFlags=$cgVal and EnableVirtualizationBasedSecurity=1 in $dgPol, then reboot" `
    -Check { $s = Get-DeviceGuardState; $script:Detail = "running services: $(@($s.Running) -join ',') (1 = Credential Guard)"; $s.Running -contains 1 } `
    -Backup { foreach ($n in 'EnableVirtualizationBasedSecurity','RequirePlatformSecurityFeatures','LsaCfgFlags') { New-RegOp $dgPol $n }; New-RegOp $lsa 'LsaCfgFlags' } `
    -Apply {
        Set-RegValue $dgPol 'EnableVirtualizationBasedSecurity' 1
        if (-not (Get-RegState $dgPol 'RequirePlatformSecurityFeatures').Exists) { Set-RegValue $dgPol 'RequirePlatformSecurityFeatures' 1 }
        Set-RegValue $dgPol 'LsaCfgFlags' $cgVal; Set-RegValue $lsa 'LsaCfgFlags' $cgVal
    }

Invoke-Control -ID 'CRED-004' -Cat 'Credentials' -Sev 'HIGH' -Name 'NTLMv2 only, refuse LM and NTLMv1' -IsStrict ($hi.Role -eq 'DC') -Ref 'CIS L1 | MITRE T1557' `
    -StrictWhy 'on a DC this rejects NTLMv1 for the whole domain, including RADIUS/NPS with MS-CHAPv2' `
    -Desc 'NTLMv1 responses can be cracked to the NT hash.' -Reg @(RegV $lsa 'LmCompatibilityLevel' 5)

Invoke-Control -ID 'CRED-005' -Cat 'Credentials' -Sev 'HIGH' -Name 'Do not store LM hashes' -Ref 'CIS L1' -Desc 'LM hashes are cracked in seconds.' -Reg @(RegV $lsa 'NoLMHash' 1 -Ok { param($v) $null -eq $v -or $v -eq 1 })

# 0x00080000 = NTLMv2 session security, 0x20000000 = 128-bit encryption
$ntlmOk = { param($v) if ($null -eq $v) { return $false }; $u = ([long]$v) -band 4294967295; (($u -band 0x20080000) -eq 0x20080000) }
Invoke-Control -ID 'CRED-006' -Cat 'Credentials' -Sev 'MEDIUM' -Name 'NTLM sessions need NTLMv2 and 128-bit encryption' -Ref 'CIS L1' -Desc 'Both flags for client and server: 0x20080000.' `
    -Reg @((RegV $msv 'NTLMMinServerSec' 537395200 -Ok $ntlmOk), (RegV $msv 'NTLMMinClientSec' 537395200 -Ok $ntlmOk))

Invoke-Control -ID 'CRED-007' -Cat 'Credentials' -Sev 'MEDIUM' -Name 'SEHOP enabled' -Ref 'CIS L1' -Desc 'Validates the exception-handler chain. Unset means enabled on supported Windows.' `
    -Reg @(RegV 'HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\kernel' 'DisableExceptionChainValidation' 0 -Ok { param($v) $null -eq $v -or $v -eq 0 })

Invoke-Control -ID 'CRED-008' -Cat 'Credentials' -Sev 'HIGH' -Name 'CredSSP encryption oracle remediation' -Ref 'CVE-2018-0886 | KB4093492 | CIS L1' `
    -Desc 'Values: 0 = Force Updated Clients, 1 = Mitigated, 2 = VULNERABLE. 0 and 1 pass. 0 is written: every peer patched since May 2018 is compatible.' `
    -Reg @(RegV "$polSys\CredSSP\Parameters" 'AllowEncryptionOracle' 0 -Ok { param($v) $v -in @(0,1) -and $null -ne $v })

$krb = "$polSys\Kerberos\Parameters"
Invoke-Control -ID 'CRED-009' -Cat 'Credentials' -Sev 'HIGH' -Name 'Kerberos: AES only, no RC4 or DES' -NA $joinedNA -Reboot -IsStrict $true -Ref 'CIS L1 | KB5073381 | MITRE T1558.003' `
    -StrictWhy 'services, trusts and devices that know only RC4 stop authenticating; check events KDCSVC 201-209 on the DCs first' `
    -Desc 'Removes RC4 on this host. It does not stop Kerberoasting by itself: service accounts also need long passwords or gMSA. Before the change every DC must advertise AES-128 and AES-256.' `
    -Reg @(RegV $krb 'SupportedEncryptionTypes' 2147483640 -Ok { param($v) if ($null -eq $v) { return $false }; (($v -band 0x18) -eq 0x18) -and (($v -band 0x7) -eq 0) }) `
    -Backup {
        # Runs before anything is written: refuse when AES cannot be proven.
        $dcs = @(); try { $dcs = @(Get-DomainEncTypes) } catch { throw "SKIP: cannot read DC encryption types over LDAP ($($_.Exception.Message))" }
        if (-not $dcs.Count) { throw 'SKIP: no domain controller found over LDAP' }
        $weak = @($dcs | Where-Object { ($_.Enc -band 0x18) -ne 0x18 } | ForEach-Object { $_.Name })
        if ($weak.Count) { throw "these DCs do not advertise AES: $($weak -join ', ')" }
    }

Invoke-Control -ID 'CRED-010' -Cat 'Credentials' -Sev 'MEDIUM' -Name 'RDP host accepts Remote Credential Guard' -NA $joinedNA -Ref 'CIS L1 | MITRE T1021.001' `
    -Desc 'Lets administrators connect to this host without leaving credentials on it (mstsc /remoteGuard). It also permits Restricted Admin mode, so keep CRED-003 and ACC-004 in place.' `
    -Reg @(RegV 'HKLM\SOFTWARE\Policies\Microsoft\Windows\CredentialsDelegation' 'AllowProtectedCreds' 1)

$nl = 'HKLM\SYSTEM\CurrentControlSet\Services\Netlogon\Parameters'
Invoke-Control -ID 'CRED-011' -Cat 'Credentials' -Sev 'HIGH' -Name 'Netlogon secure channel signed and sealed' -NA $joinedNA -Ref 'CIS L1 | CVE-2020-1472' -Desc 'Protects the machine-to-DC channel. Machine password rotation stays on.' `
    -Reg @((RegV $nl 'RequireSignOrSeal' 1), (RegV $nl 'SealSecureChannel' 1), (RegV $nl 'SignSecureChannel' 1), (RegV $nl 'RequireStrongKey' 1), (RegV $nl 'DisablePasswordChange' 0 -Ok { param($v) $null -eq $v -or $v -eq 0 }))

$hvNA = ''
if (-not ($dg -and $dg.Running -contains 2)) { $hvNA = $vbsBlock }
$hvVal = 2; if ($UefiLock) { $hvVal = 1 }
Invoke-Control -ID 'CRED-012' -Cat 'Credentials' -Sev 'MEDIUM' -Name 'Memory integrity (HVCI) running' -NA $hvNA -Reboot -IsStrict $isServer -StrictWhy 'incompatible drivers can prevent a server from starting' -Ref 'MS Baseline | MITRE T1068' `
    -Desc 'Blocks unsigned kernel code. Old drivers may be refused.' -Fix "HypervisorEnforcedCodeIntegrity=$hvVal in $dgPol, then reboot" `
    -Check { $s = Get-DeviceGuardState; $script:Detail = "running services: $(@($s.Running) -join ',') (2 = memory integrity)"; $s.Running -contains 2 } `
    -Backup { foreach ($n in 'EnableVirtualizationBasedSecurity','RequirePlatformSecurityFeatures','HypervisorEnforcedCodeIntegrity') { New-RegOp $dgPol $n } } `
    -Apply {
        Set-RegValue $dgPol 'EnableVirtualizationBasedSecurity' 1
        if (-not (Get-RegState $dgPol 'RequirePlatformSecurityFeatures').Exists) { Set-RegValue $dgPol 'RequirePlatformSecurityFeatures' 1 }
        Set-RegValue $dgPol 'HypervisorEnforcedCodeIntegrity' $hvVal
    }

$v1NA = ''; if ($hi.Build -lt 26100) { $v1NA = "setting exists from build 26100, this is $($hi.Build)" }
Invoke-Control -ID 'CRED-013' -Cat 'Credentials' -Sev 'MEDIUM' -Name 'Block NTLMv1-derived single sign-on credentials' -NA $v1NA -Ref 'KB5066470' `
    -Desc 'Windows blocks these by default since the October 2026 update; setting it explicitly covers hosts that are behind. Affects PEAP-MSCHAPv2 Wi-Fi and VPN with single sign-on.' -Reg @(RegV $msv 'BlockNtlmv1SSO' 1)
}

# ===========================================================
# SECTION 3: POWERSHELL
# ===========================================================
if (-not $SkipPowerShell) {
Write-Phase 'POWERSHELL'

Invoke-Control -ID 'PS-001' -Cat 'PowerShell' -Sev 'HIGH' -Name 'Script Block Logging (4104)' -Ref 'CIS L1 | MITRE T1059.001' `
    -Desc 'Records decoded script text. Start/stop events (4105/4106) stay off: they flood the log.' `
    -Reg @((RegV "$psPol\ScriptBlockLogging" 'EnableScriptBlockLogging' 1), (RegV "$psPol\ScriptBlockLogging" 'EnableScriptBlockInvocationLogging' 0 -Ok { param($v) $null -eq $v -or $v -eq 0 }))

Invoke-Control -ID 'PS-002' -Cat 'PowerShell' -Sev 'MEDIUM' -Name 'Module Logging (4103) for all modules' -Ref 'MITRE T1059.001' -Desc 'Records pipeline execution details.' `
    -Reg @((RegV "$psPol\ModuleLogging" 'EnableModuleLogging' 1), (RegV "$psPol\ModuleLogging\ModuleNames" '*' '*' 'String'))

$trDir = 'C:\ProgramData\PSTranscripts'
Invoke-Control -ID 'PS-003' -Cat 'PowerShell' -Sev 'MEDIUM' -Name 'Transcription to a directory users cannot read' -NotOn @('Exchange') -Ref 'CIS L2' `
    -Desc "Transcripts can contain passwords. In $trDir only administrators may read; everyone may write their own. An existing custom directory is kept. Rollback leaves the protected permissions in place. Plan rotation on busy hosts." `
    -Fix "EnableTranscripting=1, OutputDirectory=$trDir, and remove read access for Users" `
    -Check {
        $k = "$psPol\Transcription"; $on = (Get-RegState $k 'EnableTranscripting').Value; $dir = [string](Get-RegState $k 'OutputDirectory').Value
        $st = 'custom directory, permissions not checked'
        if ($dir -eq $trDir) { $st = Get-TranscriptDirState $trDir }
        $script:Detail = "enabled=$on; directory=$dir; access=$st"
        ($on -eq 1) -and $dir -and ($st -notin @('Missing','Exposed'))
    } `
    -Backup { foreach ($n in 'EnableTranscripting','EnableInvocationHeader','OutputDirectory') { New-RegOp "$psPol\Transcription" $n } } `
    -Apply {
        $k = "$psPol\Transcription"; $dir = [string](Get-RegState $k 'OutputDirectory').Value
        if (-not $dir -or $dir -eq $trDir) { Protect-TranscriptDir $trDir; Set-RegValue $k 'OutputDirectory' $trDir 'String' }
        Set-RegValue $k 'EnableInvocationHeader' 1; Set-RegValue $k 'EnableTranscripting' 1
    }

Invoke-Control -ID 'PS-004' -Cat 'PowerShell' -Sev 'HIGH' -Name 'PowerShell 2.0 engine removed' -Admin -Reboot -Ref 'MITRE T1059.001' -Desc 'Version 2 has no logging and no AMSI. Passes when Windows no longer contains it.' `
    -Fix 'Disable-WindowsOptionalFeature -Online -FeatureName MicrosoftWindowsPowerShellV2Root -NoRestart' `
    -Check { $a = Get-FeatureState 'MicrosoftWindowsPowerShellV2'; $b = Get-FeatureState 'MicrosoftWindowsPowerShellV2Root'; $script:Detail = "engine=$a; root=$b"; ($a -notlike 'Enable*') -and ($b -notlike 'Enable*') } `
    -Backup { New-FeatureOp 'MicrosoftWindowsPowerShellV2Root'; New-FeatureOp 'MicrosoftWindowsPowerShellV2' } `
    -Apply { foreach ($f in 'MicrosoftWindowsPowerShellV2','MicrosoftWindowsPowerShellV2Root') { if ((Get-FeatureState $f) -like 'Enable*') { Set-FeatureState $f $false } } }

Invoke-Control -ID 'PS-005' -Cat 'PowerShell' -Sev 'LOW' -Name 'Execution policy RemoteSigned' -Ref 'MS Learn' -Desc 'Prevents accidental runs of downloaded scripts. This is not a security boundary: an attacker bypasses it with one switch.' `
    -Reg @((RegV $psPol 'EnableScripts' 1), (RegV $psPol 'ExecutionPolicy' 'RemoteSigned' 'String' -Ok { param($v) $v -in @('RemoteSigned','AllSigned') }))
}

# ===========================================================
# SECTION 4: AUDIT POLICY
# ===========================================================
if (-not $SkipAuditPolicy) {
Write-Phase 'AUDIT POLICY'
$npsNA = ''; if (-not $hi.HasNps) { $npsNA = 'Network Policy Server is not installed' }
# Want: 1 = success, 2 = failure, 3 = both. Existing extra flags are kept.
$aud = @(
    ,@('AUD-001','0CCE922B','Process Creation',3,'HIGH','4688 process creation','')
    ,@('AUD-002','0CCE922C','Process Termination',1,'LOW','4689 process exit','')
    ,@('AUD-003','0CCE9215','Logon',3,'CRITICAL','4624/4625 logon','')
    ,@('AUD-004','0CCE9216','Logoff',1,'LOW','4634/4647 logoff','')
    ,@('AUD-005','0CCE9217','Account Lockout',2,'HIGH','4625 logon to a locked account','')
    ,@('AUD-006','0CCE921B','Special Logon',1,'HIGH','4672 administrator logon','')
    ,@('AUD-007','0CCE9242','Kerberos Authentication Service',3,'HIGH','4768/4771 TGT requests, password spraying','DC')
    ,@('AUD-008','0CCE9240','Kerberos Service Ticket Operations',3,'HIGH','4769 service tickets, Kerberoasting','DC')
    ,@('AUD-009','0CCE923F','Credential Validation',3,'HIGH','4776 NTLM validation','')
    ,@('AUD-010','0CCE9235','User Account Management',3,'HIGH','4720-4726, 4738, 4740 account changes and lockouts','')
    ,@('AUD-011','0CCE9237','Security Group Management',1,'HIGH','4728/4732/4756 group membership','')
    ,@('AUD-012','0CCE922F','Audit Policy Change',3,'CRITICAL','4719 audit policy changed','')
    ,@('AUD-013','0CCE9230','Authentication Policy Change',1,'HIGH','4706/4713 trust and Kerberos policy','')
    ,@('AUD-014','0CCE9212','System Integrity',3,'CRITICAL','4612/4615/5038 integrity violations','')
    ,@('AUD-015','0CCE9211','Security System Extension',1,'HIGH','4697 service installed, 4610/4614 auth packages','')
    ,@('AUD-016','0CCE921D','File System',3,'LOW','4663, only for objects with a SACL','')
    ,@('AUD-017','0CCE921E','Registry',3,'LOW','4657, only for keys with a SACL','')
    ,@('AUD-018','0CCE9228','Sensitive Privilege Use',3,'MEDIUM','4673/4674 privilege use','')
    ,@('AUD-019','0CCE9227','Other Object Access Events',3,'HIGH','4698/4702 scheduled tasks','')
    ,@('AUD-020','0CCE9245','Removable Storage',3,'MEDIUM','4663 removable media','')
    ,@('AUD-021','0CCE922D','DPAPI Activity',3,'LOW','4692/4693 DPAPI','')
    ,@('AUD-022','0CCE922E','RPC Events',3,'LOW','5712 RPC','')
    ,@('AUD-023','0CCE9210','Security State Change',1,'MEDIUM','4608/4616 startup, time change','')
    ,@('AUD-024','0CCE9214','Other System Events',3,'MEDIUM','5024/5025/5030 firewall service','')
    ,@('AUD-025','0CCE9226','Filtering Platform Connection',2,'LOW','5157 blocked connections','')
    ,@('AUD-026','0CCE9244','Detailed File Share',2,'MEDIUM','5145 denied share access','')
    ,@('AUD-027','0CCE9243','Network Policy Server',3,'LOW','6272/6273 RADIUS','NPS')
    ,@('AUD-030','0CCE9248','Plug and Play Events',1,'MEDIUM','6416 new device','')
    ,@('AUD-031','0CCE9249','Group Membership',1,'LOW','4627 group list at logon','')
    ,@('AUD-032','0CCE9224','File Share',3,'MEDIUM','5140/5142 share access and creation','')
    ,@('AUD-033','0CCE921C','Other Logon/Logoff Events',3,'MEDIUM','4778/4779 RDP reconnect, 4800/4801 lock','')
    ,@('AUD-034','0CCE9232','MPSSVC Rule-Level Policy Change',3,'MEDIUM','4946-4948 firewall rules','')
    ,@('AUD-035','0CCE9234','Other Policy Change Events',2,'LOW','other policy changes','')
    ,@('AUD-036','0CCE9231','Authorization Policy Change',1,'MEDIUM','4703/4704 user rights','')
    ,@('AUD-037','0CCE9236','Computer Account Management',3,'HIGH','4741-4743 computer accounts','DC')
    ,@('AUD-038','0CCE923A','Other Account Management Events',1,'MEDIUM','4782 password hash access','DC')
    ,@('AUD-039','0CCE923B','Directory Service Access',3,'HIGH','4662 DCSync detection (needs SACL)','DC')
    ,@('AUD-040','0CCE923C','Directory Service Changes',1,'HIGH','5136/5137 AD object changes','DC')
)
$wantText = @{ 1 = 'Success'; 2 = 'Failure'; 3 = 'Success+Failure' }
foreach ($a in $aud) {
    $g = "{$($a[1])-69AE-11D9-BED3-505054503030}"
    $roles = @('Workstation','Server','DC'); $na = ''
    if ($a[6] -eq 'DC')  { $roles = @('DC') }
    if ($a[6] -eq 'NPS') { $na = $npsNA }
    $sF = 'enable'; if (-not ($a[3] -band 2)) { $sF = 'disable' }
    Invoke-Control -ID $a[0] -Cat 'AuditPolicy' -Sev $a[4] -Name "Audit: $($a[2]) ($($wantText[$a[3]]))" -Desc $a[5] -Ref "GUID $g" -Roles $roles -NA $na -Admin `
        -Fix "auditpol /set /subcategory:$g /success:$(if ($a[3] -band 1) {'enable'} else {'disable'}) /failure:$sF" `
        -Ctx @{ Guid = $g; Want = $a[3]; Text = @{ 0='none'; 1='success'; 2='failure'; 3='success+failure' } } `
        -Check  { param($x) $v = Get-AuditValue $x.Guid; $script:Detail = "current: $($x.Text[$v])"; ($v -band $x.Want) -eq $x.Want } `
        -Backup { param($x) New-AuditOp $x.Guid } `
        -Apply  { param($x) Set-AuditValue $x.Guid ((Get-AuditValue $x.Guid) -bor $x.Want) }
}
Invoke-Control -ID 'AUD-028' -Cat 'AuditPolicy' -Sev 'CRITICAL' -Name 'Command line in event 4688' -Ref 'KB3004375 | CIS L1 | MITRE T1059' `
    -Desc 'Without it certutil, mshta or rundll32 abuse is invisible. Passwords typed on a command line will appear in the Security log.' `
    -Reg @(RegV "$polSys\Audit" 'ProcessCreationIncludeCmdLine_Enabled' 1)
Invoke-Control -ID 'AUD-029' -Cat 'AuditPolicy' -Sev 'CRITICAL' -Name 'Subcategory settings override legacy audit policy' -Ref 'KB921468 | CIS L1' `
    -Desc 'Otherwise a legacy category policy from a GPO silently replaces everything above.' -Reg @(RegV $lsa 'SCENoApplyLegacyAuditPolicy' 1)
}

# ===========================================================
# SECTION 5: ACCOUNTS
# ===========================================================
if (-not $SkipAccounts) {
Write-Phase 'ACCOUNTS'
$SA = 'System Access'; $PR = 'Privilege Rights'

Invoke-Control -ID 'ACC-001' -Cat 'Accounts' -Sev 'HIGH' -Name 'Lockout after 10 failed logons or fewer' -Roles Workstation,Server -Admin -Ref 'CIS L1 | MITRE T1110' `
    -Desc 'Applies to local accounts. Domain accounts follow the domain policy. Passes with 1-10 attempts and at least 10 minutes.' -Fix 'net accounts /lockoutthreshold:10 /lockoutduration:15 /lockoutwindow:15' `
    -Check {
        $n = [int](Get-SecValue $SA 'LockoutBadCount'); $d = Get-SecValue $SA 'LockoutDuration'; $w = Get-SecValue $SA 'ResetLockoutCount'
        $script:Detail = "threshold=$n; duration=$d; window=$w"
        ($n -ge 1 -and $n -le 10) -and ([int]$d -ge 10 -or [int]$d -eq -1) -and ([int]$w -ge 10)
    } `
    -Backup { New-SecOp $SA @('LockoutBadCount','LockoutDuration','ResetLockoutCount') } `
    -Apply  { Set-SecValues $SA ([ordered]@{ LockoutBadCount = 10; LockoutDuration = 15; ResetLockoutCount = 15 }) }

Invoke-Control -ID 'ACC-002' -Cat 'Accounts' -Sev 'MEDIUM' -Name 'Local password policy: 14 characters, complexity, history' -Roles Workstation,Server -Admin -Ref 'CIS L1' `
    -Desc 'Applies to local accounts at the next password change. Existing passwords keep working.' -Fix 'net accounts /minpwlen:14 /uniquepw:24' `
    -Check {
        $l = [int](Get-SecValue $SA 'MinimumPasswordLength'); $c = [int](Get-SecValue $SA 'PasswordComplexity'); $h = [int](Get-SecValue $SA 'PasswordHistorySize'); $t = [int](Get-SecValue $SA 'ClearTextPassword')
        $script:Detail = "length=$l; complexity=$c; history=$h; reversible=$t"
        $l -ge 14 -and $c -eq 1 -and $h -ge 24 -and $t -eq 0
    } `
    -Backup { New-SecOp $SA @('MinimumPasswordLength','PasswordComplexity','PasswordHistorySize','ClearTextPassword') } `
    -Apply {
        $l = [Math]::Max(14, [int](Get-SecValue $SA 'MinimumPasswordLength'))
        Set-SecValues $SA ([ordered]@{ MinimumPasswordLength = $l; PasswordComplexity = 1; PasswordHistorySize = 24; ClearTextPassword = 0 })
    }

Invoke-Control -ID 'ACC-003' -Cat 'Accounts' -Sev 'MEDIUM' -Name 'Guest account disabled' -Roles Workstation,Server -Admin -Ref 'CIS L1' -Desc 'Guest gives access without a password.' -Fix 'secedit: EnableGuestAccount = 0' `
    -Check { $g = Get-SecValue $SA 'EnableGuestAccount'; $script:Detail = "EnableGuestAccount=$g"; [int]$g -eq 0 } `
    -Backup { New-SecOp $SA @('EnableGuestAccount') } -Apply { Set-SecValues $SA @{ EnableGuestAccount = 0 } }

$denyNA = $joinedNA; if (-not $denyNA -and $hi.HasCluster) { $denyNA = 'failover cluster node' }
Invoke-Control -ID 'ACC-004' -Cat 'Accounts' -Sev 'HIGH' -Name 'Local administrators cannot log on over the network' -Roles Workstation,Server -NA $denyNA -Admin -Ref 'MS Baseline | MITRE T1550.002, T1021.002' `
    -Desc 'One stolen local administrator hash no longer opens every machine. Tools that connect with a local admin account stop working: use domain accounts. Domain-joined hosts only.' `
    -Fix 'Deny access to this computer from the network: add S-1-5-114' `
    -Check { $v = [string](Get-SecValue $PR 'SeDenyNetworkLogonRight'); $script:Detail = "SeDenyNetworkLogonRight=$v"; $v -match '\*S-1-5-11[34]\b' } `
    -Backup {
        if (Test-IsLocalAccount) { throw 'SKIP: running as a local account; applying this remotely would lock you out. Run as a domain administrator or SYSTEM' }
        New-SecOp $PR @('SeDenyNetworkLogonRight')
    } `
    -Apply {
        $v = [string](Get-SecValue $PR 'SeDenyNetworkLogonRight'); $new = '*S-1-5-114'; if ($v) { $new = "$v,*S-1-5-114" }
        Set-SecValues $PR @{ SeDenyNetworkLogonRight = $new }
    }

Invoke-Control -ID 'ACC-005' -Cat 'Accounts' -Sev 'MEDIUM' -Name 'Local accounts cannot use Remote Desktop' -Roles Workstation,Server -NA $denyNA -Admin -IsStrict $true -StrictWhy 'RDP with a LAPS-managed local account stops working' -Ref 'MS Baseline | MITRE T1021.001' `
    -Desc 'Domain-joined hosts only.' -Fix 'Deny log on through Remote Desktop Services: add S-1-5-113' `
    -Check { $v = [string](Get-SecValue $PR 'SeDenyRemoteInteractiveLogonRight'); $script:Detail = "SeDenyRemoteInteractiveLogonRight=$v"; $v -match '\*S-1-5-113\b' } `
    -Backup { if (Test-IsLocalAccount) { throw 'SKIP: running as a local account' }; New-SecOp $PR @('SeDenyRemoteInteractiveLogonRight') } `
    -Apply { $v = [string](Get-SecValue $PR 'SeDenyRemoteInteractiveLogonRight'); $new = '*S-1-5-113'; if ($v) { $new = "$v,*S-1-5-113" }; Set-SecValues $PR @{ SeDenyRemoteInteractiveLogonRight = $new } }

Invoke-Control -ID 'ACC-006' -Cat 'Accounts' -Sev 'HIGH' -Name 'Remote UAC filters local administrators' -Roles Workstation,Server -IsStrict (-not $hi.DomainJoined) -StrictWhy 'on a workgroup host this is often set on purpose for WinRM or admin shares' -Ref 'CIS L1 | MITRE T1550.002' `
    -Desc 'LocalAccountTokenFilterPolicy=1 gives remote local administrators a full token and enables pass-the-hash.' -Reg @(RegV $polSys 'LocalAccountTokenFilterPolicy' 0 -Ok { param($v) $null -eq $v -or $v -eq 0 })

Invoke-Control -ID 'ACC-007' -Cat 'Accounts' -Sev 'MEDIUM' -Name 'UAC also covers the built-in Administrator' -Roles Workstation,Server -IsStrict (-not $hi.DomainJoined) -StrictWhy 'on a workgroup host remote administration with the built-in Administrator stops working' -Ref 'CIS L1' `
    -Desc 'Otherwise account RID 500 runs everything elevated and is exempt from remote UAC.' -Reg @(RegV $polSys 'FilterAdministratorToken' 1)

$lapsNA = ''; if (-not $hi.DomainJoined -and -not $hi.EntraJoined) { $lapsNA = 'not joined to AD or Entra ID' }
Invoke-Control -ID 'ACC-008' -Cat 'Accounts' -Sev 'HIGH' -Name 'Windows LAPS manages the local administrator password' -Roles Workstation,Server -NA $lapsNA -AuditOnly -Ref 'CIS L1 | MITRE T1078.003' `
    -Desc 'A unique rotating password per host. Not set by this script: LAPS first needs the AD schema (Update-LapsADSchema) or an Entra ID setting, then a GPO or Intune policy.' `
    -Fix 'Deploy through GPO or Intune: BackupDirectory = 1 (Entra ID) or 2 (Active Directory)' `
    -Check {
        foreach ($k in 'HKLM\SOFTWARE\Microsoft\Policies\LAPS','HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\LAPS','HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\LAPS\Config') {
            $s = Get-RegState $k 'BackupDirectory'
            if ($s.Exists) { $script:Detail = "BackupDirectory=$($s.Value)"; return ($s.Value -in @(1,2)) }
        }
        $old = (Get-RegState 'HKLM\SOFTWARE\Policies\Microsoft Services\AdmPwd' 'AdmPwdEnabled').Value
        $script:Detail = "no Windows LAPS policy; legacy LAPS=$old"
        $old -eq 1
    }
}

# ===========================================================
# SECTION 6: MICROSOFT DEFENDER
# ===========================================================
if (-not $SkipDefender) {
Write-Phase 'MICROSOFT DEFENDER'
$mp = Get-DefenderState
$mpNA = ''
if (-not $mp) { $mpNA = 'Microsoft Defender Antivirus is not available' }
elseif (-not $mp.Active) { $mpNA = "Defender is not the active antivirus (mode: $($mp.RunningMode))" }

Invoke-Control -ID 'DEF-001' -Cat 'Defender' -Sev 'CRITICAL' -Name 'An active antivirus is present' -AuditOnly -Ref 'MITRE T1562.001' -Desc 'Windows reports the registered antivirus on workstations only. On servers verify another product by hand.' -Fix 'Enable Defender or install another antivirus' `
    -Check {
        if ($mp -and $mp.Active) { $script:Detail = 'Microsoft Defender is active'; return $true }
        if ($hi.Role -ne 'Workstation') { throw 'SKIP: Defender is not active; verify the third-party product manually' }
        $o = @(Get-OtherAntivirus); $script:Detail = "registered: $($o -join ', ')"; $o.Count -gt 0
    }

# A policy value beats Set-MpPreference without any error. Such values often come from privacy tools.
$mpPol = 'HKLM\SOFTWARE\Policies\Microsoft\Windows Defender'
$mpPolicyMap = @{
    DisableRealtimeMonitoring = @(,@("$mpPol\Real-Time Protection", 'DisableRealtimeMonitoring'))
    DisableBehaviorMonitoring = @(,@("$mpPol\Real-Time Protection", 'DisableBehaviorMonitoring'))
    DisableIOAVProtection     = @(,@("$mpPol\Real-Time Protection", 'DisableIOAVProtection'))
    DisableScriptScanning     = @(,@("$mpPol\Real-Time Protection", 'DisableScriptScanning'))
    MAPSReporting             = @(,@("$mpPol\Spynet", 'SpynetReporting'))
    CloudBlockLevel           = @(,@("$mpPol\MpEngine", 'MpCloudBlockLevel'))
    PUAProtection             = @(@($mpPol, 'PUAProtection'), @("$mpPol\MpEngine", 'MpEnablePus'))
    EnableNetworkProtection   = @(,@("$mpPol\Windows Defender Exploit Guard\Network Protection", 'EnableNetworkProtection'))
}
function Get-PrefPolicyConflict {
    # Policy values that exist and hold a setting the control does not accept.
    param([string]$Pref, [scriptblock]$Ok)
    foreach ($e in $mpPolicyMap[$Pref]) {
        $s = Get-RegState $e[0] $e[1]
        if ($s.Exists -and -not (& $Ok $s.Value)) { [pscustomobject]@{ Path = $e[0]; Name = $e[1]; Value = $s.Value } }
    }
}
$prefCheck = { param($x) $s = Get-DefenderState; $d = @(); $ok = $true
    foreach ($n in $x.Keys) {
        $v = $s.Pref[$n]; $t = "$n=$v"
        if (-not (& $x[$n].Ok $v)) {
            $ok = $false
            foreach ($c in @(Get-PrefPolicyConflict $n $x[$n].Ok)) { $t += " (forced by policy: $($c.Path)\$($c.Name)=$($c.Value))" }
        }
        $d += $t
    }
    $script:Detail = $d -join '; '; $ok }
$prefBackup = { param($x) $s = Get-DefenderState
    foreach ($n in $x.Keys) {
        if (& $x[$n].Ok $s.Pref[$n]) { continue }
        # While a policy is in force the local setting cannot be read, so only the policy is changed.
        $conf = @(Get-PrefPolicyConflict $n $x[$n].Ok)
        if ($conf.Count) { foreach ($c in $conf) { New-RegOp $c.Path $c.Name } } else { New-PrefOp $n $s.Pref[$n] }
    } }
$prefApply  = { param($x) $s = Get-DefenderState; $policy = $false
    foreach ($n in $x.Keys) {
        if (& $x[$n].Ok $s.Pref[$n]) { continue }
        $conf = @(Get-PrefPolicyConflict $n $x[$n].Ok)
        if ($conf.Count) { foreach ($c in $conf) { Set-RegValue $c.Path $c.Name $x[$n].Set 'DWord'; $policy = $true } }
        else { Set-DefenderPref $n $x[$n].Set }
    }
    # Defender picks up a changed policy with a delay.
    for ($i = 0; $policy -and $i -lt 10; $i++) { if (& $prefCheck $x) { break }; Start-Sleep -Seconds 1 } }
$isZero = { param($v) $v -eq 0 }

Invoke-Control -ID 'DEF-002' -Cat 'Defender' -Sev 'CRITICAL' -Name 'Real-time, behaviour, download and script scanning on' -NA $mpNA -Ref 'CIS L1 | MITRE T1562.001' -Desc 'All four protection engines.' -Fix 'Set-MpPreference -DisableRealtimeMonitoring $false -DisableBehaviorMonitoring $false -DisableIOAVProtection $false -DisableScriptScanning $false' `
    -Ctx ([ordered]@{ DisableRealtimeMonitoring=@{Ok=$isZero;Set=0}; DisableBehaviorMonitoring=@{Ok=$isZero;Set=0}; DisableIOAVProtection=@{Ok=$isZero;Set=0}; DisableScriptScanning=@{Ok=$isZero;Set=0} }) -Check $prefCheck -Backup $prefBackup -Apply $prefApply

Invoke-Control -ID 'DEF-003' -Cat 'Defender' -Sev 'MEDIUM' -Name 'Cloud protection on, blocking level High' -NA $mpNA -Ref 'MS Baseline' `
    -Desc 'Needs internet access. File metadata is sent to Microsoft; exclude this control where that is not allowed. The sample-submission setting is not changed.' -Fix 'Set-MpPreference -MAPSReporting Advanced -CloudBlockLevel High' `
    -Ctx ([ordered]@{ MAPSReporting=@{Ok={param($v) $v -ge 1};Set=2}; CloudBlockLevel=@{Ok={param($v) $v -ge 2};Set=2} }) -Check $prefCheck -Backup $prefBackup -Apply $prefApply

Invoke-Control -ID 'DEF-004' -Cat 'Defender' -Sev 'MEDIUM' -Name 'Block potentially unwanted applications' -NA $mpNA -Ref 'CIS L1' -Desc 'Adware, bundlers, miners.' -Fix 'Set-MpPreference -PUAProtection Enabled' `
    -Ctx ([ordered]@{ PUAProtection=@{Ok={param($v) $v -eq 1};Set=1} }) -Check $prefCheck -Backup $prefBackup -Apply $prefApply

Invoke-Control -ID 'DEF-005' -Cat 'Defender' -Sev 'MEDIUM' -Name 'Network protection blocks malicious sites' -Roles Workstation -NA $mpNA -Ref 'CIS L1 | MITRE T1566' -Desc 'Extends SmartScreen to every process.' -Fix 'Set-MpPreference -EnableNetworkProtection Enabled' `
    -Ctx ([ordered]@{ EnableNetworkProtection=@{Ok={param($v) $v -eq 1};Set=1} }) -Check $prefCheck -Backup $prefBackup -Apply $prefApply

Invoke-Control -ID 'DEF-006' -Cat 'Defender' -Sev 'HIGH' -Name 'Tamper protection on' -NA $mpNA -AuditOnly -Ref 'MITRE T1562.001' -Desc 'Stops malware from switching Defender off. By design it cannot be enabled by a script.' -Fix 'Windows Security > Virus & threat protection settings, or Intune / Defender portal' `
    -Check { $script:Detail = "tamper protection=$($mp.Tamper)"; $mp.Tamper }

Invoke-Control -ID 'DEF-007' -Cat 'Defender' -Sev 'HIGH' -Name 'Antivirus signatures not older than 3 days' -NA $mpNA -AuditOnly -Desc 'Old signatures miss current malware.' -Fix 'Update-MpSignature' -Check { $script:Detail = "age: $($mp.SignatureAge) day(s)"; $mp.SignatureAge -le 3 }

# --- Attack surface reduction. GUIDs: Microsoft Learn, ASR rules overview. ---
$asrNA = $mpNA; if (-not $asrNA -and $isServer -and $hi.Build -lt 17763) { $asrNA = 'Server 2016 supports ASR only after onboarding to Defender for Endpoint' }
$asrStd = [ordered]@{ '56a863a9-875e-4185-98a7-b882c64b5ce5' = 'vulnerable signed drivers' }
$asrAuditOnly = @{ 'd1e49aac-8f56-4280-b9ba-993a6d77406c' = 'PsExec and WMI process creation'; '01443614-cd74-433a-b99e-2ecdc07bfc25' = 'low-prevalence executables' }
if (-not $isServer -or $hi.Build -ge 18362) {
    if ($hi.HasSccm) { $asrAuditOnly['e6db77e5-3df2-4cf1-b95a-636979351e5b'] = 'WMI persistence' } else { $asrStd['e6db77e5-3df2-4cf1-b95a-636979351e5b'] = 'WMI persistence' }
}
# The LSASS rule adds nothing when LSA protection is on.
if ((Get-RegState $lsa 'RunAsPPL').Value -notin @(1,2)) { $asrStd['9e6c4e1f-7d60-472f-ba1a-a39ef669e4b2'] = 'LSASS credential theft' }
$asrExt = [ordered]@{
    '7674ba52-37eb-4a4f-a9a1-f0f9a1619a2c' = 'Adobe Reader child processes'
    'd4f940ab-401b-4efc-aadc-ad5f3c50688a' = 'Office child processes'
    'be9ba2d9-53ea-4cdc-84e5-9b1eeee46550' = 'executables from e-mail'
    '5beb7efe-fd9a-4556-801d-275e5ffc04cc' = 'obfuscated scripts'
    'd3e037e1-3eb8-44c8-a917-57927947596d' = 'JS/VBS starting downloads'
    '3b576869-a4ec-4529-8536-b80a7769e899' = 'Office creating executables'
    '75668c1f-73b5-4cf0-bb93-3ecf5cb7cc84' = 'Office code injection'
    '26190899-1602-49e8-8b27-eb1d0a1ce869' = 'Outlook child processes'
    '33ddedf1-c6e0-47cb-833e-de6133960387' = 'reboot to Safe Mode'
    'b2b3f03d-6a65-4f7b-a9c7-1c7ef74a9ba4' = 'untrusted files from USB'
    'c0033c00-d16d-4114-a5a0-dc9b3a7d2ceb' = 'copied system tools'
    'c1db55ab-c21a-4637-bb3f-a12568109d35' = 'ransomware'
}
if (-not $isServer)                  { $asrExt['92e97fa1-2edf-4476-bdd6-9dd0b4dddc7b'] = 'Win32 API calls from macros' }
if ($DeviceProfile -eq 'Exchange')   { $asrExt['a8f5898e-1dc8-49a9-9878-85004b8a61e6'] = 'web shells on Exchange' }
$asrAll = [ordered]@{}; foreach ($k in $asrExt.Keys) { $asrAll[$k] = $asrExt[$k] }; foreach ($k in $asrAuditOnly.Keys) { $asrAll[$k] = $asrAuditOnly[$k] }
$asrCheck  = { param($x) $s = Get-DefenderState; $miss = @(); foreach ($i in $x.Rules.Keys) { if ($x.Ok -notcontains [int]$s.Asr[$i]) { $miss += $x.Rules[$i] } }; $script:Detail = "$($x.Rules.Count - $miss.Count) of $($x.Rules.Count) rules set"; if ($miss.Count) { $script:Detail += "; missing: $($miss -join ', ')" }; $miss.Count -eq 0 }
$asrBackup = { param($x) $s = Get-DefenderState; foreach ($i in $x.Rules.Keys) { if ($x.Ok -notcontains [int]$s.Asr[$i]) { $a = -1; if ($s.Asr.ContainsKey($i)) { $a = [int]$s.Asr[$i] }; New-AsrOp $i $a } } }
$asrApply  = { param($x) $s = Get-DefenderState; foreach ($i in $x.Rules.Keys) { if ($x.Ok -notcontains [int]$s.Asr[$i]) { Set-AsrRule $i $x.Set } } }

Invoke-Control -ID 'DEF-008' -Cat 'Defender' -Sev 'HIGH' -Name 'ASR: standard protection rules in Block mode' -NA $asrNA -Ref 'MS ASR standard protection' -Desc 'The rules Microsoft recommends for everyone without long testing.' -Fix 'Add-MpPreference -AttackSurfaceReductionRules_Ids <id> -AttackSurfaceReductionRules_Actions Enabled' `
    -Ctx @{ Rules=$asrStd; Ok=@(1); Set=1 } -Check $asrCheck -Backup $asrBackup -Apply $asrApply
Invoke-Control -ID 'DEF-009' -Cat 'Defender' -Sev 'MEDIUM' -Name 'ASR: all other rules at least in Audit mode' -NA $asrNA -Ref 'MITRE T1566, T1204' -Desc 'Audit mode blocks nothing. It logs events 1122 so that you can see what Block mode would stop.' -Fix 'Add-MpPreference ... -AttackSurfaceReductionRules_Actions AuditMode' `
    -Ctx @{ Rules=$asrAll; Ok=@(1,2,6); Set=2 } -Check $asrCheck -Backup $asrBackup -Apply $asrApply
Invoke-Control -ID 'DEF-010' -Cat 'Defender' -Sev 'HIGH' -Name 'ASR: other rules in Block mode' -NA $asrNA -IsStrict $true -StrictWhy 'can block add-ins, macros and installers; review events 1122 for two weeks first' -Ref 'MITRE T1566, T1204, T1486' `
    -Desc 'Main defence against malicious documents and ransomware. The PsExec/WMI and low-prevalence rules stay in Audit mode: they often break administration.' -Fix 'Add-MpPreference ... -AttackSurfaceReductionRules_Actions Enabled' `
    -Ctx @{ Rules=$asrExt; Ok=@(1,6); Set=1 } -Check $asrCheck -Backup $asrBackup -Apply $asrApply
}

# ===========================================================
# SECTION 7: SYSTEM
# ===========================================================
Write-Phase 'SYSTEM'

Invoke-Control -ID 'SYS-001' -Cat 'System' -Sev 'HIGH' -Name 'UAC: always prompt on the secure desktop' -Reboot:((Get-RegState $polSys 'EnableLUA').Value -eq 0) -Ref 'CIS L1 | MITRE T1548.002' `
    -Desc 'Windows default (5) lets its own programs elevate silently, which most UAC bypasses use. Standard users are asked for administrator credentials on the secure desktop.' `
    -Reg @((RegV $polSys 'EnableLUA' 1), (RegV $polSys 'ConsentPromptBehaviorAdmin' 2 -Ok { param($v) $v -in @(1,2) }), (RegV $polSys 'ConsentPromptBehaviorUser' 1 -Ok { param($v) $null -ne $v -and $v -in @(0,1) }),
           (RegV $polSys 'PromptOnSecureDesktop' 1), (RegV $polSys 'EnableInstallerDetection' 1), (RegV $polSys 'EnableSecureUIAPaths' 1 -Ok { param($v) $null -eq $v -or $v -eq 1 }))

$expl = 'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer'
Invoke-Control -ID 'SYS-002' -Cat 'System' -Sev 'HIGH' -Name 'AutoRun and AutoPlay off' -Ref 'CIS L1 | MITRE T1091' -Desc 'Stops code starting from inserted media.' `
    -Reg @((RegV $expl 'NoDriveTypeAutoRun' 255), (RegV $expl 'NoAutorun' 1), (RegV 'HKLM\SOFTWARE\Policies\Microsoft\Windows\Explorer' 'NoAutoplayfornonVolume' 1))

$fwOff = $false; try { $fwOff = (@(Get-FirewallState | Where-Object { $_.Enabled -ne 'True' }).Count -gt 0) } catch { $fwOff = $false }
Invoke-Control -ID 'SYS-003' -Cat 'System' -Sev 'CRITICAL' -Name 'Firewall on for all profiles' -IsStrict ($isServer -and $fwOff) -StrictWhy 'the firewall is off on a server; turning it on can cut services without inbound rules, including your own remote session' -Ref 'CIS L1 | MITRE T1562.004' `
    -Desc 'Domain, Private and Public.' -Fix 'Set-NetFirewallProfile -All -Enabled True' `
    -Check { $p = Get-FirewallState; $script:Detail = (@($p | ForEach-Object { "$($_.Name)=$($_.Enabled)" }) -join '; '); @($p).Count -ge 3 -and -not @($p | Where-Object { $_.Enabled -ne 'True' }).Count } `
    -Backup { New-FirewallOp @('Enabled') } -Apply { foreach ($n in 'Domain','Private','Public') { Set-FirewallState $n @{ Enabled = 'True' } } }

$rdp = 'HKLM\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp'; $rdpPol = 'HKLM\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services'
$rdpText = 'on'; if ((Get-RegState 'HKLM\SYSTEM\CurrentControlSet\Control\Terminal Server' 'fDenyTSConnections').Value -eq 1) { $rdpText = 'off, so this matters only if someone turns it on' }
Invoke-Control -ID 'SYS-004' -Cat 'System' -Sev 'CRITICAL' -Name 'RDP requires NLA and TLS' -Ref 'CIS L1 | MITRE T1021.001, T1210' `
    -Desc "Authentication happens before a session exists, which blocks BlueKeep-class attacks. Also deletes UserAuthenticationRequired, a value that v1.4 wrote and Windows never reads. Remote Desktop on this host: $rdpText." `
    -Reg @((RegV $rdp 'UserAuthentication' 1), (RegV $rdpPol 'UserAuthentication' 1), (RegV $rdp 'SecurityLayer' 2), (RegV $rdpPol 'SecurityLayer' 2), (RegV $rdpPol 'fEncryptRPCTraffic' 1), (RDel $rdp 'UserAuthenticationRequired'))

Invoke-Control -ID 'SYS-005' -Cat 'System' -Sev 'MEDIUM' -Name 'DEP for all programs (OptOut or AlwaysOn)' -Admin -Reboot -Ref 'DISA STIG' -Desc 'OptOut protects everything and still allows an exception for one program. 64-bit processes always have DEP.' -Fix 'bcdedit /set "{current}" nx OptOut' `
    -Check { $d = Get-DepPolicy; $script:Detail = "nx=$d"; $d -in @('OptOut','AlwaysOn') } -Backup { New-DepOp } -Apply { Set-DepPolicy 'OptOut' }

$logCheck = { param($x) $d = @(); $ok = $true
    foreach ($n in $x.Keys) {
        $s = Get-LogState $n; $d += "${n}: $([math]::Round($s.Size / 1MB)) MB $($s.Mode)"
        if ($s.Size -lt $x[$n] -or -not $s.Enabled -or $s.Mode -eq 'Retain' -or ($ArchiveLogs -and $s.Mode -ne 'AutoBackup')) { $ok = $false }
    }
    $script:Detail = $d -join '; '; $ok }
$logBackup = { param($x) foreach ($n in $x.Keys) { New-LogOp $n } }
$logApply  = { param($x) foreach ($n in $x.Keys) { $s = Get-LogState $n; $m = 'Circular'; if ($ArchiveLogs -or $s.Mode -eq 'AutoBackup') { $m = 'AutoBackup' }; Set-LogState $n ([Math]::Max([long]$x[$n], $s.Size)) $m $true } }
Invoke-Control -ID 'SYS-006' -Cat 'System' -Sev 'HIGH' -Name 'Log size: Security 1 GB, System and Application 256 MB' -Admin -Ref 'CIS L1 | MITRE T1070.001' `
    -Desc 'Overwrites the oldest events when full. -ArchiveLogs keeps every event instead; without disk monitoring that can fill the system drive.' -Fix 'wevtutil sl Security /ms:1073741824' `
    -Ctx ([ordered]@{ Security = 1073741824; System = 268435456; Application = 268435456 }) -Check $logCheck -Backup $logBackup -Apply $logApply

Invoke-Control -ID 'SYS-016' -Cat 'System' -Sev 'MEDIUM' -Name 'Log size: PowerShell 256 MB, NTLM 64 MB' -Admin -Desc 'Event 4104 and the NTLM audit are written here, not to the Security log. The defaults last hours.' -Fix 'wevtutil sl Microsoft-Windows-PowerShell/Operational /ms:268435456' `
    -Ctx ([ordered]@{ 'Microsoft-Windows-PowerShell/Operational' = 268435456; 'Microsoft-Windows-NTLM/Operational' = 67108864 }) -Check $logCheck -Backup $logBackup -Apply $logApply

Invoke-Control -ID 'SYS-007' -Cat 'System' -Sev 'LOW' -Name 'DNS over HTTPS allowed' -Desc 'Takes effect only when the DNS server is known to support DoH. No effect with internal AD DNS.' -Reg @(RegV $dnsPol 'DoHPolicy' 2 -Ok { param($v) $v -ge 2 })

if ($EnablePrintSpoolerDisable -or $hi.Role -eq 'DC' -or $Only -contains 'SYS-008') {
    Invoke-Control -ID 'SYS-008' -Cat 'System' -Sev 'HIGH' -Name 'Print Spooler disabled' -NotOn @('PrintServer') -IsStrict (-not $EnablePrintSpoolerDisable) -StrictWhy 'printing from this host stops; use -EnablePrintSpoolerDisable or -Strict' -Ref 'CVE-2021-34527 | PrinterBug | MITRE T1187' `
        -Desc 'On a domain controller the spooler lets any user force the DC to authenticate to an attacker.' -Fix 'Stop-Service Spooler -Force; Set-Service Spooler -StartupType Disabled' `
        -Check { $s = Get-ServiceState 'Spooler'; $script:Detail = "start=$($s.Start); status=$($s.Status)"; (-not $s.Exists) -or ($s.Start -eq 'Disabled' -and $s.Status -eq 'Stopped') } `
        -Backup { New-ServiceOp 'Spooler' } -Apply { Set-ServiceState 'Spooler' 'Disabled' 'Stopped' }
}

Invoke-Control -ID 'SYS-010' -Cat 'System' -Sev 'MEDIUM' -Name 'RDP encryption level High' -Ref 'CIS L1' -Desc '128-bit encryption. 3 = High, 4 = FIPS.' -Reg @((RegV $rdp 'MinEncryptionLevel' 3 -Ok { param($v) $v -ge 3 }), (RegV $rdpPol 'MinEncryptionLevel' 3 -Ok { param($v) $v -ge 3 }))

Invoke-Control -ID 'SYS-013' -Cat 'System' -Sev 'MEDIUM' -Name 'Strict Authenticode signature check' -Ref 'CVE-2013-3900 | MS13-098 | MITRE T1553.002' `
    -Desc 'Detects data appended to a signed file. Both the 64-bit and the 32-bit key are needed. A few old installers will show as unsigned.' `
    -Reg @((RegV 'HKLM\SOFTWARE\Microsoft\Cryptography\Wintrust\Config' 'EnableCertPaddingCheck' 1 -Ok { param($v) [string]$v -eq '1' }), (RegV 'HKLM\SOFTWARE\Wow6432Node\Microsoft\Cryptography\Wintrust\Config' 'EnableCertPaddingCheck' 1 -Ok { param($v) [string]$v -eq '1' }))

Invoke-Control -ID 'SYS-014' -Cat 'System' -Sev 'MEDIUM' -Name 'NTLM audit, incoming and outgoing' -Ref 'MITRE T1557.001' -Desc 'Events 8001-8003 in Microsoft-Windows-NTLM/Operational show who still uses NTLM. Nothing is blocked.' `
    -Reg @((RegV $msv 'AuditReceivingNTLMTraffic' 2), (RegV $msv 'RestrictSendingNTLMTraffic' 1 -Ok { param($v) $v -ge 1 }))

Invoke-Control -ID 'SYS-015' -Cat 'System' -Sev 'MEDIUM' -Name 'No NULL session fallback for LocalSystem' -Ref 'CIS L1' -Desc 'Services do not fall back to an anonymous session.' -Reg @(RegV $msv 'allownullsessionfallback' 0 -Ok { param($v) $null -eq $v -or $v -eq 0 })

Invoke-Control -ID 'SYS-017' -Cat 'System' -Sev 'HIGH' -Name 'Firewall blocks inbound traffic without a rule' -IsStrict $isServer -StrictWhy 'server applications that have no firewall rule become unreachable' -Ref 'CIS L1' -Desc 'This is the Windows default; someone may have changed it to Allow.' -Fix 'Set-NetFirewallProfile -All -DefaultInboundAction Block' `
    -Check { $p = Get-FirewallState; $script:Detail = (@($p | ForEach-Object { "$($_.Name)=$($_.DefaultInboundAction)" }) -join '; '); -not @($p | Where-Object { $_.DefaultInboundAction -eq 'Allow' }).Count } `
    -Backup { New-FirewallOp @('DefaultInboundAction') } -Apply { foreach ($n in 'Domain','Private','Public') { Set-FirewallState $n @{ DefaultInboundAction = 'Block' } } }

Invoke-Control -ID 'SYS-018' -Cat 'System' -Sev 'LOW' -Name 'Firewall logs blocked connections, 16 MB' -Ref 'CIS L1' -Desc 'Evidence for scanning and lateral movement.' -Fix 'Set-NetFirewallProfile -All -LogBlocked True -LogMaxSizeKilobytes 16384' `
    -Check { $p = Get-FirewallState; $script:Detail = (@($p | ForEach-Object { "$($_.Name)=$($_.LogBlocked)/$($_.LogMaxSizeKilobytes)KB" }) -join '; '); -not @($p | Where-Object { $_.LogBlocked -ne 'True' -or [long]$_.LogMaxSizeKilobytes -lt 16384 }).Count } `
    -Backup { New-FirewallOp @('LogBlocked','LogMaxSizeKilobytes') } -Apply { foreach ($n in 'Domain','Private','Public') { Set-FirewallState $n @{ LogBlocked = 'True'; LogMaxSizeKilobytes = 16384 } } }

Invoke-Control -ID 'SYS-019' -Cat 'System' -Sev 'MEDIUM' -Name 'PrintNightmare hardening, printing keeps working' -Ref 'CVE-2021-34527 | CVE-2021-1678 | CIS L1' -Desc 'Only administrators install printer drivers; spooler redirection guard on; RPC privacy required. Unset driver and RPC values pass: patched Windows enforces both.' `
    -Reg @((RegV "$prnPol\PointAndPrint" 'RestrictDriverInstallationToAdministrators' 1 -Ok { param($v) $null -eq $v -or $v -eq 1 }), (RegV "$prnPol\PointAndPrint" 'NoWarningNoElevationOnInstall' 0 -Ok { param($v) $null -eq $v -or $v -eq 0 }),
           (RegV "$prnPol\PointAndPrint" 'UpdatePromptSettings' 0 -Ok { param($v) $null -eq $v -or $v -eq 0 }), (RegV $prnPol 'RedirectionguardPolicy' 1), (RegV $prnPol 'CopyFilesPolicy' 1),
           (RegV 'HKLM\SYSTEM\CurrentControlSet\Control\Print' 'RpcAuthnLevelPrivacyEnabled' 1 -Ok { param($v) $null -eq $v -or $v -eq 1 }))

Invoke-Control -ID 'SYS-020' -Cat 'System' -Sev 'MEDIUM' -Name 'Spooler accepts no remote connections' -NotOn @('PrintServer') -Reboot -Ref 'CIS L1' -Desc 'This host can print but cannot share printers.' `
    -Reg @(RegV $prnPol 'RegisterSpoolerRemoteRpcEndPoint' 2) -Backup { $n = Get-SharedPrinterCount; if ($n) { throw "SKIP: this host shares $n printer(s)" } }

Invoke-Control -ID 'SYS-021' -Cat 'System' -Sev 'HIGH' -Name 'Installers do not always run elevated' -Ref 'CIS L1 | MITRE T1548' -Desc 'AlwaysInstallElevated gives any user SYSTEM rights through an MSI file.' `
    -Reg @(RegV 'HKLM\SOFTWARE\Policies\Microsoft\Windows\Installer' 'AlwaysInstallElevated' 0 -Ok { param($v) $null -eq $v -or $v -eq 0 })

Invoke-Control -ID 'SYS-022' -Cat 'System' -Sev 'LOW' -Name 'Session locks after 15 minutes of inactivity' -Reboot -Ref 'CIS L1' -Desc 'Exclude this control on wallboards and kiosks.' -Reg @(RegV $polSys 'InactivityTimeoutSecs' 900 -Ok { param($v) $v -ge 1 -and $v -le 900 })

Invoke-Control -ID 'SYS-023' -Cat 'System' -Sev 'HIGH' -Name 'No automatic logon' -AuditOnly -Ref 'CIS L1 | MITRE T1552.002' -Desc 'Automatic logon often leaves the password in the registry in clear text.' -Fix 'Remove AutoAdminLogon and DefaultPassword from the Winlogon key, or use Sysinternals Autologon' `
    -Check { $w = 'HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon'; $a = [string](Get-RegState $w 'AutoAdminLogon').Value; $p = (Get-RegState $w 'DefaultPassword').Exists; $script:Detail = "AutoAdminLogon=$a; clear-text password stored=$p"; ($a -ne '1') -and -not $p }

$sch = 'HKLM\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols'
Invoke-Control -ID 'SYS-024' -Cat 'System' -Sev 'HIGH' -Name 'SSL 3.0, TLS 1.0 and TLS 1.1 off' -Reboot -IsStrict $true -StrictWhy 'old SQL clients, .NET applications, printers and scanners may need TLS 1.0' -Ref 'RFC 8996' -Desc 'Client and server side.' `
    -Reg @(foreach ($p in 'SSL 3.0','TLS 1.0','TLS 1.1') { foreach ($e in 'Client','Server') { RegV "$sch\$p\$e" 'Enabled' 0; RegV "$sch\$p\$e" 'DisabledByDefault' 1 } })

Invoke-Control -ID 'SYS-025' -Cat 'System' -Sev 'MEDIUM' -Name '.NET applications use system TLS and strong ciphers' -Ref 'MS Learn TLS best practices' -Desc 'Old .NET programs otherwise stay on TLS 1.0. Do this before SYS-024.' `
    -Reg @(foreach ($w in 'HKLM\SOFTWARE\Microsoft\.NETFramework\v4.0.30319','HKLM\SOFTWARE\Wow6432Node\Microsoft\.NETFramework\v4.0.30319') { RegV $w 'SchUseStrongCrypto' 1; RegV $w 'SystemDefaultTlsVersions' 1 })

$winPol = 'HKLM\SOFTWARE\Policies\Microsoft\Windows\System'
Invoke-Control -ID 'SYS-026' -Cat 'System' -Sev 'HIGH' -Name 'SmartScreen on' -Roles Workstation -Ref 'CIS L1 | MITRE T1204' -Desc 'Warns about unknown downloaded programs. Set ShellSmartScreenLevel to Block to forbid bypassing.' `
    -Reg @((RegV $winPol 'EnableSmartScreen' 1), (RegV $winPol 'ShellSmartScreenLevel' 'Warn' 'String' -Ok { param($v) $v -in @('Warn','Block') }))

Invoke-Control -ID 'SYS-027' -Cat 'System' -Sev 'HIGH' -Name 'Vulnerable driver blocklist on' -Reboot -Ref 'MITRE T1068, T1562.001' -Desc 'Blocks known drivers that attackers load to kill EDR.' -Reg @(RegV 'HKLM\SYSTEM\CurrentControlSet\Control\CI\Config' 'VulnerableDriverBlocklistEnable' 1)

$sudoNA = ''; if ($hi.Build -lt 26100) { $sudoNA = "sudo does not exist in build $($hi.Build)" }
Invoke-Control -ID 'SYS-034' -Cat 'System' -Sev 'LOW' -Name 'sudo for Windows disabled' -NA $sudoNA -Ref 'MS Baseline' -Desc 'An extra elevation path that is rarely needed.' -Reg @(RegV 'HKLM\SOFTWARE\Policies\Microsoft\Windows\Sudo' 'Enabled' 0)

# --- Office macros: the policy exists only per user ---
$offNA = ''
if (-not (Test-RegKey 'HKLM\SOFTWARE\Microsoft\Office\16.0') -and -not (Test-RegKey 'HKLM\SOFTWARE\Microsoft\Office\ClickToRun')) { $offNA = 'Microsoft Office 2016 or later is not installed' }
$sids = @(); if (-not $offNA) { $sids = @(Get-LoadedUserSids); if (-not $sids.Count) { $offNA = 'no user is logged on; the policy is stored per user' } }
Invoke-Control -ID 'SYS-035' -Cat 'System' -Sev 'HIGH' -Name 'Office blocks macros in files from the internet' -NA $offNA -Ref 'CIS Office L1 | MITRE T1566.001, T1204.002' `
    -Desc 'Covers users who are logged on right now. For all users deploy the same policy through GPO or Intune.' `
    -Reg @(foreach ($s in $sids) { foreach ($app in 'word','excel','powerpoint','access','visio') { RegV "HKU\$s\SOFTWARE\Policies\Microsoft\office\16.0\$app\security" 'blockcontentexecutionfrominternet' 1 } })

# --- Things a script should report, not change ---
$sbState = Get-RegState 'HKLM\SYSTEM\CurrentControlSet\Control\SecureBoot\State' 'UEFISecureBootEnabled'
$sbNA = ''; if (-not $sbState.Exists) { $sbNA = 'legacy BIOS or VM without Secure Boot' }
$fde = Get-BootEncryption
$fdeNA = ''; if ($fde) { $fdeNA = "system drive uses $fde full-disk encryption; BitLocker is not needed" }
$sbHint = ''; if ($fde -eq 'VeraCrypt') { $sbHint = ' VeraCrypt found: update it to 1.26.30 or later and make a Rescue Disk first, otherwise the PC may not start.' }
Invoke-Control -ID 'SYS-028' -Cat 'System' -Sev 'HIGH' -Name 'System drive is encrypted (BitLocker)' -Roles Workstation -NA $fdeNA -Admin -AuditOnly -Optional -Ref 'CIS BL | MITRE T1005' `
    -Desc 'Optional. Protects the data when a computer is stolen. Not needed when another product, such as VeraCrypt, already encrypts the whole system drive. Never use two products on one drive.' -Fix 'Enable-BitLocker. Store the recovery key outside this computer first' `
    -Check { $s = Get-BitLockerState; $script:Detail = "BitLocker: $s; other full-disk encryption: none detected"; $s -eq 'On' }
Invoke-Control -ID 'SYS-029' -Cat 'System' -Sev 'MEDIUM' -Name 'Secure Boot on' -NA $sbNA -AuditOnly -Ref 'MITRE T1542' -Desc "Needed for Credential Guard and boot-kit protection.$sbHint" -Fix 'Enable Secure Boot in firmware' -Check { $script:Detail = "UEFISecureBootEnabled=$($sbState.Value)"; $sbState.Value -eq 1 }
$caNA = $sbNA; if (-not $caNA -and $sbState.Value -ne 1) { $caNA = 'Secure Boot is off' }
Invoke-Control -ID 'SYS-030' -Cat 'System' -Sev 'HIGH' -Name 'Secure Boot uses the 2023 certificates' -NA $caNA -AuditOnly -Ref 'KB5068202' -Desc 'The 2011 certificates began to expire in June 2026. Without the new ones the host gets no further boot security updates.' -Fix 'Follow KB5068202 (AvailableUpdates=0x5944 under Control\SecureBoot). Test firmware on one machine of each model first' `
    -Check { $s = [string](Get-RegState 'HKLM\SYSTEM\CurrentControlSet\Control\SecureBoot\Servicing' 'UEFICA2023Status').Value; $script:Detail = "UEFICA2023Status=$s"; $s -eq 'Updated' }

# End of updates per build: client = Home/Pro, Enterprise/Education; ltsc = LTSC; server = extended support.
$eol = @{
    client = @{ 19045=@('2025-10-14','2025-10-14'); 22621=@('2024-10-08','2025-10-14'); 22631=@('2025-11-11','2026-11-10'); 26100=@('2026-10-13','2027-10-12'); 26200=@('2027-10-12','2028-10-10'); 28000=@('2028-03-14','2029-03-13'); 26300=@('2028-10-10','2029-10-09') }
    ltsc   = @{ 14393='2026-10-13'; 17763='2029-01-09'; 19044='2027-01-12'; 26100='2029-10-09' }
    server = @{ 14393='2027-01-12'; 17763='2029-01-09'; 20348='2031-10-14'; 26100='2034-10-10' }
}
Invoke-Control -ID 'SYS-031' -Cat 'System' -Sev 'CRITICAL' -Name 'Windows version receives security updates' -AuditOnly -Ref 'Microsoft Lifecycle' -Desc "Fails when support has ended or ends within 90 days. Paid Extended Security Updates are not detected.$sbHint" -Fix 'Upgrade Windows or enrol in Extended Security Updates' `
    -Check {
        $end = $null
        if ($hi.Role -ne 'Workstation') { $end = $eol.server[$hi.Build] }
        elseif ($hi.Edition -match 'EnterpriseS') { $end = $eol.ltsc[$hi.Build] }
        elseif ($eol.client.ContainsKey($hi.Build)) { $i = 0; if ($hi.Edition -match 'Enterprise|Education') { $i = 1 }; $end = $eol.client[$hi.Build][$i] }
        if (-not $end) { throw "SKIP: build $($hi.Build) is not in the lifecycle table of v$($script:Version)" }
        $days = [int]([datetime]::ParseExact($end, 'yyyy-MM-dd', [Globalization.CultureInfo]::InvariantCulture) - (Get-Date).Date).TotalDays
        $script:Detail = "$($hi.Caption), build $($hi.Build).$($hi.Ubr): support ends $end ($days days)"; $days -ge 90
    }
Invoke-Control -ID 'SYS-032' -Cat 'System' -Sev 'CRITICAL' -Name 'Windows updates installed within 45 days' -AuditOnly -Ref 'MITRE T1190, T1210' -Desc 'No registry setting replaces a patch.' -Fix 'Install the current cumulative update' `
    -Check { $d = Get-LastPatchDate; if (-not $d) { throw 'SKIP: Windows did not report an installation date' }; $n = [int]((Get-Date) - $d).TotalDays; $script:Detail = "last update $($d.ToString('yyyy-MM-dd')), $n days ago; build $($hi.Build).$($hi.Ubr)"; $n -le 45 }
Invoke-Control -ID 'SYS-033' -Cat 'System' -Sev 'MEDIUM' -Name 'Application control enforced (App Control or AppLocker)' -AuditOnly -Ref 'CIS Control 2 | MITRE T1204' -Desc 'The strongest single defence against unknown programs. It needs an inventory of allowed software, so no default policy is applied.' -Fix 'Start with an App Control for Business policy in audit mode' `
    -Check { $s = Get-DeviceGuardState; $u = 0; if ($s) { $u = $s.CiUser }; $a = Get-AppLockerActive; $script:Detail = "App Control user mode=$u (2 = enforced); AppLocker EXE rules=$a"; ($u -eq 2) -or $a }

# ===========================================================
# SECTION 8: DOMAIN CONTROLLER
# ===========================================================
if ($hi.Role -eq 'DC') {
Write-Phase 'DOMAIN CONTROLLER'
$ntds = 'HKLM\SYSTEM\CurrentControlSet\Services\NTDS'
Invoke-Control -ID 'DC-001' -Cat 'DomainController' -Sev 'MEDIUM' -Name 'Log unsigned LDAP binds' -Ref 'KB4520412' -Desc 'Events 2889 and 3039 in the Directory Service log name the clients that DC-002 and DC-003 would break.' -Reg @(RegV "$ntds\Diagnostics" '16 LDAP Interface Events' 2 -Ok { param($v) $v -ge 2 })
Invoke-Control -ID 'DC-002' -Cat 'DomainController' -Sev 'CRITICAL' -Name 'LDAP server requires signing' -IsStrict $true -StrictWhy 'applications that use simple LDAP binds without TLS stop working; check event 2889 first' -Ref 'CIS L1 | MITRE T1557.001' -Desc 'Stops NTLM relay to LDAP, a common path to domain takeover.' -Reg @(RegV "$ntds\Parameters" 'LDAPServerIntegrity' 2)
Invoke-Control -ID 'DC-003' -Cat 'DomainController' -Sev 'CRITICAL' -Name 'LDAPS channel binding always required' -IsStrict $true -StrictWhy 'old LDAPS clients cannot send channel binding tokens; check event 3039 first' -Ref 'CIS L1 | CVE-2017-8563' -Desc 'Stops relay to LDAPS.' -Reg @(RegV "$ntds\Parameters" 'LdapEnforceChannelBinding' 2)
Invoke-Control -ID 'DC-004' -Cat 'DomainController' -Sev 'HIGH' -Name 'KDC default excludes RC4 and DES' -IsStrict $true -StrictWhy 'accounts that depend on RC4 stop working; check events KDCSVC 201-209 first' -Ref 'CVE-2026-20833 | KB5073381' `
    -Desc 'When the value is not set, Windows uses AES only since the 2026 updates. An old explicit value with RC4 overrides that and is reported here.' `
    -Reg @(RegV 'HKLM\SYSTEM\CurrentControlSet\Services\KDC' 'DefaultDomainSupportedEncTypes' 24 -Ok { param($v) ($null -eq $v) -or ((($v -band 0x7) -eq 0) -and (($v -band 0x18) -ne 0)) })
Invoke-Control -ID 'DC-005' -Cat 'DomainController' -Sev 'MEDIUM' -Name 'Audit NTLM authentication in the domain' -Ref 'MITRE T1550.002' -Desc 'Event 8004 in Microsoft-Windows-NTLM/Operational. Nothing is blocked.' -Reg @(RegV "HKLM\SYSTEM\CurrentControlSet\Services\Netlogon\Parameters" 'AuditNTLMInDomain' 7)
Invoke-Control -ID 'DC-006' -Cat 'DomainController' -Sev 'HIGH' -Name 'krbtgt password changed within 180 days' -AuditOnly -Ref 'MITRE T1558.001' -Desc 'An old krbtgt hash keeps a Golden Ticket valid. Change it twice with at least 10 hours in between.' -Fix 'Reset krbtgt twice, checking replication between the resets' `
    -Check { $n = Get-KrbtgtAgeDays; $script:Detail = "password age: $n days"; $n -le 180 }
Invoke-Control -ID 'DC-007' -Cat 'DomainController' -Sev 'HIGH' -Name 'Ordinary users cannot add computers to the domain' -AuditOnly -Ref 'MITRE T1136.002' -Desc 'ms-DS-MachineAccountQuota above 0 supplies the computer account that many relay and delegation attacks need. This is a domain-wide attribute, so it is not changed here.' -Fix "Set-ADDomain -Identity <domain> -Replace @{'ms-DS-MachineAccountQuota'=0}" `
    -Check { $q = Get-MachineAccountQuota; $script:Detail = "quota=$q"; $q -eq 0 }
}

# ===========================================================
# SECTION 9: FINISH AND REPORT
# ===========================================================
Write-Phase 'REPORT'
$backupNote = 'none (no changes)'
if ($script:BackupData) {
    if ($script:BackupData.controls.Count) {
        $script:BackupData._state = 'complete'
        try { Save-BackupFile $BackupPath $script:BackupData } catch { Write-Err "Backup status not updated: $($_.Exception.Message)" }
        $backupNote = $BackupPath
    } else { Remove-Item -LiteralPath $BackupPath -Force -ErrorAction SilentlyContinue }
}

$all  = @($script:Checks)
$pass = @($all | Where-Object { $_.Compliant -eq $true }).Count
$fails = @($all | Where-Object { $_.Compliant -eq $false })
$opt  = @($all | Where-Object { $_.Status -eq 'Optional' })
$na   = @($all | Where-Object { $null -eq $_.Compliant }).Count - $opt.Count
$applicable = $pass + $fails.Count
$pct = 0; if ($applicable) { $pct = [int][Math]::Floor($pass / $applicable * 100) }
$sev = @{}; foreach ($s in 'CRITICAL','HIGH','MEDIUM','LOW') { $sev[$s] = @($fails | Where-Object { $_.Severity -eq $s }).Count }
$strictOpen = @($fails | Where-Object { $_.Status -eq 'NeedsStrict' }).Count
$manual     = @($fails | Where-Object { $_.Status -eq 'ManualAction' }).Count
$notVerified= @($fails | Where-Object { $_.Status -eq 'Applied-NotVerified' }).Count
$errors     = @($fails | Where-Object { $_.Status -eq 'CheckError' }).Count
$dur = ((Get-Date) - $script:StartTime).ToString("m'm 's's'")
$E = { param($t) ConvertTo-Html2 $t }

$gc = '#ff2d55'; if ($pct -ge 60) { $gc = '#ff6b00' }; if ($pct -ge 80) { $gc = '#00ff88' }
$sevClr = @{ CRITICAL='#ff2d55'; HIGH='#ff6b00'; MEDIUM='#b8860b'; LOW='#1a7a44' }
$order  = @{ CRITICAL=0; HIGH=1; MEDIUM=2; LOW=3 }
$mono = "font-family:'JetBrains Mono',Consolas,monospace"

$catRows = (@($all | Group-Object Category) | ForEach-Object {
    $p = @($_.Group | Where-Object { $_.Compliant -eq $true }).Count; $f = @($_.Group | Where-Object { $_.Compliant -eq $false }).Count
    $q = 0; if ($p + $f) { $q = [int][Math]::Floor($p / ($p + $f) * 100) }
    $clr = '#ff6b00'; if ($q -ge 60) { $clr = '#ffd60a' }; if ($q -ge 90) { $clr = '#00ff88' }
    $qt = "$q%"; if (-not ($p + $f)) { $qt = 'n/a'; $clr = '#8b949e' }
    "<tr><td style=`"$mono;color:#a5d6ff;font-size:11px`">$(& $E $_.Name)</td><td style='color:#00ff88'>$p</td><td style='color:#ff6b00'>$f</td><td><div style='background:#0d1117;border:1px solid #21262d;border-radius:3px;height:6px;width:120px;overflow:hidden'><div style='background:$clr;height:6px;width:$q%'></div></div></td><td style=`"$mono;color:$clr;font-size:11px`">$qt</td></tr>"
}) -join "`n"

$sorted = $all | Sort-Object @{ e = { if ($_.Status -eq 'Optional') { 0.5 } elseif ($null -eq $_.Compliant) { 2 } elseif ($_.Compliant) { 1 } else { 0 } } }, @{ e = { $order[$_.Severity] } }, ID
$rows = (@($sorted) | ForEach-Object {
    $t = 'FAIL'; $clr = '#ff6b00'
    if ($_.Status -eq 'Optional') { $t = 'OPTIONAL'; $clr = '#58a6ff' } elseif ($null -eq $_.Compliant) { $t = 'N/A'; $clr = '#8b949e' } elseif ($_.Compliant) { $t = 'PASS'; $clr = '#00ff88' }
    $sc = switch ($_.Status) { { $_ -in @('Applied+Verified','AlreadyCompliant') } { '#00ff88' } { $_ -in @('PendingReboot','Applied-NotVerified','NeedsStrict','WouldApply','ManualAction') } { '#ffd60a' } { $_ -in @('FAILED','CheckError') } { '#ff2d55' } default { '#8b949e' } }
    $tag = ''; if ($_.Strict) { $tag = " <span class='badge' style='background:#5a3e8e'>STRICT</span>" }
    $rb = 'No'; if ($_.Reboot) { $rb = 'Yes' }
    "<tr><td style=`"$mono;color:#8b949e;font-size:11px;white-space:nowrap`">$($_.ID)</td><td><span class='badge' style='background:$($sevClr[$_.Severity])'>$($_.Severity)</span></td><td style=`"$mono;color:#a5d6ff;font-size:11px`">$($_.Category)</td><td style='font-size:13px'>$(& $E $_.Name)$tag</td><td style='color:#c9d1d9;font-size:12px;max-width:300px'>$(& $E $_.Description)</td><td><span style=`"$mono;color:$clr;font-weight:700;font-size:12px`">$t</span></td><td style=`"$mono;color:$sc;font-size:11px`">$(& $E $_.Status)</td><td style=`"$mono;color:#b0bec5;font-size:11px;min-width:230px;max-width:280px;word-break:break-word`">$(& $E $_.Note)</td><td style=`"$mono;color:#8b949e;font-size:11px;max-width:150px`">$(& $E $_.Reference)</td><td><span class='rem-code' style='font-size:11px'>$(& $E $_.Remediation)</span></td><td style=`"$mono;font-size:11px`">$rb</td></tr>"
}) -join "`n"

$sections = [ordered]@{ 'Network' = $SkipNetworkHardening; 'Credentials' = $SkipCredentialProtection; 'PowerShell' = $SkipPowerShell; 'Audit policy' = $SkipAuditPolicy; 'Accounts' = $SkipAccounts; 'Defender' = $SkipDefender; 'System' = $false; 'Domain controller' = ($hi.Role -ne 'DC') }
$secRows = (@($sections.Keys) | ForEach-Object { if ($sections[$_]) { "<div>$_ <span style='color:#8b949e'>[not run]</span></div>" } else { "<div>$_ <span style='color:#00ff88'>[checked]</span></div>" } }) -join ''

$alerts = ''
if ($Only.Count)     { $alerts += "<div class='alert-box warn'>Partial run: only $(& $E ($Only -join ', ')). The score covers these controls only.</div>" }
if ($sev.CRITICAL)   { $alerts += "<div class='alert-box'>$($sev.CRITICAL) CRITICAL check(s) failed</div>" }
if ($script:Counters.Failed -or $notVerified -or $errors) { $alerts += "<div class='alert-box'>$($script:Counters.Failed) change(s) failed, $notVerified applied but not confirmed, $errors check(s) could not be read</div>" }
if ($strictOpen)     { $alerts += "<div class='alert-box warn'>$strictOpen control(s) need -Strict. Read their notes, then apply them one at a time with -Only.</div>" }
if ($manual)         { $alerts += "<div class='alert-box warn'>$manual finding(s) need manual action. The script reports them but does not change them.</div>" }
# Disk encryption gets its own panel: a recommendation, never a finding.
$encPanel = ''
$enc = @($all | Where-Object { $_.ID -eq 'SYS-028' })
if ($enc.Count -and $enc[0].Compliant -ne $true) {
    $tip = { param($clr, $badge, $title, $text) "<div style='border:2px solid $clr;border-radius:8px;background:#0d1520;padding:16px 20px;margin-bottom:16px'><div style='font-size:16px;font-weight:600;color:#e6edf3;margin-bottom:6px'><span class='badge' style='background:$clr;color:#0a0d10;font-size:11px;margin-right:10px'>$badge</span>$title</div><div style='font-size:14px;color:#c9d1d9;line-height:1.6'>$text</div></div>" }
    if ($fde) {
        $encPanel = & $tip '#00ff88' 'ENCRYPTED' "System drive: $fde full-disk encryption detected" "BitLocker is <b>not needed</b>. Do not turn it on for the same drive. The script sees that $fde starts before Windows; check in $fde itself that encryption has finished. Before a Windows feature update or a Secure Boot change, update $fde and make a Rescue Disk."
    } elseif ($enc[0].Status -eq 'Optional') {
        $encPanel = & $tip '#58a6ff' 'OPTIONAL' 'Recommendation: encrypt the system drive with BitLocker' 'BitLocker is off and no other full-disk encryption was detected. Anyone who takes this computer or its disk can read the files.<br><b>Skip this</b> if VeraCrypt or another product already encrypts the whole system drive. Do not use two products on one drive. Save the recovery key outside this computer before you start. This item does not affect the score.'
    } else {
        $encPanel = & $tip '#8b949e' 'NOT CHECKED' 'Disk encryption' "The state could not be read: $(& $E $enc[0].Note). Encryption of the system drive with BitLocker or another full-disk product is recommended, but optional."
    }
}
$rollbackCmd = 'not needed'; if ($backupNote -eq $BackupPath) { $rollbackCmd = ".\ZavetSec-Harden.ps1 -Mode Rollback -BackupPath `"$BackupPath`"" }

$html = @"
<!DOCTYPE html>
<html lang="en"><head><meta charset="UTF-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>ZavetSec-Harden // $(& $E $env:COMPUTERNAME)</title><style>
$($script:ReportCss)
</style></head><body><div class="wrap">
<header><div class="logo-block"><div class="logo-name">ZavetSec</div><div class="logo-title"><span>Harden</span> <span style="font-size:13px;color:#8b949e;font-weight:400">v$($script:Version)</span></div>
<div class="header-meta">Host: $(& $E $env:COMPUTERNAME) // $(& $E $hi.Caption) build $($hi.Build).$($hi.Ubr) // Role: $($hi.Role) // Profile: $(& $E $DeviceProfile) // $($script:StartTime.ToString('yyyy-MM-dd HH:mm:ss')) // $dur</div></div>
<div class="header-right">$($script:LangSwitch)<div class="brand">$(& $E $modeText)</div><div>Strict: $([bool]$Strict)</div></div></header>
<div class="main">
<div class="sec-hdr"><span class="sec-num">01</span> Overview</div>
<div class="score-panel"><div class="gauge"><svg viewBox="0 0 36 36" style="width:150px;height:150px;transform:rotate(-90deg)"><circle cx="18" cy="18" r="15.9155" fill="none" stroke="#1c2128" stroke-width="3"/><circle cx="18" cy="18" r="15.9155" fill="none" stroke-width="3" style="stroke:$gc;stroke-dasharray:$pct $(100 - $pct)"/></svg><div class="gauge-pct" style="color:$gc">$pct%<br><span class="gauge-sub">compliant</span></div></div>
<div class="score-info"><div class="score-label">Compliance with this baseline</div><div class="score-big" style="color:$gc">$pass<span style="font-size:24px;color:#8b949e"> / $applicable</span></div><div class="score-sub">applicable checks passed. The score counts settings; it does not measure resistance to attack.</div></div><div style="flex:1"></div>
<div class="sev-grid"><div class="sev-row"><span>CRITICAL</span><span class="sev-val" style="color:#ff2d55">$($sev.CRITICAL)</span></div><div class="sev-row"><span>HIGH</span><span class="sev-val" style="color:#ff6b00">$($sev.HIGH)</span></div><div class="sev-row"><span>MEDIUM</span><span class="sev-val" style="color:#ffd60a">$($sev.MEDIUM)</span></div><div class="sev-row"><span>LOW</span><span class="sev-val" style="color:#00ff88">$($sev.LOW)</span></div></div></div>
$encPanel
$alerts
<div class="sec-hdr"><span class="sec-num">02</span> Categories</div>
<div class="grid2"><div class="panel"><div class="panel-title">By category</div><table class="tbl"><thead><tr><th>Category</th><th>Pass</th><th>Fail</th><th></th><th>%</th></tr></thead><tbody>$catRows</tbody></table></div>
<div class="panel"><div class="panel-title">Run</div><div style="$mono;font-size:11px;color:#c9d1d9;line-height:2">$secRows
<div style="margin-top:8px">Applied: $($script:Counters.Applied) | Failed: $($script:Counters.Failed) | Optional: $($opt.Count) | N/A: $na</div><div style="word-break:break-all">Backup: $(& $E $backupNote)</div><div style="word-break:break-all">Rollback: $(& $E $rollbackCmd)</div></div></div></div>
<div class="sec-hdr"><span class="sec-num">03</span> All checks ($($all.Count))</div>
<div class="search-bar"><input type="text" id="sb" placeholder="Filter by ID, name, category, severity..." oninput="ft()"><button class="fbtn" id="btn-fail" onclick="sf('FAIL')">FAIL only</button><button class="fbtn" onclick="sf('critical')">CRITICAL</button><button class="fbtn" onclick="sf('high')">HIGH</button><button class="fbtn" onclick="sf('NeedsStrict')">Strict</button><button class="fbtn" onclick="sf('ManualAction')">Manual</button><button class="fbtn" onclick="sf('Optional')">Optional</button><button class="fbtn" onclick="sf('')">Clear</button></div>
<div style="overflow-x:auto"><table id="ft"><thead><tr><th>ID</th><th>Severity</th><th>Category</th><th>Check</th><th>Description</th><th>Result</th><th>Status</th><th>Current state</th><th>Reference</th><th>Manual fix</th><th>Reboot</th></tr></thead><tbody id="ftb">
$rows
</tbody></table></div></div>
<footer>ZavetSec-Harden v$($script:Version) // github.com/zavetsec // $(& $E $env:COMPUTERNAME) // CONFIDENTIAL</footer></div>
<script>
var failOnly = false;
function ft() {
  var q = document.getElementById('sb').value.toLowerCase();
  var rows = document.getElementById('ftb').getElementsByTagName('tr');
  for (var i = 0; i < rows.length; i++) {
    var cells = rows[i].getElementsByTagName('td');
    if (cells.length === 0) { rows[i].style.display = ''; continue; }
    var resultCell = cells[5] ? cells[5].textContent.trim() : '';
    var isFail = resultCell === 'FAIL';
    var matchText = q === '' || (rows[i].zsFind || rows[i].textContent.toLowerCase()).indexOf(q) > -1;
    var show = matchText && (!failOnly || isFail);
    rows[i].style.display = show ? '' : 'none';
  }
}
function sf(v) {
  var btns = document.querySelectorAll('.fbtn');
  for (var b = 0; b < btns.length; b++) { btns[b].classList.remove('active'); }
  if (v === 'FAIL') {
    failOnly = !failOnly;
    document.getElementById('sb').value = '';
    if (failOnly) { document.getElementById('btn-fail').classList.add('active'); }
  } else {
    failOnly = false;
    document.getElementById('sb').value = v;
  }
  ft();
}
$($script:ReportLang)
</script></body></html>
"@
$OutputPath = Save-Report $OutputPath $html

Write-Host ''
Write-Host "  Compliance : $pct%  ($pass of $applicable applicable checks, $na N/A)" -ForegroundColor White
Write-Host "  Failed     : CRITICAL $($sev.CRITICAL) | HIGH $($sev.HIGH) | MEDIUM $($sev.MEDIUM) | LOW $($sev.LOW)" -ForegroundColor Yellow
if ($strictOpen) { Write-Host "  Need -Strict: $strictOpen    Manual action: $manual" -ForegroundColor Yellow } elseif ($manual) { Write-Host "  Manual action: $manual" -ForegroundColor Yellow }
foreach ($o in $opt) { Write-Host "  Optional   : $($o.ID) $($o.Name) - not set, not scored" -ForegroundColor Cyan }
if ($fde) { Write-Host "  Encryption : $fde on the system drive; BitLocker is not needed" -ForegroundColor Green }
if ($script:IsApply) {
    $clr = 'Cyan'; if ($script:Counters.Failed) { $clr = 'Red' }
    Write-Host "  Applied    : $($script:Counters.Applied)    Failed: $($script:Counters.Failed)    Not confirmed: $notVerified" -ForegroundColor $clr
    Write-Host "  Backup     : $backupNote" -ForegroundColor Cyan
}
Write-Host "  Report     : $OutputPath" -ForegroundColor Cyan
if ($script:Counters.Reboot) { Write-Host "  [!] $($script:Counters.Reboot) change(s) need a REBOOT to take effect." -ForegroundColor Yellow }

if (-not $NonInteractive) {
    Write-Host '  Open the report? [Y/N]: ' -ForegroundColor Yellow -NoNewline
    if ((Read-Answer) -match '^[Yy]') { Start-Process $OutputPath }
}
if ($script:Counters.Failed -or $errors) { exit 3 }
if ($script:Counters.Reboot)             { exit 3010 }
if ($fails.Count)                        { exit 2 }
exit 0
