#Requires -Version 5.1
<#
.SYNOPSIS
    ZavetSec WindowsDefaults - reset the settings managed by ZavetSec-Harden to Windows defaults.
.DESCRIPTION
    Use it only when no hardening backup exists. "ZavetSec-Harden -Mode Rollback" is more
    exact, because it returns the values this machine really had.

    The reset returns what Microsoft ships for this role and build. It does NOT bring back
    components that current Windows no longer installs: SMBv1 and PowerShell 2.0 stay off.
    It does not switch off the firewall, NLA for RDP, or Defender scanning either.

    Before the first change the current state is saved to HardeningBackup_<time>_before-defaults.json.
    Restore it with: ZavetSec-Harden.ps1 -Mode Rollback -BackupPath <file>
.PARAMETER SkipAuditPolicy
    Leave the audit policy alone.
.PARAMETER NonInteractive
    No prompts.
.NOTES
    ZavetSec | https://github.com/zavetsec | MIT License | Version 1.5.4
    Exit code: 0 = done   1 = could not run   3 = some items failed   3010 = done, reboot required
#>
[CmdletBinding(SupportsShouldProcess)]
param(
    [string]$OutputPath = '',
    [string]$BackupPath = '',
    [switch]$SkipAuditPolicy,
    [switch]$NonInteractive
)
$script:WhatIfRun = [bool]$WhatIfPreference
$WhatIfPreference = $false
Set-StrictMode -Off
$ErrorActionPreference = 'Stop'
$script:Version   = '1.5.4'
$script:StartTime = Get-Date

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
# REGION: START
# ===========================================================
Write-Host ''
Write-Host "  ZavetSec WindowsDefaults v$($script:Version)  --  removes hardening" -ForegroundColor Yellow
if ([Environment]::Is64BitOperatingSystem -and -not [Environment]::Is64BitProcess) { Write-Err 'Start 64-bit PowerShell.'; exit 1 }
if (-not (Test-IsAdmin) -and -not $script:WhatIfRun) { Write-Err 'Administrator rights are required.'; Wait-Enter; exit 1 }
try { $hi = Get-HostInfo } catch { Write-Err "Cannot identify this system: $($_.Exception.Message)"; exit 1 }
$isWs = ($hi.Role -eq 'Workstation'); $isDc = ($hi.Role -eq 'DC')
Write-Host "  System: $($hi.Caption) (build $($hi.Build)), role $($hi.Role)" -ForegroundColor Gray
$stamp = $script:StartTime.ToString('yyyyMMdd_HHmmss')
if (-not $BackupPath) { $BackupPath = Join-Path $PSScriptRoot "HardeningBackup_${stamp}_before-defaults.json" }
if (-not $OutputPath) { $OutputPath = Join-Path $PSScriptRoot "ZavetSecDefaults_$stamp.html" }
$BackupPath = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($BackupPath)
$OutputPath = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($OutputPath)

if (-not $NonInteractive -and -not $script:WhatIfRun) {
    Write-Host '  Prefer "ZavetSec-Harden -Mode Rollback" when a backup exists.' -ForegroundColor Yellow
    Write-Host '  Type YES to reset this system: ' -ForegroundColor Yellow -NoNewline
    if ((Read-Answer) -cne 'YES') { Write-Host '  Aborted.' -ForegroundColor Red; exit 0 }
}
$script:BackupData = [ordered]@{ _schema = 2; _version = $script:Version; _host = $env:COMPUTERNAME; _time = $script:StartTime.ToString('yyyy-MM-dd HH:mm:ss'); _profile = 'before-defaults'; _state = 'in progress'; controls = [ordered]@{} }
if (-not $script:WhatIfRun) {
    try { Save-BackupFile $BackupPath $script:BackupData } catch { Write-Err "Cannot write the backup file: $($_.Exception.Message). Nothing was changed."; exit 1 }
}

$script:Results = New-Object System.Collections.ArrayList
$script:Num = 0
function Reset-Item {
    # -Same returns $true when the item already has its default.
    param([string]$Cat, [string]$Name, [scriptblock]$Same, [scriptblock]$Ops, [scriptblock]$Do, $Ctx)
    $script:Num++; $id = 'DFLT-{0:000}' -f $script:Num; $st = 'OK'; $note = ''
    try {
        if (& $Same $Ctx) { $st = 'Unchanged' }
        elseif ($script:WhatIfRun) { $st = 'WouldReset' }
        else {
            $o = @(& $Ops $Ctx | Where-Object { $_ })
            if (-not $o.Count) { throw 'no undo information was produced; change refused' }
            $script:BackupData.controls[$id] = [object[]]$o
            Save-BackupFile $BackupPath $script:BackupData
            $null = & $Do $Ctx
            if (-not (& $Same $Ctx)) { $st = 'FAIL'; $note = 'the value did not change; a GPO or other software may control it' }
        }
    } catch {
        $note = $_.Exception.Message; $st = 'FAIL'
        if ($note -match '^SKIP:\s*(.*)$') { $st = 'Skipped'; $note = $Matches[1] }
    }
    if ($st -eq 'OK') { Write-Pass $Name } elseif ($st -eq 'FAIL') { Write-Err "$Name - $note" } elseif ($st -eq 'WouldReset') { Write-Host "  would reset: $Name" -ForegroundColor DarkCyan } else { Write-Info "$Name [$st] $note" }
    $null = $script:Results.Add([pscustomobject]@{ ID = $id; Category = $Cat; Name = $Name; Status = $st; Note = $note })
}
function Reset-Reg {
    # $List: name = $null (delete) or name = value (DWORD) or name = @(strings) (REG_MULTI_SZ)
    param([string]$Cat, [string]$Name, [string]$Path, [System.Collections.IDictionary]$List)
    Reset-Item $Cat $Name -Ctx @{ P = $Path; L = $List } -Same {
        param($x)
        foreach ($n in $x.L.Keys) {
            $s = Get-RegState $x.P $n; $w = $x.L[$n]
            if ($null -eq $w) { if ($s.Exists) { return $false } }
            elseif ($w -is [array]) { if (-not $s.Exists -or (@($s.Value) -join '|') -ne ($w -join '|')) { return $false } }
            elseif (-not $s.Exists -or $s.Value -ne $w) { return $false }
        }
        return $true
    } -Ops { param($x) foreach ($n in $x.L.Keys) { New-RegOp $x.P $n } } -Do {
        param($x)
        foreach ($n in $x.L.Keys) {
            $w = $x.L[$n]
            if ($null -eq $w) { Remove-RegValue $x.P $n }
            elseif ($w -is [array]) { Set-RegValue $x.P $n $w 'MultiString' }
            else { Set-RegValue $x.P $n $w 'DWord' }
        }
    }
}

$cs = 'HKLM\SYSTEM\CurrentControlSet'; $pol = 'HKLM\SOFTWARE\Policies\Microsoft'; $cv = 'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion'

Write-Phase 'NETWORK'
Reset-Reg 'Network' 'LLMNR, mDNS, DoH policy' "$pol\Windows NT\DNSClient" ([ordered]@{ EnableMulticast=$null; EnableMDNS=$null; DoHPolicy=$null })
Reset-Reg 'Network' 'WPAD' "$cv\Internet Settings\WinHttp" ([ordered]@{ DisableWpad=$null })
if ((Get-ServiceState 'WinHttpAutoProxySvc').Start -eq 'Disabled') { Reset-Reg 'Network' 'WinHttpAutoProxySvc start type (disabled by v1.4)' "$cs\Services\WinHttpAutoProxySvc" ([ordered]@{ Start=3 }) }
$sign = $null; if ($isDc) { $sign = 1 }
if ($isDc) { $pipes = [string[]]@('netlogon','samr','lsarpc') } else { $pipes = [string[]]@() }
Reset-Reg 'Network' 'SMB server signing, null-session lists (SMBv1 stays off)' "$cs\Services\LanmanServer\Parameters" ([ordered]@{ RequireSecuritySignature=$sign; NullSessionPipes=$pipes; RestrictNullSessAccess=1 })
Reset-Reg 'Network' 'SMB client signing' "$cs\Services\LanmanWorkstation\Parameters" ([ordered]@{ RequireSecuritySignature=$null })
Reset-Reg 'Network' 'SMB guest logons policy' "$pol\Windows\LanmanWorkstation" ([ordered]@{ AllowInsecureGuestAuth=$null })
Reset-Reg 'Network' 'Hardened UNC paths' "$pol\Windows\NetworkProvider\HardenedPaths" ([ordered]@{ '\\*\NETLOGON'=$null; '\\*\SYSVOL'=$null })
foreach ($i in (Get-RegSubKeys "$cs\Services\NetBT\Parameters\Interfaces")) { Reset-Reg 'Network' "NetBIOS on $i" "$cs\Services\NetBT\Parameters\Interfaces\$i" ([ordered]@{ NetbiosOptions=0 }) }
Reset-Reg 'Network' 'LMHOSTS lookup' "$cs\Services\NetBT\Parameters" ([ordered]@{ EnableLMHOSTS=1 })
Reset-Reg 'Network' 'IPv4 source routing, ICMP redirects' "$cs\Services\Tcpip\Parameters" ([ordered]@{ DisableIPSourceRouting=$null; EnableICMPRedirect=1 })
Reset-Reg 'Network' 'IPv6 source routing' "$cs\Services\Tcpip6\Parameters" ([ordered]@{ DisableIPSourceRouting=$null })
$rrStart = 'Automatic'; if ($isWs) { $rrStart = 'Disabled' }
Reset-Item 'Network' "Remote Registry service: $rrStart" -Ctx $rrStart -Same { param($x) $s = Get-ServiceState 'RemoteRegistry'; (-not $s.Exists) -or $s.Start -eq $x } -Ops { New-ServiceOp 'RemoteRegistry' } -Do { param($x) Set-ServiceState 'RemoteRegistry' $x '' }

Write-Phase 'CREDENTIALS'
Reset-Reg 'Credentials' 'LSA settings' "$cs\Control\Lsa" ([ordered]@{ RestrictAnonymousSAM=1; RestrictAnonymous=0; RestrictRemoteSAM=$null; NoLMHash=1; LmCompatibilityLevel=$null; RunAsPPL=$null; LsaCfgFlags=$null; SCENoApplyLegacyAuditPolicy=$null })
Reset-Reg 'Credentials' 'NTLM settings' "$cs\Control\Lsa\MSV1_0" ([ordered]@{ NTLMMinClientSec=536870912; NTLMMinServerSec=536870912; AuditReceivingNTLMTraffic=$null; RestrictReceivingNTLMTraffic=$null; RestrictSendingNTLMTraffic=$null; allownullsessionfallback=$null; BlockNtlmv1SSO=$null })
Reset-Reg 'Credentials' 'WDigest override' "$cs\Control\SecurityProviders\WDigest" ([ordered]@{ UseLogonCredential=$null })
Reset-Reg 'Credentials' 'Credential Guard and memory integrity policy' "$pol\Windows\DeviceGuard" ([ordered]@{ EnableVirtualizationBasedSecurity=$null; RequirePlatformSecurityFeatures=$null; HypervisorEnforcedCodeIntegrity=$null; HVCIMATRequired=$null; LsaCfgFlags=$null })
Reset-Reg 'Credentials' 'CredSSP policy' "$cv\Policies\System\CredSSP\Parameters" ([ordered]@{ AllowEncryptionOracle=$null })
Reset-Reg 'Credentials' 'Kerberos encryption types' "$cv\Policies\System\Kerberos\Parameters" ([ordered]@{ SupportedEncryptionTypes=$null })
Reset-Reg 'Credentials' 'Remote Credential Guard policy' "$pol\Windows\CredentialsDelegation" ([ordered]@{ AllowProtectedCreds=$null })
Reset-Reg 'Credentials' 'Netlogon secure channel' "$cs\Services\Netlogon\Parameters" ([ordered]@{ RequireSignOrSeal=1; SealSecureChannel=1; SignSecureChannel=1; RequireStrongKey=1; DisablePasswordChange=0; AuditNTLMInDomain=$null })

Write-Phase 'POWERSHELL'
$ps = "$pol\Windows\PowerShell"
Reset-Reg 'PowerShell' 'Script Block Logging' "$ps\ScriptBlockLogging" ([ordered]@{ EnableScriptBlockLogging=$null; EnableScriptBlockInvocationLogging=$null })
Reset-Reg 'PowerShell' 'Module Logging' "$ps\ModuleLogging" ([ordered]@{ EnableModuleLogging=$null })
Reset-Reg 'PowerShell' 'Module Logging list' "$ps\ModuleLogging\ModuleNames" ([ordered]@{ '*'=$null })
Reset-Reg 'PowerShell' 'Transcription (existing files are kept)' "$ps\Transcription" ([ordered]@{ EnableTranscripting=$null; EnableInvocationHeader=$null; OutputDirectory=$null })
Reset-Reg 'PowerShell' 'Execution policy' $ps ([ordered]@{ EnableScripts=$null; ExecutionPolicy=$null })

if (-not $SkipAuditPolicy) {
    Write-Phase 'AUDIT POLICY'
    # Shipped defaults are not "everything off". 1 = success, 2 = failure, 3 = both.
    $def = @{ '9210'=1; '9212'=3; '9214'=3; '9215'=3; '9216'=1; '9217'=1; '921B'=1; '9243'=3; '922F'=1; '9230'=1; '9235'=1; '9237'=1 }
    if ($isWs) { $def['9215'] = 1 }
    if ($isDc) { $def['9236'] = 1; $def['923B'] = 1; $def['923F'] = 1; $def['9240'] = 1; $def['9242'] = 1 }
    foreach ($c in '922B','922C','9223','9215','9216','9217','921B','9242','9240','923F','9235','9237','922F','9230','9212','9211','921D','921E','9228','9227','9245','922D','922E','9210','9214','9226','9244','9243','9248','9249','9224','921C','9232','9234','9231','9236','923A','923B','923C') {
        $g = "{0CCE$c-69AE-11D9-BED3-505054503030}"; $w = 0; if ($def.ContainsKey($c)) { $w = $def[$c] }
        Reset-Item 'AuditPolicy' "Audit subcategory $g = $w" -Ctx @{ G = $g; W = $w } -Same { param($x) (Get-AuditValue $x.G) -eq $x.W } -Ops { param($x) New-AuditOp $x.G } -Do { param($x) Set-AuditValue $x.G $x.W }
    }
    Reset-Reg 'AuditPolicy' 'Command line in 4688' "$cv\Policies\System\Audit" ([ordered]@{ ProcessCreationIncludeCmdLine_Enabled=$null })
}

Write-Phase 'ACCOUNTS'
if (-not $isDc) {
    $cx = 1; if ($isWs) { $cx = 0 }
    $acct = [ordered]@{ LockoutBadCount=0; MinimumPasswordLength=0; PasswordComplexity=$cx; PasswordHistorySize=0 }
    if ($hi.Build -ge 22621) { $acct = [ordered]@{ LockoutBadCount=10; LockoutDuration=10; ResetLockoutCount=10; MinimumPasswordLength=0; PasswordComplexity=$cx; PasswordHistorySize=0 } }
    Reset-Item 'Accounts' 'Local password and lockout policy' -Ctx $acct -Same { param($x) foreach ($k in $x.Keys) { if ([string](Get-SecValue 'System Access' $k) -ne [string]$x[$k]) { return $false } }; $true } -Ops { New-SecOp 'System Access' @('LockoutBadCount','LockoutDuration','ResetLockoutCount','MinimumPasswordLength','PasswordComplexity','PasswordHistorySize') } -Do { param($x) Set-SecValues 'System Access' $x }
    foreach ($r in @(@{ K='SeDenyNetworkLogonRight'; S='*S-1-5-114' }, @{ K='SeDenyRemoteInteractiveLogonRight'; S='*S-1-5-113' })) {
        Reset-Item 'Accounts' "$($r.K): remove local accounts" -Ctx $r -Same { param($x) @(([string](Get-SecValue 'Privilege Rights' $x.K)).Split(',') | Where-Object { $_.Trim() -eq $x.S }).Count -eq 0 } -Ops { param($x) New-SecOp 'Privilege Rights' @($x.K) } `
            -Do { param($x) Set-SecValues 'Privilege Rights' @{ $x.K = (@(([string](Get-SecValue 'Privilege Rights' $x.K)).Split(',') | Where-Object { $_.Trim() -and $_.Trim() -ne $x.S }) -join ',') } }
    }
}

Write-Phase 'MICROSOFT DEFENDER'
$mp = Get-DefenderState
if ($mp -and $mp.Active) {
    # Policy values override Set-MpPreference, so they go first.
    $mpPol = 'HKLM\SOFTWARE\Policies\Microsoft\Windows Defender'
    Reset-Reg 'Defender' 'Policy: PUA' $mpPol ([ordered]@{ PUAProtection=$null })
    Reset-Reg 'Defender' 'Policy: engine' "$mpPol\MpEngine" ([ordered]@{ MpEnablePus=$null; MpCloudBlockLevel=$null })
    Reset-Reg 'Defender' 'Policy: cloud protection' "$mpPol\Spynet" ([ordered]@{ SpynetReporting=$null })
    Reset-Reg 'Defender' 'Policy: network protection' "$mpPol\Windows Defender Exploit Guard\Network Protection" ([ordered]@{ EnableNetworkProtection=$null })
    Reset-Reg 'Defender' 'Policy: real-time protection' "$mpPol\Real-Time Protection" ([ordered]@{ DisableRealtimeMonitoring=$null; DisableBehaviorMonitoring=$null; DisableIOAVProtection=$null; DisableScriptScanning=$null })
    $want = [ordered]@{ MAPSReporting=2; CloudBlockLevel=0; PUAProtection=0; EnableNetworkProtection=0 }
    Reset-Item 'Defender' 'Cloud level, PUA, network protection' -Ctx $want -Same { param($x) $s = Get-DefenderState; foreach ($k in $x.Keys) { if ($s.Pref[$k] -ne $x[$k]) { return $false } }; $true } -Ops { param($x) $s = Get-DefenderState; foreach ($k in $x.Keys) { New-PrefOp $k $s.Pref[$k] } } -Do { param($x) foreach ($k in $x.Keys) { Set-DefenderPref $k $x[$k] } }
    $ids = '56a863a9-875e-4185-98a7-b882c64b5ce5','e6db77e5-3df2-4cf1-b95a-636979351e5b','9e6c4e1f-7d60-472f-ba1a-a39ef669e4b2','7674ba52-37eb-4a4f-a9a1-f0f9a1619a2c','d4f940ab-401b-4efc-aadc-ad5f3c50688a','be9ba2d9-53ea-4cdc-84e5-9b1eeee46550','5beb7efe-fd9a-4556-801d-275e5ffc04cc','d3e037e1-3eb8-44c8-a917-57927947596d','3b576869-a4ec-4529-8536-b80a7769e899','75668c1f-73b5-4cf0-bb93-3ecf5cb7cc84','26190899-1602-49e8-8b27-eb1d0a1ce869','33ddedf1-c6e0-47cb-833e-de6133960387','b2b3f03d-6a65-4f7b-a9c7-1c7ef74a9ba4','c0033c00-d16d-4114-a5a0-dc9b3a7d2ceb','c1db55ab-c21a-4637-bb3f-a12568109d35','92e97fa1-2edf-4476-bdd6-9dd0b4dddc7b','a8f5898e-1dc8-49a9-9878-85004b8a61e6','d1e49aac-8f56-4280-b9ba-993a6d77406c','01443614-cd74-433a-b99e-2ecdc07bfc25'
    Reset-Item 'Defender' 'Attack surface reduction rules' -Ctx $ids -Same { param($x) $s = Get-DefenderState; -not @($x | Where-Object { $s.Asr.ContainsKey($_) }).Count } -Ops { param($x) $s = Get-DefenderState; foreach ($i in $x) { if ($s.Asr.ContainsKey($i)) { New-AsrOp $i $s.Asr[$i] } } } -Do { param($x) $s = Get-DefenderState; foreach ($i in $x) { if ($s.Asr.ContainsKey($i)) { Set-AsrRule $i -1 } } }
} else { Write-Info 'Defender is not the active antivirus; nothing to reset' }

Write-Phase 'SYSTEM'
Reset-Reg 'System' 'UAC and session lock' "$cv\Policies\System" ([ordered]@{ EnableLUA=1; ConsentPromptBehaviorAdmin=5; ConsentPromptBehaviorUser=3; PromptOnSecureDesktop=1; FilterAdministratorToken=$null; LocalAccountTokenFilterPolicy=$null; InactivityTimeoutSecs=$null })
Reset-Reg 'System' 'AutoRun' "$cv\Policies\Explorer" ([ordered]@{ NoDriveTypeAutoRun=$null; NoAutorun=$null })
Reset-Reg 'System' 'AutoPlay' "$pol\Windows\Explorer" ([ordered]@{ NoAutoplayfornonVolume=$null; NoAutorun=$null })
Reset-Reg 'System' 'RDP listener (NLA stays required)' "$cs\Control\Terminal Server\WinStations\RDP-Tcp" ([ordered]@{ UserAuthentication=1; SecurityLayer=2; MinEncryptionLevel=2; UserAuthenticationRequired=$null })
Reset-Reg 'System' 'RDP policy' "$pol\Windows NT\Terminal Services" ([ordered]@{ UserAuthentication=$null; SecurityLayer=$null; MinEncryptionLevel=$null; fEncryptRPCTraffic=$null })
$dep = 'OptOut'; if ($isWs) { $dep = 'OptIn' }
Reset-Item 'System' "DEP: $dep" -Ctx $dep -Same { param($x) (Get-DepPolicy) -eq $x } -Ops { New-DepOp } -Do { param($x) Set-DepPolicy $x }
foreach ($l in @(@('Security',20971520), @('System',20971520), @('Application',20971520), @('Microsoft-Windows-PowerShell/Operational',15728640), @('Microsoft-Windows-NTLM/Operational',1052672))) {
    Reset-Item 'System' "Log size: $($l[0])" -Ctx $l -Same { param($x) $s = Get-LogState $x[0]; $s.Size -eq $x[1] -and $s.Mode -eq 'Circular' } -Ops { param($x) New-LogOp $x[0] } -Do { param($x) Set-LogState $x[0] $x[1] 'Circular' $true }
}
foreach ($n in 'Domain','Private','Public') {
    Reset-Item 'System' "Firewall $n (stays on)" -Ctx $n -Same { param($x) $f = Get-FirewallState 'PersistentStore' | Where-Object { $_.Name -eq $x }; $f.Enabled -eq 'True' -and $f.DefaultInboundAction -ne 'Allow' -and $f.LogBlocked -ne 'True' -and [long]$f.LogMaxSizeKilobytes -le 4096 } `
        -Ops { param($x) New-FirewallOp @('Enabled','DefaultInboundAction','LogBlocked','LogMaxSizeKilobytes') | Where-Object { $_.name -eq $x } } -Do { param($x) Set-FirewallState $x @{ Enabled='True'; DefaultInboundAction='NotConfigured'; LogBlocked='False'; LogMaxSizeKilobytes=4096 } }
}
Reset-Item 'System' 'Print Spooler: automatic, running' -Same { $s = Get-ServiceState 'Spooler'; (-not $s.Exists) -or ($s.Start -eq 'Automatic' -and $s.Status -eq 'Running') } -Ops { New-ServiceOp 'Spooler' } -Do { Set-ServiceState 'Spooler' 'Automatic' 'Running' }
Reset-Reg 'System' 'Printer policy' "$pol\Windows NT\Printers" ([ordered]@{ RedirectionguardPolicy=$null; CopyFilesPolicy=$null; RegisterSpoolerRemoteRpcEndPoint=$null })
Reset-Reg 'System' 'Point and Print policy' "$pol\Windows NT\Printers\PointAndPrint" ([ordered]@{ RestrictDriverInstallationToAdministrators=$null; NoWarningNoElevationOnInstall=$null; UpdatePromptSettings=$null })
Reset-Reg 'System' 'Printer RPC privacy override' "$cs\Control\Print" ([ordered]@{ RpcAuthnLevelPrivacyEnabled=$null })
foreach ($k in 'HKLM\SOFTWARE\Microsoft\Cryptography\Wintrust\Config','HKLM\SOFTWARE\Wow6432Node\Microsoft\Cryptography\Wintrust\Config') { Reset-Reg 'System' 'Authenticode padding check' $k ([ordered]@{ EnableCertPaddingCheck=$null }) }
foreach ($p in 'SSL 3.0','TLS 1.0','TLS 1.1') { foreach ($e in 'Client','Server') { Reset-Reg 'System' "$p $e" "$cs\Control\SecurityProviders\SCHANNEL\Protocols\$p\$e" ([ordered]@{ Enabled=$null; DisabledByDefault=$null }) } }
foreach ($k in 'HKLM\SOFTWARE\Microsoft\.NETFramework\v4.0.30319','HKLM\SOFTWARE\Wow6432Node\Microsoft\.NETFramework\v4.0.30319') { Reset-Reg 'System' '.NET TLS settings' $k ([ordered]@{ SchUseStrongCrypto=$null; SystemDefaultTlsVersions=$null }) }
Reset-Reg 'System' 'SmartScreen policy' "$pol\Windows\System" ([ordered]@{ EnableSmartScreen=$null; ShellSmartScreenLevel=$null })
Reset-Reg 'System' 'Vulnerable driver blocklist override' "$cs\Control\CI\Config" ([ordered]@{ VulnerableDriverBlocklistEnable=$null })
Reset-Reg 'System' 'sudo policy' "$pol\Windows\Sudo" ([ordered]@{ Enabled=$null })
Reset-Reg 'System' 'Installer elevation policy' "$pol\Windows\Installer" ([ordered]@{ AlwaysInstallElevated=$null })
foreach ($s in (Get-LoadedUserSids)) { foreach ($a in 'word','excel','powerpoint','access','visio') { Reset-Reg 'System' "Office macro policy: $a, $s" "HKU\$s\SOFTWARE\Policies\Microsoft\office\16.0\$a\security" ([ordered]@{ blockcontentexecutionfrominternet=$null }) } }
if ($isDc) {
    Write-Phase 'DOMAIN CONTROLLER'
    Reset-Reg 'DomainController' 'LDAP diagnostics' "$cs\Services\NTDS\Diagnostics" ([ordered]@{ '16 LDAP Interface Events'=0 })
    Reset-Reg 'DomainController' 'LDAP signing and channel binding' "$cs\Services\NTDS\Parameters" ([ordered]@{ LDAPServerIntegrity=1; LdapEnforceChannelBinding=$null })
    Reset-Reg 'DomainController' 'KDC default encryption types' "$cs\Services\KDC" ([ordered]@{ DefaultDomainSupportedEncTypes=$null })
}

# ===========================================================
# REGION: REPORT
# ===========================================================
$res = @($script:Results); $cnt = @{}; foreach ($s in 'OK','Unchanged','FAIL','Skipped','WouldReset') { $cnt[$s] = @($res | Where-Object { $_.Status -eq $s }).Count }
$bkText = 'none (no changes)'
if (-not $script:WhatIfRun) {
    if ($script:BackupData.controls.Count) { $script:BackupData._state = 'complete'; Save-BackupFile $BackupPath $script:BackupData; $bkText = $BackupPath } else { Remove-Item -LiteralPath $BackupPath -Force -ErrorAction SilentlyContinue }
}
$clrs = @{ OK='#00ff88'; FAIL='#ff2d55'; Unchanged='#8b949e'; Skipped='#8b949e'; WouldReset='#ffd60a' }
$rows = ($res | Sort-Object @{ e = { @{ FAIL=0; OK=1; WouldReset=1; Skipped=2; Unchanged=3 }[$_.Status] } }, ID | ForEach-Object { "<tr><td>$($_.ID)</td><td>$($_.Category)</td><td style='font-size:13px'>$(ConvertTo-Html2 $_.Name)</td><td style='color:$($clrs[$_.Status]);font-weight:700'>$($_.Status)</td><td>$(ConvertTo-Html2 $_.Note)</td></tr>" }) -join "`n"
$headText = 'Hardening removed.'; if ($script:WhatIfRun) { $headText = 'Preview, nothing was changed.' }
$html = @"
<!DOCTYPE html>
<html lang="en"><head><meta charset="UTF-8"><title>ZavetSec WindowsDefaults // $(ConvertTo-Html2 $env:COMPUTERNAME)</title><style>
$($script:ReportCss)
</style></head><body><div class="wrap"><header><div class="logo-block"><div class="logo-name">ZavetSec</div><div class="logo-title">Windows<span>Defaults</span> v$($script:Version)</div><div class="header-meta">Host: $(ConvertTo-Html2 $env:COMPUTERNAME) // $(ConvertTo-Html2 $hi.Caption) // $($script:StartTime.ToString('yyyy-MM-dd HH:mm:ss'))</div></div><div class="header-right">$($script:LangSwitch)</div></header><div class="main">
<div class="sec-hdr">Summary</div><div class="alert-box warn">$headText Reset: $($cnt.OK) | Would reset: $($cnt.WouldReset) | Already default: $($cnt.Unchanged) | Skipped: $($cnt.Skipped) | Failed: $($cnt.FAIL)<br>SMBv1 and PowerShell 2.0 were not brought back. Undo file: $(ConvertTo-Html2 $bkText)</div>
<table><thead><tr><th>ID</th><th>Category</th><th>Item</th><th>Status</th><th>Note</th></tr></thead><tbody id="dftb">
$rows
</tbody></table></div></div><script>
$($script:ReportLang)
</script></body></html>
"@
$OutputPath = Save-Report $OutputPath $html
Write-Host ''
Write-Host "  Reset: $($cnt.OK)   Already default: $($cnt.Unchanged)   Failed: $($cnt.FAIL)" -ForegroundColor White
Write-Host "  Undo file: $bkText" -ForegroundColor Cyan
Write-Host "  Report   : $OutputPath" -ForegroundColor Cyan
Write-Host '  Reboot to finish.' -ForegroundColor Yellow
Wait-Enter
if ($cnt.FAIL) { exit 3 }
if ($cnt.OK)   { exit 3010 }
exit 0
