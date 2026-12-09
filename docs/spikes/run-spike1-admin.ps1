#Requires -Version 5.1
<#
.SYNOPSIS
  Spike 1 verification helper for the per-app proxy manager idea.

.DESCRIPTION
  -DryRun  : no administrator required. Validates parameters, checks that the
             upstream SOCKS5 endpoint answers the SOCKS5 greeting, and probes
             UDP ASSOCIATE support. Exit code 0 on success.
  default  : requires administrator. Verifies that a L3 redirector component
             is present, then prints the manual verification checklist.
             Exits non-zero when not elevated.
#>
[CmdletBinding()]
param(
    [string]$SocksHost = '127.0.0.1',
    [int]$SocksPort = 7897,
    [string]$TargetExe = '',
    [string]$RedirectorPath = '',
    [switch]$DryRun
)

$ErrorActionPreference = 'Stop'

function Write-Section([string]$Text) {
    Write-Host ''
    Write-Host "=== $Text ===" -ForegroundColor Cyan
}

function Test-IsAdministrator {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = New-Object Security.Principal.WindowsPrincipal($identity)
    return $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Test-Socks5Tcp {
    param([string]$HostName, [int]$Port)
    $client = New-Object System.Net.Sockets.TcpClient
    try {
        $iar = $client.BeginConnect($HostName, $Port, $null, $null)
        if (-not $iar.AsyncWaitHandle.WaitOne(3000)) {
            return [pscustomobject]@{ Ok = $false; Detail = 'connect timeout'; UdpAssociate = $false }
        }
        $client.EndConnect($iar)
        $stream = $client.GetStream()
        $stream.ReadTimeout = 3000
        $greeting = [byte[]]@(0x05, 0x01, 0x00)
        $stream.Write($greeting, 0, $greeting.Length)
        $reply = New-Object byte[] 2
        $read = $stream.Read($reply, 0, 2)
        if ($read -lt 2) {
            return [pscustomobject]@{ Ok = $false; Detail = 'short greeting reply'; UdpAssociate = $false }
        }
        if ($reply[0] -ne 0x05) {
            return [pscustomobject]@{ Ok = $false; Detail = "not SOCKS5 (ver=$($reply[0]))"; UdpAssociate = $false }
        }
        if ($reply[1] -ne 0x00) {
            return [pscustomobject]@{ Ok = $false; Detail = "auth method rejected ($($reply[1]))"; UdpAssociate = $false }
        }
        $req = [byte[]]@(0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0)
        $stream.Write($req, 0, $req.Length)
        $head = New-Object byte[] 10
        $got = 0
        while ($got -lt 10) {
            $n = $stream.Read($head, $got, 10 - $got)
            if ($n -le 0) { break }
            $got += $n
        }
        if ($got -lt 10) {
            return [pscustomobject]@{ Ok = $true; Detail = 'SOCKS5 TCP OK; UDP ASSOCIATE reply truncated'; UdpAssociate = $false }
        }
        return [pscustomobject]@{ Ok = $true; Detail = 'SOCKS5 TCP OK'; UdpAssociate = ($head[1] -eq 0x00) }
    }
    catch {
        return [pscustomobject]@{ Ok = $false; Detail = $_.Exception.Message; UdpAssociate = $false }
    }
    finally {
        $client.Close()
    }
}

Write-Section 'Spike 1 preflight'
Write-Host ("Host         : {0}" -f $env:COMPUTERNAME)
Write-Host ("OS           : {0}" -f (Get-CimInstance Win32_OperatingSystem).Caption)
Write-Host ("Build        : {0}" -f [System.Environment]::OSVersion.Version)
Write-Host ("PowerShell   : {0}" -f $PSVersionTable.PSVersion)
Write-Host ("SOCKS5 target: {0}:{1}" -f $SocksHost, $SocksPort)

if ($SocksPort -lt 1 -or $SocksPort -gt 65535) {
    Write-Error "Invalid -SocksPort value: $SocksPort"
    exit 2
}

if ($TargetExe -ne '' -and -not (Test-Path -LiteralPath $TargetExe)) {
    Write-Error "Target executable not found: $TargetExe"
    exit 2
}

$socks = Test-Socks5Tcp -HostName $SocksHost -Port $SocksPort
Write-Section 'Upstream SOCKS5 check'
Write-Host ("TCP greeting : {0}" -f $socks.Detail)
if ($socks.Ok) {
    Write-Host ("UDP ASSOCIATE: {0}" -f $socks.UdpAssociate)
} else {
    Write-Host 'UDP ASSOCIATE: unknown (TCP handshake failed)'
}

if ($DryRun) {
    Write-Section 'DryRun result'
    if (-not $socks.Ok) {
        Write-Warning 'Upstream SOCKS5 endpoint is NOT reachable.'
        Write-Host 'Start your local SOCKS5 proxy and re-run with -DryRun.'
        exit 1
    }
    Write-Host 'DryRun checks passed (no administrator required).' -ForegroundColor Green
    exit 0
}

if (-not (Test-IsAdministrator)) {
    Write-Host ''
    Write-Host 'NOT ELEVATED: this script must run as Administrator for the' -ForegroundColor Yellow
    Write-Host 'real L3 verification (driver load + packet redirection).' -ForegroundColor Yellow
    Write-Host 'Right-click PowerShell -> Run as administrator, then re-run.' -ForegroundColor Yellow
    exit 3
}

Write-Section 'L3 component presence'
if ($RedirectorPath -eq '') {
    Write-Host 'No -RedirectorPath supplied.'
    Write-Host 'Provide the L3 redirector binary you want to verify, for example:'
    Write-Host '  -RedirectorPath C:\path\to\Redirector.bin'
    Write-Host 'Reference: spikes/2026-12-09-per-app-proxy-manager/spike1-windivert/SPIKE1-REPORT.md'
} elseif (-not (Test-Path -LiteralPath $RedirectorPath)) {
    Write-Error "Redirector component not found: $RedirectorPath"
    exit 2
} else {
    Write-Host ("Redirector   : {0}" -f $RedirectorPath)
}

Write-Section 'Manual verification checklist'
Write-Host '1. Start the L3 redirector against the SOCKS5 endpoint above.'
Write-Host '2. Launch the target executable and generate TCP + UDP traffic.'
Write-Host '3. Confirm target traffic egresses via the proxy (check proxy logs).'
Write-Host '4. Confirm a non-target program (browser / LAN ping) is unaffected.'
Write-Host '5. Force-close the redirector; confirm network recovers immediately.'
Write-Host '6. Confirm no residual process, driver handle or filter remains.'
exit 0
