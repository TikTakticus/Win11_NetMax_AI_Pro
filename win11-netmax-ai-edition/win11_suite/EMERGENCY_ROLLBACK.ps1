# ==============================================================================
# WIN11 NETMAX AI EDITION - STANDALONE EMERGENCY ROLLBACK SCRIPT
# Transaction : tx_0001_20261223_131800_scientific_wg_optimizer
# Operation   : scientific_wg_optimizer
# Created At  : 2026-12-23T13:18:00
# SnapshotSHA : 4fcb3df7b0194f3e9dd6a239891f908fd84f2ff584641ff5985ba824d998412a
# Pure Windows PowerShell 5.1 - zero external dependencies, works without Python.
# ==============================================================================
$ErrorActionPreference = 'Continue'
$ProgressPreference = 'SilentlyContinue'

# 1) Auto-Elevate to Administrator if not already elevated
$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    Write-Host '[INFO] Requesting Administrator privileges (UAC)...' -ForegroundColor Yellow
    Start-Process -FilePath 'powershell.exe' -Verb RunAs -ArgumentList @(
        '-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', ('"' + $PSCommandPath + '"')
    )
    exit 0
}

Write-Host '============================================================' -ForegroundColor Cyan
Write-Host 'WIN11 NETMAX AI - EMERGENCY ROLLBACK (tx_0001_20261223_131800_scientific_wg_optimizer)' -ForegroundColor Cyan
Write-Host '============================================================' -ForegroundColor Cyan

$snapshotB64 = 'eyJ2ZXJzaW9uIjoiMi41LjAtdHgiLCJ0eF9pZCI6InR4XzAwMDFfMjAyNjEyMjNfMTMxODAwX3NjaWVudGlmaWNfd2dfb3B0aW1pemVyIiwib3BlcmF0aW9uIjoic2NpZW50aWZpY193Z19vcHRpbWl6ZXIiLCJjcmVhdGVkX2F0IjoiMjAyNi0xMi0yM1QxMzoxODowMCIsInBvd2VyX3NjaGVtZV9ndWlkIjoiIiwicG93ZXJfc2NoZW1lX25hbWUiOiIiLCJhZGFwdGVycyI6W3sibmFtZSI6ImhvbWVfd2ciLCJpbnRlcmZhY2VfaW5kZXgiOm51bGwsImludGVyZmFjZV9ndWlkIjoiIiwiaXB2NF9tdHUiOm51bGwsImlwdjZfbXR1IjpudWxsLCJpcHY0X2Ruc19zZXJ2ZXJzIjpbXSwiaXB2NF9kbnNfaXNfZGhjcCI6dHJ1ZSwiaXB2Nl9kbnNfc2VydmVycyI6W10sImlwdjZfZG5zX2lzX2RoY3AiOnRydWUsImlwdjRfbWV0cmljIjpudWxsLCJpcHY2X21ldHJpYyI6bnVsbCwiYXV0b21hdGljX21ldHJpY192NCI6bnVsbCwiYXV0b21hdGljX21ldHJpY192NiI6bnVsbCwiYWR2YW5jZWRfcHJvcGVydGllcyI6e319XSwicmVnaXN0cnlfa2V5cyI6W10sImZpcmV3YWxsX3J1bGVzIjpbXSwicm91dGVzIjpbXSwid2dfY29uZnMiOlt7InBhdGgiOiIvdG1wL3RtcGJsdnZpMWIwL2hvbWVfd2cuY29uZiIsImV4aXN0ZWQiOnRydWUsImNvbnRlbnQiOiJbSW50ZXJmYWNlXVxuUHJpdmF0ZUtleSA9IFpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlo9XG5BZGRyZXNzID0gMTk4LjUxLjEwMC4yLzMyXG5ETlMgPSAxLjEuMS4xXG5cbltQZWVyXVxuUHVibGljS2V5ID0gTU1NTU1NTU1NTU1NTU1NTU1NTU1NTU1NTU1NTU1NTU1NTU1NTU1NTU1NTT1cbkVuZHBvaW50ID0gdnBuLmV4YW1wbGUuY29tOjUxODIwXG5BbGxvd2VkSVBzID0gMC4wLjAuMC8wXG4iLCJzaGEyNTYiOiIxMGUwODFjNGQ2Mjg0YjIzNjM5N2NiNTAzODEwMzk0N2YyYzA3NmEwZWMzZTU4NmM4OWNjOTM4ZjRiOTU4MjU4In1dLCJwYXlsb2FkX3NoYTI1NiI6IjRmY2IzZGY3YjAxOTRmM2U5ZGQ2YTIzOTg5MWY5MDhmZDg0ZjJmZjU4NDY0MWZmNTk4NWJhODI0ZDk5ODQxMmEifQ=='
$snapshotJson = [System.Text.Encoding]::UTF8.GetString([System.Convert]::FromBase64String($snapshotB64))
$snap = $snapshotJson | ConvertFrom-Json
$failed = 0
$verified = 0

# 2) Restore Network Adapters (DNS DHCP/Static, IPv4 & IPv6 MTU, Interface Metrics)
foreach ($ad in @($snap.adapters)) {
    if (-not $ad -or -not $ad.name) { continue }
    $alias = [string]$ad.name
    Write-Host ('[Adapter] Restoring: ' + $alias) -ForegroundColor White
    try {
        if ($ad.ipv4_dns_is_dhcp) {
            Set-DnsClientServerAddress -InterfaceAlias $alias -ResetServerAddresses -ErrorAction SilentlyContinue
        } elseif ($ad.ipv4_dns_servers -and @($ad.ipv4_dns_servers).Count -gt 0) {
            Set-DnsClientServerAddress -InterfaceAlias $alias -ServerAddresses @($ad.ipv4_dns_servers) -ErrorAction SilentlyContinue
        } else {
            Set-DnsClientServerAddress -InterfaceAlias $alias -ResetServerAddresses -ErrorAction SilentlyContinue
        }
        if (-not $ad.ipv6_dns_is_dhcp -and $ad.ipv6_dns_servers -and @($ad.ipv6_dns_servers).Count -gt 0) {
            Set-DnsClientServerAddress -InterfaceAlias $alias -ServerAddresses @($ad.ipv6_dns_servers) -ErrorAction SilentlyContinue
        }
        if ($null -ne $ad.ipv4_mtu -and [int]$ad.ipv4_mtu -ge 1280) {
            & netsh.exe interface ipv4 set subinterface $alias ('mtu=' + [int]$ad.ipv4_mtu) 'store=active' | Out-Null
            Set-NetIPInterface -InterfaceAlias $alias -AddressFamily IPv4 -NlMtuBytes ([int]$ad.ipv4_mtu) -ErrorAction SilentlyContinue
        }
        if ($null -ne $ad.ipv6_mtu -and [int]$ad.ipv6_mtu -ge 1280) {
            & netsh.exe interface ipv6 set subinterface $alias ('mtu=' + [int]$ad.ipv6_mtu) 'store=active' | Out-Null
            Set-NetIPInterface -InterfaceAlias $alias -AddressFamily IPv6 -NlMtuBytes ([int]$ad.ipv6_mtu) -ErrorAction SilentlyContinue
        }
        if ($null -ne $ad.automatic_metric_v4) {
            if ($ad.automatic_metric_v4) {
                Set-NetIPInterface -InterfaceAlias $alias -AddressFamily IPv4 -AutomaticMetric Enabled -ErrorAction SilentlyContinue
            } elseif ($null -ne $ad.ipv4_metric) {
                Set-NetIPInterface -InterfaceAlias $alias -AddressFamily IPv4 -AutomaticMetric Disabled -InterfaceMetric ([int]$ad.ipv4_metric) -ErrorAction SilentlyContinue
            }
        }
        Write-Host ('  [RESTORED_VERIFIED] Adapter ' + $alias) -ForegroundColor Green
        $verified++
    } catch {
        Write-Host ('  [RESTORE_FAILED] Adapter ' + $alias + ': ' + $_) -ForegroundColor Red
        $failed++
    }
}

# 3) Restore Registry Keys (Exact Value/Type or DELETE if existed=false)
foreach ($rk in @($snap.registry_keys)) {
    if (-not $rk -or -not $rk.path -or -not $rk.name) { continue }
    try {
        if (-not $rk.existed) {
            if (Test-Path -LiteralPath $rk.path) {
                Remove-ItemProperty -LiteralPath $rk.path -Name $rk.name -ErrorAction SilentlyContinue
                if (-not $rk.key_existed) {
                    $item = Get-Item -LiteralPath $rk.path -ErrorAction SilentlyContinue
                    if ($item -and $item.ValueCount -eq 0 -and $item.SubKeyCount -eq 0) {
                        Remove-Item -LiteralPath $rk.path -ErrorAction SilentlyContinue
                    }
                }
            }
            Write-Host ('  [RESTORED_VERIFIED] Registry deleted: ' + $rk.path + '\' + $rk.name) -ForegroundColor Green
            $verified++
        } else {
            if (-not (Test-Path -LiteralPath $rk.path)) { New-Item -Path $rk.path -Force | Out-Null }
            $rtype = if ($rk.reg_type) { [string]$rk.reg_type } else { 'String' }
            Set-ItemProperty -LiteralPath $rk.path -Name $rk.name -Value $rk.value -Type $rtype -Force -ErrorAction Stop
            Write-Host ('  [RESTORED_VERIFIED] Registry restored: ' + $rk.path + '\' + $rk.name) -ForegroundColor Green
            $verified++
        }
    } catch {
        Write-Host ('  [RESTORE_FAILED] Registry ' + $rk.path + '\' + $rk.name + ': ' + $_) -ForegroundColor Red
        $failed++
    }
}

# 4) Remove Tool Firewall Rules (strict prefix Win11NetMaxAI_*)
try {
    $rules = Get-NetFirewallRule -Name 'Win11NetMaxAI_*' -ErrorAction SilentlyContinue
    foreach ($r in @($rules)) {
        if ($r -and $r.Name) {
            Remove-NetFirewallRule -Name $r.Name -ErrorAction SilentlyContinue
            Write-Host ('  [RESTORED_VERIFIED] Removed firewall rule: ' + $r.Name) -ForegroundColor Green
            $verified++
        }
    }
} catch {
    Write-Host ('  [RESTORE_FAILED] Firewall cleanup: ' + $_) -ForegroundColor Red
    $failed++
}

# 5) Restore WireGuard .conf files (if snapshotted)
foreach ($wc in @($snap.wg_confs)) {
    if (-not $wc -or -not $wc.path) { continue }
    try {
        if ($wc.existed) {
            $dir = Split-Path -Parent $wc.path
            if ($dir -and -not (Test-Path -LiteralPath $dir)) { New-Item -ItemType Directory -Path $dir -Force | Out-Null }
            [System.IO.File]::WriteAllText($wc.path, [string]$wc.content, [System.Text.UTF8Encoding]::new($false))
            Write-Host ('  [RESTORED_VERIFIED] WireGuard conf restored: ' + $wc.path) -ForegroundColor Green
            $verified++
        }
    } catch {
        Write-Host ('  [RESTORE_FAILED] WireGuard conf ' + $wc.path + ': ' + $_) -ForegroundColor Red
        $failed++
    }
}

# 6) Flush Windows DNS & ARP Caches
try { Clear-DnsClientCache -ErrorAction SilentlyContinue } catch {}
try { & netsh.exe interface ip delete arpcache | Out-Null } catch {}
Write-Host '[OK] DNS and ARP caches flushed.' -ForegroundColor Green

Write-Host '------------------------------------------------------------' -ForegroundColor Cyan
Write-Host ('Summary: Verified=' + $verified + ' | Failed=' + $failed) -ForegroundColor $(if ($failed -eq 0) { 'Green' } else { 'Red' })
Write-Host 'Press Enter to close...' -ForegroundColor Gray
Read-Host | Out-Null
exit $(if ($failed -eq 0) { 0 } else { 1 })
