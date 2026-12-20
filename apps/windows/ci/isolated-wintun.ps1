param([Parameter(Mandatory)][string]$Tools)
$ErrorActionPreference = 'Stop'
if ($env:GITHUB_ACTIONS -ne 'true' -or $env:RUNNER_ENVIRONMENT -ne 'github-hosted' -or
    !([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Blocked: requires an elevated disposable GitHub-hosted Windows VM'
}
foreach ($pin in @($env:WINTUN_ZIP_SHA256, $env:WINTUN_AMD64_SHA256)) {
    if ($pin -notmatch '^[a-fA-F0-9]{64}$') { throw 'Blocked: missing reviewed Wintun 0.14.1 ZIP or AMD64 DLL pin' }
}
$archive = "$env:RUNNER_TEMP/wintun.zip"
Invoke-WebRequest 'https://www.wintun.net/builds/wintun-0.14.1.zip' -OutFile $archive
if ((Get-FileHash $archive).Hash -ne $env:WINTUN_ZIP_SHA256) { throw 'Archive pin mismatch' }
Expand-Archive $archive "$env:RUNNER_TEMP/driver"
$source = "$env:RUNNER_TEMP/driver/wintun/bin/amd64/wintun.dll"
if ((Get-FileHash $source).Hash -ne $env:WINTUN_AMD64_SHA256 -or
    (Get-AuthenticodeSignature $source).Status -ne 'Valid') { throw 'Untrusted Wintun DLL' }
$dll = Join-Path ([Environment]::SystemDirectory) 'wintun.dll'
$pinFile = Join-Path ([Environment]::SystemDirectory) 'ClashNext-Wintun.sha256'
if ((Test-Path $dll) -or (Test-Path $pinFile)) { throw 'Blocked: not a clean VM' }
function Baseline {
    param([int]$ExcludeDnsIndex = -1)
    $routes = (Get-NetRoute | Where-Object { $_.DestinationPrefix -in '0.0.0.0/0','::/0','0.0.0.0/1','128.0.0.0/1','::/1','8000::/1' } |
        ForEach-Object { "$($_.InterfaceIndex) $($_.DestinationPrefix) $($_.NextHop) $($_.RouteMetric)" } | Sort-Object) -join ';'
    $dns = (Get-DnsClientServerAddress | Where-Object InterfaceIndex -ne $ExcludeDnsIndex |
        ForEach-Object { "$($_.InterfaceIndex) $($_.AddressFamily) $($_.ServerAddresses -join ',')" } | Sort-Object) -join ';'
    $proxy = Get-ItemProperty 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings' |
        Select-Object ProxyEnable,ProxyServer,ProxyOverride,AutoConfigURL | ConvertTo-Json -Compress
    "$routes|$dns|$proxy"
}
$before = Baseline
try {
    [IO.File]::Copy($source, $dll, $false)
    [IO.File]::WriteAllText($pinFile, ('0' * 64))
    & "$Tools/Verify.exe" --reject-wintun-pin
    if ($LASTEXITCODE) { throw 'Bad Wintun digest was not rejected' }
    [IO.File]::WriteAllText($pinFile, $env:WINTUN_AMD64_SHA256)
    foreach ($mode in 'normal','route-lost','kill-owner') {
        $mtu = switch ($mode) { 'normal' { 1280 } 'route-lost' { 9000 } 'kill-owner' { 1500 } }
        $settings = Join-Path $Tools 'isolated-mtu.json'
        if ($mode -eq 'kill-owner') { Remove-Item $settings -ErrorAction Stop }
        else { [IO.File]::WriteAllText($settings, (@{ 'tun.mtu' = $mtu } | ConvertTo-Json -Compress)) }
        $start = [Diagnostics.ProcessStartInfo]::new("$Tools/Verify.exe")
        $start.UseShellExecute = $false
        $start.RedirectStandardOutput = $true
        $start.RedirectStandardInput = $true
        $start.ArgumentList.Add('--isolated-wintun')
        $owner = [Diagnostics.Process]::Start($start)
        try {
            $ready = $owner.StandardOutput.ReadLineAsync().WaitAsync([TimeSpan]::FromSeconds(60)).GetAwaiter().GetResult()
            if (!$ready -or $ready -notmatch '^(\d+) (\d+) ([1-9]\d*) ([1-9]\d*)$') { throw 'Missing Wintun traffic evidence' }
            $kernel = [Diagnostics.Process]::GetProcessById([int]$Matches[1])
            $index = [int]$Matches[2]
            foreach ($family in 'IPv4','IPv6') {
                $link = Get-NetIPInterface -InterfaceIndex $index -AddressFamily $family -PolicyStore ActiveStore
                if ($link.NlMtu -ne $mtu) { throw "Unexpected $family Wintun MTU" }
            }
            Write-Host "Wintun $mode both families confirmed MTU $mtu"
            $rows = @(Get-NetRoute -InterfaceIndex $index -PolicyStore ActiveStore)
            $ips = @(Get-NetIPAddress -InterfaceIndex $index -AddressState Preferred)
            if ('192.0.2.123/32' -notin $rows.DestinationPrefix -or '2001:db8::123/128' -notin $rows.DestinationPrefix -or
                '192.0.2.2' -notin $ips.IPAddress -or '2001:2:0:1::2' -notin $ips.IPAddress -or
                (Baseline $index) -cne $before) { throw 'Unexpected dual-stack capture scope' }
            if ($mode -eq 'route-lost') {
                Remove-NetRoute -InterfaceIndex $index -DestinationPrefix '2001:db8::123/128' -NextHop '::' -PolicyStore ActiveStore -Confirm:$false
                $owner.StandardInput.WriteLine('route-lost')
                $owner.StandardInput.Flush()
            } elseif ($mode -eq 'normal') { $owner.StandardInput.Close() } else { $owner.Kill() }
            if (!$owner.WaitForExit(15000) -or !$kernel.WaitForExit(10000)) { throw 'Job member survived owner' }
            if ($mode -ne 'kill-owner' -and $owner.ExitCode) { throw 'Supervised shutdown failed' }
            for ($n = 0; $n -lt 100; $n++) {
                if (!(Get-NetIPInterface | Where-Object InterfaceIndex -eq $index) -and
                    !(Get-NetIPAddress | Where-Object InterfaceIndex -eq $index) -and
                    !(Get-NetRoute | Where-Object InterfaceIndex -eq $index) -and (Baseline) -ceq $before) { break }
                Start-Sleep -Milliseconds 100
            }
            if ($n -eq 100) { throw 'Adapter, address, route, DNS or proxy drift after shutdown' }
            "Wintun $mode (PID IF RX TX): $ready; IPv4+IPv6 TCP, DNS A+AAAA, adapter removed, routes/DNS/proxy restored." >> $env:GITHUB_STEP_SUMMARY
        } finally {
            if (!$owner.HasExited) { $owner.Kill(); $owner.WaitForExit(10000) }
            $owner.Dispose()
        }
    }
} finally {
    Remove-Item $pinFile,$dll -ErrorAction SilentlyContinue
    if ((Baseline) -cne $before) { throw 'Default/split route, DNS or proxy drift' }
}
