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
    (Get-NetRoute | Where-Object { $_.DestinationPrefix -in '0.0.0.0/0','::/0','0.0.0.0/1','128.0.0.0/1' } |
        ForEach-Object { "$($_.InterfaceIndex) $($_.DestinationPrefix) $($_.NextHop) $($_.RouteMetric)" } | Sort-Object) -join ';'
}
$before = Baseline
try {
    [IO.File]::Copy($source, $dll, $false)
    [IO.File]::WriteAllText($pinFile, ('0' * 64))
    & "$Tools/Verify.exe" --reject-wintun-pin
    if ($LASTEXITCODE) { throw 'Bad Wintun digest was not rejected' }
    [IO.File]::WriteAllText($pinFile, $env:WINTUN_AMD64_SHA256)
    foreach ($mode in 'normal','kill-owner') {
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
            $rows = @(Get-NetRoute -AddressFamily IPv4 -InterfaceIndex $index)
            if ('192.0.2.123/32' -notin $rows.DestinationPrefix -or (Baseline) -ne $before) { throw 'Unexpected route scope' }
            if ($mode -eq 'normal') { $owner.StandardInput.Close() } else { $owner.Kill() }
            if (!$owner.WaitForExit(15000) -or !$kernel.WaitForExit(10000)) { throw 'Job member survived owner' }
            if ($mode -eq 'normal' -and $owner.ExitCode) { throw 'Normal shutdown failed' }
            for ($n = 0; $n -lt 100; $n++) {
                if (!(Get-NetIPInterface | Where-Object InterfaceIndex -eq $index)) { break }
                Start-Sleep -Milliseconds 100
            }
            if ($n -eq 100 -or (Get-NetRoute | Where-Object InterfaceIndex -eq $index) -or (Baseline) -ne $before) {
                throw 'Adapter or route leaked after shutdown'
            }
            "Wintun $mode (PID IF RX TX): $ready; adapter removed, default routes unchanged." >> $env:GITHUB_STEP_SUMMARY
        } finally {
            if (!$owner.HasExited) { $owner.Kill(); $owner.WaitForExit(10000) }
            $owner.Dispose()
        }
    }
} finally {
    Remove-Item $pinFile,$dll -ErrorAction SilentlyContinue
    if ((Baseline) -ne $before) { throw 'Default route drift' }
}
