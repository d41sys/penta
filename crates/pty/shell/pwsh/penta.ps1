# Penta shell integration for PowerShell (OSC 133 A/B/C/D + OSC 7 cwd).
if (-not (Test-Path Function:\__PentaOrigPrompt)) {
    Copy-Item Function:\prompt Function:\__PentaOrigPrompt
    function global:prompt {
        $lastCode = if ($?) { 0 } else { if ($LASTEXITCODE) { $LASTEXITCODE } else { 1 } }
        $esc = [char]27
        $bel = [char]7
        $cwd = (Get-Location).ProviderPath
        [Console]::Write("$esc]133;D;$lastCode$bel$esc]7;file://localhost/$($cwd -replace '\\','/')$bel$esc]133;A$bel")
        $inner = __PentaOrigPrompt
        return "$inner$esc]133;B$bel"
    }
}
