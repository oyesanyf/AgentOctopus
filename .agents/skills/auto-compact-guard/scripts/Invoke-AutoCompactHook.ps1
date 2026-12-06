$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false)

Import-Module -Name (Join-Path $PSScriptRoot 'AutoCompactLib.psm1') -Force

$rawStdin = ''
try {
    $inStream = [Console]::OpenStandardInput()
    $reader = [System.IO.StreamReader]::new($inStream, [System.Text.Encoding]::UTF8)
    $rawStdin = $reader.ReadToEnd()
} catch {
    [Console]::Out.WriteLine('{}')
    exit 0
}

try {
    $outJson = Invoke-AntigravityHookPayload -RawInputJson $rawStdin
    if ([string]::IsNullOrWhiteSpace($outJson)) {
        [Console]::Out.WriteLine('{}')
    } else {
        [Console]::Out.WriteLine($outJson)
    }
} catch {
    # Advisory lifecycle hook must fail safe cleanly and never break an active turn.
    [Console]::Out.WriteLine('{}')
}
exit 0
