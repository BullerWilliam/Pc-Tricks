[CmdletBinding()]
param(
    [Parameter(Position = 0, ValueFromRemainingArguments = $true)]
    [string[]] $Path
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

function Get-ExeSummary {
    param([Parameter(Mandatory = $true)][byte[]] $Bytes)

    $summary = [ordered]@{
        IsPE = $false
        Architecture = 'Unknown'
        EntryPointRva = $null
        Subsystem = $null
        SectionCount = $null
    }
    if ($Bytes.Length -lt 64 -or $Bytes[0] -ne 0x4d -or $Bytes[1] -ne 0x5a) { return $summary }

    $peOffset = [BitConverter]::ToInt32($Bytes, 0x3c)
    if ($peOffset -lt 0 -or $peOffset -gt ($Bytes.Length - 26)) { return $summary }
    if ($Bytes[$peOffset] -ne 0x50 -or $Bytes[$peOffset + 1] -ne 0x45 -or
        $Bytes[$peOffset + 2] -ne 0 -or $Bytes[$peOffset + 3] -ne 0) { return $summary }

    $summary.IsPE = $true
    $machine = [BitConverter]::ToUInt16($Bytes, $peOffset + 4)
    $summary.Architecture = switch ($machine) {
        0x014c { 'x86' }
        0x8664 { 'x64' }
        0x01c0 { 'ARM' }
        0x01c4 { 'ARMv7' }
        0xaa64 { 'ARM64' }
        default { 'Machine 0x{0:X4}' -f $machine }
    }
    $summary.SectionCount = [BitConverter]::ToUInt16($Bytes, $peOffset + 6)
    $optionalHeader = $peOffset + 24
    if (($optionalHeader + 70) -le $Bytes.Length) {
        $summary.EntryPointRva = [BitConverter]::ToUInt32($Bytes, $optionalHeader + 16)
        $summary.Subsystem = [BitConverter]::ToUInt16($Bytes, $optionalHeader + 68)
    }
    return $summary
}

function ConvertTo-WindowsCommandLineArgument {
    param([AllowEmptyString()][string] $Value)

    if ($Value.Length -gt 0 -and $Value -notmatch '[\s"]') { return $Value }
    $builder = New-Object System.Text.StringBuilder
    [void]$builder.Append('"')
    $slashes = 0
    foreach ($character in $Value.ToCharArray()) {
        if ($character -eq '\') {
            $slashes++
            continue
        }
        if ($character -eq '"') {
            if ($slashes -gt 0) { [void]$builder.Append(('\' * (2 * $slashes))) }
            [void]$builder.Append('\"')
            $slashes = 0
            continue
        }
        if ($slashes -gt 0) { [void]$builder.Append(('\' * $slashes)) }
        [void]$builder.Append($character)
        $slashes = 0
    }
    if ($slashes -gt 0) { [void]$builder.Append(('\' * (2 * $slashes))) }
    [void]$builder.Append('"')
    return $builder.ToString()
}

if (-not $Path -or $Path.Count -eq 0) {
    Add-Type -AssemblyName System.Windows.Forms
    Add-Type -AssemblyName System.Drawing
    $script:smallConverterPath = $PSCommandPath
    $form = New-Object System.Windows.Forms.Form
    $form.Text = 'ExeToPs1 Small - Drop EXEs here'
    $form.StartPosition = 'CenterScreen'
    $form.ClientSize = New-Object System.Drawing.Size(520, 220)
    $form.AllowDrop = $true
    $form.BackColor = [System.Drawing.Color]::FromArgb(248, 250, 252)

    $dropLabel = New-Object System.Windows.Forms.Label
    $dropLabel.Dock = 'Fill'
    $dropLabel.TextAlign = 'MiddleCenter'
    $dropLabel.Font = New-Object System.Drawing.Font('Segoe UI', 15, [System.Drawing.FontStyle]::Regular)
    $dropLabel.Text = "Drop one or more .exe files here.`r`nA _handled.ps1 wrapper will be created beside each file."
    [void]$form.Controls.Add($dropLabel)

    $statusLabel = New-Object System.Windows.Forms.Label
    $statusLabel.Dock = 'Bottom'
    $statusLabel.Height = 34
    $statusLabel.TextAlign = 'MiddleCenter'
    $statusLabel.Text = 'Launch this script with Run with PowerShell, then drop onto this window.'
    [void]$form.Controls.Add($statusLabel)

    $form.Add_DragEnter({
        if ($_.Data.GetDataPresent([System.Windows.Forms.DataFormats]::FileDrop)) {
            $_.Effect = [System.Windows.Forms.DragDropEffects]::Copy
        }
    })
    $form.Add_DragDrop({
        $droppedPaths = [string[]]$_.Data.GetData([System.Windows.Forms.DataFormats]::FileDrop)
        if (-not $droppedPaths -or $droppedPaths.Count -eq 0) { return }
        $statusLabel.Text = 'Creating wrappers...'
        $form.Refresh()
        $powershellExe = Join-Path $PSHOME 'powershell.exe'
        & $powershellExe -NoProfile -ExecutionPolicy Bypass -File $script:smallConverterPath @droppedPaths
        $dropExitCode = $LASTEXITCODE
        $statusLabel.Text = if ($dropExitCode -eq 0) { 'Done. Drop more EXEs or close this window.' } else { 'Some files could not be processed. See the PowerShell output.' }
    })
    [void]$form.ShowDialog()
    exit 0
}

$hadError = $false
foreach ($inputPath in $Path) {
    try {
        $candidate = [IO.Path]::GetFullPath($inputPath)
        if ($candidate -match '\([Mm]\)' -or [IO.Path]::GetFileName($candidate) -ieq 'aiprompts.txt') {
            throw 'Refusing to inspect a path covered by the local protected-file rules.'
        }
        $resolved = (Resolve-Path -LiteralPath $candidate).Path
        if ([IO.Path]::GetExtension($resolved) -ine '.exe') { throw 'Input must be an .exe file.' }
        $item = Get-Item -LiteralPath $resolved
        if ($item.PSIsContainer) { throw 'Input must be a file, not a folder.' }

        # Read the full executable for its digest and PE header summary.
        $bytes = [IO.File]::ReadAllBytes($resolved)
        $summary = Get-ExeSummary -Bytes $bytes
        $report = [ordered]@{
            SourcePath = $resolved
            WorkingDirectory = $item.DirectoryName
            Name = $item.Name
            SizeBytes = $item.Length
            SHA256 = (Get-FileHash -LiteralPath $resolved -Algorithm SHA256).Hash
            IsPE = $summary.IsPE
            Architecture = $summary.Architecture
            EntryPointRva = $summary.EntryPointRva
            Subsystem = $summary.Subsystem
            SectionCount = $summary.SectionCount
            ExecutionMode = 'Runs the original executable through the Windows loader.'
        }
        $reportB64 = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes(($report | ConvertTo-Json -Depth 4 -Compress)))

        $generated = @'
[CmdletBinding()]
param(
    [Parameter(Position = 0, ValueFromRemainingArguments = $true)]
    [string[]] $ProgramArguments
)
Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'
$reportJson = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('__REPORT_B64__'))
$report = $reportJson | ConvertFrom-Json
$exePath = [string]$report.SourcePath
if (-not (Test-Path -LiteralPath $exePath -PathType Leaf)) { throw "Original EXE is missing: $exePath" }
$actualHash = (Get-FileHash -LiteralPath $exePath -Algorithm SHA256).Hash
if ($actualHash -ne [string]$report.SHA256) { throw 'The EXE changed since this wrapper was created.' }

Write-Host ("Prototype wrapper for {0} ({1}, {2} bytes)" -f $report.Name, $report.Architecture, $report.SizeBytes)
Write-Host 'This runs the original EXE with Windows; it does not translate machine code into PowerShell.' -ForegroundColor Yellow
if ($ProgramArguments -and $ProgramArguments.Count -gt 0) {
    $quotedArguments = foreach ($argument in $ProgramArguments) {
        if ($argument.Length -gt 0 -and $argument -notmatch '[\s"]') { $argument; continue }
        $builder = New-Object System.Text.StringBuilder
        [void]$builder.Append('"')
        $slashes = 0
        foreach ($character in $argument.ToCharArray()) {
            if ($character -eq '\') { $slashes++; continue }
            if ($character -eq '"') {
                if ($slashes -gt 0) { [void]$builder.Append(('\' * (2 * $slashes))) }
                [void]$builder.Append('\"')
                $slashes = 0
                continue
            }
            if ($slashes -gt 0) { [void]$builder.Append(('\' * $slashes)) }
            [void]$builder.Append($character)
            $slashes = 0
        }
        if ($slashes -gt 0) { [void]$builder.Append(('\' * (2 * $slashes))) }
        [void]$builder.Append('"')
        $builder.ToString()
    }
    $argumentLine = $quotedArguments -join ' '
} else {
    $argumentLine = ''
}
$startParameters = @{
    FilePath = $exePath
    WorkingDirectory = [string]$report.WorkingDirectory
    NoNewWindow = $true
    Wait = $true
    PassThru = $true
}
if ($argumentLine.Length -gt 0) { $startParameters.ArgumentList = $argumentLine }
$process = Start-Process @startParameters
exit [int]$process.ExitCode
'@
        $generated = $generated.Replace('__REPORT_B64__', $reportB64)
        $outputPath = Join-Path $item.DirectoryName ($item.BaseName + '_handled.ps1')
        Set-Content -LiteralPath $outputPath -Value $generated -Encoding UTF8
        Write-Host ("Created: {0}" -f $outputPath) -ForegroundColor Green
        Write-Host ("  PE: {0}; architecture: {1}; SHA-256: {2}" -f $summary.IsPE, $summary.Architecture, $report.SHA256)
    }
    catch {
        $hadError = $true
        Write-Warning ("Could not process {0}: {1}" -f $inputPath, $_.Exception.Message)
    }
}

if ($hadError) { exit 1 }
