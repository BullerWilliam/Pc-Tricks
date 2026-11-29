$ErrorActionPreference = 'Stop'
$converterPath = Join-Path (Split-Path -Parent $PSScriptRoot) 'ExeToPs1.ps1'
$testRoot = Join-Path $env:TEMP ('ExeToPs1-Smoke-' + [guid]::NewGuid().ToString('N'))
[void](New-Item -ItemType Directory -Path $testRoot -Force)

function Invoke-CapturedProgram {
    param([string] $Executable, [string[]] $Arguments)
    $output = & $Executable @Arguments 2>&1 | Out-String
    $code = $LASTEXITCODE
    return [pscustomobject]@{ Output = $output; ExitCode = $code }
}

try {
    $argsExe = Join-Path $testRoot 'ArgsApp.exe'
    $argsSource = @'
using System;
public static class ArgsApp {
    public static int Main(string[] args) {
        Console.WriteLine(String.Join("|", args));
        return 23;
    }
}
'@
    Add-Type -TypeDefinition $argsSource -OutputAssembly $argsExe -OutputType ConsoleApplication

    $bundleRoot = Join-Path $testRoot 'Bundle App'
    $dataRoot = Join-Path $bundleRoot 'data'
    [void](New-Item -ItemType Directory -Path $dataRoot -Force)
    [IO.File]::WriteAllText((Join-Path $dataRoot 'payload.txt'), 'sidecar payload')
    $sidecarExe = Join-Path $bundleRoot 'SidecarApp.exe'
    $sidecarSource = @'
using System;
using System.IO;
public static class SidecarApp {
    public static int Main() {
        Console.WriteLine(File.ReadAllText(Path.Combine(AppDomain.CurrentDomain.BaseDirectory, "data", "payload.txt")));
        return 5;
    }
}
'@
    Add-Type -TypeDefinition $sidecarSource -OutputAssembly $sidecarExe -OutputType ConsoleApplication

    $nativeExe = Join-Path $env:SystemRoot 'System32\whoami.exe'
    if (-not (Test-Path -LiteralPath $nativeExe -PathType Leaf)) { throw 'The native Windows test EXE is missing.' }
    $testCases = @(
        [pscustomobject]@{ Name = 'managed arguments'; Exe = $argsExe; Bundle = $null; Arguments = @('value with spaces', 'quote"inside', 'trailing slash\'); ExitCode = 23 }
        [pscustomobject]@{ Name = 'managed sidecar bundle'; Exe = $sidecarExe; Bundle = $bundleRoot; Arguments = @(); ExitCode = 5 }
        [pscustomobject]@{ Name = 'native Windows EXE'; Exe = $nativeExe; Bundle = $null; Arguments = @(); ExitCode = 0 }
    )
    $engines = @((Get-Command powershell.exe).Source)
    $pwshCommand = Get-Command pwsh.exe -ErrorAction SilentlyContinue
    if ($pwshCommand) { $engines += $pwshCommand.Source }

    foreach ($engine in $engines) {
        foreach ($testCase in $testCases) {
            $conversionArguments = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', $converterPath, $testCase.Exe)
            if ($testCase.Bundle) { $conversionArguments += @('-BundleDirectory', $testCase.Bundle) }
            $conversionOutput = Invoke-CapturedProgram -Executable $engine -Arguments $conversionArguments
            if ($conversionOutput.ExitCode -ne 0) { throw ('Conversion failed for {0} in {1}: {2}' -f $testCase.Name, $engine, $conversionOutput.Output) }

            $wrapperPath = Join-Path (Split-Path -Parent $testCase.Exe) (([IO.Path]::GetFileNameWithoutExtension($testCase.Exe)) + '_handled.ps1')
            if (-not (Test-Path -LiteralPath $wrapperPath -PathType Leaf)) { throw ('Generated PS1 is missing for {0}.' -f $testCase.Name) }
            $directRun = Invoke-CapturedProgram -Executable $testCase.Exe -Arguments $testCase.Arguments
            $wrapperArguments = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', $wrapperPath) + $testCase.Arguments
            $wrappedRun = Invoke-CapturedProgram -Executable $engine -Arguments $wrapperArguments
            $directLines = @($directRun.Output -split '\r?\n' | Where-Object { -not [string]::IsNullOrWhiteSpace($_) })
            $wrappedLines = @($wrappedRun.Output -split '\r?\n' | Where-Object { -not [string]::IsNullOrWhiteSpace($_) })
            if ($directRun.ExitCode -ne $testCase.ExitCode) { throw ('Unexpected direct EXE exit code in {0}: {1}' -f $testCase.Name, $directRun.ExitCode) }
            if ($wrappedRun.ExitCode -ne $directRun.ExitCode) { throw ('Exit code mismatch in {0} with {1}: expected {2}, got {3}' -f $testCase.Name, $engine, $directRun.ExitCode, $wrappedRun.ExitCode) }
            if ($directLines.Count -eq 0 -or $wrappedLines.Count -eq 0 -or $directLines[-1] -ne $wrappedLines[-1]) { throw ('Output mismatch in {0} with {1}. Direct: {2} Wrapped: {3}' -f $testCase.Name, $engine, $directRun.Output, $wrappedRun.Output) }
            Write-Host ('PASS {0} with {1}' -f $testCase.Name, (Split-Path -Leaf $engine))
        }
    }
} finally {
    if (Test-Path -LiteralPath $testRoot) { Remove-Item -LiteralPath $testRoot -Recurse -Force }
}
