[CmdletBinding()]
param(
    [Parameter(Position = 0, ValueFromRemainingArguments = $true)]
    [string[]] $Path,
    [string] $BundleDirectory,
    [switch] $StaticManagedTranslation
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'
if ($StaticManagedTranslation -and $PSVersionTable.PSEdition -and $PSVersionTable.PSEdition -ne 'Desktop') {
    throw 'Static managed IL translation requires Windows PowerShell 5.1 (.NET Framework). Run powershell.exe, not pwsh.exe.'
}

function Get-PrintableRuns {
    param(
        [Parameter(Mandatory = $true)] [byte[]] $Bytes,
        [ValidateSet('ASCII', 'UTF16LE')] [string] $EncodingName
    )

    $unit = if ($EncodingName -eq 'ASCII') { 1 } else { 2 }
    $run = New-Object System.Text.StringBuilder
    for ($i = 0; $i -lt $Bytes.Length; $i += $unit) {
        $code = [int]$Bytes[$i]
        if ($unit -eq 2) {
            if (($i + 1) -ge $Bytes.Length) { $code = 0 }
            else { $code = $code -bor ([int]$Bytes[$i + 1] -shl 8) }
        }
        if (($code -ge 0x20 -and $code -le 0x7e) -or ($unit -eq 2 -and $code -ge 0xa0 -and $code -ne 0xfffd)) {
            [void]$run.Append([char]$code)
        } else {
            if ($run.Length -ge 4) { $run.ToString() }
            [void]$run.Clear()
        }
    }
    if ($run.Length -ge 4) { $run.ToString() }
}

function Get-PeFacts {
    param([byte[]] $Bytes)
    $facts = [ordered]@{ IsPE = $false; Architecture = 'Unknown'; Kind = 'Unknown' }
    if ($Bytes.Length -lt 64 -or $Bytes[0] -ne 0x4d -or $Bytes[1] -ne 0x5a) { return $facts }
    $peOffset = [BitConverter]::ToInt32($Bytes, 0x3c)
    if ($peOffset -lt 0 -or ($peOffset + 26) -ge $Bytes.Length) { return $facts }
    if ($Bytes[$peOffset] -ne 0x50 -or $Bytes[$peOffset + 1] -ne 0x45 -or $Bytes[$peOffset + 2] -ne 0 -or $Bytes[$peOffset + 3] -ne 0) { return $facts }

    $facts.IsPE = $true
    $machine = [BitConverter]::ToUInt16($Bytes, $peOffset + 4)
    switch ($machine) {
        0x014c { $facts.Architecture = 'x86' }
        0x8664 { $facts.Architecture = 'x64' }
        0x01c0 { $facts.Architecture = 'ARM' }
        0x01c4 { $facts.Architecture = 'ARMv7' }
        0xaa64 { $facts.Architecture = 'ARM64' }
        default { $facts.Architecture = ('Machine 0x{0:X4}' -f $machine) }
    }
    $optionalHeader = $peOffset + 24
    $magic = [BitConverter]::ToUInt16($Bytes, $optionalHeader)
    $directoryStart = if ($magic -eq 0x20b) { $optionalHeader + 112 } elseif ($magic -eq 0x10b) { $optionalHeader + 96 } else { -1 }
    if ($directoryStart -ge 0 -and ($directoryStart + 15 * 8) -le $Bytes.Length) {
        $cliRva = [BitConverter]::ToUInt32($Bytes, $directoryStart + 14 * 8)
        $facts.Kind = if ($cliRva -ne 0) { '.NET managed PE' } else { 'Native PE' }
    } else { $facts.Kind = 'PE (optional header not recognized)' }
    return $facts
}

function Get-DirectValueExpression {
    param([Parameter(Mandatory = $true)] $Value)
    switch ($Value.Kind) {
        'String' {
            $base64 = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes([string]$Value.Value))
            return "[Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('$base64'))"
        }
        'DynamicString' { return [string]$Value.Value }
        'DynamicInt32' { return [string]$Value.Value }
        'DynamicInt64' { return [string]$Value.Value }
        'DynamicUInt64' { return [string]$Value.Value }
        'DynamicBoolean' { return [string]$Value.Value }
        'Int32' { return [string][int]$Value.Value }
        'Int64' { return [string][long]$Value.Value }
        'UInt64' { return [string][uint64]$Value.Value }
        'Boolean' { if ($Value.Value) { return '$true' } else { return '$false' } }
        default { throw ('Unsupported direct PowerShell value kind: {0}.' -f $Value.Kind) }
    }
}

function ConvertTo-ManagedInt64Wrap {
    param([System.Numerics.BigInteger] $Value)
    $raw = $Value.ToByteArray()
    $bytes = New-Object byte[] 8
    $fill = if ($Value.Sign -lt 0) { [byte]255 } else { [byte]0 }
    for ($i = 0; $i -lt 8; $i++) { $bytes[$i] = $fill }
    [Array]::Copy($raw, 0, $bytes, 0, [Math]::Min(8, $raw.Length))
    return [BitConverter]::ToInt64($bytes, 0)
}

function ConvertTo-DirectLocalValue {
    param([Parameter(Mandatory = $true)] $Value, [Parameter(Mandatory = $true)][string] $TypeName)
    if ($TypeName -eq 'System.UInt64') {
        if ($Value.Kind -eq 'UInt64' -or $Value.Kind -eq 'DynamicUInt64') { return $Value }
        if ($Value.Kind -eq 'Int32' -or $Value.Kind -eq 'Int64') {
            return [pscustomobject]@{ Kind = 'UInt64'; Value = [BitConverter]::ToUInt64([BitConverter]::GetBytes([long]$Value.Value), 0) }
        }
        if ($Value.Kind -eq 'DynamicInt32' -or $Value.Kind -eq 'DynamicInt64') {
            return [pscustomobject]@{ Kind = 'DynamicUInt64'; Value = "[BitConverter]::ToUInt64([BitConverter]::GetBytes([long]($($Value.Value))),0)" }
        }
        throw ('Unsupported direct conversion to System.UInt64 from {0}.' -f $Value.Kind)
    }
    return $Value
}

function Convert-SimpleManagedEntryPoint {
    param([Parameter(Mandatory = $true)][string] $AssemblyPath)

    # Reflection-only loading reads CLI metadata and method bodies; it does not execute the target assembly.
    $assembly = [Reflection.Assembly]::ReflectionOnlyLoadFrom($AssemblyPath)
    $entry = $assembly.EntryPoint
    if ($null -eq $entry) { throw 'The managed assembly has no entry point.' }
    $entryParameters = @($entry.GetParameters())
    $hasStringArguments = $false
    if ($entryParameters.Count -eq 1 -and $entryParameters[0].ParameterType.FullName -eq 'System.String[]') { $hasStringArguments = $true }
    elseif ($entryParameters.Count -ne 0) { throw 'Unsupported managed entry point signature.' }
    $body = $entry.GetMethodBody()
    if ($null -eq $body) { throw 'The entry point has no readable managed method body.' }
    $il = $body.GetILAsByteArray()
    if ($null -eq $il -or $il.Length -eq 0) { throw 'The managed entry point contains no IL.' }

    $output = New-Object 'System.Collections.Generic.List[string]'
    $stack = New-Object 'System.Collections.Generic.List[object]'
    $locals = New-Object 'System.Collections.Generic.List[object]'
    $conditionalEnds = New-Object 'System.Collections.Generic.List[object]'
    $nextTemporary = 0
    if (-not $body.InitLocals -and $body.LocalVariables.Count -gt 0) {
        throw 'Unsupported IL: the entry point uses uninitialized local variables.'
    }
    foreach ($local in $body.LocalVariables) {
        switch ($local.LocalType.FullName) {
            'System.Int32' { $locals.Add([pscustomobject]@{ Kind = 'Int32'; Value = 0 }) }
            'System.Int64' { $locals.Add([pscustomobject]@{ Kind = 'Int64'; Value = [long]0 }) }
            'System.UInt64' { $locals.Add([pscustomobject]@{ Kind = 'UInt64'; Value = [uint64]0 }) }
            'System.String' { $locals.Add([pscustomobject]@{ Kind = 'String'; Value = '' }) }
            'System.Boolean' { $locals.Add([pscustomobject]@{ Kind = 'Boolean'; Value = $false }) }
            'System.Char[]' { $locals.Add([pscustomobject]@{ Kind = 'CharArray'; Value = $null }) }
            default { throw ('Unsupported IL local type: {0}.' -f $local.LocalType.FullName) }
        }
    }
    $offset = 0
    $returned = $false
    $steps = 0
    while ($offset -lt $il.Length) {
        while ($conditionalEnds.Count -gt 0 -and $conditionalEnds[$conditionalEnds.Count - 1].EndOffset -eq $offset) {
            $output.Add('}')
            $conditionalEnds.RemoveAt($conditionalEnds.Count - 1)
        }
        $steps++
        if ($steps -gt 100000) { throw 'Static IL evaluation exceeded its 100,000-instruction limit.' }
        $op = [int]$il[$offset]
        $offset++
        if ($op -eq 0xfe) {
            if ($offset -ge $il.Length) { throw 'Malformed two-byte IL opcode.' }
            $op = 0xfe00 -bor [int]$il[$offset]
            $offset++
        }

        # Resolve branches using only values already known to the static evaluator.
        if ($op -ge 0x2b -and $op -le 0x37) {
            if ($offset -ge $il.Length) { throw 'Malformed short branch operand.' }
            $delta = [int]$il[$offset]
            if ($delta -ge 128) { $delta -= 256 }
            $offset++
            $branchOp = $op + 0x0d
            $takeBranch = $false
            $runtimeConditionCode = $null
            if ($branchOp -eq 0x38) { $takeBranch = $true }
            elseif ($branchOp -eq 0x39 -or $branchOp -eq 0x3a) {
                if ($stack.Count -eq 0) { throw 'Malformed IL: evaluation stack underflow at conditional branch.' }
                $condition = $stack[$stack.Count - 1]; $stack.RemoveAt($stack.Count - 1)
                if ($condition.Kind -eq 'Boolean') { $truth = [bool]$condition.Value }
                elseif ($condition.Kind -eq 'String') { $truth = $null -ne $condition.Value }
                elseif ($condition.Kind -eq 'Int32') { $truth = [int]$condition.Value -ne 0 }
                elseif ($condition.Kind -eq 'DynamicBoolean') { $runtimeConditionCode = "([bool]($($condition.Value)))" }
                elseif ($condition.Kind -eq 'DynamicInt32') { $runtimeConditionCode = "([int]($($condition.Value)) -ne 0)" }
                elseif ($condition.Kind -eq 'DynamicString') { $runtimeConditionCode = "(`$null -ne ($($condition.Value)))" }
                else { throw 'Unsupported IL condition type.' }
                if (-not $runtimeConditionCode) { $takeBranch = if ($branchOp -eq 0x39) { -not $truth } else { $truth } }
            } else {
                if ($stack.Count -lt 2) { throw 'Malformed IL: evaluation stack underflow at comparison branch.' }
                $right = $stack[$stack.Count - 1]; $stack.RemoveAt($stack.Count - 1)
                $left = $stack[$stack.Count - 1]; $stack.RemoveAt($stack.Count - 1)
                if ($left.Kind -in @('Int32','DynamicInt32','Int64','DynamicInt64') -and $right.Kind -in @('Int32','DynamicInt32','Int64','DynamicInt64') -and ($left.Kind -like 'Dynamic*' -or $right.Kind -like 'Dynamic*')) {
                    $leftCode = if ($left.Kind -like 'Dynamic*') { $left.Value } else { [string]$left.Value }
                    $rightCode = if ($right.Kind -like 'Dynamic*') { $right.Value } else { [string]$right.Value }
                    $isInt64Branch = $left.Kind -in @('Int64','DynamicInt64') -or $right.Kind -in @('Int64','DynamicInt64')
                    $operandType = if ($isInt64Branch) { 'long' } else { 'int' }
                    if ($branchOp -ge 0x41 -and $branchOp -le 0x44) {
                        if ($isInt64Branch) {
                            $leftCode = "[BitConverter]::ToUInt64([BitConverter]::GetBytes([long]($leftCode)),0)"
                            $rightCode = "[BitConverter]::ToUInt64([BitConverter]::GetBytes([long]($rightCode)),0)"
                            $operandType = 'ulong'
                        } else {
                            $leftCode = "[BitConverter]::ToUInt32([BitConverter]::GetBytes([int]($leftCode)),0)"
                            $rightCode = "[BitConverter]::ToUInt32([BitConverter]::GetBytes([int]($rightCode)),0)"
                            $operandType = 'uint'
                        }
                    }
                    $comparisonOperator = switch ($branchOp) { 0x3b { '-eq' } 0x3c { '-ge' } 0x3d { '-gt' } 0x3e { '-le' } 0x3f { '-lt' } 0x40 { '-ne' } 0x41 { '-ge' } 0x42 { '-gt' } 0x43 { '-le' } 0x44 { '-lt' } }
                    if (-not $comparisonOperator) { throw 'Unsupported dynamic branch comparison.' }
                    $runtimeConditionCode = "(([$operandType]($leftCode)) $comparisonOperator ([$operandType]($rightCode)))"
                } else {
                    if ($left.Kind -ne $right.Kind) { throw 'Unsupported IL: branch compares values of different types.' }
                    if ($left.Kind -like 'Dynamic*') { throw 'Unsupported IL: runtime-dependent branch conditions are not statically translated.' }
                    if ($branchOp -ge 0x3c -and $branchOp -le 0x3f -or $branchOp -ge 0x41 -and $branchOp -le 0x44) {
                        if ($left.Kind -ne 'Int32') { throw 'Unsupported IL: ordered branch comparisons require Int32 values.' }
                    }
                    if ($branchOp -ge 0x41 -and $branchOp -le 0x44) {
                        $leftValue = [BitConverter]::ToUInt32([BitConverter]::GetBytes([int]$left.Value), 0)
                        $rightValue = [BitConverter]::ToUInt32([BitConverter]::GetBytes([int]$right.Value), 0)
                    } else { $leftValue = $left.Value; $rightValue = $right.Value }
                    if ($left.Kind -eq 'String') { $equal = [string]::Equals([string]$left.Value, [string]$right.Value, [StringComparison]::Ordinal) }
                    else { $equal = $leftValue -eq $rightValue }
                    switch ($branchOp) {
                        0x3b { $takeBranch = $equal }
                        0x3c { $takeBranch = $leftValue -ge $rightValue }
                        0x3d { $takeBranch = $leftValue -gt $rightValue }
                        0x3e { $takeBranch = $leftValue -le $rightValue }
                        0x3f { $takeBranch = $leftValue -lt $rightValue }
                        0x40 { $takeBranch = -not $equal }
                        0x41 { $takeBranch = $leftValue -ge $rightValue }
                        0x42 { $takeBranch = $leftValue -gt $rightValue }
                        0x43 { $takeBranch = $leftValue -le $rightValue }
                        0x44 { $takeBranch = $leftValue -lt $rightValue }
                    }
                }
            }
            if ($runtimeConditionCode) {
                $targetOffset = $offset + $delta
                if ($targetOffset -le $offset -or $targetOffset -gt $il.Length) { throw 'Unsupported IL: runtime conditional branches must be forward branches.' }
                $predicate = if ($branchOp -eq 0x39) { $runtimeConditionCode } else { "-not ($runtimeConditionCode)" }
                $output.Add("if ($predicate) {")
                $conditionalEnds.Add([pscustomobject]@{ EndOffset = $targetOffset; HasElse = $false })
                continue
            }
            if ($branchOp -eq 0x38 -and $conditionalEnds.Count -gt 0) {
                $activeConditional = $conditionalEnds[$conditionalEnds.Count - 1]
                $jumpTarget = $offset + $delta
                if (-not $activeConditional.HasElse -and $jumpTarget -gt $activeConditional.EndOffset) {
                    $elseOffset = $activeConditional.EndOffset
                    if ($jumpTarget -gt $il.Length) { throw 'Malformed IL branch target.' }
                    $output.Add('} else {')
                    $activeConditional.HasElse = $true
                    $activeConditional.EndOffset = $jumpTarget
                    $offset = $elseOffset
                    continue
                }
            }
            if ($takeBranch) {
                $targetOffset = $offset + $delta
                if ($targetOffset -lt 0 -or $targetOffset -gt $il.Length) { throw 'Malformed IL branch target.' }
                $offset = $targetOffset
            }
            continue
        }
        if ($op -ge 0x38 -and $op -le 0x44) {
            if (($offset + 4) -gt $il.Length) { throw 'Malformed long branch operand.' }
            $delta = [BitConverter]::ToInt32($il, $offset)
            $offset += 4
            $branchOp = $op
            $takeBranch = $false
            $runtimeConditionCode = $null
            if ($branchOp -eq 0x38) { $takeBranch = $true }
            elseif ($branchOp -eq 0x39 -or $branchOp -eq 0x3a) {
                if ($stack.Count -eq 0) { throw 'Malformed IL: evaluation stack underflow at conditional branch.' }
                $condition = $stack[$stack.Count - 1]; $stack.RemoveAt($stack.Count - 1)
                if ($condition.Kind -eq 'Boolean') { $truth = [bool]$condition.Value }
                elseif ($condition.Kind -eq 'String') { $truth = $null -ne $condition.Value }
                elseif ($condition.Kind -eq 'Int32') { $truth = [int]$condition.Value -ne 0 }
                elseif ($condition.Kind -eq 'DynamicBoolean') { $runtimeConditionCode = "([bool]($($condition.Value)))" }
                elseif ($condition.Kind -eq 'DynamicInt32') { $runtimeConditionCode = "([int]($($condition.Value)) -ne 0)" }
                elseif ($condition.Kind -eq 'DynamicString') { $runtimeConditionCode = "(`$null -ne ($($condition.Value)))" }
                else { throw 'Unsupported IL condition type.' }
                if (-not $runtimeConditionCode) { $takeBranch = if ($branchOp -eq 0x39) { -not $truth } else { $truth } }
            } else {
                if ($stack.Count -lt 2) { throw 'Malformed IL: evaluation stack underflow at comparison branch.' }
                $right = $stack[$stack.Count - 1]; $stack.RemoveAt($stack.Count - 1)
                $left = $stack[$stack.Count - 1]; $stack.RemoveAt($stack.Count - 1)
                if ($left.Kind -in @('Int32','DynamicInt32','Int64','DynamicInt64') -and $right.Kind -in @('Int32','DynamicInt32','Int64','DynamicInt64') -and ($left.Kind -like 'Dynamic*' -or $right.Kind -like 'Dynamic*')) {
                    $leftCode = if ($left.Kind -like 'Dynamic*') { $left.Value } else { [string]$left.Value }
                    $rightCode = if ($right.Kind -like 'Dynamic*') { $right.Value } else { [string]$right.Value }
                    $isInt64Branch = $left.Kind -in @('Int64','DynamicInt64') -or $right.Kind -in @('Int64','DynamicInt64')
                    $operandType = if ($isInt64Branch) { 'long' } else { 'int' }
                    if ($branchOp -ge 0x41 -and $branchOp -le 0x44) {
                        if ($isInt64Branch) {
                            $leftCode = "[BitConverter]::ToUInt64([BitConverter]::GetBytes([long]($leftCode)),0)"
                            $rightCode = "[BitConverter]::ToUInt64([BitConverter]::GetBytes([long]($rightCode)),0)"
                            $operandType = 'ulong'
                        } else {
                            $leftCode = "[BitConverter]::ToUInt32([BitConverter]::GetBytes([int]($leftCode)),0)"
                            $rightCode = "[BitConverter]::ToUInt32([BitConverter]::GetBytes([int]($rightCode)),0)"
                            $operandType = 'uint'
                        }
                    }
                    $comparisonOperator = switch ($branchOp) { 0x3b { '-eq' } 0x3c { '-ge' } 0x3d { '-gt' } 0x3e { '-le' } 0x3f { '-lt' } 0x40 { '-ne' } 0x41 { '-ge' } 0x42 { '-gt' } 0x43 { '-le' } 0x44 { '-lt' } }
                    if (-not $comparisonOperator) { throw 'Unsupported dynamic branch comparison.' }
                    $runtimeConditionCode = "(([$operandType]($leftCode)) $comparisonOperator ([$operandType]($rightCode)))"
                } else {
                    if ($left.Kind -ne $right.Kind) { throw 'Unsupported IL: branch compares values of different types.' }
                    if ($left.Kind -like 'Dynamic*') { throw 'Unsupported IL: runtime-dependent branch conditions are not statically translated.' }
                    if ($branchOp -ge 0x3c -and $branchOp -le 0x3f -or $branchOp -ge 0x41 -and $branchOp -le 0x44) {
                        if ($left.Kind -ne 'Int32') { throw 'Unsupported IL: ordered branch comparisons require Int32 values.' }
                    }
                    if ($branchOp -ge 0x41 -and $branchOp -le 0x44) {
                        $leftValue = [BitConverter]::ToUInt32([BitConverter]::GetBytes([int]$left.Value), 0)
                        $rightValue = [BitConverter]::ToUInt32([BitConverter]::GetBytes([int]$right.Value), 0)
                    } else { $leftValue = $left.Value; $rightValue = $right.Value }
                    if ($left.Kind -eq 'String') { $equal = [string]::Equals([string]$left.Value, [string]$right.Value, [StringComparison]::Ordinal) }
                    else { $equal = $leftValue -eq $rightValue }
                    switch ($branchOp) {
                        0x3b { $takeBranch = $equal }
                        0x3c { $takeBranch = $leftValue -ge $rightValue }
                        0x3d { $takeBranch = $leftValue -gt $rightValue }
                        0x3e { $takeBranch = $leftValue -le $rightValue }
                        0x3f { $takeBranch = $leftValue -lt $rightValue }
                        0x40 { $takeBranch = -not $equal }
                        0x41 { $takeBranch = $leftValue -ge $rightValue }
                        0x42 { $takeBranch = $leftValue -gt $rightValue }
                        0x43 { $takeBranch = $leftValue -le $rightValue }
                        0x44 { $takeBranch = $leftValue -lt $rightValue }
                    }
                }
            }
            if ($runtimeConditionCode) {
                $targetOffset = $offset + $delta
                if ($targetOffset -le $offset -or $targetOffset -gt $il.Length) { throw 'Unsupported IL: runtime conditional branches must be forward branches.' }
                $predicate = if ($branchOp -eq 0x39) { $runtimeConditionCode } else { "-not ($runtimeConditionCode)" }
                $output.Add("if ($predicate) {")
                $conditionalEnds.Add([pscustomobject]@{ EndOffset = $targetOffset; HasElse = $false })
                continue
            }
            if ($branchOp -eq 0x38 -and $conditionalEnds.Count -gt 0) {
                $activeConditional = $conditionalEnds[$conditionalEnds.Count - 1]
                $jumpTarget = $offset + $delta
                if (-not $activeConditional.HasElse -and $jumpTarget -gt $activeConditional.EndOffset) {
                    $elseOffset = $activeConditional.EndOffset
                    if ($jumpTarget -gt $il.Length) { throw 'Malformed IL branch target.' }
                    $output.Add('} else {')
                    $activeConditional.HasElse = $true
                    $activeConditional.EndOffset = $jumpTarget
                    $offset = $elseOffset
                    continue
                }
            }
            if ($takeBranch) {
                $targetOffset = $offset + $delta
                if ($targetOffset -lt 0 -or $targetOffset -gt $il.Length) { throw 'Malformed IL branch target.' }
                $offset = $targetOffset
            }
            continue
        }
        if ($op -eq 0x45) { # switch <count> <relative targets>
            if (($offset + 4) -gt $il.Length -or $stack.Count -eq 0) { throw 'Malformed IL switch.' }
            $count = [BitConverter]::ToInt32($il, $offset); $offset += 4
            if ($count -lt 0 -or ($offset + 4L * $count) -gt $il.Length) { throw 'Malformed IL switch table.' }
            $switchBase = $offset + 4 * $count
            $selector = $stack[$stack.Count - 1]; $stack.RemoveAt($stack.Count - 1)
            if ($selector.Kind -ne 'Int32') { throw 'Unsupported IL switch selector type.' }
            if ($selector.Value -ge 0 -and $selector.Value -lt $count) {
                $delta = [BitConverter]::ToInt32($il, $offset + 4 * [int]$selector.Value)
                $targetOffset = $switchBase + $delta
                if ($targetOffset -lt 0 -or $targetOffset -gt $il.Length) { throw 'Malformed IL switch target.' }
                $offset = $targetOffset
            } else { $offset = $switchBase }
            continue
        }
        switch ($op) {
            0x00 { continue } # nop
            0x02 { # ldarg.0 for Main(string[] args)
                if (-not $hasStringArguments) { throw 'Unsupported IL: ldarg.0 is only translated for Main(string[] args).' }
                $stack.Add([pscustomobject]@{ Kind = 'StringArray'; Value = '$script:TranslatedArguments' }); continue
            }
            0x72 { # ldstr <metadata token>
                if (($offset + 4) -gt $il.Length) { throw 'Malformed IL string token.' }
                $token = [BitConverter]::ToInt32($il, $offset)
                $offset += 4
                $stack.Add([pscustomobject]@{ Kind = 'String'; Value = $entry.Module.ResolveString($token) })
                continue
            }
            0x1f { # ldc.i4.s <int8>
                if ($offset -ge $il.Length) { throw 'Malformed IL integer operand.' }
                $value = [int]$il[$offset]
                if ($value -ge 128) { $value -= 256 }
                $offset++
                $stack.Add([pscustomobject]@{ Kind = 'Int32'; Value = $value })
                continue
            }
            0x20 { # ldc.i4 <int32>
                if (($offset + 4) -gt $il.Length) { throw 'Malformed IL integer operand.' }
                $value = [BitConverter]::ToInt32($il, $offset)
                $offset += 4
                $stack.Add([pscustomobject]@{ Kind = 'Int32'; Value = $value })
                continue
            }
            0x21 { # ldc.i8 <int64>
                if (($offset + 8) -gt $il.Length) { throw 'Malformed IL Int64 operand.' }
                $value = [BitConverter]::ToInt64($il, $offset)
                $offset += 8
                $stack.Add([pscustomobject]@{ Kind = 'Int64'; Value = $value })
                continue
            }
            0x06 { $stack.Add($locals[0]); continue } # ldloc.0
            0x07 { $stack.Add($locals[1]); continue } # ldloc.1
            0x08 { $stack.Add($locals[2]); continue } # ldloc.2
            0x09 { $stack.Add($locals[3]); continue } # ldloc.3
            0x0a { # stloc.0
                if ($stack.Count -eq 0) { throw 'Malformed IL: evaluation stack underflow.' }
                $locals[0] = ConvertTo-DirectLocalValue $stack[$stack.Count - 1] $body.LocalVariables[0].LocalType.FullName; $stack.RemoveAt($stack.Count - 1); continue
            }
            0x0b { if ($stack.Count -eq 0) { throw 'Malformed IL: evaluation stack underflow.' }; $locals[1] = ConvertTo-DirectLocalValue $stack[$stack.Count - 1] $body.LocalVariables[1].LocalType.FullName; $stack.RemoveAt($stack.Count - 1); continue }
            0x0c { if ($stack.Count -eq 0) { throw 'Malformed IL: evaluation stack underflow.' }; $locals[2] = ConvertTo-DirectLocalValue $stack[$stack.Count - 1] $body.LocalVariables[2].LocalType.FullName; $stack.RemoveAt($stack.Count - 1); continue }
            0x0d { if ($stack.Count -eq 0) { throw 'Malformed IL: evaluation stack underflow.' }; $locals[3] = ConvertTo-DirectLocalValue $stack[$stack.Count - 1] $body.LocalVariables[3].LocalType.FullName; $stack.RemoveAt($stack.Count - 1); continue }
            0x11 { # ldloc.s
                if ($offset -ge $il.Length) { throw 'Malformed IL local index.' }
                $index = [int]$il[$offset]; $offset++
                if ($index -ge $locals.Count) { throw 'Malformed IL local index.' }
                $stack.Add($locals[$index]); continue
            }
            0x13 { # stloc.s
                if ($offset -ge $il.Length -or $stack.Count -eq 0) { throw 'Malformed IL local store.' }
                $index = [int]$il[$offset]; $offset++
                if ($index -ge $locals.Count) { throw 'Malformed IL local index.' }
                $locals[$index] = ConvertTo-DirectLocalValue $stack[$stack.Count - 1] $body.LocalVariables[$index].LocalType.FullName; $stack.RemoveAt($stack.Count - 1); continue
            }
            0x25 { # dup
                if ($stack.Count -eq 0) { throw 'Malformed IL: evaluation stack underflow.' }
                $stack.Add($stack[$stack.Count - 1]); continue
            }
            0x26 { # pop
                if ($stack.Count -eq 0) { throw 'Malformed IL: evaluation stack underflow.' }
                $stack.RemoveAt($stack.Count - 1); continue
            }
            0x8e { # ldlen
                if ($stack.Count -eq 0) { throw 'Malformed IL: evaluation stack underflow.' }
                $array = $stack[$stack.Count - 1]; $stack.RemoveAt($stack.Count - 1)
                if ($array.Kind -ne 'StringArray') { throw 'Unsupported IL: ldlen currently requires the Main string[] argument.' }
                $stack.Add([pscustomobject]@{ Kind = 'DynamicInt32'; Value = '$script:TranslatedArguments.Length' }); continue
            }
            0x8d { # newarr
                if (($offset + 4) -gt $il.Length -or $stack.Count -eq 0) { throw 'Malformed IL newarr.' }
                $token = [BitConverter]::ToInt32($il, $offset); $offset += 4
                $elementType = $entry.Module.ResolveType($token)
                $length = $stack[$stack.Count - 1]; $stack.RemoveAt($stack.Count - 1)
                if ($elementType.FullName -ne 'System.Char' -or $length.Kind -ne 'Int32' -or $length.Value -lt 0 -or $length.Value -gt 4096) { throw 'Unsupported IL: newarr currently supports only a Char array with a constant length from 0 through 4096.' }
                $characters = New-Object 'System.Char[]' ([int]$length.Value)
                $stack.Add([pscustomobject]@{ Kind = 'CharArray'; Value = $characters }); continue
            }
            0x9d { # stelem.i2 (Char array element)
                if ($stack.Count -lt 3) { throw 'Malformed IL: evaluation stack underflow at stelem.i2.' }
                $value = $stack[$stack.Count - 1]; $stack.RemoveAt($stack.Count - 1)
                $index = $stack[$stack.Count - 1]; $stack.RemoveAt($stack.Count - 1)
                $array = $stack[$stack.Count - 1]; $stack.RemoveAt($stack.Count - 1)
                if ($array.Kind -ne 'CharArray' -or $index.Kind -ne 'Int32' -or $value.Kind -ne 'Int32' -or $index.Value -lt 0 -or $index.Value -ge $array.Value.Length -or $value.Value -lt 0 -or $value.Value -gt 65535) { throw 'Unsupported IL: stelem.i2 requires an in-range constant Char array index and value.' }
                $array.Value[[int]$index.Value] = [char][int]$value.Value
                continue
            }
            0x9a { # ldelem.ref
                if ($stack.Count -lt 2) { throw 'Malformed IL: evaluation stack underflow.' }
                $index = $stack[$stack.Count - 1]; $stack.RemoveAt($stack.Count - 1)
                $array = $stack[$stack.Count - 1]; $stack.RemoveAt($stack.Count - 1)
                if ($index.Kind -notin @('Int32','DynamicInt32')) { throw 'Unsupported IL: ldelem.ref requires an Int32 index.' }
                if ($index.Kind -eq 'Int32') { $indexCode = [string][int]$index.Value }
                else { $indexCode = "[int]($($index.Value))" }
                if ($array.Kind -eq 'StringArray') {
                    $stack.Add([pscustomobject]@{ Kind = 'DynamicString'; Value = "(Get-TranslatedArgument -Index ($indexCode))" })
                } elseif ($array.Kind -eq 'StringArrayLiteral' -and $index.Kind -eq 'Int32') {
                    if ($index.Value -lt 0 -or $index.Value -ge $array.Value.Length) { throw 'Unsupported IL: constant string array index is out of range.' }
                    $stack.Add([pscustomobject]@{ Kind = 'String'; Value = [string]$array.Value[[int]$index.Value] })
                } elseif ($array.Kind -eq 'DynamicStringArray') {
                    $stack.Add([pscustomobject]@{ Kind = 'DynamicString'; Value = "([string]($($array.Value))[[int]($indexCode)])" })
                } else { throw 'Unsupported IL: ldelem.ref requires a supported string array.' }
                continue
            }
            0x69 { # conv.i4
                if ($stack.Count -eq 0) { throw 'Malformed IL: evaluation stack underflow.' }
                $value = $stack[$stack.Count - 1]
                if ($value.Kind -notin @('Int32','DynamicInt32')) { throw 'Unsupported IL: conv.i4 input type is unsupported.' }
                continue
            }
            0x6a { # conv.i8
                if ($stack.Count -eq 0) { throw 'Malformed IL: evaluation stack underflow.' }
                $value = $stack[$stack.Count - 1]; $stack.RemoveAt($stack.Count - 1)
                if ($value.Kind -eq 'Int32') { $stack.Add([pscustomobject]@{ Kind = 'Int64'; Value = [long]$value.Value }) }
                elseif ($value.Kind -eq 'DynamicInt32') { $stack.Add([pscustomobject]@{ Kind = 'DynamicInt64'; Value = "[long]($($value.Value))" }) }
                elseif ($value.Kind -in @('Int64','DynamicInt64')) { $stack.Add($value) }
                else { throw 'Unsupported IL: conv.i8 input type is unsupported.' }
                continue
            }
            0x6e { # conv.u8
                if ($stack.Count -eq 0) { throw 'Malformed IL: evaluation stack underflow.' }
                $value = $stack[$stack.Count - 1]; $stack.RemoveAt($stack.Count - 1)
                if ($value.Kind -in @('Int32','Int64')) { $stack.Add([pscustomobject]@{ Kind = 'UInt64'; Value = [BitConverter]::ToUInt64([BitConverter]::GetBytes([long]$value.Value), 0) }) }
                elseif ($value.Kind -eq 'UInt64') { $stack.Add($value) }
                elseif ($value.Kind -in @('DynamicInt32','DynamicInt64')) { $stack.Add([pscustomobject]@{ Kind = 'DynamicUInt64'; Value = "[BitConverter]::ToUInt64([BitConverter]::GetBytes([long]($($value.Value))),0)" }) }
                elseif ($value.Kind -eq 'DynamicUInt64') { $stack.Add($value) }
                else { throw 'Unsupported IL: conv.u8 input type is unsupported.' }
                continue
            }
            0x58 { # add
                if ($stack.Count -lt 2) { throw 'Malformed IL: evaluation stack underflow.' }
                $right = $stack[$stack.Count - 1]; $stack.RemoveAt($stack.Count - 1)
                $left = $stack[$stack.Count - 1]; $stack.RemoveAt($stack.Count - 1)
                if ($left.Kind -in @('Int64','DynamicInt64') -or $right.Kind -in @('Int64','DynamicInt64')) {
                    if ($left.Kind -notin @('Int32','DynamicInt32','Int64','DynamicInt64') -or $right.Kind -notin @('Int32','DynamicInt32','Int64','DynamicInt64')) { throw 'Unsupported IL: Int64 add operands are unsupported.' }
                    $leftCode = if ($left.Kind -like 'Dynamic*') { $left.Value } else { [string][long]$left.Value }
                    $rightCode = if ($right.Kind -like 'Dynamic*') { $right.Value } else { [string][long]$right.Value }
                    $stack.Add([pscustomobject]@{ Kind = 'DynamicInt64'; Value = "(Convert-IlInt64 ([System.Numerics.BigInteger]($leftCode) + [System.Numerics.BigInteger]($rightCode)))" }); continue
                }
                if ($left.Kind -eq 'DynamicInt32' -or $right.Kind -eq 'DynamicInt32') {
                    if ($left.Kind -notin @('Int32','DynamicInt32') -or $right.Kind -notin @('Int32','DynamicInt32')) { throw 'Unsupported IL: add requires Int32 values.' }
                    $leftCode = if ($left.Kind -eq 'DynamicInt32') { $left.Value } else { [string][int]$left.Value }
                    $rightCode = if ($right.Kind -eq 'DynamicInt32') { $right.Value } else { [string][int]$right.Value }
                    $stack.Add([pscustomobject]@{ Kind = 'DynamicInt32'; Value = "(Convert-IlInt32 (([long]($leftCode)) + ([long]($rightCode))))" }); continue
                }
                if ($left.Kind -ne 'Int32' -or $right.Kind -ne 'Int32') { throw 'Unsupported IL: add currently requires Int32 values.' }
                $sum = [long]$left.Value + [long]$right.Value
                $wrapped = [BitConverter]::ToInt32([BitConverter]::GetBytes($sum), 0)
                $stack.Add([pscustomobject]@{ Kind = 'Int32'; Value = $wrapped }); continue
            }
            0x59 { # sub
                if ($stack.Count -lt 2) { throw 'Malformed IL: evaluation stack underflow.' }
                $right = $stack[$stack.Count - 1]; $stack.RemoveAt($stack.Count - 1)
                $left = $stack[$stack.Count - 1]; $stack.RemoveAt($stack.Count - 1)
                if ($left.Kind -in @('Int64','DynamicInt64') -or $right.Kind -in @('Int64','DynamicInt64')) {
                    if ($left.Kind -notin @('Int32','DynamicInt32','Int64','DynamicInt64') -or $right.Kind -notin @('Int32','DynamicInt32','Int64','DynamicInt64')) { throw 'Unsupported IL: Int64 sub operands are unsupported.' }
                    $leftCode = if ($left.Kind -like 'Dynamic*') { $left.Value } else { [string][long]$left.Value }
                    $rightCode = if ($right.Kind -like 'Dynamic*') { $right.Value } else { [string][long]$right.Value }
                    $stack.Add([pscustomobject]@{ Kind = 'DynamicInt64'; Value = "(Convert-IlInt64 ([System.Numerics.BigInteger]($leftCode) - [System.Numerics.BigInteger]($rightCode)))" }); continue
                }
                if ($left.Kind -eq 'DynamicInt32' -or $right.Kind -eq 'DynamicInt32') {
                    if ($left.Kind -notin @('Int32','DynamicInt32') -or $right.Kind -notin @('Int32','DynamicInt32')) { throw 'Unsupported IL: sub requires Int32 values.' }
                    $leftCode = if ($left.Kind -eq 'DynamicInt32') { $left.Value } else { [string][int]$left.Value }
                    $rightCode = if ($right.Kind -eq 'DynamicInt32') { $right.Value } else { [string][int]$right.Value }
                    $stack.Add([pscustomobject]@{ Kind = 'DynamicInt32'; Value = "(Convert-IlInt32 (([long]($leftCode)) - ([long]($rightCode))))" }); continue
                }
                if ($left.Kind -ne 'Int32' -or $right.Kind -ne 'Int32') { throw 'Unsupported IL: sub currently requires Int32 values.' }
                $wrapped = [BitConverter]::ToInt32([BitConverter]::GetBytes(([long]$left.Value - [long]$right.Value)), 0)
                $stack.Add([pscustomobject]@{ Kind = 'Int32'; Value = $wrapped }); continue
            }
            0x5a { # mul
                if ($stack.Count -lt 2) { throw 'Malformed IL: evaluation stack underflow.' }
                $right = $stack[$stack.Count - 1]; $stack.RemoveAt($stack.Count - 1)
                $left = $stack[$stack.Count - 1]; $stack.RemoveAt($stack.Count - 1)
                if ($left.Kind -in @('Int64','DynamicInt64') -or $right.Kind -in @('Int64','DynamicInt64')) {
                    if ($left.Kind -notin @('Int32','DynamicInt32','Int64','DynamicInt64') -or $right.Kind -notin @('Int32','DynamicInt32','Int64','DynamicInt64')) { throw 'Unsupported IL: Int64 mul operands are unsupported.' }
                    $leftCode = if ($left.Kind -like 'Dynamic*') { $left.Value } else { [string][long]$left.Value }
                    $rightCode = if ($right.Kind -like 'Dynamic*') { $right.Value } else { [string][long]$right.Value }
                    $stack.Add([pscustomobject]@{ Kind = 'DynamicInt64'; Value = "(Convert-IlInt64 ([System.Numerics.BigInteger]($leftCode) * [System.Numerics.BigInteger]($rightCode)))" }); continue
                }
                if ($left.Kind -eq 'DynamicInt32' -or $right.Kind -eq 'DynamicInt32') {
                    if ($left.Kind -notin @('Int32','DynamicInt32') -or $right.Kind -notin @('Int32','DynamicInt32')) { throw 'Unsupported IL: mul requires Int32 values.' }
                    $leftCode = if ($left.Kind -eq 'DynamicInt32') { $left.Value } else { [string][int]$left.Value }
                    $rightCode = if ($right.Kind -eq 'DynamicInt32') { $right.Value } else { [string][int]$right.Value }
                    $stack.Add([pscustomobject]@{ Kind = 'DynamicInt32'; Value = "(Convert-IlInt32 (([long]($leftCode)) * ([long]($rightCode))))" }); continue
                }
                if ($left.Kind -ne 'Int32' -or $right.Kind -ne 'Int32') { throw 'Unsupported IL: mul currently requires Int32 values.' }
                $wrapped = [BitConverter]::ToInt32([BitConverter]::GetBytes(([long]$left.Value * [long]$right.Value)), 0)
                $stack.Add([pscustomobject]@{ Kind = 'Int32'; Value = $wrapped }); continue
            }
            0x5b { # div
                if ($stack.Count -lt 2) { throw 'Malformed IL: evaluation stack underflow.' }
                $right = $stack[$stack.Count - 1]; $stack.RemoveAt($stack.Count - 1)
                $left = $stack[$stack.Count - 1]; $stack.RemoveAt($stack.Count - 1)
                if ($left.Kind -in @('Int64','DynamicInt64') -or $right.Kind -in @('Int64','DynamicInt64')) {
                    if ($left.Kind -notin @('Int32','DynamicInt32','Int64','DynamicInt64') -or $right.Kind -notin @('Int32','DynamicInt32','Int64','DynamicInt64')) { throw 'Unsupported IL: Int64 division operands are unsupported.' }
                    if ($left.Kind -like 'Dynamic*' -or $right.Kind -like 'Dynamic*') {
                        $leftCode = if ($left.Kind -like 'Dynamic*') { $left.Value } else { [string][long]$left.Value }
                        $rightCode = if ($right.Kind -like 'Dynamic*') { $right.Value } else { [string][long]$right.Value }
                        $stack.Add([pscustomobject]@{ Kind = 'DynamicInt64'; Value = "(Invoke-IlInt64Divide -Left ([long]($leftCode)) -Right ([long]($rightCode)))" }); continue
                    }
                    if ([long]$right.Value -eq 0) { throw 'Unsupported IL: constant Int64 division by zero.' }
                    if ([long]$left.Value -eq [long]::MinValue -and [long]$right.Value -eq -1) { throw 'Unsupported IL: Int64 division overflow.' }
                    $quotient64 = [System.Numerics.BigInteger]::Divide([System.Numerics.BigInteger][long]$left.Value, [System.Numerics.BigInteger][long]$right.Value)
                    $stack.Add([pscustomobject]@{ Kind = 'Int64'; Value = [long]$quotient64 }); continue
                }
                if ($left.Kind -eq 'DynamicInt32' -or $right.Kind -eq 'DynamicInt32') {
                    if ($left.Kind -notin @('Int32','DynamicInt32') -or $right.Kind -notin @('Int32','DynamicInt32')) { throw 'Unsupported IL: div requires Int32 values.' }
                    $leftCode = if ($left.Kind -eq 'DynamicInt32') { $left.Value } else { [string][int]$left.Value }
                    $rightCode = if ($right.Kind -eq 'DynamicInt32') { $right.Value } else { [string][int]$right.Value }
                    $stack.Add([pscustomobject]@{ Kind = 'DynamicInt32'; Value = "(Invoke-IlInt32Divide -Left ($leftCode) -Right ($rightCode))" }); continue
                }
                if ($left.Kind -ne 'Int32' -or $right.Kind -ne 'Int32') { throw 'Unsupported IL: div currently requires Int32 values.' }
                if ([int]$right.Value -eq 0) { throw 'Unsupported IL: constant division by zero.' }
                if ([int]$left.Value -eq -2147483648 -and [int]$right.Value -eq -1) { throw 'Unsupported IL: Int32 division overflow.' }
                $quotient = [int][Math]::Truncate([double]$left.Value / [double]$right.Value)
                $stack.Add([pscustomobject]@{ Kind = 'Int32'; Value = $quotient }); continue
            }
            0x5d { # rem
                if ($stack.Count -lt 2) { throw 'Malformed IL: evaluation stack underflow.' }
                $right = $stack[$stack.Count - 1]; $stack.RemoveAt($stack.Count - 1)
                $left = $stack[$stack.Count - 1]; $stack.RemoveAt($stack.Count - 1)
                if ($left.Kind -in @('Int64','DynamicInt64') -or $right.Kind -in @('Int64','DynamicInt64')) {
                    if ($left.Kind -notin @('Int32','DynamicInt32','Int64','DynamicInt64') -or $right.Kind -notin @('Int32','DynamicInt32','Int64','DynamicInt64')) { throw 'Unsupported IL: Int64 remainder operands are unsupported.' }
                    if ($left.Kind -like 'Dynamic*' -or $right.Kind -like 'Dynamic*') {
                        $leftCode = if ($left.Kind -like 'Dynamic*') { $left.Value } else { [string][long]$left.Value }
                        $rightCode = if ($right.Kind -like 'Dynamic*') { $right.Value } else { [string][long]$right.Value }
                        $stack.Add([pscustomobject]@{ Kind = 'DynamicInt64'; Value = "(Invoke-IlInt64Remainder -Left ([long]($leftCode)) -Right ([long]($rightCode)))" }); continue
                    }
                    if ([long]$right.Value -eq 0) { throw 'Unsupported IL: constant Int64 remainder by zero.' }
                    $remainder64 = [System.Numerics.BigInteger][long]$left.Value % [System.Numerics.BigInteger][long]$right.Value
                    $stack.Add([pscustomobject]@{ Kind = 'Int64'; Value = [long]$remainder64 }); continue
                }
                if ($left.Kind -eq 'DynamicInt32' -or $right.Kind -eq 'DynamicInt32') {
                    if ($left.Kind -notin @('Int32','DynamicInt32') -or $right.Kind -notin @('Int32','DynamicInt32')) { throw 'Unsupported IL: rem requires Int32 values.' }
                    $leftCode = if ($left.Kind -eq 'DynamicInt32') { $left.Value } else { [string][int]$left.Value }
                    $rightCode = if ($right.Kind -eq 'DynamicInt32') { $right.Value } else { [string][int]$right.Value }
                    $stack.Add([pscustomobject]@{ Kind = 'DynamicInt32'; Value = "(Invoke-IlInt32Remainder -Left ($leftCode) -Right ($rightCode))" }); continue
                }
                if ($left.Kind -ne 'Int32' -or $right.Kind -ne 'Int32') { throw 'Unsupported IL: rem currently requires Int32 values.' }
                if ([int]$right.Value -eq 0) { throw 'Unsupported IL: constant remainder by zero.' }
                $stack.Add([pscustomobject]@{ Kind = 'Int32'; Value = ([int]$left.Value % [int]$right.Value) }); continue
            }
            0x5f { # and
                if ($stack.Count -lt 2) { throw 'Malformed IL: evaluation stack underflow.' }
                $right = $stack[$stack.Count - 1]; $stack.RemoveAt($stack.Count - 1)
                $left = $stack[$stack.Count - 1]; $stack.RemoveAt($stack.Count - 1)
                if ($left.Kind -in @('Int64','DynamicInt64') -or $right.Kind -in @('Int64','DynamicInt64')) {
                    if ($left.Kind -notin @('Int32','DynamicInt32','Int64','DynamicInt64') -or $right.Kind -notin @('Int32','DynamicInt32','Int64','DynamicInt64')) { throw 'Unsupported IL: Int64 and operands are unsupported.' }
                    if ($left.Kind -like 'Dynamic*' -or $right.Kind -like 'Dynamic*') {
                        $leftCode = if ($left.Kind -like 'Dynamic*') { $left.Value } else { [string][long]$left.Value }
                        $rightCode = if ($right.Kind -like 'Dynamic*') { $right.Value } else { [string][long]$right.Value }
                        $stack.Add([pscustomobject]@{ Kind = 'DynamicInt64'; Value = "([long]($leftCode) -band [long]($rightCode))" }); continue
                    }
                    $stack.Add([pscustomobject]@{ Kind = 'Int64'; Value = ([long]$left.Value -band [long]$right.Value) }); continue
                }
                if ($left.Kind -eq 'DynamicInt32' -or $right.Kind -eq 'DynamicInt32') {
                    if ($left.Kind -notin @('Int32','DynamicInt32') -or $right.Kind -notin @('Int32','DynamicInt32')) { throw 'Unsupported IL: and requires Int32 values.' }
                    $leftCode = if ($left.Kind -eq 'DynamicInt32') { $left.Value } else { [string][int]$left.Value }
                    $rightCode = if ($right.Kind -eq 'DynamicInt32') { $right.Value } else { [string][int]$right.Value }
                    $stack.Add([pscustomobject]@{ Kind = 'DynamicInt32'; Value = "(Convert-IlInt32 (([int]($leftCode)) -band ([int]($rightCode))))" }); continue
                }
                if ($left.Kind -ne 'Int32' -or $right.Kind -ne 'Int32') { throw 'Unsupported IL: and currently requires Int32 values.' }
                $stack.Add([pscustomobject]@{ Kind = 'Int32'; Value = ([int]$left.Value -band [int]$right.Value) }); continue
            }
            0x60 { # or
                if ($stack.Count -lt 2) { throw 'Malformed IL: evaluation stack underflow.' }
                $right = $stack[$stack.Count - 1]; $stack.RemoveAt($stack.Count - 1)
                $left = $stack[$stack.Count - 1]; $stack.RemoveAt($stack.Count - 1)
                if ($left.Kind -in @('Int64','DynamicInt64') -or $right.Kind -in @('Int64','DynamicInt64')) {
                    if ($left.Kind -notin @('Int32','DynamicInt32','Int64','DynamicInt64') -or $right.Kind -notin @('Int32','DynamicInt32','Int64','DynamicInt64')) { throw 'Unsupported IL: Int64 or operands are unsupported.' }
                    if ($left.Kind -like 'Dynamic*' -or $right.Kind -like 'Dynamic*') {
                        $leftCode = if ($left.Kind -like 'Dynamic*') { $left.Value } else { [string][long]$left.Value }
                        $rightCode = if ($right.Kind -like 'Dynamic*') { $right.Value } else { [string][long]$right.Value }
                        $stack.Add([pscustomobject]@{ Kind = 'DynamicInt64'; Value = "([long]($leftCode) -bor [long]($rightCode))" }); continue
                    }
                    $stack.Add([pscustomobject]@{ Kind = 'Int64'; Value = ([long]$left.Value -bor [long]$right.Value) }); continue
                }
                if ($left.Kind -eq 'DynamicInt32' -or $right.Kind -eq 'DynamicInt32') {
                    if ($left.Kind -notin @('Int32','DynamicInt32') -or $right.Kind -notin @('Int32','DynamicInt32')) { throw 'Unsupported IL: or requires Int32 values.' }
                    $leftCode = if ($left.Kind -eq 'DynamicInt32') { $left.Value } else { [string][int]$left.Value }
                    $rightCode = if ($right.Kind -eq 'DynamicInt32') { $right.Value } else { [string][int]$right.Value }
                    $stack.Add([pscustomobject]@{ Kind = 'DynamicInt32'; Value = "(Convert-IlInt32 (([int]($leftCode)) -bor ([int]($rightCode))))" }); continue
                }
                if ($left.Kind -ne 'Int32' -or $right.Kind -ne 'Int32') { throw 'Unsupported IL: or currently requires Int32 values.' }
                $stack.Add([pscustomobject]@{ Kind = 'Int32'; Value = ([int]$left.Value -bor [int]$right.Value) }); continue
            }
            0x61 { # xor
                if ($stack.Count -lt 2) { throw 'Malformed IL: evaluation stack underflow.' }
                $right = $stack[$stack.Count - 1]; $stack.RemoveAt($stack.Count - 1)
                $left = $stack[$stack.Count - 1]; $stack.RemoveAt($stack.Count - 1)
                if ($left.Kind -in @('Int64','DynamicInt64') -or $right.Kind -in @('Int64','DynamicInt64')) {
                    if ($left.Kind -notin @('Int32','DynamicInt32','Int64','DynamicInt64') -or $right.Kind -notin @('Int32','DynamicInt32','Int64','DynamicInt64')) { throw 'Unsupported IL: Int64 xor operands are unsupported.' }
                    if ($left.Kind -like 'Dynamic*' -or $right.Kind -like 'Dynamic*') {
                        $leftCode = if ($left.Kind -like 'Dynamic*') { $left.Value } else { [string][long]$left.Value }
                        $rightCode = if ($right.Kind -like 'Dynamic*') { $right.Value } else { [string][long]$right.Value }
                        $stack.Add([pscustomobject]@{ Kind = 'DynamicInt64'; Value = "([long]($leftCode) -bxor [long]($rightCode))" }); continue
                    }
                    $stack.Add([pscustomobject]@{ Kind = 'Int64'; Value = ([long]$left.Value -bxor [long]$right.Value) }); continue
                }
                if ($left.Kind -eq 'DynamicInt32' -or $right.Kind -eq 'DynamicInt32') {
                    if ($left.Kind -notin @('Int32','DynamicInt32') -or $right.Kind -notin @('Int32','DynamicInt32')) { throw 'Unsupported IL: xor requires Int32 values.' }
                    $leftCode = if ($left.Kind -eq 'DynamicInt32') { $left.Value } else { [string][int]$left.Value }
                    $rightCode = if ($right.Kind -eq 'DynamicInt32') { $right.Value } else { [string][int]$right.Value }
                    $stack.Add([pscustomobject]@{ Kind = 'DynamicInt32'; Value = "(Convert-IlInt32 (([int]($leftCode)) -bxor ([int]($rightCode))))" }); continue
                }
                if ($left.Kind -ne 'Int32' -or $right.Kind -ne 'Int32') { throw 'Unsupported IL: xor currently requires Int32 values.' }
                $stack.Add([pscustomobject]@{ Kind = 'Int32'; Value = ([int]$left.Value -bxor [int]$right.Value) }); continue
            }
            0x62 { # shl
                if ($stack.Count -lt 2) { throw 'Malformed IL: evaluation stack underflow.' }
                $right = $stack[$stack.Count - 1]; $stack.RemoveAt($stack.Count - 1)
                $left = $stack[$stack.Count - 1]; $stack.RemoveAt($stack.Count - 1)
                if ($left.Kind -in @('Int64','DynamicInt64')) {
                    if ($left.Kind -notin @('Int64','DynamicInt64') -or $right.Kind -notin @('Int32','DynamicInt32')) { throw 'Unsupported IL: Int64 shl operands are unsupported.' }
                    if ($left.Kind -eq 'DynamicInt64' -or $right.Kind -eq 'DynamicInt32') {
                        $leftCode = if ($left.Kind -eq 'DynamicInt64') { $left.Value } else { [string][long]$left.Value }
                        $rightCode = if ($right.Kind -eq 'DynamicInt32') { $right.Value } else { [string][int]$right.Value }
                        $stack.Add([pscustomobject]@{ Kind = 'DynamicInt64'; Value = "(Convert-IlInt64 ([System.Numerics.BigInteger]([long]($leftCode)) -shl ([int]($rightCode) -band 0x3f)))" }); continue
                    }
                    $shifted64 = ConvertTo-ManagedInt64Wrap ([System.Numerics.BigInteger]([long]$left.Value) -shl ([int]$right.Value -band 0x3f))
                    $stack.Add([pscustomobject]@{ Kind = 'Int64'; Value = [long]$shifted64 }); continue
                }
                if ($left.Kind -eq 'DynamicInt32' -or $right.Kind -eq 'DynamicInt32') {
                    if ($left.Kind -notin @('Int32','DynamicInt32') -or $right.Kind -notin @('Int32','DynamicInt32')) { throw 'Unsupported IL: shl requires Int32 values.' }
                    $leftCode = if ($left.Kind -eq 'DynamicInt32') { $left.Value } else { [string][int]$left.Value }
                    $rightCode = if ($right.Kind -eq 'DynamicInt32') { $right.Value } else { [string][int]$right.Value }
                    $stack.Add([pscustomobject]@{ Kind = 'DynamicInt32'; Value = "(Convert-IlInt32 (([int]($leftCode)) -shl (([int]($rightCode)) -band 0x1f)))" }); continue
                }
                if ($left.Kind -ne 'Int32' -or $right.Kind -ne 'Int32') { throw 'Unsupported IL: shl currently requires Int32 values.' }
                $stack.Add([pscustomobject]@{ Kind = 'Int32'; Value = ([int]$left.Value -shl ([int]$right.Value -band 0x1f)) }); continue
            }
            0x63 { # shr
                if ($stack.Count -lt 2) { throw 'Malformed IL: evaluation stack underflow.' }
                $right = $stack[$stack.Count - 1]; $stack.RemoveAt($stack.Count - 1)
                $left = $stack[$stack.Count - 1]; $stack.RemoveAt($stack.Count - 1)
                if ($left.Kind -in @('Int64','DynamicInt64')) {
                    if ($left.Kind -notin @('Int64','DynamicInt64') -or $right.Kind -notin @('Int32','DynamicInt32')) { throw 'Unsupported IL: Int64 shr operands are unsupported.' }
                    if ($left.Kind -eq 'DynamicInt64' -or $right.Kind -eq 'DynamicInt32') {
                        $leftCode = if ($left.Kind -eq 'DynamicInt64') { $left.Value } else { [string][long]$left.Value }
                        $rightCode = if ($right.Kind -eq 'DynamicInt32') { $right.Value } else { [string][int]$right.Value }
                        $stack.Add([pscustomobject]@{ Kind = 'DynamicInt64'; Value = "([long]($leftCode) -shr ([int]($rightCode) -band 0x3f))" }); continue
                    }
                    $stack.Add([pscustomobject]@{ Kind = 'Int64'; Value = ([long]$left.Value -shr ([int]$right.Value -band 0x3f)) }); continue
                }
                if ($left.Kind -eq 'DynamicInt32' -or $right.Kind -eq 'DynamicInt32') {
                    if ($left.Kind -notin @('Int32','DynamicInt32') -or $right.Kind -notin @('Int32','DynamicInt32')) { throw 'Unsupported IL: shr requires Int32 values.' }
                    $leftCode = if ($left.Kind -eq 'DynamicInt32') { $left.Value } else { [string][int]$left.Value }
                    $rightCode = if ($right.Kind -eq 'DynamicInt32') { $right.Value } else { [string][int]$right.Value }
                    $stack.Add([pscustomobject]@{ Kind = 'DynamicInt32'; Value = "(Convert-IlInt32 (([int]($leftCode)) -shr (([int]($rightCode)) -band 0x1f)))" }); continue
                }
                if ($left.Kind -ne 'Int32' -or $right.Kind -ne 'Int32') { throw 'Unsupported IL: shr currently requires Int32 values.' }
                $stack.Add([pscustomobject]@{ Kind = 'Int32'; Value = ([int]$left.Value -shr ([int]$right.Value -band 0x1f)) }); continue
            }
            0x64 { # shr.un
                if ($stack.Count -lt 2) { throw 'Malformed IL: evaluation stack underflow.' }
                $right = $stack[$stack.Count - 1]; $stack.RemoveAt($stack.Count - 1)
                $left = $stack[$stack.Count - 1]; $stack.RemoveAt($stack.Count - 1)
                if ($left.Kind -notin @('UInt64','DynamicUInt64') -or $right.Kind -notin @('Int32','DynamicInt32')) { throw ('Unsupported IL shr.un operand kinds: {0}, {1}.' -f $left.Kind, $right.Kind) }
                if ($left.Kind -eq 'DynamicUInt64' -or $right.Kind -eq 'DynamicInt32') {
                    $leftCode = if ($left.Kind -eq 'DynamicUInt64') { $left.Value } else { [string][uint64]$left.Value }
                    $rightCode = if ($right.Kind -eq 'DynamicInt32') { $right.Value } else { [string][int]$right.Value }
                    $stack.Add([pscustomobject]@{ Kind = 'DynamicUInt64'; Value = "(Invoke-IlUInt64ShiftRight -Value ([uint64]($leftCode)) -Shift ([int]($rightCode)))" }); continue
                }
                $stack.Add([pscustomobject]@{ Kind = 'UInt64'; Value = ([uint64]$left.Value -shr ([int]$right.Value -band 0x3f)) }); continue
            }
            0x65 { # neg
                if ($stack.Count -eq 0) { throw 'Malformed IL: evaluation stack underflow.' }
                $value = $stack[$stack.Count - 1]; $stack.RemoveAt($stack.Count - 1)
                if ($value.Kind -eq 'DynamicInt64') {
                    $stack.Add([pscustomobject]@{ Kind = 'DynamicInt64'; Value = "(Convert-IlInt64 (-[System.Numerics.BigInteger]($($value.Value))))" }); continue
                }
                if ($value.Kind -eq 'Int64') {
                    $stack.Add([pscustomobject]@{ Kind = 'Int64'; Value = (ConvertTo-ManagedInt64Wrap (-[System.Numerics.BigInteger]([long]$value.Value))) }); continue
                }
                if ($value.Kind -eq 'DynamicInt32') {
                    $stack.Add([pscustomobject]@{ Kind = 'DynamicInt32'; Value = "(Convert-IlInt32 (-[long]($($value.Value))))" }); continue
                }
                if ($value.Kind -ne 'Int32') { throw 'Unsupported IL: neg currently requires Int32 values.' }
                $wrapped = [BitConverter]::ToInt32([BitConverter]::GetBytes(-[long]$value.Value), 0)
                $stack.Add([pscustomobject]@{ Kind = 'Int32'; Value = $wrapped }); continue
            }
            0x66 { # not
                if ($stack.Count -eq 0) { throw 'Malformed IL: evaluation stack underflow.' }
                $value = $stack[$stack.Count - 1]; $stack.RemoveAt($stack.Count - 1)
                if ($value.Kind -eq 'DynamicInt64') {
                    $stack.Add([pscustomobject]@{ Kind = 'DynamicInt64'; Value = "(-bnot [long]($($value.Value)))" }); continue
                }
                if ($value.Kind -eq 'Int64') {
                    $stack.Add([pscustomobject]@{ Kind = 'Int64'; Value = (-bnot [long]$value.Value) }); continue
                }
                if ($value.Kind -eq 'DynamicInt32') {
                    $stack.Add([pscustomobject]@{ Kind = 'DynamicInt32'; Value = "(Convert-IlInt32 (-bnot [int]($($value.Value))))" }); continue
                }
                if ($value.Kind -ne 'Int32') { throw 'Unsupported IL: not currently requires an Int32 value.' }
                $stack.Add([pscustomobject]@{ Kind = 'Int32'; Value = (-bnot [int]$value.Value) }); continue
            }
            0xfe01 { # ceq
                if ($stack.Count -lt 2) { throw 'Malformed IL: evaluation stack underflow.' }
                $right = $stack[$stack.Count - 1]; $stack.RemoveAt($stack.Count - 1)
                $left = $stack[$stack.Count - 1]; $stack.RemoveAt($stack.Count - 1)
                if ($left.Kind -like 'Dynamic*' -or $right.Kind -like 'Dynamic*') {
                    if ($left.Kind -notin @('Int32','DynamicInt32','Int64','DynamicInt64','String','DynamicString') -or $right.Kind -notin @('Int32','DynamicInt32','Int64','DynamicInt64','String','DynamicString')) { throw 'Unsupported IL: runtime-dependent comparison types are not supported.' }
                    if ($left.Kind -like '*String' -and $right.Kind -like '*String') {
                        $leftCode = if ($left.Kind -eq 'DynamicString') { $left.Value } else { "[Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('$([Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes([string]$left.Value)))'))" }
                        $rightCode = if ($right.Kind -eq 'DynamicString') { $right.Value } else { "[Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('$([Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes([string]$right.Value)))'))" }
                        $compareCode = "([string]::Equals([string]($leftCode), [string]($rightCode), [StringComparison]::Ordinal))"
                    } else {
                        $isInt64 = $left.Kind -in @('Int64','DynamicInt64') -or $right.Kind -in @('Int64','DynamicInt64')
                        $leftCode = if ($left.Kind -like 'Dynamic*') { $left.Value } else { [string]$left.Value }
                        $rightCode = if ($right.Kind -like 'Dynamic*') { $right.Value } else { [string]$right.Value }
                        $numberType = if ($isInt64) { 'long' } else { 'int' }
                        $compareCode = "(([$numberType]($leftCode)) -eq ([$numberType]($rightCode)))"
                    }
                    $stack.Add([pscustomobject]@{ Kind = 'DynamicBoolean'; Value = $compareCode }); continue
                }
                $equal = if ($left.Kind -eq 'String') { [string]::Equals([string]$left.Value, [string]$right.Value, [StringComparison]::Ordinal) } else { $left.Value -eq $right.Value }
                $stack.Add([pscustomobject]@{ Kind = 'Boolean'; Value = $equal }); continue
            }
            0xfe02 { # cgt
                if ($stack.Count -lt 2) { throw 'Malformed IL: evaluation stack underflow.' }
                $right = $stack[$stack.Count - 1]; $stack.RemoveAt($stack.Count - 1)
                $left = $stack[$stack.Count - 1]; $stack.RemoveAt($stack.Count - 1)
                if ($left.Kind -like 'Dynamic*' -or $right.Kind -like 'Dynamic*') {
                    if ($left.Kind -notin @('Int32','DynamicInt32','Int64','DynamicInt64') -or $right.Kind -notin @('Int32','DynamicInt32','Int64','DynamicInt64')) { throw 'Unsupported IL: cgt requires integer values.' }
                    $leftCode = if ($left.Kind -like 'Dynamic*') { $left.Value } else { [string]$left.Value }
                    $rightCode = if ($right.Kind -like 'Dynamic*') { $right.Value } else { [string]$right.Value }
                    $numberType = if ($left.Kind -in @('Int64','DynamicInt64') -or $right.Kind -in @('Int64','DynamicInt64')) { 'long' } else { 'int' }
                    $stack.Add([pscustomobject]@{ Kind = 'DynamicBoolean'; Value = "(([$numberType]($leftCode)) -gt ([$numberType]($rightCode)))" }); continue
                }
                if ($left.Kind -in @('Int64','DynamicInt64') -and $right.Kind -in @('Int64','DynamicInt64')) { $stack.Add([pscustomobject]@{ Kind = 'Boolean'; Value = ([long]$left.Value -gt [long]$right.Value) }); continue }
                if ($left.Kind -ne 'Int32' -or $right.Kind -ne 'Int32') { throw 'Unsupported IL: cgt currently requires integer values.' }
                $stack.Add([pscustomobject]@{ Kind = 'Boolean'; Value = ($left.Value -gt $right.Value) }); continue
            }
            0xfe04 { # clt
                if ($stack.Count -lt 2) { throw 'Malformed IL: evaluation stack underflow.' }
                $right = $stack[$stack.Count - 1]; $stack.RemoveAt($stack.Count - 1)
                $left = $stack[$stack.Count - 1]; $stack.RemoveAt($stack.Count - 1)
                if ($left.Kind -like 'Dynamic*' -or $right.Kind -like 'Dynamic*') {
                    if ($left.Kind -notin @('Int32','DynamicInt32','Int64','DynamicInt64') -or $right.Kind -notin @('Int32','DynamicInt32','Int64','DynamicInt64')) { throw 'Unsupported IL: clt requires integer values.' }
                    $leftCode = if ($left.Kind -like 'Dynamic*') { $left.Value } else { [string]$left.Value }
                    $rightCode = if ($right.Kind -like 'Dynamic*') { $right.Value } else { [string]$right.Value }
                    $numberType = if ($left.Kind -in @('Int64','DynamicInt64') -or $right.Kind -in @('Int64','DynamicInt64')) { 'long' } else { 'int' }
                    $stack.Add([pscustomobject]@{ Kind = 'DynamicBoolean'; Value = "(([$numberType]($leftCode)) -lt ([$numberType]($rightCode)))" }); continue
                }
                if ($left.Kind -in @('Int64','DynamicInt64') -and $right.Kind -in @('Int64','DynamicInt64')) { $stack.Add([pscustomobject]@{ Kind = 'Boolean'; Value = ([long]$left.Value -lt [long]$right.Value) }); continue }
                if ($left.Kind -ne 'Int32' -or $right.Kind -ne 'Int32') { throw 'Unsupported IL: clt currently requires integer values.' }
                $stack.Add([pscustomobject]@{ Kind = 'Boolean'; Value = ($left.Value -lt $right.Value) }); continue
            }
            0x28 { # call <metadata token>
                if (($offset + 4) -gt $il.Length) { throw 'Malformed IL method token.' }
                $token = [BitConverter]::ToInt32($il, $offset)
                $offset += 4
                $target = $entry.Module.ResolveMethod($token)
                $parameters = @($target.GetParameters())
                if ($target.DeclaringType.FullName -eq 'System.Console' -and $target.Name -eq 'ReadLine' -and $parameters.Count -eq 0 -and $target.ReturnType.FullName -eq 'System.String') {
                    $temporaryName = '$script:TranslatedTemporary{0}' -f $nextTemporary
                    $nextTemporary++
                    $output.Add("$temporaryName = [Console]::ReadLine()")
                    $stack.Add([pscustomobject]@{ Kind = 'DynamicString'; Value = $temporaryName })
                    continue
                }
                if ($target.DeclaringType.FullName -eq 'System.String' -and $target.Name -eq 'Concat' -and $parameters.Count -eq 2 -and $parameters[0].ParameterType.FullName -eq 'System.String' -and $parameters[1].ParameterType.FullName -eq 'System.String') {
                    if ($stack.Count -lt 2) { throw 'Malformed IL: evaluation stack underflow.' }
                    $right = $stack[$stack.Count - 1]; $stack.RemoveAt($stack.Count - 1)
                    $left = $stack[$stack.Count - 1]; $stack.RemoveAt($stack.Count - 1)
                    if ($left.Kind -notin @('String','DynamicString') -or $right.Kind -notin @('String','DynamicString')) { throw 'Unsupported IL: String.Concat requires supported string values.' }
                    if ($left.Kind -eq 'String' -and $right.Kind -eq 'String') {
                        $stack.Add([pscustomobject]@{ Kind = 'String'; Value = ([string]$left.Value + [string]$right.Value) })
                    } else {
                        if ($left.Kind -eq 'String') {
                            $leftBase64 = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes([string]$left.Value))
                            $leftCode = "[Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('$leftBase64'))"
                        } else { $leftCode = $left.Value }
                        if ($right.Kind -eq 'String') {
                            $rightBase64 = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes([string]$right.Value))
                            $rightCode = "[Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('$rightBase64'))"
                        } else { $rightCode = $right.Value }
                        $concatCode = "(([string]($leftCode)) + ([string]($rightCode)))"
                        $stack.Add([pscustomobject]@{ Kind = 'DynamicString'; Value = $concatCode })
                    }
                    continue
                }
                if ($target.DeclaringType.FullName -eq 'System.String' -and $target.Name -eq 'Equals' -and $parameters.Count -eq 2 -and $parameters[0].ParameterType.FullName -eq 'System.String' -and $parameters[1].ParameterType.FullName -eq 'System.String' -and $target.ReturnType.FullName -eq 'System.Boolean') {
                    if ($stack.Count -lt 2) { throw 'Malformed IL: evaluation stack underflow at String.Equals.' }
                    $right = $stack[$stack.Count - 1]; $stack.RemoveAt($stack.Count - 1)
                    $left = $stack[$stack.Count - 1]; $stack.RemoveAt($stack.Count - 1)
                    if ($left.Kind -notin @('String','DynamicString') -or $right.Kind -notin @('String','DynamicString')) { throw 'Unsupported IL: String.Equals requires supported string operands.' }
                    if ($left.Kind -eq 'String' -and $right.Kind -eq 'String') {
                        $stack.Add([pscustomobject]@{ Kind = 'Boolean'; Value = [string]::Equals([string]$left.Value, [string]$right.Value, [StringComparison]::Ordinal) })
                    } else {
                        $leftExpression = Get-DirectValueExpression $left
                        $rightExpression = Get-DirectValueExpression $right
                        $stack.Add([pscustomobject]@{ Kind = 'DynamicBoolean'; Value = "[string]::Equals([string]($leftExpression),[string]($rightExpression),[StringComparison]::Ordinal)" })
                    }
                    continue
                }
                if ($target.DeclaringType.FullName -eq 'System.String' -and $target.Name -in @('op_Equality','op_Inequality') -and $parameters.Count -eq 2 -and $parameters[0].ParameterType.FullName -eq 'System.String' -and $parameters[1].ParameterType.FullName -eq 'System.String' -and $target.ReturnType.FullName -eq 'System.Boolean') {
                    if ($stack.Count -lt 2) { throw 'Malformed IL: evaluation stack underflow at string equality.' }
                    $right = $stack[$stack.Count - 1]; $stack.RemoveAt($stack.Count - 1)
                    $left = $stack[$stack.Count - 1]; $stack.RemoveAt($stack.Count - 1)
                    if ($left.Kind -notin @('String','DynamicString') -or $right.Kind -notin @('String','DynamicString')) { throw 'Unsupported IL: string equality requires supported string operands.' }
                    if ($left.Kind -eq 'String' -and $right.Kind -eq 'String') {
                        $isEqual = [string]::Equals([string]$left.Value, [string]$right.Value, [StringComparison]::Ordinal)
                        $value = if ($target.Name -eq 'op_Inequality') { -not $isEqual } else { $isEqual }
                        $stack.Add([pscustomobject]@{ Kind = 'Boolean'; Value = $value })
                    } else {
                        if ($left.Kind -eq 'String') { $leftCode = "[Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('$([Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes([string]$left.Value)))'))" } else { $leftCode = $left.Value }
                        if ($right.Kind -eq 'String') { $rightCode = "[Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('$([Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes([string]$right.Value)))'))" } else { $rightCode = $right.Value }
                        $compareCode = "[string]::Equals([string]($leftCode),[string]($rightCode),[StringComparison]::Ordinal)"
                        if ($target.Name -eq 'op_Inequality') { $compareCode = "-not ($compareCode)" }
                        $stack.Add([pscustomobject]@{ Kind = 'DynamicBoolean'; Value = $compareCode })
                    }
                    continue
                }
                if ($target.DeclaringType.FullName -eq 'System.String' -and $target.Name -in @('IsNullOrEmpty','IsNullOrWhiteSpace') -and $parameters.Count -eq 1 -and $parameters[0].ParameterType.FullName -eq 'System.String' -and $target.ReturnType.FullName -eq 'System.Boolean') {
                    if ($stack.Count -eq 0) { throw 'Malformed IL: evaluation stack underflow at String.IsNullOrEmpty.' }
                    $value = $stack[$stack.Count - 1]; $stack.RemoveAt($stack.Count - 1)
                    if ($value.Kind -notin @('String','DynamicString')) { throw 'Unsupported IL: String null check requires a supported string value.' }
                    $predicate = if ($target.Name -eq 'IsNullOrEmpty') { '[string]::IsNullOrEmpty' } else { '[string]::IsNullOrWhiteSpace' }
                    if ($value.Kind -eq 'String') {
                        $isNullOrEmpty = if ($target.Name -eq 'IsNullOrEmpty') { [string]::IsNullOrEmpty([string]$value.Value) } else { [string]::IsNullOrWhiteSpace([string]$value.Value) }
                        $stack.Add([pscustomobject]@{ Kind = 'Boolean'; Value = $isNullOrEmpty })
                    }
                    else { $stack.Add([pscustomobject]@{ Kind = 'DynamicBoolean'; Value = "$predicate([string]($($value.Value)))" }) }
                    continue
                }
                if ($target.DeclaringType.FullName -eq 'System.Int32' -and $target.Name -eq 'Parse' -and $parameters.Count -eq 1 -and $parameters[0].ParameterType.FullName -eq 'System.String' -and $target.ReturnType.FullName -eq 'System.Int32') {
                    if ($stack.Count -eq 0) { throw 'Malformed IL: evaluation stack underflow at Int32.Parse.' }
                    $value = $stack[$stack.Count - 1]; $stack.RemoveAt($stack.Count - 1)
                    if ($value.Kind -notin @('String','DynamicString')) { throw 'Unsupported IL: Int32.Parse requires a supported string value.' }
                    if ($value.Kind -eq 'String') { $stack.Add([pscustomobject]@{ Kind = 'Int32'; Value = [int]::Parse([string]$value.Value) }) }
                    else { $stack.Add([pscustomobject]@{ Kind = 'DynamicInt32'; Value = "[int]::Parse([string]($($value.Value)))" }) }
                    continue
                }
                if ($target.DeclaringType.FullName -eq 'System.Int64' -and $target.Name -eq 'Parse' -and $parameters.Count -eq 1 -and $parameters[0].ParameterType.FullName -eq 'System.String' -and $target.ReturnType.FullName -eq 'System.Int64') {
                    if ($stack.Count -eq 0) { throw 'Malformed IL: evaluation stack underflow at Int64.Parse.' }
                    $value = $stack[$stack.Count - 1]; $stack.RemoveAt($stack.Count - 1)
                    if ($value.Kind -notin @('String','DynamicString')) { throw 'Unsupported IL: Int64.Parse requires a supported string value.' }
                    if ($value.Kind -eq 'String') {
                        $stack.Add([pscustomobject]@{ Kind = 'Int64'; Value = [long]::Parse([string]$value.Value) })
                    } else {
                        $stack.Add([pscustomobject]@{ Kind = 'DynamicInt64'; Value = "[long]::Parse([string]($($value.Value)))" })
                    }
                    continue
                }
                if ($target.DeclaringType.FullName -eq 'System.Math' -and $target.Name -in @('Abs','Min','Max') -and $parameters.Count -in @(1,2)) {
                    $numericType = $parameters[0].ParameterType.FullName
                    if ($numericType -notin @('System.Int32','System.Int64') -or $target.ReturnType.FullName -ne $numericType) { throw ('Unsupported System.Math overload: {0}.' -f $target) }
                    if (($target.Name -eq 'Abs' -and $parameters.Count -ne 1) -or ($target.Name -in @('Min','Max') -and $parameters.Count -ne 2)) { throw ('Malformed System.Math overload: {0}.' -f $target.Name) }
                    for ($parameterIndex = 0; $parameterIndex -lt $parameters.Count; $parameterIndex++) {
                        if ($parameters[$parameterIndex].ParameterType.FullName -ne $numericType) { throw 'Unsupported mixed numeric System.Math overload.' }
                    }
                    if ($stack.Count -lt $parameters.Count) { throw ('Malformed IL: evaluation stack underflow at Math.{0}.' -f $target.Name) }
                    $mathArguments = New-Object object[] $parameters.Count
                    for ($argumentIndex = $parameters.Count - 1; $argumentIndex -ge 0; $argumentIndex--) {
                        $mathArguments[$argumentIndex] = $stack[$stack.Count - 1]
                        $stack.RemoveAt($stack.Count - 1)
                    }
                    $expectedKinds = if ($numericType -eq 'System.Int32') { @('Int32','DynamicInt32') } else { @('Int64','DynamicInt64') }
                    foreach ($mathArgument in $mathArguments) { if ($mathArgument.Kind -notin $expectedKinds) { throw ('Unsupported Math.{0} argument kind: {1}.' -f $target.Name, $mathArgument.Kind) } }
                    $psNumericType = if ($numericType -eq 'System.Int32') { 'int' } else { 'long' }
                    if (@($mathArguments | Where-Object { $_.Kind -like 'Dynamic*' }).Count -eq 0) {
                        if ($target.Name -eq 'Abs') {
                            if ($numericType -eq 'System.Int32') { $mathResult = [Math]::Abs([int]$mathArguments[0].Value) }
                            else { $mathResult = [Math]::Abs([long]$mathArguments[0].Value) }
                        } elseif ($target.Name -eq 'Min') {
                            if ($numericType -eq 'System.Int32') { $mathResult = [Math]::Min([int]$mathArguments[0].Value, [int]$mathArguments[1].Value) }
                            else { $mathResult = [Math]::Min([long]$mathArguments[0].Value, [long]$mathArguments[1].Value) }
                        } else {
                            if ($numericType -eq 'System.Int32') { $mathResult = [Math]::Max([int]$mathArguments[0].Value, [int]$mathArguments[1].Value) }
                            else { $mathResult = [Math]::Max([long]$mathArguments[0].Value, [long]$mathArguments[1].Value) }
                        }
                        $resultKind = if ($numericType -eq 'System.Int32') { 'Int32' } else { 'Int64' }
                        $stack.Add([pscustomobject]@{ Kind = $resultKind; Value = $mathResult })
                    } else {
                        $mathCodes = New-Object 'System.Collections.Generic.List[string]'
                        foreach ($mathArgument in $mathArguments) {
                            $mathExpression = Get-DirectValueExpression $mathArgument
                            $mathCodes.Add("[$psNumericType]($mathExpression)")
                        }
                        $mathCall = "[Math]::$($target.Name)($($mathCodes -join ', '))"
                        $resultKind = if ($numericType -eq 'System.Int32') { 'DynamicInt32' } else { 'DynamicInt64' }
                        $stack.Add([pscustomobject]@{ Kind = $resultKind; Value = $mathCall })
                    }
                    continue
                }
                if ($target.DeclaringType.FullName -eq 'System.Console' -and $target.Name -in @('Write','WriteLine') -and $parameters.Count -in @(2,3) -and $parameters[0].ParameterType.FullName -eq 'System.String' -and $target.ReturnType.FullName -eq 'System.Void') {
                    for ($parameterIndex = 1; $parameterIndex -lt $parameters.Count; $parameterIndex++) {
                        if ($parameters[$parameterIndex].ParameterType.FullName -ne 'System.Object') { throw ('Unsupported formatted Console.{0} overload.' -f $target.Name) }
                    }
                    $argumentCount = $parameters.Count - 1
                    if ($stack.Count -lt ($argumentCount + 1)) { throw ('Malformed IL: evaluation stack underflow at formatted Console.{0}.' -f $target.Name) }
                    $argumentValues = New-Object object[] $argumentCount
                    for ($argumentIndex = $argumentCount - 1; $argumentIndex -ge 0; $argumentIndex--) {
                        $argumentValues[$argumentIndex] = $stack[$stack.Count - 1]
                        $stack.RemoveAt($stack.Count - 1)
                    }
                    $formatValue = $stack[$stack.Count - 1]
                    $stack.RemoveAt($stack.Count - 1)
                    if ($formatValue.Kind -notin @('String','DynamicString')) { throw ('Unsupported formatted Console.{0} format value.' -f $target.Name) }
                    $formatExpression = Get-DirectValueExpression $formatValue
                    $argumentExpressions = New-Object 'System.Collections.Generic.List[string]'
                    foreach ($argumentValue in $argumentValues) {
                        $argumentExpression = Get-DirectValueExpression $argumentValue
                        $argumentExpressions.Add("[object]($argumentExpression)")
                    }
                    $formattedArguments = $argumentExpressions -join ', '
                    $output.Add("[Console]::$($target.Name)([string]::Format([string]($formatExpression), $formattedArguments))")
                    continue
                }
                if ($target.DeclaringType.FullName -ne 'System.Console' -or $target.Name -notin @('Write','WriteLine') -or $parameters.Count -gt 1) {
                    throw 'Unsupported IL call. Supported calls are String.Concat, basic Console.Write/WriteLine, and formatted Console.Write/WriteLine.'
                }
                if ($parameters.Count -eq 0) { $output.Add("[Console]::$($target.Name)()"); continue }
                if ($stack.Count -eq 0) { throw ('Malformed IL: evaluation stack underflow at Console.{0}.' -f $target.Name) }
                $value = $stack[$stack.Count - 1]; $stack.RemoveAt($stack.Count - 1)
                $expected = if ($parameters[0].ParameterType.FullName -eq 'System.String') { @('String','DynamicString') } elseif ($parameters[0].ParameterType.FullName -eq 'System.Int32') { @('Int32','DynamicInt32') } elseif ($parameters[0].ParameterType.FullName -eq 'System.Int64') { @('Int64','DynamicInt64') } elseif ($parameters[0].ParameterType.FullName -eq 'System.UInt64') { @('UInt64','DynamicUInt64') } elseif ($parameters[0].ParameterType.FullName -eq 'System.Boolean') { @('Boolean','DynamicBoolean') } else { @() }
                if ($value.Kind -notin $expected) { throw ('Unsupported IL: Console.{0} argument type is not supported.' -f $target.Name) }
                if ($value.Kind -eq 'String') {
                    $literalBytes = [Text.Encoding]::UTF8.GetBytes([string]$value.Value)
                    $literalBase64 = [Convert]::ToBase64String($literalBytes)
                    $output.Add("[Console]::$($target.Name)([Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('$literalBase64')))")
                } elseif ($value.Kind -eq 'Boolean') {
                    $boolLiteral = if ($value.Value) { '$true' } else { '$false' }
                    $output.Add("[Console]::$($target.Name)($boolLiteral)")
                } elseif ($value.Kind -eq 'DynamicString' -or $value.Kind -eq 'DynamicInt32' -or $value.Kind -eq 'DynamicInt64' -or $value.Kind -eq 'DynamicUInt64' -or $value.Kind -eq 'DynamicBoolean') {
                    $output.Add("[Console]::$($target.Name)($($value.Value))")
                } elseif ($value.Kind -eq 'UInt64') { $output.Add("[Console]::$($target.Name)([uint64]$([uint64]$value.Value))")
                } elseif ($value.Kind -eq 'Int64') { $output.Add("[Console]::$($target.Name)([long]$([long]$value.Value))")
                } else { $output.Add("[Console]::$($target.Name)($([int]$value.Value))") }
                continue
            }
            0x6f { # callvirt; currently supports selected pure System.String members only.
                if (($offset + 4) -gt $il.Length) { throw 'Malformed IL virtual method token.' }
                $token = [BitConverter]::ToInt32($il, $offset)
                $offset += 4
                $target = $entry.Module.ResolveMethod($token)
                $parameters = @($target.GetParameters())
                $isStringSplit = $target.DeclaringType.FullName -eq 'System.String' -and $target.Name -eq 'Split' -and $target.ReturnType.FullName -eq 'System.String[]' -and (($parameters.Count -eq 1 -and $parameters[0].ParameterType.FullName -eq 'System.Char[]') -or ($parameters.Count -eq 2 -and $parameters[0].ParameterType.FullName -eq 'System.Char[]' -and $parameters[1].ParameterType.FullName -eq 'System.StringSplitOptions'))
                if ($isStringSplit) {
                    if ($stack.Count -lt ($parameters.Count + 1)) { throw 'Malformed IL: evaluation stack underflow at String.Split.' }
                    $splitOptions = 0
                    if ($parameters.Count -eq 2) {
                        $optionsValue = $stack[$stack.Count - 1]; $stack.RemoveAt($stack.Count - 1)
                        if ($optionsValue.Kind -ne 'Int32' -or $optionsValue.Value -notin @(0,1)) { throw 'Unsupported IL: String.Split options must be None or RemoveEmptyEntries.' }
                        $splitOptions = [int]$optionsValue.Value
                    }
                    $characterArray = $stack[$stack.Count - 1]; $stack.RemoveAt($stack.Count - 1)
                    $receiver = $stack[$stack.Count - 1]; $stack.RemoveAt($stack.Count - 1)
                    if ($characterArray.Kind -ne 'CharArray' -or $receiver.Kind -notin @('String','DynamicString')) { throw 'Unsupported IL: String.Split requires a supported string and Char array.' }
                    $characterExpressions = New-Object 'System.Collections.Generic.List[string]'
                    foreach ($character in $characterArray.Value) { $characterExpressions.Add(('[char]{0}' -f [int][char]$character)) }
                    $charactersExpression = if ($characterExpressions.Count -eq 0) { '[char[]]@()' } else { '[char[]]@({0})' -f ($characterExpressions -join ', ') }
                    $optionsExpression = if ($parameters.Count -eq 2) { ', [StringSplitOptions]{0}' -f $splitOptions } else { '' }
                    if ($receiver.Kind -eq 'String') {
                        if ($parameters.Count -eq 2) { $splitParts = ([string]$receiver.Value).Split([char[]]$characterArray.Value, [StringSplitOptions]$splitOptions) }
                        else { $splitParts = ([string]$receiver.Value).Split([char[]]$characterArray.Value) }
                        $stack.Add([pscustomobject]@{ Kind = 'StringArrayLiteral'; Value = [string[]]$splitParts })
                    } else {
                        $receiverExpression = Get-DirectValueExpression $receiver
                        $temporaryName = '$script:TranslatedTemporary{0}' -f $nextTemporary
                        $nextTemporary++
                        $output.Add("$temporaryName = ([string]($receiverExpression)).Split($charactersExpression$optionsExpression)")
                        $stack.Add([pscustomobject]@{ Kind = 'DynamicStringArray'; Value = $temporaryName })
                    }
                    continue
                }
                if ($target.DeclaringType.FullName -eq 'System.String' -and $target.Name -in @('ToUpperInvariant','ToLowerInvariant','Trim','TrimStart','TrimEnd') -and $parameters.Count -eq 0 -and $target.ReturnType.FullName -eq 'System.String') {
                    if ($stack.Count -eq 0) { throw ('Malformed IL: evaluation stack underflow at String.{0}.' -f $target.Name) }
                    $receiver = $stack[$stack.Count - 1]; $stack.RemoveAt($stack.Count - 1)
                    if ($receiver.Kind -notin @('String','DynamicString')) { throw ('Unsupported IL: String.{0} requires a supported string receiver.' -f $target.Name) }
                    if ($receiver.Kind -eq 'String') {
                        $transformedValue = switch ($target.Name) {
                            'ToUpperInvariant' { ([string]$receiver.Value).ToUpperInvariant() }
                            'ToLowerInvariant' { ([string]$receiver.Value).ToLowerInvariant() }
                            'Trim' { ([string]$receiver.Value).Trim() }
                            'TrimStart' { ([string]$receiver.Value).TrimStart() }
                            'TrimEnd' { ([string]$receiver.Value).TrimEnd() }
                        }
                        $stack.Add([pscustomobject]@{ Kind = 'String'; Value = $transformedValue })
                    } else {
                        $receiverExpression = Get-DirectValueExpression $receiver
                        $stack.Add([pscustomobject]@{ Kind = 'DynamicString'; Value = "([string]($receiverExpression)).$($target.Name)()" })
                    }
                    continue
                }
                if ($target.DeclaringType.FullName -eq 'System.String' -and $target.Name -in @('TrimStart','TrimEnd') -and $parameters.Count -eq 1 -and $parameters[0].ParameterType.FullName -eq 'System.Char[]' -and $target.ReturnType.FullName -eq 'System.String') {
                    if ($stack.Count -lt 2) { throw ('Malformed IL: evaluation stack underflow at String.{0}.' -f $target.Name) }
                    $characterArray = $stack[$stack.Count - 1]; $stack.RemoveAt($stack.Count - 1)
                    $receiver = $stack[$stack.Count - 1]; $stack.RemoveAt($stack.Count - 1)
                    if ($characterArray.Kind -ne 'CharArray' -or $receiver.Kind -notin @('String','DynamicString')) { throw ('Unsupported IL: String.{0} requires a supported string and Char array.' -f $target.Name) }
                    $characterExpressions = New-Object 'System.Collections.Generic.List[string]'
                    foreach ($character in $characterArray.Value) { $characterExpressions.Add(('[char]{0}' -f [int][char]$character)) }
                    $charactersExpression = if ($characterExpressions.Count -eq 0) { '[char[]]@()' } else { '[char[]]@({0})' -f ($characterExpressions -join ', ') }
                    if ($receiver.Kind -eq 'String') {
                        $trimmed = if ($target.Name -eq 'TrimStart') { ([string]$receiver.Value).TrimStart([char[]]$characterArray.Value) } else { ([string]$receiver.Value).TrimEnd([char[]]$characterArray.Value) }
                        $stack.Add([pscustomobject]@{ Kind = 'String'; Value = $trimmed })
                    } else {
                        $receiverExpression = Get-DirectValueExpression $receiver
                        $stack.Add([pscustomobject]@{ Kind = 'DynamicString'; Value = "([string]($receiverExpression)).$($target.Name)($charactersExpression)" })
                    }
                    continue
                }
                if ($target.DeclaringType.FullName -eq 'System.String' -and $target.Name -in @('IndexOf','LastIndexOf') -and $parameters.Count -eq 1 -and $parameters[0].ParameterType.FullName -eq 'System.String' -and $target.ReturnType.FullName -eq 'System.Int32') {
                    if ($stack.Count -lt 2) { throw ('Malformed IL: evaluation stack underflow at String.{0}.' -f $target.Name) }
                    $argument = $stack[$stack.Count - 1]; $stack.RemoveAt($stack.Count - 1)
                    $receiver = $stack[$stack.Count - 1]; $stack.RemoveAt($stack.Count - 1)
                    if ($receiver.Kind -notin @('String','DynamicString') -or $argument.Kind -notin @('String','DynamicString')) { throw ('Unsupported IL: String.{0} requires supported string operands.' -f $target.Name) }
                    if ($receiver.Kind -eq 'String' -and $argument.Kind -eq 'String') {
                        $indexResult = if ($target.Name -eq 'IndexOf') { ([string]$receiver.Value).IndexOf([string]$argument.Value) } else { ([string]$receiver.Value).LastIndexOf([string]$argument.Value) }
                        $stack.Add([pscustomobject]@{ Kind = 'Int32'; Value = $indexResult })
                    } else {
                        $receiverExpression = Get-DirectValueExpression $receiver
                        $argumentExpression = Get-DirectValueExpression $argument
                        $stack.Add([pscustomobject]@{ Kind = 'DynamicInt32'; Value = "([string]($receiverExpression)).$($target.Name)([string]($argumentExpression))" })
                    }
                    continue
                }
                if ($target.DeclaringType.FullName -eq 'System.String' -and $target.Name -eq 'Substring' -and $parameters.Count -in @(1,2) -and $parameters[0].ParameterType.FullName -eq 'System.Int32' -and ($parameters.Count -eq 1 -or $parameters[1].ParameterType.FullName -eq 'System.Int32') -and $target.ReturnType.FullName -eq 'System.String') {
                    if ($stack.Count -lt ($parameters.Count + 1)) { throw 'Malformed IL: evaluation stack underflow at String.Substring.' }
                    $substringArguments = New-Object object[] $parameters.Count
                    for ($argumentIndex = $parameters.Count - 1; $argumentIndex -ge 0; $argumentIndex--) {
                        $substringArguments[$argumentIndex] = $stack[$stack.Count - 1]
                        $stack.RemoveAt($stack.Count - 1)
                    }
                    $receiver = $stack[$stack.Count - 1]; $stack.RemoveAt($stack.Count - 1)
                    if ($receiver.Kind -notin @('String','DynamicString')) { throw 'Unsupported IL: String.Substring requires a supported string receiver.' }
                    foreach ($substringArgument in $substringArguments) { if ($substringArgument.Kind -notin @('Int32','DynamicInt32')) { throw 'Unsupported IL: String.Substring requires Int32 indexes.' } }
                    if ($receiver.Kind -eq 'String' -and @($substringArguments | Where-Object { $_.Kind -eq 'DynamicInt32' }).Count -eq 0) {
                        if ($parameters.Count -eq 1) { $substringValue = ([string]$receiver.Value).Substring([int]$substringArguments[0].Value) }
                        else { $substringValue = ([string]$receiver.Value).Substring([int]$substringArguments[0].Value, [int]$substringArguments[1].Value) }
                        $stack.Add([pscustomobject]@{ Kind = 'String'; Value = $substringValue })
                    } else {
                        $receiverExpression = Get-DirectValueExpression $receiver
                        $indexExpressions = New-Object 'System.Collections.Generic.List[string]'
                        foreach ($substringArgument in $substringArguments) {
                            $indexExpression = Get-DirectValueExpression $substringArgument
                            $indexExpressions.Add("[int]($indexExpression)")
                        }
                        $stack.Add([pscustomobject]@{ Kind = 'DynamicString'; Value = "([string]($receiverExpression)).Substring($($indexExpressions -join ', '))" })
                    }
                    continue
                }
                if ($target.DeclaringType.FullName -eq 'System.String' -and $target.Name -eq 'Replace' -and $parameters.Count -eq 2 -and $parameters[0].ParameterType.FullName -eq 'System.String' -and $parameters[1].ParameterType.FullName -eq 'System.String' -and $target.ReturnType.FullName -eq 'System.String') {
                    if ($stack.Count -lt 3) { throw 'Malformed IL: evaluation stack underflow at String.Replace.' }
                    $newValue = $stack[$stack.Count - 1]; $stack.RemoveAt($stack.Count - 1)
                    $oldValue = $stack[$stack.Count - 1]; $stack.RemoveAt($stack.Count - 1)
                    $receiver = $stack[$stack.Count - 1]; $stack.RemoveAt($stack.Count - 1)
                    if ($receiver.Kind -notin @('String','DynamicString') -or $oldValue.Kind -notin @('String','DynamicString') -or $newValue.Kind -notin @('String','DynamicString')) { throw 'Unsupported IL: String.Replace requires supported string operands.' }
                    if ($receiver.Kind -eq 'String' -and $oldValue.Kind -eq 'String' -and $newValue.Kind -eq 'String') {
                        $replacedValue = ([string]$receiver.Value).Replace([string]$oldValue.Value, [string]$newValue.Value)
                        $stack.Add([pscustomobject]@{ Kind = 'String'; Value = $replacedValue })
                    } else {
                        $receiverExpression = Get-DirectValueExpression $receiver
                        $oldExpression = Get-DirectValueExpression $oldValue
                        $newExpression = Get-DirectValueExpression $newValue
                        $stack.Add([pscustomobject]@{ Kind = 'DynamicString'; Value = "([string]($receiverExpression)).Replace([string]($oldExpression),[string]($newExpression))" })
                    }
                    continue
                }
                if ($target.DeclaringType.FullName -eq 'System.String' -and $target.Name -eq 'get_Length' -and $parameters.Count -eq 0 -and $target.ReturnType.FullName -eq 'System.Int32') {
                    if ($stack.Count -eq 0) { throw 'Malformed IL: evaluation stack underflow at String.Length.' }
                    $value = $stack[$stack.Count - 1]; $stack.RemoveAt($stack.Count - 1)
                    if ($value.Kind -eq 'String') { $stack.Add([pscustomobject]@{ Kind = 'Int32'; Value = ([string]$value.Value).Length }) }
                    elseif ($value.Kind -eq 'DynamicString') { $stack.Add([pscustomobject]@{ Kind = 'DynamicInt32'; Value = "([string]($($value.Value))).Length" }) }
                    else { throw 'Unsupported IL: String.Length requires a supported string value.' }
                    continue
                }
                if ($target.DeclaringType.FullName -eq 'System.String' -and $target.Name -in @('Contains','StartsWith','EndsWith') -and $parameters.Count -eq 1 -and $parameters[0].ParameterType.FullName -eq 'System.String' -and $target.ReturnType.FullName -eq 'System.Boolean') {
                    if ($stack.Count -lt 2) { throw ('Malformed IL: evaluation stack underflow at String.{0}.' -f $target.Name) }
                    $argument = $stack[$stack.Count - 1]; $stack.RemoveAt($stack.Count - 1)
                    $receiver = $stack[$stack.Count - 1]; $stack.RemoveAt($stack.Count - 1)
                    if ($receiver.Kind -notin @('String','DynamicString') -or $argument.Kind -notin @('String','DynamicString')) { throw ('Unsupported IL: String.{0} requires supported string operands.' -f $target.Name) }
                    if ($receiver.Kind -eq 'String' -and $argument.Kind -eq 'String') {
                        $matches = switch ($target.Name) {
                            'Contains' { ([string]$receiver.Value).Contains([string]$argument.Value) }
                            'StartsWith' { ([string]$receiver.Value).StartsWith([string]$argument.Value) }
                            'EndsWith' { ([string]$receiver.Value).EndsWith([string]$argument.Value) }
                        }
                        $stack.Add([pscustomobject]@{ Kind = 'Boolean'; Value = $matches })
                    } else {
                        if ($receiver.Kind -eq 'String') { $receiverCode = "[Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('$([Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes([string]$receiver.Value)))'))" } else { $receiverCode = $receiver.Value }
                        if ($argument.Kind -eq 'String') { $argumentCode = "[Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('$([Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes([string]$argument.Value)))'))" } else { $argumentCode = $argument.Value }
                        $methodCode = "([string]($receiverCode)).$($target.Name)([string]($argumentCode))"
                        $stack.Add([pscustomobject]@{ Kind = 'DynamicBoolean'; Value = $methodCode })
                    }
                    continue
                }
                if ($target.DeclaringType.FullName -eq 'System.String' -and $target.Name -eq 'Equals' -and $parameters.Count -eq 1 -and $parameters[0].ParameterType.FullName -eq 'System.String' -and $target.ReturnType.FullName -eq 'System.Boolean') {
                    if ($stack.Count -lt 2) { throw 'Malformed IL: evaluation stack underflow at String.Equals instance call.' }
                    $argument = $stack[$stack.Count - 1]; $stack.RemoveAt($stack.Count - 1)
                    $receiver = $stack[$stack.Count - 1]; $stack.RemoveAt($stack.Count - 1)
                    if ($receiver.Kind -notin @('String','DynamicString') -or $argument.Kind -notin @('String','DynamicString')) { throw 'Unsupported IL: String.Equals instance call requires supported string operands.' }
                    if ($receiver.Kind -eq 'String' -and $argument.Kind -eq 'String') {
                        $equal = [string]::Equals([string]$receiver.Value, [string]$argument.Value, [StringComparison]::Ordinal)
                        $stack.Add([pscustomobject]@{ Kind = 'Boolean'; Value = $equal })
                    } else {
                        $receiverExpression = Get-DirectValueExpression $receiver
                        $argumentExpression = Get-DirectValueExpression $argument
                        $stack.Add([pscustomobject]@{ Kind = 'DynamicBoolean'; Value = "[string]::Equals([string]($receiverExpression),[string]($argumentExpression),[StringComparison]::Ordinal)" })
                    }
                    continue
                }
                throw ('Unsupported IL virtual call: {0}.{1}.' -f $target.DeclaringType.FullName, $target.Name)
            }
            0x2a { # ret
                if ($entry.ReturnType.FullName -eq 'System.Int32') {
                    if ($stack.Count -ne 1 -or $stack[0].Kind -notin @('Int32','DynamicInt32')) { throw 'Unsupported IL: an Int32 Main return must leave exactly one Int32 value.' }
                    $returnValue = $stack[0]
                    if ($returnValue.Kind -eq 'DynamicInt32') { $output.Add("exit [int]($($returnValue.Value))") }
                    else { $output.Add("exit [int]$([int]$returnValue.Value)") }
                    $stack.Clear()
                } elseif ($stack.Count -gt 0) { throw 'Unsupported IL: return leaves values on the evaluation stack.' }
                $returned = $true
                if ($conditionalEnds.Count -gt 0) { $stack.Clear(); continue }
                break
            }
            default {
                if ($op -ge 0x16 -and $op -le 0x1e) { # ldc.i4.0 through ldc.i4.8
                    $stack.Add([pscustomobject]@{ Kind = 'Int32'; Value = ($op - 0x16) })
                    continue
                }
                if ($op -eq 0x15) { # ldc.i4.m1
                    $stack.Add([pscustomobject]@{ Kind = 'Int32'; Value = -1 })
                    continue
                }
                if ($op -eq 0xfe0c -or $op -eq 0xfe0e) { # ldloc / stloc <uint16>
                    if (($offset + 2) -gt $il.Length) { throw 'Malformed IL local index.' }
                    $index = [BitConverter]::ToUInt16($il, $offset); $offset += 2
                    if ($index -ge $locals.Count) { throw 'Malformed IL local index.' }
                    if ($op -eq 0xfe0c) { $stack.Add($locals[$index]) }
                    else {
                        if ($stack.Count -eq 0) { throw 'Malformed IL: evaluation stack underflow.' }
                        $locals[$index] = ConvertTo-DirectLocalValue $stack[$stack.Count - 1] $body.LocalVariables[$index].LocalType.FullName; $stack.RemoveAt($stack.Count - 1)
                    }
                    continue
                }
                throw ('Unsupported IL opcode 0x{0:X2} at IL offset 0x{1:X}.' -f $op, ($offset - 1))
            }
        }
        if ($returned) { break }
    }
    if (-not $returned) { throw 'Unsupported IL: entry point has no final ret instruction.' }
    return $output.ToArray()
}

function Get-WhitelistedIlCallName {
    param(
        [Parameter(Mandatory = $true)] $Method,
        [switch] $Virtual
    )
    $parameters = @($Method.GetParameters())
    $typeName = $Method.DeclaringType.FullName
    if ($typeName -eq 'System.Console' -and $Method.Name -eq 'ReadLine' -and $parameters.Count -eq 0 -and $Method.ReturnType.FullName -eq 'System.String') { return 'call.readline' }
    if ($typeName -eq 'System.Console' -and $Method.Name -eq 'WriteLine' -and $parameters.Count -eq 0) { return 'call.writeline.empty' }
    if ($typeName -eq 'System.Console' -and $Method.Name -eq 'WriteLine' -and $parameters.Count -eq 1 -and $parameters[0].ParameterType.FullName -in @('System.String','System.Int32','System.Int64','System.Boolean')) { return 'call.writeline' }
    if ($typeName -eq 'System.Console' -and $Method.Name -eq 'WriteLine' -and $parameters.Count -eq 2 -and $parameters[0].ParameterType.FullName -eq 'System.String' -and $parameters[1].ParameterType.FullName -eq 'System.Object') { return 'call.writeline.format1' }
    if ($typeName -eq 'System.Console' -and $Method.Name -eq 'WriteLine' -and $parameters.Count -eq 3 -and $parameters[0].ParameterType.FullName -eq 'System.String' -and $parameters[1].ParameterType.FullName -eq 'System.Object' -and $parameters[2].ParameterType.FullName -eq 'System.Object') { return 'call.writeline.format2' }
    if ($typeName -eq 'System.String' -and $Method.Name -eq 'Concat' -and $parameters.Count -eq 2 -and $parameters[0].ParameterType.FullName -eq 'System.String' -and $parameters[1].ParameterType.FullName -eq 'System.String') { return 'call.concat2' }
    if ($typeName -eq 'System.String' -and $Method.Name -eq 'Format' -and $parameters.Count -eq 2 -and $parameters[0].ParameterType.FullName -eq 'System.String' -and $parameters[1].ParameterType.FullName -eq 'System.Object') { return 'call.string.format1' }
    if ($typeName -eq 'System.String' -and $Method.Name -eq 'Format' -and $parameters.Count -eq 3 -and $parameters[0].ParameterType.FullName -eq 'System.String' -and $parameters[1].ParameterType.FullName -eq 'System.Object' -and $parameters[2].ParameterType.FullName -eq 'System.Object') { return 'call.string.format2' }
    if ($typeName -eq 'System.Int32' -and $Method.Name -eq 'Parse' -and $parameters.Count -eq 1 -and $parameters[0].ParameterType.FullName -eq 'System.String' -and $Method.ReturnType.FullName -eq 'System.Int32') { return 'call.int32.parse' }
    if ($typeName -eq 'System.Int64' -and $Method.Name -eq 'Parse' -and $parameters.Count -eq 1 -and $parameters[0].ParameterType.FullName -eq 'System.String' -and $Method.ReturnType.FullName -eq 'System.Int64') { return 'call.int64.parse' }
    if ($Virtual -and $typeName -eq 'System.String' -and $Method.Name -eq 'get_Length' -and $parameters.Count -eq 0 -and $Method.ReturnType.FullName -eq 'System.Int32') { return 'call.string.length' }
    if ($Virtual -and $typeName -eq 'System.String' -and $Method.Name -eq 'ToUpperInvariant' -and $parameters.Count -eq 0) { return 'call.string.upper' }
    if ($Virtual -and $typeName -eq 'System.String' -and $Method.Name -eq 'ToLowerInvariant' -and $parameters.Count -eq 0) { return 'call.string.lower' }
    if ($Virtual -and $typeName -eq 'System.String' -and $Method.Name -eq 'Equals' -and $parameters.Count -eq 1 -and $parameters[0].ParameterType.FullName -eq 'System.String' -and $Method.ReturnType.FullName -eq 'System.Boolean') { return 'call.string.equals' }
    throw ('Unsupported external call: {0}.{1}.' -f $typeName, $Method.Name)
}

function Convert-ManagedEntryPointVm {
    param([Parameter(Mandatory = $true)][string] $AssemblyPath)

    # This fallback emits a PowerShell interpreter plus the decoded, whitelisted IL.
    # The original assembly is loaded only in reflection-only context and is never invoked.
    $assembly = [Reflection.Assembly]::ReflectionOnlyLoadFrom($AssemblyPath)
    $entry = $assembly.EntryPoint
    if ($null -eq $entry) { throw 'The managed assembly has no entry point.' }
    $entryParameters = @($entry.GetParameters())
    if (-not $entry.IsStatic -or $entryParameters.Count -gt 1 -or ($entryParameters.Count -eq 1 -and $entryParameters[0].ParameterType.FullName -ne 'System.String[]')) {
        throw 'Unsupported managed entry point signature for PowerShell IL interpretation.'
    }
    if ($entry.ReturnType.FullName -notin @('System.Void','System.Int32')) { throw 'Unsupported managed entry point return type.' }

    $methodQueue = New-Object 'System.Collections.Generic.Queue[object]'
    $methodIds = @{}
    $methodRecords = New-Object 'System.Collections.Generic.List[object]'
    $entryToken = [string]$entry.MetadataToken
    $methodIds[$entryToken] = 0
    $methodQueue.Enqueue($entry)
    while ($methodQueue.Count -gt 0) {
    $currentMethod = $methodQueue.Dequeue()
    $methodId = [int]$methodIds[[string]$currentMethod.MetadataToken]
    $methodParameters = @($currentMethod.GetParameters())
    if (-not $currentMethod.IsStatic) { throw 'Only static managed methods are currently translated.' }
    $parameterKinds = New-Object 'System.Collections.Generic.List[string]'
    foreach ($parameter in $methodParameters) {
        if ($parameter.ParameterType.IsByRef) { throw 'By-reference method parameters are unsupported.' }
        switch ($parameter.ParameterType.FullName) {
            'System.Int32' { $parameterKinds.Add('Int32') }
            'System.Int64' { $parameterKinds.Add('Int64') }
            'System.String' { $parameterKinds.Add('String') }
            'System.Boolean' { $parameterKinds.Add('Boolean') }
            'System.String[]' { $parameterKinds.Add('StringArray') }
            default { throw ('Unsupported method parameter type: {0}.' -f $parameter.ParameterType.FullName) }
        }
    }
    if ($currentMethod.ReturnType.FullName -notin @('System.Void','System.Int32','System.Int64','System.String','System.Boolean')) { throw ('Unsupported method return type: {0}.' -f $currentMethod.ReturnType.FullName) }
    $body = $currentMethod.GetMethodBody()
    if ($null -eq $body) { throw 'A managed method has no readable IL body.' }
    if (-not $body.InitLocals -and $body.LocalVariables.Count -gt 0) { throw 'Uninitialized local variables are unsupported.' }

    $localKinds = New-Object 'System.Collections.Generic.List[string]'
    foreach ($local in $body.LocalVariables) {
        switch ($local.LocalType.FullName) {
            'System.Int32' { $localKinds.Add('Int32') }
            'System.Int64' { $localKinds.Add('Int64') }
            'System.String' { $localKinds.Add('String') }
            'System.Boolean' { $localKinds.Add('Boolean') }
            default { throw ('Unsupported IL local type: {0}.' -f $local.LocalType.FullName) }
        }
    }

    $bytes = $body.GetILAsByteArray()
    $decoded = New-Object 'System.Collections.Generic.List[object]'
    $offset = 0
    while ($offset -lt $bytes.Length) {
        $start = $offset
        $op = [int]$bytes[$offset]
        $offset++
        if ($op -eq 0xfe) {
            if ($offset -ge $bytes.Length) { throw 'Malformed two-byte IL opcode.' }
            $op = 0xfe00 -bor [int]$bytes[$offset]
            $offset++
        }
        $name = $null
        $argument = $null
        $branchOffsets = @()
        switch ($op) {
            0x00 { $name = 'nop' }
            0x02 { $name = 'ldarg'; $argument = 0 }
            0x03 { $name = 'ldarg'; $argument = 1 }
            0x04 { $name = 'ldarg'; $argument = 2 }
            0x05 { $name = 'ldarg'; $argument = 3 }
            0x06 { $name = 'ldloc.0' }
            0x07 { $name = 'ldloc.1' }
            0x08 { $name = 'ldloc.2' }
            0x09 { $name = 'ldloc.3' }
            0x0a { $name = 'stloc.0' }
            0x0b { $name = 'stloc.1' }
            0x0c { $name = 'stloc.2' }
            0x0d { $name = 'stloc.3' }
            0x0e { if ($offset -ge $bytes.Length) { throw 'Malformed ldarg.s.' }; $name = 'ldarg'; $argument = [int]$bytes[$offset]; $offset++ }
            0x11 { if ($offset -ge $bytes.Length) { throw 'Malformed ldloc.s.' }; $name = 'ldloc'; $argument = [int]$bytes[$offset]; $offset++ }
            0x13 { if ($offset -ge $bytes.Length) { throw 'Malformed stloc.s.' }; $name = 'stloc'; $argument = [int]$bytes[$offset]; $offset++ }
            0x14 { $name = 'ldnull' }
            0x15 { $name = 'ldc.i4'; $argument = -1 }
            0x1f { if ($offset -ge $bytes.Length) { throw 'Malformed ldc.i4.s.' }; $name = 'ldc.i4'; $argument = [int]$bytes[$offset]; if ($argument -ge 128) { $argument -= 256 }; $offset++ }
            0x20 { if (($offset + 4) -gt $bytes.Length) { throw 'Malformed ldc.i4.' }; $name = 'ldc.i4'; $argument = [BitConverter]::ToInt32($bytes, $offset); $offset += 4 }
            0x21 { if (($offset + 8) -gt $bytes.Length) { throw 'Malformed ldc.i8.' }; $name = 'ldc.i8'; $argument = [BitConverter]::ToInt64($bytes, $offset); $offset += 8 }
            0x25 { $name = 'dup' }
            0x26 { $name = 'pop' }
            0x28 {
                if (($offset + 4) -gt $bytes.Length) { throw 'Malformed call token.' }
                $token = [BitConverter]::ToInt32($bytes, $offset); $offset += 4
                $target = $currentMethod.Module.ResolveMethod($token)
                if ($target.Module.ModuleVersionId -eq $entry.Module.ModuleVersionId) {
                    if (-not $target.IsStatic -or $target.IsGenericMethod) { throw 'Only non-generic static calls within the EXE are currently translated.' }
                    $targetKey = [string]$target.MetadataToken
                    if (-not $methodIds.ContainsKey($targetKey)) {
                        $methodIds[$targetKey] = $methodIds.Count
                        $methodQueue.Enqueue($target)
                    }
                    $name = 'call.internal'
                    $argument = [int]$methodIds[$targetKey]
                } else {
                    $name = Get-WhitelistedIlCallName -Method $target
                    if ($name -eq 'call.writeline') { $argument = $target.GetParameters()[0].ParameterType.FullName }
                }
            }
            0x6f {
                if (($offset + 4) -gt $bytes.Length) { throw 'Malformed callvirt token.' }
                $token = [BitConverter]::ToInt32($bytes, $offset); $offset += 4
                $target = $currentMethod.Module.ResolveMethod($token)
                $name = Get-WhitelistedIlCallName -Method $target -Virtual
            }
            0x2a { $name = 'ret' }
            0x2b { if ($offset -ge $bytes.Length) { throw 'Malformed short branch.' }; $name = 'br'; $d = [int]$bytes[$offset]; if ($d -ge 128) { $d -= 256 }; $offset++; $branchOffsets = @($offset + $d) }
            0x2c { if ($offset -ge $bytes.Length) { throw 'Malformed short branch.' }; $name = 'brfalse'; $d = [int]$bytes[$offset]; if ($d -ge 128) { $d -= 256 }; $offset++; $branchOffsets = @($offset + $d) }
            0x2d { if ($offset -ge $bytes.Length) { throw 'Malformed short branch.' }; $name = 'brtrue'; $d = [int]$bytes[$offset]; if ($d -ge 128) { $d -= 256 }; $offset++; $branchOffsets = @($offset + $d) }
            0x2e { if ($offset -ge $bytes.Length) { throw 'Malformed short branch.' }; $name = 'beq'; $d = [int]$bytes[$offset]; if ($d -ge 128) { $d -= 256 }; $offset++; $branchOffsets = @($offset + $d) }
            0x2f { if ($offset -ge $bytes.Length) { throw 'Malformed short branch.' }; $name = 'bge'; $d = [int]$bytes[$offset]; if ($d -ge 128) { $d -= 256 }; $offset++; $branchOffsets = @($offset + $d) }
            0x30 { if ($offset -ge $bytes.Length) { throw 'Malformed short branch.' }; $name = 'bgt'; $d = [int]$bytes[$offset]; if ($d -ge 128) { $d -= 256 }; $offset++; $branchOffsets = @($offset + $d) }
            0x31 { if ($offset -ge $bytes.Length) { throw 'Malformed short branch.' }; $name = 'ble'; $d = [int]$bytes[$offset]; if ($d -ge 128) { $d -= 256 }; $offset++; $branchOffsets = @($offset + $d) }
            0x32 { if ($offset -ge $bytes.Length) { throw 'Malformed short branch.' }; $name = 'blt'; $d = [int]$bytes[$offset]; if ($d -ge 128) { $d -= 256 }; $offset++; $branchOffsets = @($offset + $d) }
            0x33 { if ($offset -ge $bytes.Length) { throw 'Malformed short branch.' }; $name = 'bne'; $d = [int]$bytes[$offset]; if ($d -ge 128) { $d -= 256 }; $offset++; $branchOffsets = @($offset + $d) }
            0x34 { if ($offset -ge $bytes.Length) { throw 'Malformed short branch.' }; $name = 'bge.un'; $d = [int]$bytes[$offset]; if ($d -ge 128) { $d -= 256 }; $offset++; $branchOffsets = @($offset + $d) }
            0x35 { if ($offset -ge $bytes.Length) { throw 'Malformed short branch.' }; $name = 'bgt.un'; $d = [int]$bytes[$offset]; if ($d -ge 128) { $d -= 256 }; $offset++; $branchOffsets = @($offset + $d) }
            0x36 { if ($offset -ge $bytes.Length) { throw 'Malformed short branch.' }; $name = 'ble.un'; $d = [int]$bytes[$offset]; if ($d -ge 128) { $d -= 256 }; $offset++; $branchOffsets = @($offset + $d) }
            0x37 { if ($offset -ge $bytes.Length) { throw 'Malformed short branch.' }; $name = 'blt.un'; $d = [int]$bytes[$offset]; if ($d -ge 128) { $d -= 256 }; $offset++; $branchOffsets = @($offset + $d) }
            0x38 { if (($offset + 4) -gt $bytes.Length) { throw 'Malformed long branch.' }; $name = 'br'; $d = [BitConverter]::ToInt32($bytes, $offset); $offset += 4; $branchOffsets = @($offset + $d) }
            0x39 { if (($offset + 4) -gt $bytes.Length) { throw 'Malformed long branch.' }; $name = 'brfalse'; $d = [BitConverter]::ToInt32($bytes, $offset); $offset += 4; $branchOffsets = @($offset + $d) }
            0x3a { if (($offset + 4) -gt $bytes.Length) { throw 'Malformed long branch.' }; $name = 'brtrue'; $d = [BitConverter]::ToInt32($bytes, $offset); $offset += 4; $branchOffsets = @($offset + $d) }
            0x3b { if (($offset + 4) -gt $bytes.Length) { throw 'Malformed long branch.' }; $name = 'beq'; $d = [BitConverter]::ToInt32($bytes, $offset); $offset += 4; $branchOffsets = @($offset + $d) }
            0x3c { if (($offset + 4) -gt $bytes.Length) { throw 'Malformed long branch.' }; $name = 'bge'; $d = [BitConverter]::ToInt32($bytes, $offset); $offset += 4; $branchOffsets = @($offset + $d) }
            0x3d { if (($offset + 4) -gt $bytes.Length) { throw 'Malformed long branch.' }; $name = 'bgt'; $d = [BitConverter]::ToInt32($bytes, $offset); $offset += 4; $branchOffsets = @($offset + $d) }
            0x3e { if (($offset + 4) -gt $bytes.Length) { throw 'Malformed long branch.' }; $name = 'ble'; $d = [BitConverter]::ToInt32($bytes, $offset); $offset += 4; $branchOffsets = @($offset + $d) }
            0x3f { if (($offset + 4) -gt $bytes.Length) { throw 'Malformed long branch.' }; $name = 'blt'; $d = [BitConverter]::ToInt32($bytes, $offset); $offset += 4; $branchOffsets = @($offset + $d) }
            0x40 { if (($offset + 4) -gt $bytes.Length) { throw 'Malformed long branch.' }; $name = 'bne'; $d = [BitConverter]::ToInt32($bytes, $offset); $offset += 4; $branchOffsets = @($offset + $d) }
            0x41 { if (($offset + 4) -gt $bytes.Length) { throw 'Malformed long branch.' }; $name = 'bge.un'; $d = [BitConverter]::ToInt32($bytes, $offset); $offset += 4; $branchOffsets = @($offset + $d) }
            0x42 { if (($offset + 4) -gt $bytes.Length) { throw 'Malformed long branch.' }; $name = 'bgt.un'; $d = [BitConverter]::ToInt32($bytes, $offset); $offset += 4; $branchOffsets = @($offset + $d) }
            0x43 { if (($offset + 4) -gt $bytes.Length) { throw 'Malformed long branch.' }; $name = 'ble.un'; $d = [BitConverter]::ToInt32($bytes, $offset); $offset += 4; $branchOffsets = @($offset + $d) }
            0x44 { if (($offset + 4) -gt $bytes.Length) { throw 'Malformed long branch.' }; $name = 'blt.un'; $d = [BitConverter]::ToInt32($bytes, $offset); $offset += 4; $branchOffsets = @($offset + $d) }
            0x45 {
                if (($offset + 4) -gt $bytes.Length) { throw 'Malformed IL switch.' }
                $count = [BitConverter]::ToInt32($bytes, $offset); $offset += 4
                if ($count -lt 0 -or ($offset + 4L * $count) -gt $bytes.Length) { throw 'Malformed IL switch table.' }
                $tableBase = $offset + 4 * $count
                $name = 'switch'; $branchOffsets = New-Object 'System.Collections.Generic.List[int]'
                for ($j = 0; $j -lt $count; $j++) { $branchOffsets.Add($tableBase + [BitConverter]::ToInt32($bytes, $offset + 4 * $j)) }
                $branchOffsets = $branchOffsets.ToArray(); $offset = $tableBase
            }
            0x58 { $name = 'add' }
            0x59 { $name = 'sub' }
            0x5a { $name = 'mul' }
            0x5b { $name = 'div' }
            0x5d { $name = 'rem' }
            0x5f { $name = 'and' }
            0x60 { $name = 'or' }
            0x61 { $name = 'xor' }
            0x62 { $name = 'shl' }
            0x63 { $name = 'shr' }
            0x65 { $name = 'neg' }
            0x66 { $name = 'not' }
            0x72 {
                if (($offset + 4) -gt $bytes.Length) { throw 'Malformed IL string token.' }
                $token = [BitConverter]::ToInt32($bytes, $offset); $offset += 4
                $literal = $currentMethod.Module.ResolveString($token)
                $argument = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($literal))
                $name = 'ldstr'
            }
            0x8c {
                if (($offset + 4) -gt $bytes.Length) { throw 'Malformed box token.' }
                $typeToken = [BitConverter]::ToInt32($bytes, $offset); $offset += 4
                $boxedType = $currentMethod.Module.ResolveType($typeToken)
                if ($boxedType.FullName -notin @('System.Int32','System.Boolean')) { throw ('Unsupported boxed value type: {0}.' -f $boxedType.FullName) }
                $name = 'box'
            }
            0x8e { $name = 'ldlen' }
            0x9a { $name = 'ldelem.ref' }
            0x69 { $name = 'conv.i4' }
            0x6a { $name = 'conv.i8' }
            0xfe01 { $name = 'ceq' }
            0xfe02 { $name = 'cgt' }
            0xfe04 { $name = 'clt' }
            0xfe0c { if (($offset + 2) -gt $bytes.Length) { throw 'Malformed ldloc.' }; $name = 'ldloc'; $argument = [BitConverter]::ToUInt16($bytes, $offset); $offset += 2 }
            0xfe0e { if (($offset + 2) -gt $bytes.Length) { throw 'Malformed stloc.' }; $name = 'stloc'; $argument = [BitConverter]::ToUInt16($bytes, $offset); $offset += 2 }
            0xfe09 { if (($offset + 2) -gt $bytes.Length) { throw 'Malformed ldarg.' }; $name = 'ldarg'; $argument = [BitConverter]::ToUInt16($bytes, $offset); $offset += 2 }
            default {
                if ($op -ge 0x16 -and $op -le 0x1e) { $name = 'ldc.i4'; $argument = $op - 0x16 }
                else { throw ('Unsupported IL opcode 0x{0:X4} at offset 0x{1:X}.' -f $op, $start) }
            }
        }
        if (-not $name) { throw ('Could not decode IL at offset 0x{0:X}.' -f $start) }
        $decoded.Add([pscustomobject]@{ Offset = $start; Op = $name; Arg = $argument; BranchOffsets = @($branchOffsets) })
    }

    $offsetToIndex = @{}
    for ($i = 0; $i -lt $decoded.Count; $i++) { $offsetToIndex[[string]$decoded[$i].Offset] = $i }
    $records = New-Object 'System.Collections.Generic.List[object]'
    foreach ($instruction in $decoded) {
        $targets = @()
        foreach ($branchOffset in $instruction.BranchOffsets) {
            if (-not $offsetToIndex.ContainsKey([string]$branchOffset)) { throw ('Invalid IL branch target 0x{0:X}.' -f $branchOffset) }
            $targets += [int]$offsetToIndex[[string]$branchOffset]
        }
        $records.Add([ordered]@{ Op = $instruction.Op; Arg = $instruction.Arg; Targets = $targets })
    }
    $returnKind = switch ($currentMethod.ReturnType.FullName) {
        'System.Int32' { 'Int32' }
        'System.Int64' { 'Int64' }
        'System.String' { 'String' }
        'System.Boolean' { 'Boolean' }
        default { 'Void' }
    }
    $methodRecord = [ordered]@{
        Instructions = $records.ToArray()
        LocalKinds = $localKinds.ToArray()
        ParameterKinds = $parameterKinds.ToArray()
        ReturnKind = $returnKind
    }
    while ($methodRecords.Count -le $methodId) { $methodRecords.Add($null) }
    $methodRecords[$methodId] = $methodRecord
    }
    $vmData = [ordered]@{ Methods = $methodRecords.ToArray() }
    $json = ConvertTo-Json -InputObject $vmData -Depth 8 -Compress
    $encoded = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($json))

    $scriptText = @'
# PowerShell IL interpreter generated from a whitelisted managed entry point.
# It interprets embedded IL and never starts or loads the source EXE.
$script:__IlVm = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('__VM_DATA__')) | ConvertFrom-Json
$script:__IlArgs = @($args)
$script:__IlStack = New-Object 'System.Collections.Generic.List[object]'
$script:__IlFrames = New-Object 'System.Collections.Generic.List[object]'
function Push-IlVmValue([string]$Kind, $Value) { $script:__IlStack.Add([pscustomobject]@{ Kind = $Kind; Value = $Value }) }
function Pop-IlVmValue {
    if ($script:__IlStack.Count -eq 0) { throw 'IL evaluation stack underflow.' }
    $value = $script:__IlStack[$script:__IlStack.Count - 1]
    $script:__IlStack.RemoveAt($script:__IlStack.Count - 1)
    return $value
}
function New-IlVmFrame([int]$MethodId, [object[]]$Arguments) {
    $method = $script:__IlVm.Methods[$MethodId]
    $kinds = @($method.LocalKinds)
    $locals = New-Object object[] $kinds.Count
    for ($i = 0; $i -lt $kinds.Count; $i++) {
        if ($kinds[$i] -eq 'Int32') { $locals[$i] = [pscustomobject]@{ Kind = 'Int32'; Value = 0 } }
        elseif ($kinds[$i] -eq 'Int64') { $locals[$i] = [pscustomobject]@{ Kind = 'Int64'; Value = [long]0 } }
        elseif ($kinds[$i] -eq 'String') { $locals[$i] = [pscustomobject]@{ Kind = 'String'; Value = $null } }
        elseif ($kinds[$i] -eq 'Boolean') { $locals[$i] = [pscustomobject]@{ Kind = 'Boolean'; Value = $false } }
    }
    return [pscustomobject]@{ MethodId = $MethodId; Ip = 0; Arguments = $Arguments; Locals = $locals }
}
function Convert-IlVmInt32([long]$Value) { return [BitConverter]::ToInt32([BitConverter]::GetBytes($Value), 0) }
function Convert-IlVmInt64([System.Numerics.BigInteger]$Value) {
    $raw = $Value.ToByteArray()
    $bytes = New-Object byte[] 8
    $fill = if ($Value.Sign -lt 0) { [byte]255 } else { [byte]0 }
    for ($i = 0; $i -lt 8; $i++) { $bytes[$i] = $fill }
    [Array]::Copy($raw, 0, $bytes, 0, [Math]::Min(8, $raw.Length))
    return [BitConverter]::ToInt64($bytes, 0)
}
$entryMethod = $script:__IlVm.Methods[0]
$entryArgs = New-Object object[] (@($entryMethod.ParameterKinds).Count)
if ($entryArgs.Length -eq 1) { $entryArgs[0] = [pscustomobject]@{ Kind = 'StringArray'; Value = $script:__IlArgs } }
$script:__IlFrames.Add((New-IlVmFrame -MethodId 0 -Arguments $entryArgs))
$script:__IlDone = $false
$script:__IlExitCode = 0
$script:__IlSteps = 0
while (-not $script:__IlDone) {
    $script:__IlSteps++
    if ($script:__IlSteps -gt 1000000) { throw 'IL execution exceeded one million instructions.' }
    if ($script:__IlFrames.Count -eq 0) { throw 'IL call stack is empty.' }
    $frame = $script:__IlFrames[$script:__IlFrames.Count - 1]
    $method = $script:__IlVm.Methods[$frame.MethodId]
    if ($frame.Ip -ge $method.Instructions.Count) { throw 'IL method reached the end without ret.' }
    $instruction = $method.Instructions[$frame.Ip]
    $frame.Ip++
    switch ($instruction.Op) {
        'nop' {}
        'ldarg' { $script:__IlStack.Add($frame.Arguments[[int]$instruction.Arg]) }
        'ldnull' { Push-IlVmValue 'Object' $null }
        'ldstr' { Push-IlVmValue 'String' ([Text.Encoding]::UTF8.GetString([Convert]::FromBase64String([string]$instruction.Arg))) }
        'ldc.i4' { Push-IlVmValue 'Int32' ([int]$instruction.Arg) }
        'ldc.i8' { Push-IlVmValue 'Int64' ([long]$instruction.Arg) }
        'ldloc.0' { $script:__IlStack.Add($frame.Locals[0]) }
        'ldloc.1' { $script:__IlStack.Add($frame.Locals[1]) }
        'ldloc.2' { $script:__IlStack.Add($frame.Locals[2]) }
        'ldloc.3' { $script:__IlStack.Add($frame.Locals[3]) }
        'ldloc' { $script:__IlStack.Add($frame.Locals[[int]$instruction.Arg]) }
        'stloc.0' { $frame.Locals[0] = Pop-IlVmValue }
        'stloc.1' { $frame.Locals[1] = Pop-IlVmValue }
        'stloc.2' { $frame.Locals[2] = Pop-IlVmValue }
        'stloc.3' { $frame.Locals[3] = Pop-IlVmValue }
        'stloc' { $frame.Locals[[int]$instruction.Arg] = Pop-IlVmValue }
        'dup' { if ($script:__IlStack.Count -eq 0) { throw 'IL evaluation stack underflow.' }; $script:__IlStack.Add($script:__IlStack[$script:__IlStack.Count - 1]) }
        'pop' { [void](Pop-IlVmValue) }
        'box' {}
        'ldlen' { $value = Pop-IlVmValue; if ($value.Kind -ne 'StringArray') { throw 'Unsupported ldlen type.' }; Push-IlVmValue 'Int32' $value.Value.Length }
        'ldelem.ref' { $index = Pop-IlVmValue; $array = Pop-IlVmValue; if ($array.Kind -ne 'StringArray' -or $index.Kind -ne 'Int32') { throw 'Unsupported ldelem.ref types.' }; if ($index.Value -lt 0 -or $index.Value -ge $array.Value.Length) { throw (New-Object System.IndexOutOfRangeException) }; Push-IlVmValue 'String' ([string]$array.Value[$index.Value]) }
        'conv.i4' { $a = Pop-IlVmValue; if ($a.Kind -eq 'Int64') { Push-IlVmValue 'Int32' (Convert-IlVmInt32 ([long]$a.Value)) } else { $script:__IlStack.Add($a) } }
        'conv.i8' { $a = Pop-IlVmValue; if ($a.Kind -eq 'Int32') { Push-IlVmValue 'Int64' ([long]$a.Value) } else { $script:__IlStack.Add($a) } }
        'add' { $b = Pop-IlVmValue; $a = Pop-IlVmValue; if ($a.Kind -eq 'Int64' -and $b.Kind -eq 'Int64') { Push-IlVmValue 'Int64' (Convert-IlVmInt64 ([System.Numerics.BigInteger]$a.Value + [System.Numerics.BigInteger]$b.Value)) } else { Push-IlVmValue 'Int32' (Convert-IlVmInt32 ([long]$a.Value + [long]$b.Value)) } }
        'sub' { $b = Pop-IlVmValue; $a = Pop-IlVmValue; if ($a.Kind -eq 'Int64' -and $b.Kind -eq 'Int64') { Push-IlVmValue 'Int64' (Convert-IlVmInt64 ([System.Numerics.BigInteger]$a.Value - [System.Numerics.BigInteger]$b.Value)) } else { Push-IlVmValue 'Int32' (Convert-IlVmInt32 ([long]$a.Value - [long]$b.Value)) } }
        'mul' { $b = Pop-IlVmValue; $a = Pop-IlVmValue; if ($a.Kind -eq 'Int64' -and $b.Kind -eq 'Int64') { Push-IlVmValue 'Int64' (Convert-IlVmInt64 ([System.Numerics.BigInteger]$a.Value * [System.Numerics.BigInteger]$b.Value)) } else { Push-IlVmValue 'Int32' (Convert-IlVmInt32 ([long]$a.Value * [long]$b.Value)) } }
        'div' { $b = Pop-IlVmValue; $a = Pop-IlVmValue; if ($b.Value -eq 0) { throw 'Attempted to divide by zero.' }; if ($a.Kind -eq 'Int64' -and $b.Kind -eq 'Int64') { if ($a.Value -eq [long]::MinValue -and $b.Value -eq -1) { throw 'Int64 division overflow.' }; Push-IlVmValue 'Int64' (Convert-IlVmInt64 ([System.Numerics.BigInteger]::Divide([System.Numerics.BigInteger]$a.Value, [System.Numerics.BigInteger]$b.Value))) } else { Push-IlVmValue 'Int32' ([int][Math]::Truncate([double]$a.Value / [double]$b.Value)) } }
        'rem' { $b = Pop-IlVmValue; $a = Pop-IlVmValue; if ($b.Value -eq 0) { throw 'Attempted to calculate a remainder by zero.' }; if ($a.Kind -eq 'Int64' -and $b.Kind -eq 'Int64') { Push-IlVmValue 'Int64' (Convert-IlVmInt64 ([System.Numerics.BigInteger]$a.Value % [System.Numerics.BigInteger]$b.Value)) } else { Push-IlVmValue 'Int32' ([int]$a.Value % [int]$b.Value) } }
        'and' { $b = Pop-IlVmValue; $a = Pop-IlVmValue; if ($a.Kind -eq 'Int64') { Push-IlVmValue 'Int64' ([long]$a.Value -band [long]$b.Value) } else { Push-IlVmValue 'Int32' ([int]$a.Value -band [int]$b.Value) } }
        'or' { $b = Pop-IlVmValue; $a = Pop-IlVmValue; if ($a.Kind -eq 'Int64') { Push-IlVmValue 'Int64' ([long]$a.Value -bor [long]$b.Value) } else { Push-IlVmValue 'Int32' ([int]$a.Value -bor [int]$b.Value) } }
        'xor' { $b = Pop-IlVmValue; $a = Pop-IlVmValue; if ($a.Kind -eq 'Int64') { Push-IlVmValue 'Int64' ([long]$a.Value -bxor [long]$b.Value) } else { Push-IlVmValue 'Int32' ([int]$a.Value -bxor [int]$b.Value) } }
        'shl' { $b = Pop-IlVmValue; $a = Pop-IlVmValue; if ($a.Kind -eq 'Int64') { Push-IlVmValue 'Int64' (Convert-IlVmInt64 ([System.Numerics.BigInteger]$a.Value -shl ([int]$b.Value -band 0x3f))) } else { Push-IlVmValue 'Int32' ([int]$a.Value -shl ([int]$b.Value -band 0x1f)) } }
        'shr' { $b = Pop-IlVmValue; $a = Pop-IlVmValue; if ($a.Kind -eq 'Int64') { Push-IlVmValue 'Int64' ([long]$a.Value -shr ([int]$b.Value -band 0x3f)) } else { Push-IlVmValue 'Int32' ([int]$a.Value -shr ([int]$b.Value -band 0x1f)) } }
        'neg' { $a = Pop-IlVmValue; if ($a.Kind -eq 'Int64') { Push-IlVmValue 'Int64' (Convert-IlVmInt64 (-[System.Numerics.BigInteger]$a.Value)) } else { Push-IlVmValue 'Int32' (Convert-IlVmInt32 (-[long]$a.Value)) } }
        'not' { $a = Pop-IlVmValue; if ($a.Kind -eq 'Int64') { Push-IlVmValue 'Int64' (-bnot [long]$a.Value) } else { Push-IlVmValue 'Int32' (-bnot [int]$a.Value) } }
        'ceq' { $b = Pop-IlVmValue; $a = Pop-IlVmValue; $eq = if ($a.Kind -eq 'String') { [string]::Equals([string]$a.Value, [string]$b.Value, [StringComparison]::Ordinal) } else { $a.Value -eq $b.Value }; Push-IlVmValue 'Boolean' $eq }
        'cgt' { $b = Pop-IlVmValue; $a = Pop-IlVmValue; Push-IlVmValue 'Boolean' ([long]$a.Value -gt [long]$b.Value) }
        'clt' { $b = Pop-IlVmValue; $a = Pop-IlVmValue; Push-IlVmValue 'Boolean' ([long]$a.Value -lt [long]$b.Value) }
        'br' { $frame.Ip = [int]$instruction.Targets[0] }
        'brtrue' { $a = Pop-IlVmValue; $truth = if ($a.Kind -eq 'Boolean') { [bool]$a.Value } elseif ($a.Kind -eq 'StringArray') { $true } elseif ($a.Kind -eq 'String') { $null -ne $a.Value } else { [long]$a.Value -ne 0 }; if ($truth) { $frame.Ip = [int]$instruction.Targets[0] } }
        'brfalse' { $a = Pop-IlVmValue; $truth = if ($a.Kind -eq 'Boolean') { [bool]$a.Value } elseif ($a.Kind -eq 'StringArray') { $true } elseif ($a.Kind -eq 'String') { $null -ne $a.Value } else { [long]$a.Value -ne 0 }; if (-not $truth) { $frame.Ip = [int]$instruction.Targets[0] } }
        'beq' { $b = Pop-IlVmValue; $a = Pop-IlVmValue; $eq = if ($a.Kind -eq 'String') { [string]::Equals([string]$a.Value, [string]$b.Value, [StringComparison]::Ordinal) } else { $a.Value -eq $b.Value }; if ($eq) { $frame.Ip = [int]$instruction.Targets[0] } }
        'bne' { $b = Pop-IlVmValue; $a = Pop-IlVmValue; $eq = if ($a.Kind -eq 'String') { [string]::Equals([string]$a.Value, [string]$b.Value, [StringComparison]::Ordinal) } else { $a.Value -eq $b.Value }; if (-not $eq) { $frame.Ip = [int]$instruction.Targets[0] } }
        'bge' { $b = Pop-IlVmValue; $a = Pop-IlVmValue; if ([long]$a.Value -ge [long]$b.Value) { $frame.Ip = [int]$instruction.Targets[0] } }
        'bgt' { $b = Pop-IlVmValue; $a = Pop-IlVmValue; if ([long]$a.Value -gt [long]$b.Value) { $frame.Ip = [int]$instruction.Targets[0] } }
        'ble' { $b = Pop-IlVmValue; $a = Pop-IlVmValue; if ([long]$a.Value -le [long]$b.Value) { $frame.Ip = [int]$instruction.Targets[0] } }
        'blt' { $b = Pop-IlVmValue; $a = Pop-IlVmValue; if ([long]$a.Value -lt [long]$b.Value) { $frame.Ip = [int]$instruction.Targets[0] } }
        'bge.un' { $b = Pop-IlVmValue; $a = Pop-IlVmValue; if ([BitConverter]::ToUInt64([BitConverter]::GetBytes([long]$a.Value),0) -ge [BitConverter]::ToUInt64([BitConverter]::GetBytes([long]$b.Value),0)) { $frame.Ip = [int]$instruction.Targets[0] } }
        'bgt.un' { $b = Pop-IlVmValue; $a = Pop-IlVmValue; if ([BitConverter]::ToUInt64([BitConverter]::GetBytes([long]$a.Value),0) -gt [BitConverter]::ToUInt64([BitConverter]::GetBytes([long]$b.Value),0)) { $frame.Ip = [int]$instruction.Targets[0] } }
        'ble.un' { $b = Pop-IlVmValue; $a = Pop-IlVmValue; if ([BitConverter]::ToUInt64([BitConverter]::GetBytes([long]$a.Value),0) -le [BitConverter]::ToUInt64([BitConverter]::GetBytes([long]$b.Value),0)) { $frame.Ip = [int]$instruction.Targets[0] } }
        'blt.un' { $b = Pop-IlVmValue; $a = Pop-IlVmValue; if ([BitConverter]::ToUInt64([BitConverter]::GetBytes([long]$a.Value),0) -lt [BitConverter]::ToUInt64([BitConverter]::GetBytes([long]$b.Value),0)) { $frame.Ip = [int]$instruction.Targets[0] } }
        'switch' { $a = Pop-IlVmValue; if ($a.Value -ge 0 -and $a.Value -lt $instruction.Targets.Count) { $frame.Ip = [int]$instruction.Targets[[int]$a.Value] } }
        'call.internal' {
            if ($script:__IlFrames.Count -ge 256) { throw 'IL call depth exceeded 256 frames.' }
            $targetId = [int]$instruction.Arg
            $targetMethod = $script:__IlVm.Methods[$targetId]
            $parameterKinds = @($targetMethod.ParameterKinds)
            $callArguments = New-Object object[] $parameterKinds.Count
            for ($argumentIndex = $parameterKinds.Count - 1; $argumentIndex -ge 0; $argumentIndex--) {
                $callArguments[$argumentIndex] = Pop-IlVmValue
                if ($callArguments[$argumentIndex].Kind -ne $parameterKinds[$argumentIndex]) { throw 'Internal call argument type mismatch.' }
            }
            $script:__IlFrames.Add((New-IlVmFrame -MethodId $targetId -Arguments $callArguments))
        }
        'call.readline' { Push-IlVmValue 'String' ([Console]::ReadLine()) }
        'call.concat2' { $b = Pop-IlVmValue; $a = Pop-IlVmValue; Push-IlVmValue 'String' ([string]$a.Value + [string]$b.Value) }
        'call.string.format1' { $a = Pop-IlVmValue; $format = Pop-IlVmValue; Push-IlVmValue 'String' ([string]::Format([string]$format.Value, [object]$a.Value)) }
        'call.string.format2' { $b = Pop-IlVmValue; $a = Pop-IlVmValue; $format = Pop-IlVmValue; Push-IlVmValue 'String' ([string]::Format([string]$format.Value, [object]$a.Value, [object]$b.Value)) }
        'call.int32.parse' { $a = Pop-IlVmValue; Push-IlVmValue 'Int32' ([int]::Parse([string]$a.Value)) }
        'call.int64.parse' { $a = Pop-IlVmValue; Push-IlVmValue 'Int64' ([long]::Parse([string]$a.Value)) }
        'call.string.length' { $a = Pop-IlVmValue; Push-IlVmValue 'Int32' ([string]$a.Value).Length }
        'call.string.upper' { $a = Pop-IlVmValue; Push-IlVmValue 'String' ([string]$a.Value).ToUpperInvariant() }
        'call.string.lower' { $a = Pop-IlVmValue; Push-IlVmValue 'String' ([string]$a.Value).ToLowerInvariant() }
        'call.string.equals' { $b = Pop-IlVmValue; $a = Pop-IlVmValue; Push-IlVmValue 'Boolean' ([string]::Equals([string]$a.Value, [string]$b.Value, [StringComparison]::Ordinal)) }
        'call.writeline.empty' { [Console]::WriteLine() }
        'call.writeline' { $a = Pop-IlVmValue; [Console]::WriteLine($a.Value) }
        'call.writeline.format1' { $a = Pop-IlVmValue; $format = Pop-IlVmValue; [Console]::WriteLine([string]$format.Value, [object]$a.Value) }
        'call.writeline.format2' { $b = Pop-IlVmValue; $a = Pop-IlVmValue; $format = Pop-IlVmValue; [Console]::WriteLine([string]$format.Value, [object]$a.Value, [object]$b.Value) }
        'ret' {
            $returnKind = $script:__IlVm.Methods[$frame.MethodId].ReturnKind
            $returnValue = $null
            if ($returnKind -ne 'Void') {
                $returnValue = Pop-IlVmValue
                if ($returnValue.Kind -ne $returnKind) { throw 'Invalid managed method return value.' }
            }
            if ($script:__IlFrames.Count -eq 1) {
                if ($returnKind -eq 'Int32') { $script:__IlExitCode = [int]$returnValue.Value }
                $script:__IlDone = $true
            } else {
                $script:__IlFrames.RemoveAt($script:__IlFrames.Count - 1)
                if ($returnKind -ne 'Void') { $script:__IlStack.Add($returnValue) }
            }
        }
        default { throw ("Unsupported translated IL operation: {0}" -f $instruction.Op) }
    }
}
if ($script:__IlVm.Methods[0].ReturnKind -eq 'Int32') { exit $script:__IlExitCode }
'@
    return $scriptText.Replace('__VM_DATA__', $encoded)
}


function ConvertTo-WindowsCommandLineArgument {
    param([AllowEmptyString()][string] $Value)
    if ($Value.Length -gt 0 -and $Value -notmatch '[\s"]') { return $Value }
    $builder = New-Object System.Text.StringBuilder
    [void]$builder.Append('"')
    $backslashes = 0
    foreach ($character in $Value.ToCharArray()) {
        if ($character -eq [char]92) { $backslashes++; continue }
        if ($character -eq [char]34) {
            [void]$builder.Append(('\' * (2 * $backslashes + 1)))
            [void]$builder.Append([char]34)
        } else {
            [void]$builder.Append(('\' * $backslashes))
            [void]$builder.Append($character)
        }
        $backslashes = 0
    }
    [void]$builder.Append(('\' * (2 * $backslashes)))
    [void]$builder.Append('"')
    return $builder.ToString()
}

function New-EmbeddedExePackage {
    param(
        [Parameter(Mandatory = $true)][string] $ExePath,
        [string] $BundleDirectory,
        [Parameter(Mandatory = $true)][string] $OutputPath
    )
    Add-Type -AssemblyName System.IO.Compression
    $exeFullPath = (Resolve-Path -LiteralPath $ExePath).Path
    $exeHash = (Get-FileHash -LiteralPath $exeFullPath -Algorithm SHA256).Hash
    $packageFiles = New-Object 'System.Collections.Generic.List[object]'
    if ([string]::IsNullOrWhiteSpace($BundleDirectory)) {
        $packageFiles.Add([pscustomobject]@{ Path = $exeFullPath; EntryName = [IO.Path]::GetFileName($exeFullPath) })
        $entryPoint = [IO.Path]::GetFileName($exeFullPath)
    } else {
        $bundleRoot = (Resolve-Path -LiteralPath $BundleDirectory).Path
        if (-not (Test-Path -LiteralPath $bundleRoot -PathType Container)) { throw 'BundleDirectory must be an existing folder.' }
        $bundleRootFull = [IO.Path]::GetFullPath($bundleRoot).TrimEnd([char[]]@([char]92, [char]47))
        $bundlePrefix = $bundleRootFull + [IO.Path]::DirectorySeparatorChar
        $exeFullPath = [IO.Path]::GetFullPath($exeFullPath)
        if (-not $exeFullPath.StartsWith($bundlePrefix, [StringComparison]::OrdinalIgnoreCase)) { throw 'The EXE must be inside BundleDirectory.' }
        $entryPoint = $exeFullPath.Substring($bundlePrefix.Length).Replace('\', '/')
        $outputFullPath = [IO.Path]::GetFullPath($OutputPath)
        foreach ($file in (Get-ChildItem -LiteralPath $bundleRootFull -Force -Recurse -File | Sort-Object FullName)) {
            if ([string]::Equals([IO.Path]::GetFullPath($file.FullName), $outputFullPath, [StringComparison]::OrdinalIgnoreCase)) { continue }
            $relativePath = $file.FullName.Substring($bundlePrefix.Length).Replace('\', '/')
            if ([string]::IsNullOrWhiteSpace($relativePath) -or $relativePath.StartsWith('/') -or $relativePath.Contains(':') -or ($relativePath.Split('/') -contains '..')) { throw ('Unsafe bundle path: {0}' -f $relativePath) }
            $packageFiles.Add([pscustomobject]@{ Path = $file.FullName; EntryName = $relativePath })
        }
        if (-not ($packageFiles | Where-Object { [string]::Equals($_.Path, $exeFullPath, [StringComparison]::OrdinalIgnoreCase) })) { throw 'The selected EXE was not found inside the bundle.' }
    }
    $memory = New-Object System.IO.MemoryStream
    $archive = $null
    try {
        $archive = [IO.Compression.ZipArchive]::new($memory, [IO.Compression.ZipArchiveMode]::Create, $true)
        foreach ($sourceFile in $packageFiles) {
            $entry = $archive.CreateEntry($sourceFile.EntryName, [IO.Compression.CompressionLevel]::Optimal)
            $inputStream = [IO.File]::OpenRead($sourceFile.Path)
            $entryStream = $entry.Open()
            try { $inputStream.CopyTo($entryStream) }
            finally { $entryStream.Dispose(); $inputStream.Dispose() }
        }
    } finally {
        if ($null -ne $archive) { $archive.Dispose() }
    }
    try { $archiveBytes = $memory.ToArray() }
    finally { $memory.Dispose() }
    $sha = [Security.Cryptography.SHA256]::Create()
    try { $packageHash = ([BitConverter]::ToString($sha.ComputeHash($archiveBytes))).Replace('-', '') }
    finally { $sha.Dispose() }
    return [pscustomobject]@{
        Base64 = [Convert]::ToBase64String($archiveBytes)
        Hash = $packageHash
        ExeHash = $exeHash
        EntryPoint = $entryPoint
        FileCount = $packageFiles.Count
        ExeLength = (Get-Item -LiteralPath $exeFullPath).Length
    }
}

function New-ExeRunnerScript {
    param([Parameter(Mandatory = $true)] $Package)
    $payloadLines = New-Object 'System.Collections.Generic.List[string]'
    for ($offset = 0; $offset -lt $Package.Base64.Length; $offset += 60000) {
        $count = [Math]::Min(60000, $Package.Base64.Length - $offset)
        $payloadLines.Add(("    '{0}'" -f $Package.Base64.Substring($offset, $count)))
    }
    $entryPointBase64 = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($Package.EntryPoint))
    $template = @'
$ErrorActionPreference = 'Stop'
function ConvertTo-WindowsCommandLineArgument {
    param([AllowEmptyString()][string] $Value)
    if ($Value.Length -gt 0 -and $Value -notmatch '[\s"]') { return $Value }
    $builder = New-Object System.Text.StringBuilder
    [void]$builder.Append('"')
    $backslashes = 0
    foreach ($character in $Value.ToCharArray()) {
        if ($character -eq [char]92) { $backslashes++; continue }
        if ($character -eq [char]34) {
            [void]$builder.Append(('\' * (2 * $backslashes + 1)))
            [void]$builder.Append([char]34)
        } else {
            [void]$builder.Append(('\' * $backslashes))
            [void]$builder.Append($character)
        }
        $backslashes = 0
    }
    [void]$builder.Append(('\' * (2 * $backslashes)))
    [void]$builder.Append('"')
    return $builder.ToString()
}
Add-Type -AssemblyName System.IO.Compression
$packageHash = '__PACKAGE_HASH__'
$expectedExeHash = '__EXE_HASH__'
$entryPoint = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('__ENTRY_POINT__'))
$payloadBase64 = @(
__PAYLOAD_LINES__
) -join ''
$payloadBytes = [Convert]::FromBase64String($payloadBase64)
$sha = [Security.Cryptography.SHA256]::Create()
try { $actualPackageHash = ([BitConverter]::ToString($sha.ComputeHash($payloadBytes))).Replace('-', '') }
finally { $sha.Dispose() }
if ($actualPackageHash -ne $packageHash) { throw 'The embedded package failed its SHA-256 check.' }
$localRoot = [Environment]::GetFolderPath([Environment+SpecialFolder]::LocalApplicationData)
if ([string]::IsNullOrWhiteSpace($localRoot)) { $localRoot = [IO.Path]::GetTempPath() }
$cacheRoot = Join-Path $localRoot 'ExeToPs1'
$installRoot = Join-Path $cacheRoot $packageHash
$markerPath = Join-Path $cacheRoot ($packageHash + '.complete')
$exePath = Join-Path $installRoot $entryPoint.Replace('/', [IO.Path]::DirectorySeparatorChar)
$needsExtract = $true
if (Test-Path -LiteralPath $markerPath -PathType Leaf) {
    $markerValue = [IO.File]::ReadAllText($markerPath)
    if ($markerValue -eq $packageHash -and (Test-Path -LiteralPath $exePath -PathType Leaf)) {
        $cachedExeHash = (Get-FileHash -LiteralPath $exePath -Algorithm SHA256).Hash
        if ($cachedExeHash -eq $expectedExeHash) { $needsExtract = $false }
    }
}
if ($needsExtract) {
    if (Test-Path -LiteralPath $installRoot) { Remove-Item -LiteralPath $installRoot -Recurse -Force }
    [void](New-Item -ItemType Directory -Path $installRoot -Force)
    $payloadStream = [IO.MemoryStream]::new($payloadBytes)
    $archive = $null
    try {
        $archive = [IO.Compression.ZipArchive]::new($payloadStream, [IO.Compression.ZipArchiveMode]::Read, $true)
        $rootPrefix = [IO.Path]::GetFullPath($installRoot).TrimEnd([char[]]@([char]92, [char]47)) + [IO.Path]::DirectorySeparatorChar
        foreach ($entry in $archive.Entries) {
            $relativePath = $entry.FullName.Replace('\', '/')
            if ([string]::IsNullOrWhiteSpace($relativePath) -or $relativePath.StartsWith('/') -or $relativePath.Contains(':') -or ($relativePath.Split('/') -contains '..')) { throw ('Unsafe embedded path: {0}' -f $relativePath) }
            $destinationPath = [IO.Path]::GetFullPath((Join-Path $installRoot $relativePath.Replace('/', [IO.Path]::DirectorySeparatorChar)))
            if (-not $destinationPath.StartsWith($rootPrefix, [StringComparison]::OrdinalIgnoreCase)) { throw ('Embedded path escapes the extraction folder: {0}' -f $relativePath) }
            $destinationDirectory = [IO.Path]::GetDirectoryName($destinationPath)
            if (-not (Test-Path -LiteralPath $destinationDirectory -PathType Container)) { [void](New-Item -ItemType Directory -Path $destinationDirectory -Force) }
            $entryStream = $entry.Open()
            $outputStream = [IO.File]::Open($destinationPath, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::None)
            try { $entryStream.CopyTo($outputStream) }
            finally { $outputStream.Dispose(); $entryStream.Dispose() }
        }
    } finally {
        if ($null -ne $archive) { $archive.Dispose() }
        $payloadStream.Dispose()
    }
    if (-not (Test-Path -LiteralPath $exePath -PathType Leaf)) { throw 'The bundled EXE was not found after extraction.' }
    $extractedExeHash = (Get-FileHash -LiteralPath $exePath -Algorithm SHA256).Hash
    if ($extractedExeHash -ne $expectedExeHash) { throw 'The extracted EXE failed its SHA-256 check.' }
    [IO.File]::WriteAllText($markerPath, $packageHash)
}
if (-not (Test-Path -LiteralPath $exePath -PathType Leaf)) { throw ('Bundled EXE is missing: {0}' -f $exePath) }
$startInfo = New-Object System.Diagnostics.ProcessStartInfo
$startInfo.FileName = $exePath
$startInfo.WorkingDirectory = [IO.Path]::GetDirectoryName($exePath)
$startInfo.UseShellExecute = $false
$quotedArguments = New-Object 'System.Collections.Generic.List[string]'
foreach ($argument in $args) { $quotedArguments.Add((ConvertTo-WindowsCommandLineArgument -Value ([string]$argument))) }
$startInfo.Arguments = [string]::Join(' ', $quotedArguments.ToArray())
Write-Host ('Running the bundled executable: {0}' -f $entryPoint)
try { $process = [Diagnostics.Process]::Start($startInfo) }
catch [ComponentModel.Win32Exception] {
    if ($_.Exception.NativeErrorCode -ne 740) { throw }
    $startInfo.UseShellExecute = $true
    $startInfo.Verb = 'runas'
    $process = [Diagnostics.Process]::Start($startInfo)
}
if ($null -eq $process) { throw 'Windows could not start the bundled EXE.' }
try {
    $process.WaitForExit()
    $exitCode = $process.ExitCode
} finally { $process.Dispose() }
exit $exitCode
'@
    $template = $template.Replace('__PACKAGE_HASH__', $Package.Hash)
    $template = $template.Replace('__EXE_HASH__', $Package.ExeHash)
    $template = $template.Replace('__ENTRY_POINT__', $entryPointBase64)
    $template = $template.Replace('__PAYLOAD_LINES__', [string]::Join([Environment]::NewLine, $payloadLines.ToArray()))
    return $template
}

if (-not $Path -or $Path.Count -eq 0) {
    Write-Host 'Usage: ExeToPs1.ps1 <one or more .exe files> [-BundleDirectory <folder>] [-StaticManagedTranslation]' -ForegroundColor Yellow
    exit 1
}

foreach ($inputPath in $Path) {
    try {
        $resolved = (Resolve-Path -LiteralPath $inputPath).Path
        if ([IO.Path]::GetExtension($resolved) -ine '.exe') { throw 'The input file must have an .exe extension.' }
        $item = Get-Item -LiteralPath $resolved
        if ($item.PSIsContainer) { throw 'The input path is a folder, not an executable file.' }
        if (-not $StaticManagedTranslation) {
            $outputPath = Join-Path -Path $item.DirectoryName -ChildPath ($item.BaseName + '_handled.ps1')
            $package = New-EmbeddedExePackage -ExePath $resolved -BundleDirectory $BundleDirectory -OutputPath $outputPath
            $generated = New-ExeRunnerScript -Package $package
            Set-Content -LiteralPath $outputPath -Value $generated -Encoding UTF8
            Write-Host ('Created self-contained PS1: {0}' -f $outputPath) -ForegroundColor Green
            Write-Host ('  Embedded {0} file(s), including the {1}-byte EXE. The PS1 runs the original program on Windows.' -f $package.FileCount, $package.ExeLength)
            continue
        }

        # Read every byte so the hash, PE classification, and string scan cover the entire file.
        $bytes = [IO.File]::ReadAllBytes($resolved)
        $hash = (Get-FileHash -LiteralPath $resolved -Algorithm SHA256).Hash
        $pe = Get-PeFacts -Bytes $bytes
        $asciiCount = 0
        foreach ($nullRun in (Get-PrintableRuns -Bytes $bytes -EncodingName ASCII)) { $asciiCount++ }
        $unicodeCount = 0
        foreach ($nullRun in (Get-PrintableRuns -Bytes $bytes -EncodingName UTF16LE)) { $unicodeCount++ }
        $signatureStatus = 'Unavailable'
        try { $signatureStatus = [string](Get-AuthenticodeSignature -LiteralPath $resolved).Status } catch { }
        $version = [Diagnostics.FileVersionInfo]::GetVersionInfo($resolved)

        $translationSucceeded = $false
        $translationDetails = 'No translation was attempted for this file type.'
        $translatedCommands = @()
        $translatedVmScript = $null
        if ($pe.Kind -eq '.NET managed PE') {
            try {
                $translatedCommands = @(Convert-SimpleManagedEntryPoint -AssemblyPath $resolved)
                $translationSucceeded = $true
            $translationDetails = 'Translated supported IL to PowerShell statements: constants, locals, Int32.Parse and Int32 operations, Int64.Parse and unchecked Int64 arithmetic, bitwise operations, signed and unsigned shifts, comparisons, Math.Abs/Min/Max, forward runtime branches over Int32, Int64, Boolean, or String values, constant-driven branches and bounded loops, constant and runtime Main(string[] args) indexing, String.Concat and string equality, String.Contains/StartsWith/EndsWith/Replace/IndexOf/LastIndexOf/Substring/Split(char[] and StringSplitOptions), String.IsNullOrEmpty, String.IsNullOrWhiteSpace, String.Length, String.ToUpperInvariant/ToLowerInvariant/Trim/TrimStart/TrimEnd including character lists, Console.ReadLine, Console.Write/WriteLine including one- and two-argument formatting, and Int32 Main exit codes.'
            } catch {
                $directTranslationError = $_.Exception.Message
                try {
                    $translatedVmScript = Convert-ManagedEntryPointVm -AssemblyPath $resolved
                    $translationSucceeded = $true
                    $translationDetails = 'Translated supported managed IL to a self-contained PowerShell interpreter; the input EXE is not included or started.'
                } catch {
                    $translationDetails = ('Direct translation: {0} Interpreter: {1}' -f $directTranslationError, $_.Exception.Message)
                }
            }
        }

        $data = [ordered]@{
            Path = $resolved
            Name = $item.Name
            Length = $item.Length
            SHA256 = $hash
            IsPE = $pe.IsPE
            Architecture = $pe.Architecture
            Kind = $pe.Kind
            Signature = $signatureStatus
            FileVersion = $version.FileVersion
            ProductName = $version.ProductName
            AsciiRuns = $asciiCount
            Utf16Runs = $unicodeCount
            TranslationSucceeded = $translationSucceeded
            TranslationDetails = $translationDetails
        }
        $json = $data | ConvertTo-Json -Compress
        $encoded = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($json))
        if ($translationSucceeded) {
            if ($translatedVmScript) {
                $generated = $translatedVmScript
            } else {
                $translatedBody = $translatedCommands -join [Environment]::NewLine
                $generated = @'
# Statically translated PowerShell for a supported managed .NET entry point.
# This file does not start or load the source EXE.
$script:TranslatedArguments = @($args)
function Get-TranslatedArgument {
    param([int] $Index)
    if ($Index -lt 0 -or $Index -ge $script:TranslatedArguments.Length) {
        throw (New-Object System.IndexOutOfRangeException)
    }
    return $script:TranslatedArguments[$Index]
}
function Convert-IlInt32 {
    param([long] $Value)
    return [BitConverter]::ToInt32([BitConverter]::GetBytes($Value), 0)
}
function Convert-IlInt64 {
    param([System.Numerics.BigInteger] $Value)
    $raw = $Value.ToByteArray()
    $bytes = New-Object byte[] 8
    $fill = if ($Value.Sign -lt 0) { [byte]255 } else { [byte]0 }
    for ($i = 0; $i -lt 8; $i++) { $bytes[$i] = $fill }
    [Array]::Copy($raw, 0, $bytes, 0, [Math]::Min(8, $raw.Length))
    return [BitConverter]::ToInt64($bytes, 0)
}
function Invoke-IlInt64Divide {
    param([long] $Left, [long] $Right)
    if ($Right -eq 0) { throw 'Attempted to divide by zero.' }
    if ($Left -eq [long]::MinValue -and $Right -eq -1) { throw 'Int64 division overflow.' }
    return (Convert-IlInt64 ([System.Numerics.BigInteger]::Divide([System.Numerics.BigInteger]$Left, [System.Numerics.BigInteger]$Right)))
}
function Invoke-IlInt64Remainder {
    param([long] $Left, [long] $Right)
    if ($Right -eq 0) { throw 'Attempted to calculate a remainder by zero.' }
    return [long]([System.Numerics.BigInteger]$Left % [System.Numerics.BigInteger]$Right)
}
function Invoke-IlUInt64ShiftRight {
    param([uint64] $Value, [int] $Shift)
    return [uint64]($Value -shr ($Shift -band 0x3f))
}
function Invoke-IlInt32Divide {
    param([int] $Left, [int] $Right)
    if ($Right -eq 0) { throw 'Attempted to divide by zero.' }
    if ($Left -eq -2147483648 -and $Right -eq -1) { throw 'Int32 division overflow.' }
    return [int][Math]::Truncate([double]$Left / [double]$Right)
}
function Invoke-IlInt32Remainder {
    param([int] $Left, [int] $Right)
    if ($Right -eq 0) { throw 'Attempted to calculate a remainder by zero.' }
    return ($Left % $Right)
}
__TRANSLATED_BODY__
'@
                $generated = $generated.Replace('__TRANSLATED_BODY__', $translatedBody)
            }
        } else {
            $generated = @'
[CmdletBinding()]
param(
    [switch] $ShowStrings
)
Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'
$script:ExeReport = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('__REPORT_B64__')) | ConvertFrom-Json
$exePath = [string]$script:ExeReport.Path

Write-Host 'EXE static inspection report' -ForegroundColor Cyan
Write-Host ('File: {0}' -f $script:ExeReport.Path)
Write-Host ('Size: {0} bytes' -f $script:ExeReport.Length)
Write-Host ('SHA-256: {0}' -f $script:ExeReport.SHA256)
Write-Host ('Format: {0}; architecture: {1}' -f $script:ExeReport.Kind, $script:ExeReport.Architecture)
Write-Host ('Authenticode: {0}' -f $script:ExeReport.Signature)
if ($script:ExeReport.FileVersion) { Write-Host ('File version: {0}' -f $script:ExeReport.FileVersion) }
if ($script:ExeReport.ProductName) { Write-Host ('Product: {0}' -f $script:ExeReport.ProductName) }
Write-Host ('Readable runs found (minimum 4 chars): ASCII {0}, UTF-16LE {1}' -f $script:ExeReport.AsciiRuns, $script:ExeReport.Utf16Runs)
Write-Host ('Translation supported: {0}' -f $script:ExeReport.TranslationSucceeded)
Write-Host ('Translation result: {0}' -f $script:ExeReport.TranslationDetails) -ForegroundColor Yellow

if ($ShowStrings) {
    if (-not (Test-Path -LiteralPath $exePath -PathType Leaf)) { throw "Original EXE is missing: $exePath" }
    $bytes = [IO.File]::ReadAllBytes($exePath)
    function Write-PrintableRuns([byte[]]$Data, [int]$Unit, [string]$Label) {
        $builder = New-Object System.Text.StringBuilder
        for ($i = 0; $i -lt $Data.Length; $i += $Unit) {
            $value = [int]$Data[$i]
            if ($Unit -eq 2) {
                if (($i + 1) -ge $Data.Length) { $value = 0 }
                else { $value = $value -bor ([int]$Data[$i + 1] -shl 8) }
            }
            if (($value -ge 0x20 -and $value -le 0x7e) -or ($Unit -eq 2 -and $value -ge 0xa0 -and $value -ne 0xfffd)) {
                [void]$builder.Append([char]$value)
            } else {
                if ($builder.Length -ge 4) { Write-Output ('[{0}] {1}' -f $Label, $builder.ToString()) }
                [void]$builder.Clear()
            }
        }
        if ($builder.Length -ge 4) { Write-Output ('[{0}] {1}' -f $Label, $builder.ToString()) }
    }
    Write-PrintableRuns -Data $bytes -Unit 1 -Label 'ASCII'
    Write-PrintableRuns -Data $bytes -Unit 2 -Label 'UTF-16LE'
}

'@
            $generated = $generated.Replace('__REPORT_B64__', $encoded)
        }
        $outputPath = Join-Path -Path $item.DirectoryName -ChildPath ($item.BaseName + '_handled.ps1')
        Set-Content -LiteralPath $outputPath -Value $generated -Encoding UTF8
        Write-Host ('Created: {0}' -f $outputPath) -ForegroundColor Green
        Write-Host ('  Translation supported: {0}. {1}' -f $translationSucceeded, $translationDetails)
    }
    catch {
        Write-Warning ('Could not process {0}: {1}' -f $inputPath, $_.Exception.Message)
    }
}

