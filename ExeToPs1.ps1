# Managed IL to PowerShell translator plus Qiling/Unicorn emulation for native x86/x64 PE files.
# Native code runs in the emulator process; the Windows process loader does not start the source EXE.
[CmdletBinding()]
param(
    [Parameter(Position = 0, ValueFromRemainingArguments = $true)]
    [Alias('ExePath', 'InputPath')]
    [string[]] $Path
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'
if ($PSVersionTable.PSEdition -and $PSVersionTable.PSEdition -ne 'Desktop') {
    throw 'Managed IL conversion requires Windows PowerShell 5.1 (.NET Framework). Run ExeToPs1-DragDrop.bat or start powershell.exe, not pwsh.exe.'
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
            if ($null -eq $Value.Value) { return '$null' }
            $base64 = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes([string]$Value.Value))
            return "[Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('$base64'))"
        }
        'DynamicString' { return [string]$Value.Value }
        'DynamicInt32' { return [string]$Value.Value }
        'DynamicInt64' { return [string]$Value.Value }
        'DynamicUInt64' { return [string]$Value.Value }
        'DynamicBoolean' { return [string]$Value.Value }
        'DynamicStringArray' { return [string]$Value.Value }
        'DynamicObjectArray' { return [string]$Value.Value }
        'DynamicInt32Array' { return [string]$Value.Value }
        'DynamicInt64Array' { return [string]$Value.Value }
        'DynamicBooleanArray' { return [string]$Value.Value }
        'DynamicByteArray' { return [string]$Value.Value }
        'DynamicInt16Array' { return [string]$Value.Value }
        'DynamicUInt16Array' { return [string]$Value.Value }
        'DynamicSingleArray' { return [string]$Value.Value }
        'DynamicDoubleArray' { return [string]$Value.Value }
        'DynamicSingle' { return [string]$Value.Value }
        'DynamicDouble' { return [string]$Value.Value }
        'DynamicObject' { return [string]$Value.Value }
        'DynamicCharArray' { return [string]$Value.Value }
        'Int32' { return [string][int]$Value.Value }
        'Int64' { return [string][long]$Value.Value }
        'UInt64' { return [string][uint64]$Value.Value }
        'Single' { return "[single]::Parse('$(([single]$Value.Value).ToString('R', [Globalization.CultureInfo]::InvariantCulture))', [Globalization.CultureInfo]::InvariantCulture)" }
        'Double' { return "[double]::Parse('$(([double]$Value.Value).ToString('R', [Globalization.CultureInfo]::InvariantCulture))', [Globalization.CultureInfo]::InvariantCulture)" }
        'Boolean' { if ($Value.Value) { return '$true' } else { return '$false' } }
        default { throw ('Unsupported direct PowerShell value kind: {0}.' -f $Value.Kind) }
    }
}

function Get-DirectStringArrayExpression {
    param([Parameter(Mandatory = $true)] $Value)
    if ($Value.Kind -ne 'StringArrayLiteral') { throw 'Expected a statically known string array.' }
    if ($Value.Value.Length -eq 0) { return '[string[]]@()' }
    $elements = New-Object 'System.Collections.Generic.List[string]'
    foreach ($element in $Value.Value) {
        if ($null -eq $element) { $elements.Add('$null'); continue }
        $base64 = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes([string]$element))
        $elements.Add("[Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('$base64'))")
    }
    return '[string[]]@({0})' -f ($elements -join ', ')
}

function Get-DirectCharArrayExpression {
    param([Parameter(Mandatory = $true)] $Value)
    if ($Value.Kind -ne 'CharArray') { throw 'Expected a statically known Char array.' }
    if ($Value.Value.Length -eq 0) { return '[char[]]@()' }
    $elements = New-Object 'System.Collections.Generic.List[string]'
    foreach ($element in $Value.Value) { $elements.Add(('[char]{0}' -f [int][char]$element)) }
    return '[char[]]@({0})' -f ($elements -join ', ')
}

function Get-ManagedLoopLocalIndexes {
    param([Parameter(Mandatory = $true)][byte[]] $IL)
    $opcodeFields = [System.Reflection.Emit.OpCodes].GetFields([Reflection.BindingFlags]::Public -bor [Reflection.BindingFlags]::Static)
    $opcodeByValue = @{}
    foreach ($field in $opcodeFields) {
        $opcode = $field.GetValue($null)
        $opcodeValue = [BitConverter]::ToUInt16([BitConverter]::GetBytes([int16]$opcode.Value), 0)
        $opcodeByValue[[string]$opcodeValue] = $opcode
    }

    $instructions = New-Object 'System.Collections.Generic.List[object]'
    $branches = New-Object 'System.Collections.Generic.List[object]'
    $offset = 0
    while ($offset -lt $IL.Length) {
        $instructionOffset = $offset
        $opcodeValue = [int]$IL[$offset]; $offset++
        if ($opcodeValue -eq 0xfe) {
            if ($offset -ge $IL.Length) { throw 'Malformed two-byte opcode during loop analysis.' }
            $opcodeValue = 0xfe00 -bor [int]$IL[$offset]
            $offset++
        }
        if (-not $opcodeByValue.ContainsKey([string]$opcodeValue)) { throw ('Unsupported IL opcode 0x{0:X4} during loop analysis.' -f $opcodeValue) }
        $opcode = $opcodeByValue[[string]$opcodeValue]
        $localIndex = -1
        switch ([string]$opcode.Name) {
            'stloc.0' { $localIndex = 0 }
            'stloc.1' { $localIndex = 1 }
            'stloc.2' { $localIndex = 2 }
            'stloc.3' { $localIndex = 3 }
            'stloc.s' {
                if ($offset -ge $IL.Length) { throw 'Malformed stloc.s during loop analysis.' }
                $localIndex = [int]$IL[$offset]
            }
            'stloc' {
                if (($offset + 2) -gt $IL.Length) { throw 'Malformed stloc during loop analysis.' }
                $localIndex = [BitConverter]::ToUInt16($IL, $offset)
            }
        }
        $operandStart = $offset
        $operandType = [string]$opcode.OperandType
        switch ($operandType) {
            'InlineNone' { $operandLength = 0 }
            { $_ -in @('ShortInlineBrTarget','ShortInlineI','ShortInlineVar') } { $operandLength = 1 }
            'InlineVar' { $operandLength = 2 }
            { $_ -in @('InlineI','InlineBrTarget','InlineField','InlineMethod','InlineSig','InlineString','InlineTok','InlineType','ShortInlineR') } { $operandLength = 4 }
            { $_ -in @('InlineI8','InlineR') } { $operandLength = 8 }
            'InlineSwitch' {
                if (($offset + 4) -gt $IL.Length) { throw 'Malformed switch during loop analysis.' }
                $switchCount = [BitConverter]::ToInt32($IL, $offset)
                if ($switchCount -lt 0 -or ($offset + 4L + 4L * $switchCount) -gt $IL.Length) { throw 'Malformed switch table during loop analysis.' }
                $operandLength = 4 + 4 * $switchCount
            }
            default { throw ('Unsupported IL operand type {0} during loop analysis.' -f $operandType) }
        }
        if (($offset + $operandLength) -gt $IL.Length) { throw 'Malformed IL operand during loop analysis.' }
        $nextOffset = $offset + $operandLength
        if ($operandType -eq 'ShortInlineBrTarget') {
            $delta = [int]$IL[$operandStart]
            if ($delta -ge 128) { $delta -= 256 }
            $branches.Add([pscustomobject]@{ Source = $instructionOffset; Target = ($nextOffset + $delta); Name = [string]$opcode.Name; Conditional = ($opcode.FlowControl -eq [System.Reflection.Emit.FlowControl]::Cond_Branch) })
        } elseif ($operandType -eq 'InlineBrTarget') {
            $delta = [BitConverter]::ToInt32($IL, $operandStart)
            $branches.Add([pscustomobject]@{ Source = $instructionOffset; Target = ($nextOffset + $delta); Name = [string]$opcode.Name; Conditional = ($opcode.FlowControl -eq [System.Reflection.Emit.FlowControl]::Cond_Branch) })
        } elseif ($operandType -eq 'InlineSwitch') {
            $switchBase = $nextOffset
            for ($branchIndex = 0; $branchIndex -lt $switchCount; $branchIndex++) {
                $delta = [BitConverter]::ToInt32($IL, $operandStart + 4 + 4 * $branchIndex)
                $branches.Add([pscustomobject]@{ Source = $instructionOffset; Target = ($switchBase + $delta); Name = [string]$opcode.Name; Conditional = $true })
            }
        }
        $instructions.Add([pscustomobject]@{ Offset = $instructionOffset; LocalIndex = $localIndex })
        $offset = $nextOffset
    }

    $loopLocals = @{}
    $loopBreakBranches = @{}
    $loopContinueBranches = @{}
    foreach ($branch in $branches) {
        if (-not $branch.Conditional -or $branch.Target -ge $branch.Source) { continue }
        foreach ($instruction in $instructions) {
            if ($instruction.Offset -ge $branch.Target -and $instruction.Offset -lt $branch.Source -and $instruction.LocalIndex -ge 0) {
                $loopLocals[[string]$instruction.LocalIndex] = $true
            }
        }
        foreach ($candidate in $branches) {
            if ($candidate.Source -gt $branch.Target -and $candidate.Source -lt $branch.Source -and $candidate.Target -gt $branch.Source) {
                $loopBreakBranches[[string]$candidate.Source] = $true
            }
            if ($candidate.Name -in @('br','br.s') -and $candidate.Source -gt $branch.Target -and $candidate.Source -lt $branch.Source -and $candidate.Target -gt $candidate.Source -and $candidate.Target -le $branch.Source) {
                $targetsLoopTest = $false
                foreach ($preTestBranch in $branches) {
                    if ($preTestBranch.Name -in @('br','br.s') -and $preTestBranch.Source -lt $branch.Target -and $preTestBranch.Target -eq $candidate.Target -and $preTestBranch.Target -le $branch.Source) {
                        $targetsLoopTest = $true
                        break
                    }
                }
                if ($targetsLoopTest) { $loopContinueBranches[[string]$candidate.Source] = $true }
            }
        }
    }
    return [pscustomobject]@{ LocalIndexes = $loopLocals; BreakBranchOffsets = $loopBreakBranches; ContinueBranchOffsets = $loopContinueBranches }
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

function Invoke-DirectFloatingBinary {
    param(
        [Parameter(Mandatory = $true)] $Left,
        [Parameter(Mandatory = $true)] $Right,
        [Parameter(Mandatory = $true)][ValidateSet('+','-','*','/','%')][string] $Operator
    )
    $floatingKinds = @('Single','Double','DynamicSingle','DynamicDouble')
    if ($Left.Kind -notin $floatingKinds -or $Right.Kind -notin $floatingKinds) {
        throw ('Unsupported floating-point IL operands: {0}, {1}.' -f $Left.Kind, $Right.Kind)
    }
    $isDouble = $Left.Kind -in @('Double','DynamicDouble') -or $Right.Kind -in @('Double','DynamicDouble')
    $kind = if ($isDouble) { 'Double' } else { 'Single' }
    if ($Left.Kind -like 'Dynamic*' -or $Right.Kind -like 'Dynamic*') {
        $leftExpression = Get-DirectValueExpression $Left
        $rightExpression = Get-DirectValueExpression $Right
        $expression = "([$kind]($leftExpression) $Operator [$kind]($rightExpression))"
        if (-not $isDouble) { $expression = "[single]$expression" }
        return [pscustomobject]@{ Kind = ('Dynamic' + $kind); Value = $expression }
    }
    $leftNumber = if ($isDouble) { [double]$Left.Value } else { [single]$Left.Value }
    $rightNumber = if ($isDouble) { [double]$Right.Value } else { [single]$Right.Value }
    $result = switch ($Operator) {
        '+' { $leftNumber + $rightNumber }
        '-' { $leftNumber - $rightNumber }
        '*' { $leftNumber * $rightNumber }
        '/' { $leftNumber / $rightNumber }
        '%' { $leftNumber % $rightNumber }
    }
    if (-not $isDouble) { $result = [single]$result } else { $result = [double]$result }
    return [pscustomobject]@{ Kind = $kind; Value = $result }
}

function ConvertTo-DirectLocalValue {
    param([Parameter(Mandatory = $true)] $Value, [Parameter(Mandatory = $true)][string] $TypeName)
    if ($TypeName -eq 'System.String[]') {
        if ($Value.Kind -in @('StringArray','StringArrayLiteral','DynamicStringArray')) { return $Value }
        if ($Value.Kind -eq 'String' -and $null -eq $Value.Value) { return [pscustomobject]@{ Kind = 'DynamicStringArray'; Value = '$null' } }
        throw ('Unsupported direct conversion to System.String[] from {0}.' -f $Value.Kind)
    }
    if ($TypeName -eq 'System.Object[]') {
        if ($Value.Kind -eq 'DynamicObjectArray') { return $Value }
        if ($Value.Kind -eq 'String' -and $null -eq $Value.Value) { return [pscustomobject]@{ Kind = 'DynamicObjectArray'; Value = '$null' } }
        throw ('Unsupported direct conversion to System.Object[] from {0}.' -f $Value.Kind)
    }
    if ($TypeName -eq 'System.Int32[]') {
        if ($Value.Kind -eq 'DynamicInt32Array') { return $Value }
        if ($Value.Kind -eq 'String' -and $null -eq $Value.Value) { return [pscustomobject]@{ Kind = 'DynamicInt32Array'; Value = '$null' } }
        throw ('Unsupported direct conversion to System.Int32[] from {0}.' -f $Value.Kind)
    }
    if ($TypeName -eq 'System.Int64[]') {
        if ($Value.Kind -eq 'DynamicInt64Array') { return $Value }
        if ($Value.Kind -eq 'String' -and $null -eq $Value.Value) { return [pscustomobject]@{ Kind = 'DynamicInt64Array'; Value = '$null' } }
        throw ('Unsupported direct conversion to System.Int64[] from {0}.' -f $Value.Kind)
    }
    if ($TypeName -eq 'System.Boolean[]') {
        if ($Value.Kind -eq 'DynamicBooleanArray') { return $Value }
        if ($Value.Kind -eq 'String' -and $null -eq $Value.Value) { return [pscustomobject]@{ Kind = 'DynamicBooleanArray'; Value = '$null' } }
        throw ('Unsupported direct conversion to System.Boolean[] from {0}.' -f $Value.Kind)
    }
    if ($TypeName -eq 'System.Byte[]') {
        if ($Value.Kind -eq 'DynamicByteArray') { return $Value }
        if ($Value.Kind -eq 'String' -and $null -eq $Value.Value) { return [pscustomobject]@{ Kind = 'DynamicByteArray'; Value = '$null' } }
        throw ('Unsupported direct conversion to System.Byte[] from {0}.' -f $Value.Kind)
    }
    if ($TypeName -eq 'System.Int16[]') {
        if ($Value.Kind -eq 'DynamicInt16Array') { return $Value }
        if ($Value.Kind -eq 'String' -and $null -eq $Value.Value) { return [pscustomobject]@{ Kind = 'DynamicInt16Array'; Value = '$null' } }
        throw ('Unsupported direct conversion to System.Int16[] from {0}.' -f $Value.Kind)
    }
    if ($TypeName -eq 'System.UInt16[]') {
        if ($Value.Kind -eq 'DynamicUInt16Array') { return $Value }
        if ($Value.Kind -eq 'String' -and $null -eq $Value.Value) { return [pscustomobject]@{ Kind = 'DynamicUInt16Array'; Value = '$null' } }
        throw ('Unsupported direct conversion to System.UInt16[] from {0}.' -f $Value.Kind)
    }
    if ($TypeName -eq 'System.Single[]') {
        if ($Value.Kind -eq 'DynamicSingleArray') { return $Value }
        if ($Value.Kind -eq 'String' -and $null -eq $Value.Value) { return [pscustomobject]@{ Kind = 'DynamicSingleArray'; Value = '$null' } }
        throw ('Unsupported direct conversion to System.Single[] from {0}.' -f $Value.Kind)
    }
    if ($TypeName -eq 'System.Double[]') {
        if ($Value.Kind -eq 'DynamicDoubleArray') { return $Value }
        if ($Value.Kind -eq 'String' -and $null -eq $Value.Value) { return [pscustomobject]@{ Kind = 'DynamicDoubleArray'; Value = '$null' } }
        throw ('Unsupported direct conversion to System.Double[] from {0}.' -f $Value.Kind)
    }
    if ($TypeName -eq 'System.Int16') {
        if ($Value.Kind -eq 'Int32') { return [pscustomobject]@{ Kind = 'Int32'; Value = [BitConverter]::ToInt16([BitConverter]::GetBytes([int]$Value.Value), 0) } }
        if ($Value.Kind -eq 'DynamicInt32') { return [pscustomobject]@{ Kind = 'DynamicInt32'; Value = "(Convert-IlInt16 -Value ([long]($($Value.Value))))" } }
        throw ('Unsupported direct conversion to System.Int16 from {0}.' -f $Value.Kind)
    }
    if ($TypeName -eq 'System.UInt16') {
        if ($Value.Kind -eq 'Int32') { return [pscustomobject]@{ Kind = 'Int32'; Value = ([int]$Value.Value -band 65535) } }
        if ($Value.Kind -eq 'DynamicInt32') { return [pscustomobject]@{ Kind = 'DynamicInt32'; Value = "([int](Convert-IlUInt16 -Value ([long]($($Value.Value)))))" } }
        throw ('Unsupported direct conversion to System.UInt16 from {0}.' -f $Value.Kind)
    }
    if ($TypeName -eq 'System.Single') {
        if ($Value.Kind -in @('Single','DynamicSingle')) { return $Value }
        throw ('Unsupported direct conversion to System.Single from {0}.' -f $Value.Kind)
    }
    if ($TypeName -eq 'System.Double') {
        if ($Value.Kind -in @('Double','DynamicDouble')) { return $Value }
        throw ('Unsupported direct conversion to System.Double from {0}.' -f $Value.Kind)
    }
    if ($TypeName -eq 'System.Char[]') {
        if ($Value.Kind -in @('CharArray','DynamicCharArray')) { return $Value }
        if ($Value.Kind -eq 'String' -and $null -eq $Value.Value) { return [pscustomobject]@{ Kind = 'DynamicCharArray'; Value = '$null' } }
        throw ('Unsupported direct conversion to System.Char[] from {0}.' -f $Value.Kind)
    }
    if ($TypeName -eq 'System.StringComparison') { return $Value }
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

function Set-DirectLocalValue {
    param(
        [Parameter(Mandatory = $true)] $Value,
        [Parameter(Mandatory = $true)][string] $TypeName,
        [Parameter(Mandatory = $true)][int] $Index,
        [Parameter(Mandatory = $true)] $Commands,
        [Parameter(Mandatory = $true)] $RuntimeLoopLocals
    )
    $converted = ConvertTo-DirectLocalValue $Value $TypeName
    $isRuntimeLoopLocal = $RuntimeLoopLocals.ContainsKey([string]$Index)
    if ($converted.Kind -like 'Dynamic*' -or $isRuntimeLoopLocal) {
        $variableName = '$script:TranslatedLocal{0}' -f $Index
        if ($converted.Kind -like 'Dynamic*') {
            $runtimeKind = $converted.Kind
            $expression = [string]$converted.Value
        } else {
            $runtimeKind = switch ($converted.Kind) {
                'Int32' { 'DynamicInt32' }
                'Int64' { 'DynamicInt64' }
                'UInt64' { 'DynamicUInt64' }
                'Single' { 'DynamicSingle' }
                'Double' { 'DynamicDouble' }
                'String' { 'DynamicString' }
                'Boolean' { 'DynamicBoolean' }
                'StringArray' { 'DynamicStringArray' }
                'StringArrayLiteral' { 'DynamicStringArray' }
                'DynamicObjectArray' { 'DynamicObjectArray' }
                'DynamicInt32Array' { 'DynamicInt32Array' }
                'DynamicInt64Array' { 'DynamicInt64Array' }
                'DynamicBooleanArray' { 'DynamicBooleanArray' }
                'DynamicByteArray' { 'DynamicByteArray' }
                'DynamicInt16Array' { 'DynamicInt16Array' }
                'DynamicUInt16Array' { 'DynamicUInt16Array' }
                'DynamicSingleArray' { 'DynamicSingleArray' }
                'DynamicDoubleArray' { 'DynamicDoubleArray' }
                'CharArray' { 'DynamicCharArray' }
                default { throw ('Unsupported runtime loop local kind: {0}.' -f $converted.Kind) }
            }
            if ($converted.Kind -eq 'StringArray') { $expression = '$script:TranslatedArguments' }
            elseif ($converted.Kind -eq 'StringArrayLiteral') { $expression = Get-DirectStringArrayExpression $converted }
            elseif ($converted.Kind -eq 'CharArray') { $expression = Get-DirectCharArrayExpression $converted }
            else { $expression = Get-DirectValueExpression $converted }
        }
        $Commands.Add("$variableName = $expression")
        return [pscustomobject]@{ Kind = $runtimeKind; Value = $variableName }
    }
    return $converted
}

function Convert-ManagedStaticHelperCall {
    param(
        [Parameter(Mandatory = $true)] $Method,
        [Parameter(Mandatory = $true)][AllowEmptyCollection()][object[]] $Arguments,
        [Parameter(Mandatory = $true)] $Commands,
        [int] $Depth = 0,
        [int] $StartOffset = 0,
        [object[]] $InitialStack,
        [object[]] $InitialLocals
    )
    if ($Depth -gt 32) { throw 'Static helper inlining exceeded 32 nested calls.' }
    $body = $Method.GetMethodBody()
    if (-not $Method.IsStatic -or $Method.ContainsGenericParameters -or $null -eq $body) {
        throw 'Unsupported helper method shape; only static, nongeneric methods with readable IL can be inlined.'
    }
    $parameters = @($Method.GetParameters())
    if ($parameters.Count -ne $Arguments.Count) { throw 'Malformed IL helper call argument count.' }
    foreach ($parameterIndex in 0..([Math]::Max(0, $parameters.Count - 1))) {
        if ($parameters.Count -eq 0) { break }
        $typeName = $parameters[$parameterIndex].ParameterType.FullName
        if ($typeName -eq 'System.Boolean') {
            if ($Arguments[$parameterIndex].Kind -eq 'Int32') {
                $Arguments[$parameterIndex] = [pscustomobject]@{ Kind = 'Boolean'; Value = ([int]$Arguments[$parameterIndex].Value -ne 0) }
            } elseif ($Arguments[$parameterIndex].Kind -eq 'DynamicInt32') {
                $Arguments[$parameterIndex] = [pscustomobject]@{ Kind = 'DynamicBoolean'; Value = "([bool]($($Arguments[$parameterIndex].Value)))" }
            }
        }
        $acceptedKinds = switch ($typeName) {
            'System.Int32' { @('Int32','DynamicInt32') }
            'System.Int16' { @('Int32','DynamicInt32') }
            'System.UInt16' { @('Int32','DynamicInt32') }
            'System.Single' { @('Single','DynamicSingle') }
            'System.Double' { @('Double','DynamicDouble') }
            'System.StringComparison' { @('Int32','DynamicInt32') }
            'System.Int64' { @('Int64','DynamicInt64') }
            'System.String' { @('String','DynamicString') }
            'System.String[]' { @('StringArray','StringArrayLiteral','DynamicStringArray') }
            'System.Object[]' { @('DynamicObjectArray') }
            'System.Int32[]' { @('DynamicInt32Array') }
            'System.Int64[]' { @('DynamicInt64Array') }
            'System.Boolean[]' { @('DynamicBooleanArray') }
            'System.Byte[]' { @('DynamicByteArray') }
            'System.Int16[]' { @('DynamicInt16Array') }
            'System.UInt16[]' { @('DynamicUInt16Array') }
            'System.Single[]' { @('DynamicSingleArray') }
            'System.Double[]' { @('DynamicDoubleArray') }
            'System.Char[]' { @('CharArray','DynamicCharArray') }
            'System.Boolean' { @('Boolean','DynamicBoolean') }
            'System.Char' { @('Int32','DynamicInt32') }
            default { throw ('Unsupported helper parameter type: {0}.' -f $typeName) }
        }
        if ($Arguments[$parameterIndex].Kind -notin $acceptedKinds) { throw ('Unsupported helper argument for parameter {0}.' -f $parameterIndex) }
    }

    if ($body.ExceptionHandlingClauses.Count -ne 0) { throw 'Unsupported helper method body or exception handlers.' }
    if (-not $body.InitLocals -and $body.LocalVariables.Count -gt 0) { throw 'Unsupported helper method with uninitialized locals.' }
    $il = $body.GetILAsByteArray()
    $stack = New-Object 'System.Collections.Generic.List[object]'
    if ($null -ne $InitialStack) { foreach ($stackValue in $InitialStack) { $stack.Add($stackValue) } }
    $locals = New-Object 'System.Collections.Generic.List[object]'
    if ($null -ne $InitialLocals) {
        foreach ($localValue in $InitialLocals) { $locals.Add($localValue) }
    } else {
        foreach ($local in $body.LocalVariables) {
            switch ($local.LocalType.FullName) {
                'System.Int32' { $locals.Add([pscustomobject]@{ Kind = 'Int32'; Value = 0 }) }
                'System.Int16' { $locals.Add([pscustomobject]@{ Kind = 'Int32'; Value = 0 }) }
                'System.UInt16' { $locals.Add([pscustomobject]@{ Kind = 'Int32'; Value = 0 }) }
                'System.StringComparison' { $locals.Add([pscustomobject]@{ Kind = 'Int32'; Value = 0 }) }
                'System.Int64' { $locals.Add([pscustomobject]@{ Kind = 'Int64'; Value = [long]0 }) }
                'System.Single' { $locals.Add([pscustomobject]@{ Kind = 'Single'; Value = [single]0 }) }
                'System.Double' { $locals.Add([pscustomobject]@{ Kind = 'Double'; Value = [double]0 }) }
                'System.String' { $locals.Add([pscustomobject]@{ Kind = 'String'; Value = $null }) }
                'System.String[]' { $locals.Add([pscustomobject]@{ Kind = 'DynamicStringArray'; Value = '$null' }) }
                'System.Object[]' { $locals.Add([pscustomobject]@{ Kind = 'DynamicObjectArray'; Value = '$null' }) }
                'System.Int32[]' { $locals.Add([pscustomobject]@{ Kind = 'DynamicInt32Array'; Value = '$null' }) }
                'System.Int64[]' { $locals.Add([pscustomobject]@{ Kind = 'DynamicInt64Array'; Value = '$null' }) }
                'System.Boolean[]' { $locals.Add([pscustomobject]@{ Kind = 'DynamicBooleanArray'; Value = '$null' }) }
                'System.Byte[]' { $locals.Add([pscustomobject]@{ Kind = 'DynamicByteArray'; Value = '$null' }) }
                'System.Int16[]' { $locals.Add([pscustomobject]@{ Kind = 'DynamicInt16Array'; Value = '$null' }) }
                'System.UInt16[]' { $locals.Add([pscustomobject]@{ Kind = 'DynamicUInt16Array'; Value = '$null' }) }
                'System.Single[]' { $locals.Add([pscustomobject]@{ Kind = 'DynamicSingleArray'; Value = '$null' }) }
                'System.Double[]' { $locals.Add([pscustomobject]@{ Kind = 'DynamicDoubleArray'; Value = '$null' }) }
                'System.Char[]' { $locals.Add([pscustomobject]@{ Kind = 'DynamicCharArray'; Value = '$null' }) }
                'System.Boolean' { $locals.Add([pscustomobject]@{ Kind = 'Boolean'; Value = $false }) }
                'System.Char' { $locals.Add([pscustomobject]@{ Kind = 'Int32'; Value = 0 }) }
                default { throw ('Unsupported helper local type: {0}.' -f $local.LocalType.FullName) }
            }
        }
    }
    $offset = $StartOffset
    while ($offset -lt $il.Length) {
        $op = [int]$il[$offset]; $offset++
        if ($op -eq 0xfe) {
            if ($offset -ge $il.Length) { throw 'Malformed two-byte helper opcode.' }
            $op = 0xfe00 -bor [int]$il[$offset]; $offset++
        }
        if ($op -eq 0x8c) {
            if (($offset + 4) -gt $il.Length -or $stack.Count -eq 0) { throw 'Malformed helper box instruction.' }
            $token = [BitConverter]::ToInt32($il, $offset); $offset += 4
            $boxedType = $Method.Module.ResolveType($token)
            if ($boxedType.FullName -notin @('System.Int32','System.Int64','System.Boolean','System.Char','System.Single','System.Double')) { throw ('Unsupported helper boxed value type: {0}.' -f $boxedType.FullName) }
            if ($boxedType.FullName -eq 'System.Boolean') {
                $boxedValue = $stack[$stack.Count - 1]
                if ($boxedValue.Kind -eq 'Int32') { $stack[$stack.Count - 1] = [pscustomobject]@{ Kind = 'Boolean'; Value = ([int]$boxedValue.Value -ne 0) } }
                elseif ($boxedValue.Kind -eq 'DynamicInt32') { $stack[$stack.Count - 1] = [pscustomobject]@{ Kind = 'DynamicBoolean'; Value = "([bool]($($boxedValue.Value)))" } }
                elseif ($boxedValue.Kind -in @('Boolean','DynamicBoolean')) { }
                else { throw 'Unsupported helper Boolean boxing operand.' }
            }
            continue
        }
        if ($op -ge 0x02 -and $op -le 0x05) { $stack.Add($Arguments[$op - 0x02]); continue }
        if ($op -eq 0x0e) {
            if ($offset -ge $il.Length) { throw 'Malformed helper ldarg.s.' }
            $index = [int]$il[$offset]; $offset++
            if ($index -ge $Arguments.Count) { throw 'Helper argument index is out of range.' }
            $stack.Add($Arguments[$index]); continue
        }
        if ($op -ge 0x06 -and $op -le 0x09) { $stack.Add($locals[$op - 0x06]); continue }
        if ($op -ge 0x0a -and $op -le 0x0d) {
            if ($stack.Count -eq 0) { throw 'Malformed helper stloc stack.' }
            $index = $op - 0x0a
            $locals[$index] = ConvertTo-DirectLocalValue $stack[$stack.Count - 1] $body.LocalVariables[$index].LocalType.FullName
            $stack.RemoveAt($stack.Count - 1); continue
        }
        if ($op -eq 0x11 -or $op -eq 0x13) {
            if ($offset -ge $il.Length) { throw 'Malformed helper short local operand.' }
            $index = [int]$il[$offset]; $offset++
            if ($index -ge $locals.Count -or ($op -eq 0x13 -and $stack.Count -eq 0)) { throw 'Malformed helper short local access.' }
            if ($op -eq 0x11) { $stack.Add($locals[$index]) }
            else { $locals[$index] = ConvertTo-DirectLocalValue $stack[$stack.Count - 1] $body.LocalVariables[$index].LocalType.FullName; $stack.RemoveAt($stack.Count - 1) }
            continue
        }
        if ($op -eq 0xfe0c -or $op -eq 0xfe0e) {
            if (($offset + 2) -gt $il.Length) { throw 'Malformed helper wide local operand.' }
            $index = [BitConverter]::ToUInt16($il, $offset); $offset += 2
            if ($index -ge $locals.Count -or ($op -eq 0xfe0e -and $stack.Count -eq 0)) { throw 'Malformed helper wide local access.' }
            if ($op -eq 0xfe0c) { $stack.Add($locals[$index]) }
            else { $locals[$index] = ConvertTo-DirectLocalValue $stack[$stack.Count - 1] $body.LocalVariables[$index].LocalType.FullName; $stack.RemoveAt($stack.Count - 1) }
            continue
        }
        if ($op -eq 0xfe09) {
            if (($offset + 2) -gt $il.Length) { throw 'Malformed helper ldarg.' }
            $index = [BitConverter]::ToUInt16($il, $offset); $offset += 2
            if ($index -ge $Arguments.Count) { throw 'Helper argument index is out of range.' }
            $stack.Add($Arguments[$index]); continue
        }
        if ($op -eq 0x45) {
            if (($offset + 4) -gt $il.Length -or $stack.Count -eq 0) { throw 'Malformed helper switch.' }
            $count = [BitConverter]::ToInt32($il, $offset); $offset += 4
            if ($count -lt 0 -or ($offset + 4L * $count) -gt $il.Length) { throw 'Malformed helper switch table.' }
            $switchBase = $offset + 4 * $count
            $selector = $stack[$stack.Count - 1]; $stack.RemoveAt($stack.Count - 1)
            if ($selector.Kind -notin @('Int32','DynamicInt32')) { throw 'Unsupported helper switch selector type.' }
            $selectorCode = Get-DirectValueExpression $selector
            $caseResults = New-Object 'System.Collections.Generic.List[object]'
            $caseCommands = New-Object 'System.Collections.Generic.List[object]'
            for ($caseIndex = 0; $caseIndex -lt $count; $caseIndex++) {
                $delta = [BitConverter]::ToInt32($il, $offset + 4 * $caseIndex)
                $caseTarget = $switchBase + $delta
                if ($caseTarget -lt 0 -or $caseTarget -ge $il.Length) { throw 'Malformed helper switch target.' }
                $pathCommands = New-Object 'System.Collections.Generic.List[string]'
                $pathResult = Convert-ManagedStaticHelperCall -Method $Method -Arguments $Arguments -Commands $pathCommands -Depth ($Depth + 1) -StartOffset $caseTarget -InitialStack $stack.ToArray() -InitialLocals $locals.ToArray()
                $caseResults.Add($pathResult); $caseCommands.Add($pathCommands)
            }
            $defaultCommands = New-Object 'System.Collections.Generic.List[string]'
            $defaultResult = Convert-ManagedStaticHelperCall -Method $Method -Arguments $Arguments -Commands $defaultCommands -Depth ($Depth + 1) -StartOffset $switchBase -InitialStack $stack.ToArray() -InitialLocals $locals.ToArray()
            $returnType = $Method.ReturnType.FullName
            if ($returnType -eq 'System.Void') {
                if ($defaultResult.Kind -ne 'Void' -or @($caseResults | Where-Object { $_.Kind -ne 'Void' }).Count -gt 0) { throw 'Helper switch void branches return values.' }
                $switchLines = New-Object 'System.Collections.Generic.List[string]'
                $switchLines.Add("switch ([int]($selectorCode)) {")
                for ($caseIndex = 0; $caseIndex -lt $count; $caseIndex++) {
                    $switchLines.Add("    $caseIndex {")
                    foreach ($command in $caseCommands[$caseIndex]) { $switchLines.Add('        ' + $command) }
                    $switchLines.Add('        break')
                    $switchLines.Add('    }')
                }
                $switchLines.Add('    default {')
                foreach ($command in $defaultCommands) { $switchLines.Add('        ' + $command) }
                $switchLines.Add('        break')
                $switchLines.Add('    }')
                $switchLines.Add('}')
                $Commands.Add($switchLines -join [Environment]::NewLine)
                return [pscustomobject]@{ Kind = 'Void'; Value = $null }
            }
            $resultType = switch ($returnType) { 'System.Int32' { 'int' } 'System.Int64' { 'long' } 'System.Single' { 'single' } 'System.Double' { 'double' } 'System.String' { 'string' } 'System.Boolean' { 'bool' } default { throw ('Unsupported helper switch return type: {0}.' -f $returnType) } }
            $returnKinds = switch ($returnType) {
                'System.Int32' { @('Int32','DynamicInt32') }
                'System.Int64' { @('Int64','DynamicInt64') }
                'System.Single' { @('Single','DynamicSingle') }
                'System.Double' { @('Double','DynamicDouble') }
                'System.String' { @('String','DynamicString') }
                'System.Boolean' { @('Boolean','DynamicBoolean') }
            }
            if ($defaultResult.Kind -notin $returnKinds -or @($caseResults | Where-Object { $_.Kind -notin $returnKinds }).Count -gt 0) { throw 'Helper switch branches return incompatible values.' }
            $dynamicKind = switch ($returnType) { 'System.Int32' { 'DynamicInt32' } 'System.Int64' { 'DynamicInt64' } 'System.Single' { 'DynamicSingle' } 'System.Double' { 'DynamicDouble' } 'System.String' { 'DynamicString' } 'System.Boolean' { 'DynamicBoolean' } }
            $switchBlocks = New-Object 'System.Collections.Generic.List[string]'
            for ($caseIndex = 0; $caseIndex -lt $count; $caseIndex++) {
                $caseBody = New-Object 'System.Collections.Generic.List[string]'
                foreach ($command in $caseCommands[$caseIndex]) { $caseBody.Add($command) }
                $caseBody.Add(('[{0}]({1})' -f $resultType, (Get-DirectValueExpression $caseResults[$caseIndex])))
                $caseBody.Add('break')
                $switchBlocks.Add("    $caseIndex { $($caseBody -join '; ') }")
            }
            $defaultBody = New-Object 'System.Collections.Generic.List[string]'
            foreach ($command in $defaultCommands) { $defaultBody.Add($command) }
            $defaultBody.Add(('[{0}]({1})' -f $resultType, (Get-DirectValueExpression $defaultResult)))
            $defaultBody.Add('break')
            $switchBlocks.Add("    default { $($defaultBody -join '; ') }")
            $switchExpression = "`$(switch ([int]($selectorCode)) {`n$($switchBlocks -join [Environment]::NewLine)`n})"
            return [pscustomobject]@{ Kind = $dynamicKind; Value = $switchExpression }
        }
        if (($op -ge 0x2c -and $op -le 0x37) -or ($op -ge 0x39 -and $op -le 0x44)) {
            $branchInstructionOffset = $offset - 1
            if ($op -le 0x37) {
                if ($offset -ge $il.Length) { throw 'Malformed helper conditional branch.' }
                $delta = [int]$il[$offset]; if ($delta -ge 128) { $delta -= 256 }; $offset++
                $branchOp = $op + 0x0d
            } else {
                if (($offset + 4) -gt $il.Length) { throw 'Malformed helper long conditional branch.' }
                $delta = [BitConverter]::ToInt32($il, $offset); $offset += 4
                $branchOp = $op
            }
            $targetOffset = $offset + $delta
            if ($targetOffset -le $branchInstructionOffset -or $targetOffset -ge $il.Length) { throw 'Unsupported helper conditional branch target; only forward branches inside the method can be inlined.' }
            if ($branchOp -eq 0x39 -or $branchOp -eq 0x3a) {
                if ($stack.Count -lt 1) { throw 'Malformed helper unary branch stack.' }
                $condition = $stack[$stack.Count - 1]; $stack.RemoveAt($stack.Count - 1)
                if ($condition.Kind -in @('Boolean','DynamicBoolean')) { $conditionCode = "([bool]($(Get-DirectValueExpression $condition)))" }
                elseif ($condition.Kind -in @('Int32','DynamicInt32','Int64','DynamicInt64')) { $conditionCode = "([long]($(Get-DirectValueExpression $condition)) -ne 0)" }
                elseif ($condition.Kind -in @('String','DynamicString')) { $conditionCode = "(`$null -ne ($(Get-DirectValueExpression $condition)))" }
                else { throw 'Unsupported helper conditional branch value.' }
                $branchPredicate = if ($branchOp -eq 0x39) { "-not ($conditionCode)" } else { $conditionCode }
            } else {
                if ($stack.Count -lt 2) { throw 'Malformed helper comparison branch stack.' }
                $right = $stack[$stack.Count - 1]; $stack.RemoveAt($stack.Count - 1)
                $left = $stack[$stack.Count - 1]; $stack.RemoveAt($stack.Count - 1)
                $comparisonOperator = switch ($branchOp) {
                    0x3b { '-eq' } 0x3c { '-ge' } 0x3d { '-gt' } 0x3e { '-le' } 0x3f { '-lt' }
                    0x40 { '-ne' } 0x41 { '-ge' } 0x42 { '-gt' } 0x43 { '-le' } 0x44 { '-lt' }
                }
                $leftCode = Get-DirectValueExpression $left; $rightCode = Get-DirectValueExpression $right
                if ($left.Kind -in @('String','DynamicString') -and $right.Kind -in @('String','DynamicString') -and $branchOp -in @(0x3b,0x40)) {
                    $equalsCode = "[string]::Equals([string]($leftCode),[string]($rightCode),[StringComparison]::Ordinal)"
                    $branchPredicate = if ($branchOp -eq 0x3b) { $equalsCode } else { "-not ($equalsCode)" }
                } elseif ($left.Kind -in @('Int32','DynamicInt32','Int64','DynamicInt64','Single','DynamicSingle','Double','DynamicDouble','Boolean','DynamicBoolean') -and $right.Kind -in @('Int32','DynamicInt32','Int64','DynamicInt64','Single','DynamicSingle','Double','DynamicDouble','Boolean','DynamicBoolean')) {
                    if ($left.Kind -in @('Boolean','DynamicBoolean')) { $leftCode = "([int]([bool]($leftCode)))" }
                    if ($right.Kind -in @('Boolean','DynamicBoolean')) { $rightCode = "([int]([bool]($rightCode)))" }
                    $numberType = if ($left.Kind -in @('Double','DynamicDouble') -or $right.Kind -in @('Double','DynamicDouble')) { 'double' } elseif ($left.Kind -in @('Single','DynamicSingle') -or $right.Kind -in @('Single','DynamicSingle')) { 'single' } else { 'long' }
                    $branchPredicate = "([$numberType]($leftCode) $comparisonOperator [$numberType]($rightCode))"
                } else { throw 'Unsupported helper conditional comparison operands.' }
            }
            $takenCommands = New-Object 'System.Collections.Generic.List[string]'
            $fallthroughCommands = New-Object 'System.Collections.Generic.List[string]'
            $takenResult = Convert-ManagedStaticHelperCall -Method $Method -Arguments $Arguments -Commands $takenCommands -Depth ($Depth + 1) -StartOffset $targetOffset -InitialStack $stack.ToArray() -InitialLocals $locals.ToArray()
            $fallthroughResult = Convert-ManagedStaticHelperCall -Method $Method -Arguments $Arguments -Commands $fallthroughCommands -Depth ($Depth + 1) -StartOffset $offset -InitialStack $stack.ToArray() -InitialLocals $locals.ToArray()
            $returnType = $Method.ReturnType.FullName
            if ($returnType -eq 'System.Void') {
                if ($takenResult.Kind -ne 'Void' -or $fallthroughResult.Kind -ne 'Void') { throw 'Conditional void helper branches have an invalid return value.' }
                if ($takenCommands.Count -gt 0 -or $fallthroughCommands.Count -gt 0) {
                    $Commands.Add("if ($branchPredicate) {")
                    foreach ($command in $takenCommands) { $Commands.Add('    ' + $command) }
                    $Commands.Add('} else {')
                    foreach ($command in $fallthroughCommands) { $Commands.Add('    ' + $command) }
                    $Commands.Add('}')
                }
                return [pscustomobject]@{ Kind = 'Void'; Value = $null }
            }
            $resultType = switch ($returnType) { 'System.Int32' { 'int' } 'System.Int64' { 'long' } 'System.Single' { 'single' } 'System.Double' { 'double' } 'System.String' { 'string' } 'System.Boolean' { 'bool' } default { throw ('Unsupported conditional helper return type: {0}.' -f $returnType) } }
            $returnKinds = switch ($returnType) {
                'System.Int32' { @('Int32','DynamicInt32') }
                'System.Int64' { @('Int64','DynamicInt64') }
                'System.Single' { @('Single','DynamicSingle') }
                'System.Double' { @('Double','DynamicDouble') }
                'System.String' { @('String','DynamicString') }
                'System.Boolean' { @('Boolean','DynamicBoolean') }
            }
            if ($takenResult.Kind -notin $returnKinds -or $fallthroughResult.Kind -notin $returnKinds) { throw 'Conditional helper branches return incompatible values.' }
            $dynamicKind = switch ($returnType) { 'System.Int32' { 'DynamicInt32' } 'System.Int64' { 'DynamicInt64' } 'System.Single' { 'DynamicSingle' } 'System.Double' { 'DynamicDouble' } 'System.String' { 'DynamicString' } 'System.Boolean' { 'DynamicBoolean' } }
            $takenExpression = Get-DirectValueExpression $takenResult
            $fallthroughExpression = Get-DirectValueExpression $fallthroughResult
            $takenBlock = New-Object 'System.Collections.Generic.List[string]'
            foreach ($command in $takenCommands) { $takenBlock.Add($command) }
            $takenBlock.Add("[$resultType]($takenExpression)")
            $fallthroughBlock = New-Object 'System.Collections.Generic.List[string]'
            foreach ($command in $fallthroughCommands) { $fallthroughBlock.Add($command) }
            $fallthroughBlock.Add("[$resultType]($fallthroughExpression)")
            $selectExpression = "`$(if ($branchPredicate) { $($takenBlock -join '; ') } else { $($fallthroughBlock -join '; ') })"
            return [pscustomobject]@{ Kind = $dynamicKind; Value = $selectExpression }
        }
        if ($op -eq 0x2b) {
            if ($offset -ge $il.Length) { throw 'Malformed helper short branch.' }
            $delta = [int]$il[$offset]; if ($delta -ge 128) { $delta -= 256 }; $offset++
            $targetOffset = $offset + $delta
            if ($targetOffset -lt $offset -or $targetOffset -gt $il.Length) { throw 'Unsupported helper branch; only forward unconditional branches can be inlined.' }
            $offset = $targetOffset; continue
        }
        if ($op -eq 0x38) {
            if (($offset + 4) -gt $il.Length) { throw 'Malformed helper branch.' }
            $delta = [BitConverter]::ToInt32($il, $offset); $offset += 4
            $targetOffset = $offset + $delta
            if ($targetOffset -lt $offset -or $targetOffset -gt $il.Length) { throw 'Unsupported helper branch; only forward unconditional branches can be inlined.' }
            $offset = $targetOffset; continue
        }
        if ($op -eq 0x28) {
            if (($offset + 4) -gt $il.Length) { throw 'Malformed helper call token.' }
            $token = [BitConverter]::ToInt32($il, $offset); $offset += 4
            $calledMethod = $Method.Module.ResolveMethod($token)
            $calledParameters = @($calledMethod.GetParameters())
            if ($calledMethod.Name -eq 'Parse' -and $calledMethod.DeclaringType.FullName -in @('System.Int32','System.Int64','System.UInt16','System.Single','System.Double') -and $calledParameters.Count -eq 1 -and $calledParameters[0].ParameterType.FullName -eq 'System.String' -and $calledMethod.ReturnType.FullName -eq $calledMethod.DeclaringType.FullName) {
                if ($stack.Count -lt 1) { throw ('Malformed helper {0}.Parse stack.' -f $calledMethod.DeclaringType.Name) }
                $parseValue = $stack[$stack.Count - 1]; $stack.RemoveAt($stack.Count - 1)
                if ($parseValue.Kind -notin @('String','DynamicString')) { throw ('Unsupported helper {0}.Parse argument.' -f $calledMethod.DeclaringType.Name) }
                $parseKind = switch ($calledMethod.DeclaringType.FullName) { 'System.Int32' { 'Int32' } 'System.Int64' { 'Int64' } 'System.UInt16' { 'Int32' } 'System.Single' { 'Single' } 'System.Double' { 'Double' } }
                $parseType = switch ($calledMethod.DeclaringType.FullName) { 'System.Int32' { 'int' } 'System.Int64' { 'long' } 'System.UInt16' { 'uint16' } 'System.Single' { 'single' } 'System.Double' { 'double' } }
                if ($parseValue.Kind -eq 'String') {
                    $parsedValue = switch ($parseKind) {
                        'Int32' { if ($calledMethod.DeclaringType.FullName -eq 'System.UInt16') { [int][uint16]::Parse([string]$parseValue.Value) } else { [int]::Parse([string]$parseValue.Value) } }
                        'Int64' { [long]::Parse([string]$parseValue.Value) }
                        'Single' { [single]::Parse([string]$parseValue.Value) }
                        'Double' { [double]::Parse([string]$parseValue.Value) }
                    }
                    $stack.Add([pscustomobject]@{ Kind = $parseKind; Value = $parsedValue })
                } else {
                    if ($calledMethod.DeclaringType.FullName -eq 'System.UInt16') { $stack.Add([pscustomobject]@{ Kind = 'DynamicInt32'; Value = "[int]([uint16]::Parse([string]($(Get-DirectValueExpression $parseValue))))" }) }
                    else { $stack.Add([pscustomobject]@{ Kind = ('Dynamic' + $parseKind); Value = "[$parseType]::Parse([string]($(Get-DirectValueExpression $parseValue)))" }) }
                }
                continue
            }
            if ($calledMethod.Module.ModuleVersionId -eq $Method.Module.ModuleVersionId -and $calledMethod.IsStatic) {
                if ($stack.Count -lt $calledParameters.Count) { throw 'Malformed nested helper call stack.' }
                $nestedArguments = New-Object object[] $calledParameters.Count
                for ($argumentIndex = $calledParameters.Count - 1; $argumentIndex -ge 0; $argumentIndex--) {
                    $nestedArguments[$argumentIndex] = $stack[$stack.Count - 1]
                    $stack.RemoveAt($stack.Count - 1)
                }
                $nestedResult = Convert-ManagedStaticHelperCall -Method $calledMethod -Arguments $nestedArguments -Commands $Commands -Depth ($Depth + 1)
                if ($calledMethod.ReturnType.FullName -ne 'System.Void') { $stack.Add($nestedResult) }
                continue
            }
            if ($calledMethod.DeclaringType.FullName -eq 'System.String' -and $calledMethod.Name -eq 'Join' -and $calledParameters.Count -eq 2 -and $calledParameters[0].ParameterType.FullName -eq 'System.String' -and $calledParameters[1].ParameterType.FullName -eq 'System.String[]' -and $calledMethod.ReturnType.FullName -eq 'System.String') {
                if ($stack.Count -lt 2) { throw 'Malformed helper String.Join stack.' }
                $array = $stack[$stack.Count - 1]; $stack.RemoveAt($stack.Count - 1)
                $separator = $stack[$stack.Count - 1]; $stack.RemoveAt($stack.Count - 1)
                if ($separator.Kind -notin @('String','DynamicString') -or $array.Kind -notin @('StringArray','StringArrayLiteral','DynamicStringArray')) { throw 'Unsupported helper String.Join operands.' }
                $separatorCode = Get-DirectValueExpression $separator
                $arrayCode = if ($array.Kind -eq 'StringArray') { $array.Value } elseif ($array.Kind -eq 'StringArrayLiteral') { Get-DirectStringArrayExpression $array } else { Get-DirectValueExpression $array }
                $stack.Add([pscustomobject]@{ Kind = 'DynamicString'; Value = "[string]::Join([string]($separatorCode),[string[]]($arrayCode))" })
                continue
            }
            if ($calledMethod.DeclaringType.FullName -eq 'System.String' -and $calledMethod.Name -eq 'Format' -and $calledParameters.Count -in @(2,3,4) -and $calledParameters[0].ParameterType.FullName -eq 'System.String' -and @($calledParameters | Select-Object -Skip 1 | Where-Object { $_.ParameterType.FullName -ne 'System.Object' }).Count -eq 0 -and $calledMethod.ReturnType.FullName -eq 'System.String') {
                if ($stack.Count -lt $calledParameters.Count) { throw 'Malformed helper String.Format stack.' }
                $formatArguments = New-Object object[] $calledParameters.Count
                for ($argumentIndex = $calledParameters.Count - 1; $argumentIndex -ge 0; $argumentIndex--) {
                    $formatArguments[$argumentIndex] = $stack[$stack.Count - 1]
                    $stack.RemoveAt($stack.Count - 1)
                }
                if ($formatArguments[0].Kind -notin @('String','DynamicString')) { throw 'Unsupported helper String.Format format string.' }
                $formatExpression = Get-DirectValueExpression $formatArguments[0]
                $boxedExpressions = New-Object 'System.Collections.Generic.List[string]'
                for ($argumentIndex = 1; $argumentIndex -lt $formatArguments.Count; $argumentIndex++) {
                    $formatArgument = $formatArguments[$argumentIndex]
                    if ($formatArgument.Kind -notin @('String','DynamicString','DynamicObject','Int32','DynamicInt32','Int64','DynamicInt64','UInt64','DynamicUInt64','Boolean','DynamicBoolean','Single','DynamicSingle','Double','DynamicDouble')) { throw ('Unsupported helper String.Format value type: {0}.' -f $formatArgument.Kind) }
                    $boxedExpressions.Add("[object]($(Get-DirectValueExpression $formatArgument))")
                }
                $stack.Add([pscustomobject]@{ Kind = 'DynamicString'; Value = "[string]::Format([string]($formatExpression), $($boxedExpressions -join ', '))" })
                continue
            }
            if ($calledMethod.DeclaringType.FullName -eq 'System.String' -and $calledMethod.Name -eq 'Format' -and $calledParameters.Count -eq 2 -and $calledParameters[0].ParameterType.FullName -eq 'System.String' -and $calledParameters[1].ParameterType.FullName -eq 'System.Object[]' -and $calledMethod.ReturnType.FullName -eq 'System.String') {
                if ($stack.Count -lt 2) { throw 'Malformed helper String.Format(string, object[]) stack.' }
                $array = $stack[$stack.Count - 1]; $stack.RemoveAt($stack.Count - 1)
                $format = $stack[$stack.Count - 1]; $stack.RemoveAt($stack.Count - 1)
                if ($format.Kind -notin @('String','DynamicString') -or $array.Kind -ne 'DynamicObjectArray') { throw 'Unsupported helper String.Format(string, object[]) operands.' }
                $formatCode = Get-DirectValueExpression $format; $arrayCode = Get-DirectValueExpression $array
                $stack.Add([pscustomobject]@{ Kind = 'DynamicString'; Value = "[string]::Format([string]($formatCode), [object[]]($arrayCode))" })
                continue
            }
            if ($calledMethod.DeclaringType.FullName -eq 'System.String' -and $calledMethod.Name -eq 'Concat' -and $calledParameters.Count -eq 1 -and $calledParameters[0].ParameterType.FullName -eq 'System.String[]' -and $calledMethod.ReturnType.FullName -eq 'System.String') {
                if ($stack.Count -lt 1) { throw 'Malformed helper String.Concat(string[]) stack.' }
                $array = $stack[$stack.Count - 1]; $stack.RemoveAt($stack.Count - 1)
                if ($array.Kind -notin @('StringArray','StringArrayLiteral','DynamicStringArray')) { throw 'Unsupported helper String.Concat(string[]) operand.' }
                if ($array.Kind -eq 'StringArrayLiteral') {
                    $stack.Add([pscustomobject]@{ Kind = 'String'; Value = [string]::Concat([string[]]$array.Value) })
                } else {
                    $arrayCode = if ($array.Kind -eq 'StringArray') { $array.Value } else { Get-DirectValueExpression $array }
                    $stack.Add([pscustomobject]@{ Kind = 'DynamicString'; Value = "[string]::Concat([string[]]($arrayCode))" })
                }
                continue
            }
            if ($calledMethod.DeclaringType.FullName -eq 'System.String' -and $calledMethod.Name -eq 'Concat' -and $calledParameters.Count -ge 2 -and $calledParameters.Count -le 4 -and @($calledParameters | Where-Object { $_.ParameterType.FullName -ne 'System.String' }).Count -eq 0 -and $calledMethod.ReturnType.FullName -eq 'System.String') {
                if ($stack.Count -lt $calledParameters.Count) { throw 'Malformed helper String.Concat stack.' }
                $concatArguments = New-Object object[] $calledParameters.Count
                for ($argumentIndex = $calledParameters.Count - 1; $argumentIndex -ge 0; $argumentIndex--) {
                    $concatArguments[$argumentIndex] = $stack[$stack.Count - 1]
                    $stack.RemoveAt($stack.Count - 1)
                }
                foreach ($concatArgument in $concatArguments) { if ($concatArgument.Kind -notin @('String','DynamicString')) { throw 'Unsupported helper String.Concat operands.' } }
                if (@($concatArguments | Where-Object { $_.Kind -eq 'DynamicString' }).Count -eq 0) {
                    $joined = [string]::Concat([string[]]@($concatArguments | ForEach-Object { [string]$_.Value }))
                    $stack.Add([pscustomobject]@{ Kind = 'String'; Value = $joined })
                } else {
                    $concatExpressions = New-Object 'System.Collections.Generic.List[string]'
                    foreach ($concatArgument in $concatArguments) { $concatExpressions.Add("([string]($(Get-DirectValueExpression $concatArgument)))") }
                    $stack.Add([pscustomobject]@{ Kind = 'DynamicString'; Value = "($($concatExpressions -join ' + '))" })
                }
                continue
            }
            if ($calledMethod.DeclaringType.FullName -eq 'System.String' -and $calledMethod.Name -in @('IsNullOrEmpty','IsNullOrWhiteSpace') -and $calledParameters.Count -eq 1 -and $calledParameters[0].ParameterType.FullName -eq 'System.String' -and $calledMethod.ReturnType.FullName -eq 'System.Boolean') {
                if ($stack.Count -lt 1) { throw 'Malformed helper String null-check stack.' }
                $value = $stack[$stack.Count - 1]; $stack.RemoveAt($stack.Count - 1)
                if ($value.Kind -notin @('String','DynamicString')) { throw 'Unsupported helper String null-check argument.' }
                $valueCode = Get-DirectValueExpression $value
                $testMethod = if ($calledMethod.Name -eq 'IsNullOrEmpty') { 'IsNullOrEmpty' } else { 'IsNullOrWhiteSpace' }
                $stack.Add([pscustomobject]@{ Kind = 'DynamicBoolean'; Value = "[string]::$testMethod([string]($valueCode))" })
                continue
            }
            if ($calledMethod.DeclaringType.FullName -eq 'System.String' -and $calledMethod.Name -eq 'Equals' -and $calledParameters.Count -in @(2,3) -and $calledParameters[0].ParameterType.FullName -eq 'System.String' -and $calledParameters[1].ParameterType.FullName -eq 'System.String' -and ($calledParameters.Count -eq 2 -or $calledParameters[2].ParameterType.FullName -eq 'System.StringComparison') -and $calledMethod.ReturnType.FullName -eq 'System.Boolean') {
                if ($stack.Count -lt $calledParameters.Count) { throw 'Malformed helper String.Equals stack.' }
                $mode = if ($calledParameters.Count -eq 3) { $stack[$stack.Count - 1] } else { $null }
                if ($calledParameters.Count -eq 3) { $stack.RemoveAt($stack.Count - 1) }
                $right = $stack[$stack.Count - 1]; $stack.RemoveAt($stack.Count - 1)
                $left = $stack[$stack.Count - 1]; $stack.RemoveAt($stack.Count - 1)
                if ($left.Kind -notin @('String','DynamicString') -or $right.Kind -notin @('String','DynamicString')) { throw 'Unsupported helper String.Equals operands.' }
                if ($null -ne $mode -and $mode.Kind -notin @('Int32','DynamicInt32')) { throw 'Unsupported helper String.Equals comparison mode.' }
                $leftCode = Get-DirectValueExpression $left; $rightCode = Get-DirectValueExpression $right
                $modeCode = if ($null -eq $mode) { '[StringComparison]::Ordinal' } else { "[StringComparison]($(Get-DirectValueExpression $mode))" }
                $stack.Add([pscustomobject]@{ Kind = 'DynamicBoolean'; Value = "[string]::Equals($leftCode,$rightCode,$modeCode)" })
                continue
            }
            if ($calledMethod.DeclaringType.FullName -eq 'System.String' -and $calledMethod.Name -in @('Compare','CompareOrdinal') -and $calledParameters.Count -in @(2,3) -and $calledParameters[0].ParameterType.FullName -eq 'System.String' -and $calledParameters[1].ParameterType.FullName -eq 'System.String' -and ($calledParameters.Count -eq 2 -or ($calledMethod.Name -eq 'Compare' -and $calledParameters[2].ParameterType.FullName -eq 'System.StringComparison')) -and $calledMethod.ReturnType.FullName -eq 'System.Int32') {
                if ($stack.Count -lt $calledParameters.Count) { throw ('Malformed helper String.{0} stack.' -f $calledMethod.Name) }
                $mode = if ($calledParameters.Count -eq 3) { $stack[$stack.Count - 1] } else { $null }
                if ($calledParameters.Count -eq 3) { $stack.RemoveAt($stack.Count - 1) }
                $right = $stack[$stack.Count - 1]; $stack.RemoveAt($stack.Count - 1)
                $left = $stack[$stack.Count - 1]; $stack.RemoveAt($stack.Count - 1)
                if ($left.Kind -notin @('String','DynamicString') -or $right.Kind -notin @('String','DynamicString')) { throw ('Unsupported helper String.{0} operands.' -f $calledMethod.Name) }
                if ($null -ne $mode -and $mode.Kind -notin @('Int32','DynamicInt32')) { throw ('Unsupported helper String.{0} comparison mode.' -f $calledMethod.Name) }
                $leftCode = Get-DirectValueExpression $left; $rightCode = Get-DirectValueExpression $right
                if ($null -ne $mode) {
                    $modeCode = Get-DirectValueExpression $mode
                    $compareCode = "[string]::Compare($leftCode,$rightCode,[StringComparison]($modeCode))"
                } else {
                    $compareCall = if ($calledMethod.Name -eq 'CompareOrdinal') { '[string]::CompareOrdinal' } else { '[string]::Compare' }
                    $compareCode = "$compareCall($leftCode,$rightCode)"
                }
                $stack.Add([pscustomobject]@{ Kind = 'DynamicInt32'; Value = $compareCode })
                continue
            }
            if ($calledMethod.DeclaringType.FullName -eq 'System.Math' -and $calledMethod.Name -in @('Abs','Min','Max') -and $calledMethod.ReturnType.FullName -in @('System.Int32','System.Int64','System.Single','System.Double') -and $calledParameters.Count -in @(1,2)) {
                foreach ($parameter in $calledParameters) {
                    if ($parameter.ParameterType.FullName -ne $calledMethod.ReturnType.FullName) { throw ('Unsupported helper Math.{0} overload.' -f $calledMethod.Name) }
                }
                if ($stack.Count -lt $calledParameters.Count) { throw ('Malformed helper Math.{0} stack.' -f $calledMethod.Name) }
                $mathArguments = New-Object object[] $calledParameters.Count
                for ($argumentIndex = $calledParameters.Count - 1; $argumentIndex -ge 0; $argumentIndex--) {
                    $mathArguments[$argumentIndex] = $stack[$stack.Count - 1]
                    $stack.RemoveAt($stack.Count - 1)
                }
                $numberType = switch ($calledMethod.ReturnType.FullName) { 'System.Int32' { 'int' } 'System.Int64' { 'long' } 'System.Single' { 'single' } 'System.Double' { 'double' } }
                $acceptedKinds = switch ($calledMethod.ReturnType.FullName) { 'System.Int32' { @('Int32','DynamicInt32') } 'System.Int64' { @('Int64','DynamicInt64') } 'System.Single' { @('Single','DynamicSingle') } 'System.Double' { @('Double','DynamicDouble') } }
                $mathExpressions = New-Object 'System.Collections.Generic.List[string]'
                foreach ($mathArgument in $mathArguments) {
                    if ($mathArgument.Kind -notin $acceptedKinds) { throw ('Unsupported helper Math.{0} argument.' -f $calledMethod.Name) }
                    $mathExpressions.Add("[$numberType]($(Get-DirectValueExpression $mathArgument))")
                }
                $mathKind = switch ($calledMethod.ReturnType.FullName) { 'System.Int32' { 'DynamicInt32' } 'System.Int64' { 'DynamicInt64' } 'System.Single' { 'DynamicSingle' } 'System.Double' { 'DynamicDouble' } }
                $stack.Add([pscustomobject]@{ Kind = $mathKind; Value = "[Math]::$($calledMethod.Name)($($mathExpressions -join ', '))" })
                continue
            }
            if ($calledMethod.DeclaringType.FullName -eq 'System.Math' -and $calledMethod.Name -in @('Sqrt','Pow','Round','Floor','Ceiling','Truncate','Sin','Cos','Tan','Asin','Acos','Atan','Atan2','Exp','Log','Log10','Sinh','Cosh','Tanh') -and $calledMethod.ReturnType.FullName -eq 'System.Double') {
                $validMathSignature = $false
                if ($calledMethod.Name -in @('Pow','Atan2') -or ($calledMethod.Name -eq 'Log' -and $calledParameters.Count -eq 2)) { $validMathSignature = ($calledParameters.Count -eq 2 -and @($calledParameters | Where-Object { $_.ParameterType.FullName -ne 'System.Double' }).Count -eq 0) }
                elseif ($calledMethod.Name -eq 'Round' -and $calledParameters.Count -eq 2) { $validMathSignature = ($calledParameters[0].ParameterType.FullName -eq 'System.Double' -and $calledParameters[1].ParameterType.FullName -eq 'System.Int32') }
                else { $validMathSignature = ($calledParameters.Count -eq 1 -and $calledParameters[0].ParameterType.FullName -eq 'System.Double') }
                if (-not $validMathSignature) { throw ('Unsupported helper System.Math overload: {0}.' -f $calledMethod) }
                if ($stack.Count -lt $calledParameters.Count) { throw ('Malformed helper Math.{0} stack.' -f $calledMethod.Name) }
                $mathArguments = New-Object object[] $calledParameters.Count
                for ($argumentIndex = $calledParameters.Count - 1; $argumentIndex -ge 0; $argumentIndex--) {
                    $mathArguments[$argumentIndex] = $stack[$stack.Count - 1]
                    $stack.RemoveAt($stack.Count - 1)
                }
                $mathExpressions = New-Object 'System.Collections.Generic.List[string]'
                for ($argumentIndex = 0; $argumentIndex -lt $mathArguments.Count; $argumentIndex++) {
                    $argumentType = $calledParameters[$argumentIndex].ParameterType.FullName
                    $argumentKind = if ($argumentType -eq 'System.Double') { @('Double','DynamicDouble') } else { @('Int32','DynamicInt32') }
                    if ($mathArguments[$argumentIndex].Kind -notin $argumentKind) { throw ('Unsupported helper Math.{0} argument kind: {1}.' -f $calledMethod.Name, $mathArguments[$argumentIndex].Kind) }
                    $powerShellType = if ($argumentType -eq 'System.Double') { 'double' } else { 'int' }
                    $mathExpressions.Add("[$powerShellType]($(Get-DirectValueExpression $mathArguments[$argumentIndex]))")
                }
                $stack.Add([pscustomobject]@{ Kind = 'DynamicDouble'; Value = "[Math]::$($calledMethod.Name)($($mathExpressions -join ', '))" })
                continue
            }
            if ($calledMethod.DeclaringType.FullName -ne 'System.Console' -or $calledMethod.Name -notin @('Write','WriteLine') -or $calledMethod.ReturnType.FullName -ne 'System.Void' -or $calledParameters.Count -gt 1) {
                throw ('Unsupported nested helper call {0}.{1}.' -f $calledMethod.DeclaringType.FullName, $calledMethod.Name)
            }
            if ($calledParameters.Count -eq 0) { $Commands.Add("[Console]::$($calledMethod.Name)()"); continue }
            if ($stack.Count -eq 0) { throw 'Malformed helper Console call stack.' }
            $value = $stack[$stack.Count - 1]; $stack.RemoveAt($stack.Count - 1)
            $parameterType = $calledParameters[0].ParameterType.FullName
            $expectedKinds = switch ($parameterType) {
                'System.String' { @('String','DynamicString') }
                'System.Int32' { @('Int32','DynamicInt32') }
                'System.UInt16' { @('Int32','DynamicInt32') }
                'System.Int64' { @('Int64','DynamicInt64') }
                'System.Single' { @('Single','DynamicSingle') }
                'System.Double' { @('Double','DynamicDouble') }
                'System.Boolean' { @('Boolean','DynamicBoolean') }
                'System.Char' { @('Int32','DynamicInt32') }
                default { @() }
            }
            if ($value.Kind -notin $expectedKinds) { throw ('Unsupported helper Console.{0} argument type.' -f $calledMethod.Name) }
            $valueExpression = Get-DirectValueExpression $value
            if ($parameterType -eq 'System.Char') { $valueExpression = "[char]($valueExpression)" }
            elseif ($parameterType -eq 'System.Int32') { $valueExpression = "[int]($valueExpression)" }
            elseif ($parameterType -eq 'System.UInt16') { $valueExpression = "[uint16]($valueExpression)" }
            elseif ($parameterType -eq 'System.Int64') { $valueExpression = "[long]($valueExpression)" }
            elseif ($parameterType -eq 'System.Single') { $valueExpression = "[single]($valueExpression)" }
            elseif ($parameterType -eq 'System.Double') { $valueExpression = "[double]($valueExpression)" }
            elseif ($parameterType -eq 'System.String') { $valueExpression = "[string]($valueExpression)" }
            elseif ($parameterType -eq 'System.Boolean') { $valueExpression = "[bool]($valueExpression)" }
            $Commands.Add("[Console]::$($calledMethod.Name)($valueExpression)")
            continue
        }
        if ($op -eq 0x6f) {
            if (($offset + 4) -gt $il.Length) { throw 'Malformed helper virtual-call token.' }
            $token = [BitConverter]::ToInt32($il, $offset); $offset += 4
            $calledMethod = $Method.Module.ResolveMethod($token)
            $calledParameters = @($calledMethod.GetParameters())
            if ($calledMethod.DeclaringType.FullName -ne 'System.String') { throw 'Unsupported helper virtual call; only selected String methods can be inlined.' }
            $requiredStack = $calledParameters.Count + 1
            if ($stack.Count -lt $requiredStack) { throw 'Malformed helper String method stack.' }
            $methodArguments = New-Object object[] $calledParameters.Count
            for ($argumentIndex = $calledParameters.Count - 1; $argumentIndex -ge 0; $argumentIndex--) {
                $methodArguments[$argumentIndex] = $stack[$stack.Count - 1]
                $stack.RemoveAt($stack.Count - 1)
            }
            $receiver = $stack[$stack.Count - 1]; $stack.RemoveAt($stack.Count - 1)
            if ($receiver.Kind -notin @('String','DynamicString')) { throw 'Unsupported helper String receiver.' }
            $receiverCode = Get-DirectValueExpression $receiver
            if ($calledMethod.Name -eq 'get_Chars' -and $calledParameters.Count -eq 1 -and $calledParameters[0].ParameterType.FullName -eq 'System.Int32' -and $calledMethod.ReturnType.FullName -eq 'System.Char') {
                $index = $methodArguments[0]
                if ($index.Kind -notin @('Int32','DynamicInt32')) { throw 'Unsupported helper String character index.' }
                $indexCode = Get-DirectValueExpression $index
                $stack.Add([pscustomobject]@{ Kind = 'DynamicInt32'; Value = "(Get-TranslatedStringCharacter -Value ([string]($receiverCode)) -Index ([int]($indexCode)))" }); continue
            }
            if ($calledMethod.Name -eq 'Equals' -and $calledMethod.ReturnType.FullName -eq 'System.Boolean' -and $calledParameters.Count -eq 1 -and $calledParameters[0].ParameterType.FullName -eq 'System.String') {
                $argument = $methodArguments[0]
                if ($argument.Kind -notin @('String','DynamicString')) { throw 'Unsupported helper String.Equals argument.' }
                $argumentCode = Get-DirectValueExpression $argument
                $stack.Add([pscustomobject]@{ Kind = 'DynamicBoolean'; Value = "[string]::Equals([string]($receiverCode),[string]($argumentCode),[StringComparison]::Ordinal)" }); continue
            }
            if ($calledMethod.Name -eq 'Equals' -and $calledMethod.ReturnType.FullName -eq 'System.Boolean' -and $calledParameters.Count -eq 2 -and $calledParameters[0].ParameterType.FullName -eq 'System.String' -and $calledParameters[1].ParameterType.FullName -eq 'System.StringComparison') {
                $argument = $methodArguments[0]; $mode = $methodArguments[1]
                if ($argument.Kind -notin @('String','DynamicString') -or $mode.Kind -notin @('Int32','DynamicInt32')) { throw 'Unsupported helper String.Equals arguments.' }
                $argumentCode = Get-DirectValueExpression $argument; $modeCode = Get-DirectValueExpression $mode
                $stack.Add([pscustomobject]@{ Kind = 'DynamicBoolean'; Value = "[string]::Equals($receiverCode,$argumentCode,[StringComparison]($modeCode))" }); continue
            }
            if ($calledMethod.Name -eq 'ToCharArray' -and $calledParameters.Count -eq 0 -and $calledMethod.ReturnType.FullName -eq 'System.Char[]') {
                if ($receiver.Kind -eq 'String') { $stack.Add([pscustomobject]@{ Kind = 'CharArray'; Value = ([string]$receiver.Value).ToCharArray() }) }
                else { $stack.Add([pscustomobject]@{ Kind = 'DynamicCharArray'; Value = "([string]($receiverCode)).ToCharArray()" }) }
                continue
            }
            $isCharSplit = $calledMethod.Name -eq 'Split' -and $calledMethod.ReturnType.FullName -eq 'System.String[]' -and (($calledParameters.Count -eq 1 -and $calledParameters[0].ParameterType.FullName -eq 'System.Char[]') -or ($calledParameters.Count -eq 2 -and $calledParameters[0].ParameterType.FullName -eq 'System.Char[]' -and $calledParameters[1].ParameterType.FullName -eq 'System.StringSplitOptions'))
            if ($isCharSplit) {
                $characters = $methodArguments[0]
                if ($characters.Kind -notin @('CharArray','DynamicCharArray')) { throw 'Unsupported helper String.Split character array.' }
                $charactersCode = if ($characters.Kind -eq 'CharArray') { Get-DirectCharArrayExpression $characters } else { Get-DirectValueExpression $characters }
                $splitExpression = "([string]($receiverCode)).Split([char[]]($charactersCode)"
                if ($calledParameters.Count -eq 2) {
                    $options = $methodArguments[1]
                    if ($options.Kind -ne 'Int32' -or $options.Value -notin @(0,1)) { throw 'Unsupported helper String.Split options.' }
                    $splitExpression += (', [StringSplitOptions]{0}' -f [int]$options.Value)
                }
                $splitExpression += ')'
                $stack.Add([pscustomobject]@{ Kind = 'DynamicStringArray'; Value = $splitExpression }); continue
            }
            if ($calledMethod.Name -eq 'get_Length' -and $calledParameters.Count -eq 0 -and $calledMethod.ReturnType.FullName -eq 'System.Int32') {
                $stack.Add([pscustomobject]@{ Kind = 'DynamicInt32'; Value = "([string]($receiverCode)).Length" }); continue
            }
            if ($calledMethod.Name -in @('ToUpperInvariant','ToLowerInvariant','Trim','TrimStart','TrimEnd') -and $calledParameters.Count -eq 0 -and $calledMethod.ReturnType.FullName -eq 'System.String') {
                $stack.Add([pscustomobject]@{ Kind = 'DynamicString'; Value = "([string]($receiverCode)).$($calledMethod.Name)()" }); continue
            }
            if ($calledMethod.Name -in @('Contains','StartsWith','EndsWith','IndexOf','LastIndexOf') -and $calledParameters.Count -eq 1 -and $calledParameters[0].ParameterType.FullName -eq 'System.String') {
                $argument = $methodArguments[0]
                if ($argument.Kind -notin @('String','DynamicString')) { throw ('Unsupported helper String.{0} argument.' -f $calledMethod.Name) }
                $argumentCode = Get-DirectValueExpression $argument
                $resultKind = if ($calledMethod.ReturnType.FullName -eq 'System.Boolean') { 'DynamicBoolean' } elseif ($calledMethod.ReturnType.FullName -eq 'System.Int32') { 'DynamicInt32' } else { throw ('Unsupported helper String.{0} return type.' -f $calledMethod.Name) }
                $stack.Add([pscustomobject]@{ Kind = $resultKind; Value = "([string]($receiverCode)).$($calledMethod.Name)([string]($argumentCode))" }); continue
            }
            if ($calledMethod.Name -eq 'Substring' -and $calledMethod.ReturnType.FullName -eq 'System.String' -and $calledParameters.Count -in @(1,2)) {
                $argumentCodes = New-Object 'System.Collections.Generic.List[string]'
                foreach ($argument in $methodArguments) {
                    if ($argument.Kind -notin @('Int32','DynamicInt32')) { throw 'Unsupported helper String.Substring index type.' }
                    $argumentCodes.Add('[int]({0})' -f (Get-DirectValueExpression $argument))
                }
                $stack.Add([pscustomobject]@{ Kind = 'DynamicString'; Value = "([string]($receiverCode)).Substring($($argumentCodes -join ', '))" }); continue
            }
            if ($calledMethod.Name -eq 'Replace' -and $calledMethod.ReturnType.FullName -eq 'System.String' -and $calledParameters.Count -eq 2 -and $calledParameters[0].ParameterType.FullName -eq 'System.String' -and $calledParameters[1].ParameterType.FullName -eq 'System.String') {
                foreach ($argument in $methodArguments) { if ($argument.Kind -notin @('String','DynamicString')) { throw 'Unsupported helper String.Replace argument.' } }
                $oldCode = Get-DirectValueExpression $methodArguments[0]; $newCode = Get-DirectValueExpression $methodArguments[1]
                $stack.Add([pscustomobject]@{ Kind = 'DynamicString'; Value = "([string]($receiverCode)).Replace([string]($oldCode),[string]($newCode))" }); continue
            }
            throw ('Unsupported helper String method: {0}.' -f $calledMethod.Name)
        }
        if ($op -eq 0x00) { continue }
        if ($op -eq 0x14) { $stack.Add([pscustomobject]@{ Kind = 'String'; Value = $null }); continue }
        if ($op -eq 0x15) { $stack.Add([pscustomobject]@{ Kind = 'Int32'; Value = -1 }); continue }
        if ($op -ge 0x16 -and $op -le 0x1e) { $stack.Add([pscustomobject]@{ Kind = 'Int32'; Value = ($op - 0x16) }); continue }
        if ($op -eq 0x1f) {
            if ($offset -ge $il.Length) { throw 'Malformed helper ldc.i4.s.' }
            $value = [int]$il[$offset]; if ($value -ge 128) { $value -= 256 }; $offset++
            $stack.Add([pscustomobject]@{ Kind = 'Int32'; Value = $value }); continue
        }
        if ($op -eq 0x20) {
            if (($offset + 4) -gt $il.Length) { throw 'Malformed helper ldc.i4.' }
            $value = [BitConverter]::ToInt32($il, $offset); $offset += 4
            $stack.Add([pscustomobject]@{ Kind = 'Int32'; Value = $value }); continue
        }
        if ($op -eq 0x21) {
            if (($offset + 8) -gt $il.Length) { throw 'Malformed helper ldc.i8.' }
            $value = [BitConverter]::ToInt64($il, $offset); $offset += 8
            $stack.Add([pscustomobject]@{ Kind = 'Int64'; Value = $value }); continue
        }
        if ($op -eq 0x22) {
            if (($offset + 4) -gt $il.Length) { throw 'Malformed helper ldc.r4.' }
            $value = [BitConverter]::ToSingle($il, $offset); $offset += 4
            $stack.Add([pscustomobject]@{ Kind = 'Single'; Value = [single]$value }); continue
        }
        if ($op -eq 0x23) {
            if (($offset + 8) -gt $il.Length) { throw 'Malformed helper ldc.r8.' }
            $value = [BitConverter]::ToDouble($il, $offset); $offset += 8
            $stack.Add([pscustomobject]@{ Kind = 'Double'; Value = [double]$value }); continue
        }
        if ($op -eq 0x72) {
            if (($offset + 4) -gt $il.Length) { throw 'Malformed helper ldstr.' }
            $token = [BitConverter]::ToInt32($il, $offset); $offset += 4
            $stack.Add([pscustomobject]@{ Kind = 'String'; Value = $Method.Module.ResolveString($token) }); continue
        }
        if ($op -eq 0x25) {
            if ($stack.Count -eq 0) { throw 'Malformed helper dup stack.' }
            $stack.Add($stack[$stack.Count - 1]); continue
        }
        if ($op -eq 0x26) {
            if ($stack.Count -eq 0) { throw 'Malformed helper pop stack.' }
            $stack.RemoveAt($stack.Count - 1); continue
        }
        if ($op -eq 0x8d) {
            if (($offset + 4) -gt $il.Length -or $stack.Count -eq 0) { throw 'Malformed helper newarr.' }
            $token = [BitConverter]::ToInt32($il, $offset); $offset += 4
            $elementType = $Method.Module.ResolveType($token)
            $length = $stack[$stack.Count - 1]; $stack.RemoveAt($stack.Count - 1)
            if ($elementType.FullName -eq 'System.Char' -and $length.Kind -eq 'Int32' -and $length.Value -ge 0) {
                $stack.Add([pscustomobject]@{ Kind = 'CharArray'; Value = (New-Object 'System.Char[]' -ArgumentList ([int]$length.Value)) }); continue
            }
            if ($elementType.FullName -eq 'System.Object' -and $length.Kind -in @('Int32','DynamicInt32')) {
                $lengthCode = Get-DirectValueExpression $length
                $arrayName = '$script:TranslatedHelperArray{0}' -f $script:DirectHelperTemporaryIndex
                $script:DirectHelperTemporaryIndex++
                $Commands.Add("$arrayName = [Array]::CreateInstance([object], [int]($lengthCode))")
                $stack.Add([pscustomobject]@{ Kind = 'DynamicObjectArray'; Value = $arrayName }); continue
            }
            if ($elementType.FullName -eq 'System.String' -and $length.Kind -in @('Int32','DynamicInt32')) {
                $lengthCode = Get-DirectValueExpression $length
                $arrayName = '$script:TranslatedHelperArray{0}' -f $script:DirectHelperTemporaryIndex
                $script:DirectHelperTemporaryIndex++
                $Commands.Add("$arrayName = [Array]::CreateInstance([string], [int]($lengthCode))")
                $stack.Add([pscustomobject]@{ Kind = 'DynamicStringArray'; Value = $arrayName }); continue
            }
            if ($elementType.FullName -eq 'System.Int32' -and $length.Kind -in @('Int32','DynamicInt32')) {
                $lengthCode = Get-DirectValueExpression $length
                $arrayName = '$script:TranslatedHelperArray{0}' -f $script:DirectHelperTemporaryIndex
                $script:DirectHelperTemporaryIndex++
                $Commands.Add("$arrayName = [Array]::CreateInstance([int], [int]($lengthCode))")
                $stack.Add([pscustomobject]@{ Kind = 'DynamicInt32Array'; Value = $arrayName }); continue
            }
            if ($elementType.FullName -eq 'System.Int64' -and $length.Kind -in @('Int32','DynamicInt32')) {
                $lengthCode = Get-DirectValueExpression $length
                $arrayName = '$script:TranslatedHelperArray{0}' -f $script:DirectHelperTemporaryIndex
                $script:DirectHelperTemporaryIndex++
                $Commands.Add("$arrayName = [Array]::CreateInstance([long], [int]($lengthCode))")
                $stack.Add([pscustomobject]@{ Kind = 'DynamicInt64Array'; Value = $arrayName }); continue
            }
            if ($elementType.FullName -eq 'System.Boolean' -and $length.Kind -in @('Int32','DynamicInt32')) {
                $lengthCode = Get-DirectValueExpression $length
                $arrayName = '$script:TranslatedHelperArray{0}' -f $script:DirectHelperTemporaryIndex
                $script:DirectHelperTemporaryIndex++
                $Commands.Add("$arrayName = [Array]::CreateInstance([bool], [int]($lengthCode))")
                $stack.Add([pscustomobject]@{ Kind = 'DynamicBooleanArray'; Value = $arrayName }); continue
            }
            if ($elementType.FullName -eq 'System.Byte' -and $length.Kind -in @('Int32','DynamicInt32')) {
                $lengthCode = Get-DirectValueExpression $length
                $arrayName = '$script:TranslatedHelperArray{0}' -f $script:DirectHelperTemporaryIndex
                $script:DirectHelperTemporaryIndex++
                $Commands.Add("$arrayName = [Array]::CreateInstance([byte], [int]($lengthCode))")
                $stack.Add([pscustomobject]@{ Kind = 'DynamicByteArray'; Value = $arrayName }); continue
            }
            if ($elementType.FullName -eq 'System.Int16' -and $length.Kind -in @('Int32','DynamicInt32')) {
                $lengthCode = Get-DirectValueExpression $length
                $arrayName = '$script:TranslatedHelperArray{0}' -f $script:DirectHelperTemporaryIndex
                $script:DirectHelperTemporaryIndex++
                $Commands.Add("$arrayName = [Array]::CreateInstance([int16], [int]($lengthCode))")
                $stack.Add([pscustomobject]@{ Kind = 'DynamicInt16Array'; Value = $arrayName }); continue
            }
            if ($elementType.FullName -eq 'System.UInt16' -and $length.Kind -in @('Int32','DynamicInt32')) {
                $lengthCode = Get-DirectValueExpression $length
                $arrayName = '$script:TranslatedHelperArray{0}' -f $script:DirectHelperTemporaryIndex
                $script:DirectHelperTemporaryIndex++
                $Commands.Add("$arrayName = [Array]::CreateInstance([uint16], [int]($lengthCode))")
                $stack.Add([pscustomobject]@{ Kind = 'DynamicUInt16Array'; Value = $arrayName }); continue
            }
            if ($elementType.FullName -eq 'System.Single' -and $length.Kind -in @('Int32','DynamicInt32')) {
                $lengthCode = Get-DirectValueExpression $length
                $arrayName = '$script:TranslatedHelperArray{0}' -f $script:DirectHelperTemporaryIndex
                $script:DirectHelperTemporaryIndex++
                $Commands.Add("$arrayName = [Array]::CreateInstance([single], [int]($lengthCode))")
                $stack.Add([pscustomobject]@{ Kind = 'DynamicSingleArray'; Value = $arrayName }); continue
            }
            if ($elementType.FullName -eq 'System.Double' -and $length.Kind -in @('Int32','DynamicInt32')) {
                $lengthCode = Get-DirectValueExpression $length
                $arrayName = '$script:TranslatedHelperArray{0}' -f $script:DirectHelperTemporaryIndex
                $script:DirectHelperTemporaryIndex++
                $Commands.Add("$arrayName = [Array]::CreateInstance([double], [int]($lengthCode))")
                $stack.Add([pscustomobject]@{ Kind = 'DynamicDoubleArray'; Value = $arrayName }); continue
            }
            throw 'Unsupported helper array allocation; only Char arrays with constant lengths and Object, String, Int32, Int64, Int16, UInt16, Single, Double, Boolean, or Byte arrays with Int32 lengths are supported.'
        }
        if ($op -eq 0xa2) {
            if ($stack.Count -lt 3) { throw 'Malformed helper stelem.ref stack.' }
            $value = $stack[$stack.Count - 1]; $stack.RemoveAt($stack.Count - 1)
            $index = $stack[$stack.Count - 1]; $stack.RemoveAt($stack.Count - 1)
            $array = $stack[$stack.Count - 1]; $stack.RemoveAt($stack.Count - 1)
            if ($index.Kind -notin @('Int32','DynamicInt32')) { throw 'Unsupported helper stelem.ref index.' }
            $arrayCode = Get-DirectValueExpression $array; $indexCode = Get-DirectValueExpression $index; $valueCode = Get-DirectValueExpression $value
            if ($array.Kind -eq 'DynamicObjectArray' -and $value.Kind -in @('String','DynamicString','Int32','DynamicInt32','Int64','DynamicInt64','UInt64','DynamicUInt64','Boolean','DynamicBoolean','Single','DynamicSingle','Double','DynamicDouble')) {
                $Commands.Add("Set-TranslatedObjectArrayItem -Array ([object[]]($arrayCode)) -Index ([int]($indexCode)) -Value ([object]($valueCode))")
            } elseif ($array.Kind -eq 'DynamicStringArray' -and $value.Kind -in @('String','DynamicString')) {
                $Commands.Add("Set-TranslatedStringArrayItem -Array ([string[]]($arrayCode)) -Index ([int]($indexCode)) -Value ([string]($valueCode))")
            } else { throw 'Unsupported helper stelem.ref array or value type.' }
            continue
        }
        if ($op -eq 0x9e) {
            if ($stack.Count -lt 3) { throw 'Malformed helper stelem.i4 stack.' }
            $value = $stack[$stack.Count - 1]; $stack.RemoveAt($stack.Count - 1)
            $index = $stack[$stack.Count - 1]; $stack.RemoveAt($stack.Count - 1)
            $array = $stack[$stack.Count - 1]; $stack.RemoveAt($stack.Count - 1)
            if ($array.Kind -ne 'DynamicInt32Array' -or $index.Kind -notin @('Int32','DynamicInt32') -or $value.Kind -notin @('Int32','DynamicInt32')) { throw 'Unsupported helper stelem.i4 operands.' }
            $arrayCode = Get-DirectValueExpression $array; $indexCode = Get-DirectValueExpression $index; $valueCode = Get-DirectValueExpression $value
            $Commands.Add("Set-TranslatedInt32ArrayItem -Array ([int[]]($arrayCode)) -Index ([int]($indexCode)) -Value ([int]($valueCode))")
            continue
        }
        if ($op -in @(0xa0,0xa1)) {
            if ($stack.Count -lt 3) { throw 'Malformed helper floating-point array store stack.' }
            $value = $stack[$stack.Count - 1]; $stack.RemoveAt($stack.Count - 1)
            $index = $stack[$stack.Count - 1]; $stack.RemoveAt($stack.Count - 1)
            $array = $stack[$stack.Count - 1]; $stack.RemoveAt($stack.Count - 1)
            $isSingleArray = $op -eq 0xa0
            $arrayKind = if ($isSingleArray) { 'DynamicSingleArray' } else { 'DynamicDoubleArray' }
            $valueKinds = if ($isSingleArray) { @('Single','DynamicSingle') } else { @('Double','DynamicDouble') }
            $arrayType = if ($isSingleArray) { 'single' } else { 'double' }
            $helperName = if ($isSingleArray) { 'Set-TranslatedSingleArrayItem' } else { 'Set-TranslatedDoubleArrayItem' }
            if ($array.Kind -ne $arrayKind -or $index.Kind -notin @('Int32','DynamicInt32') -or $value.Kind -notin $valueKinds) { throw 'Unsupported helper floating-point array store operands.' }
            $arrayCode = Get-DirectValueExpression $array; $indexCode = Get-DirectValueExpression $index; $valueCode = Get-DirectValueExpression $value
            $Commands.Add("$helperName -Array ([$arrayType[]]($arrayCode)) -Index ([int]($indexCode)) -Value ([$arrayType]($valueCode))")
            continue
        }
        if ($op -eq 0x94) {
            if ($stack.Count -lt 2) { throw 'Malformed helper ldelem.i4 stack.' }
            $index = $stack[$stack.Count - 1]; $stack.RemoveAt($stack.Count - 1)
            $array = $stack[$stack.Count - 1]; $stack.RemoveAt($stack.Count - 1)
            if ($array.Kind -ne 'DynamicInt32Array' -or $index.Kind -notin @('Int32','DynamicInt32')) { throw 'Unsupported helper ldelem.i4 operands.' }
            $arrayCode = Get-DirectValueExpression $array; $indexCode = Get-DirectValueExpression $index
            $stack.Add([pscustomobject]@{ Kind = 'DynamicInt32'; Value = "(Get-TranslatedInt32ArrayItem -Array ([int[]]($arrayCode)) -Index ([int]($indexCode)))" })
            continue
        }
        if ($op -in @(0x98,0x99)) {
            if ($stack.Count -lt 2) { throw 'Malformed helper floating-point array load stack.' }
            $index = $stack[$stack.Count - 1]; $stack.RemoveAt($stack.Count - 1)
            $array = $stack[$stack.Count - 1]; $stack.RemoveAt($stack.Count - 1)
            $isSingleArray = $op -eq 0x98
            $arrayKind = if ($isSingleArray) { 'DynamicSingleArray' } else { 'DynamicDoubleArray' }
            $arrayType = if ($isSingleArray) { 'single' } else { 'double' }
            $resultKind = if ($isSingleArray) { 'DynamicSingle' } else { 'DynamicDouble' }
            $helperName = if ($isSingleArray) { 'Get-TranslatedSingleArrayItem' } else { 'Get-TranslatedDoubleArrayItem' }
            if ($array.Kind -ne $arrayKind -or $index.Kind -notin @('Int32','DynamicInt32')) { throw 'Unsupported helper floating-point array load operands.' }
            $arrayCode = Get-DirectValueExpression $array; $indexCode = Get-DirectValueExpression $index
            $stack.Add([pscustomobject]@{ Kind = $resultKind; Value = "($helperName -Array ([$arrayType[]]($arrayCode)) -Index ([int]($indexCode)))" })
            continue
        }
        if ($op -eq 0x9f) {
            if ($stack.Count -lt 3) { throw 'Malformed helper stelem.i8 stack.' }
            $value = $stack[$stack.Count - 1]; $stack.RemoveAt($stack.Count - 1)
            $index = $stack[$stack.Count - 1]; $stack.RemoveAt($stack.Count - 1)
            $array = $stack[$stack.Count - 1]; $stack.RemoveAt($stack.Count - 1)
            if ($array.Kind -ne 'DynamicInt64Array' -or $index.Kind -notin @('Int32','DynamicInt32') -or $value.Kind -notin @('Int64','DynamicInt64')) { throw 'Unsupported helper stelem.i8 operands.' }
            $arrayCode = Get-DirectValueExpression $array; $indexCode = Get-DirectValueExpression $index; $valueCode = Get-DirectValueExpression $value
            $Commands.Add("Set-TranslatedInt64ArrayItem -Array ([long[]]($arrayCode)) -Index ([int]($indexCode)) -Value ([long]($valueCode))")
            continue
        }
        if ($op -eq 0x9c) {
            if ($stack.Count -lt 3) { throw 'Malformed helper stelem.i1 stack.' }
            $value = $stack[$stack.Count - 1]; $stack.RemoveAt($stack.Count - 1)
            $index = $stack[$stack.Count - 1]; $stack.RemoveAt($stack.Count - 1)
            $array = $stack[$stack.Count - 1]; $stack.RemoveAt($stack.Count - 1)
            if ($index.Kind -notin @('Int32','DynamicInt32')) { throw 'Unsupported helper stelem.i1 index.' }
            $arrayCode = Get-DirectValueExpression $array; $indexCode = Get-DirectValueExpression $index; $valueCode = Get-DirectValueExpression $value
            if ($array.Kind -eq 'DynamicBooleanArray' -and $value.Kind -in @('Int32','DynamicInt32','Boolean','DynamicBoolean')) {
                if ($value.Kind -in @('Int32','DynamicInt32')) { $valueCode = "([int]($valueCode) -ne 0)" }
                $Commands.Add("Set-TranslatedBooleanArrayItem -Array ([bool[]]($arrayCode)) -Index ([int]($indexCode)) -Value ([bool]($valueCode))")
            } elseif ($array.Kind -eq 'DynamicByteArray' -and $value.Kind -in @('Int32','DynamicInt32')) {
                $valueCode = "(Convert-IlByte -Value ([long]($valueCode)))"
                $Commands.Add("Set-TranslatedByteArrayItem -Array ([byte[]]($arrayCode)) -Index ([int]($indexCode)) -Value ([byte]($valueCode))")
            } else { throw 'Unsupported helper stelem.i1 array or value type.' }
            continue
        }
        if ($op -in @(0x90,0x91)) {
            if ($stack.Count -lt 2) { throw 'Malformed helper Boolean array load stack.' }
            $index = $stack[$stack.Count - 1]; $stack.RemoveAt($stack.Count - 1)
            $array = $stack[$stack.Count - 1]; $stack.RemoveAt($stack.Count - 1)
            if ($index.Kind -notin @('Int32','DynamicInt32')) { throw 'Unsupported helper byte-sized array load index.' }
            $arrayCode = Get-DirectValueExpression $array; $indexCode = Get-DirectValueExpression $index
            if ($array.Kind -eq 'DynamicBooleanArray') {
                $stack.Add([pscustomobject]@{ Kind = 'DynamicBoolean'; Value = "(Get-TranslatedBooleanArrayItem -Array ([bool[]]($arrayCode)) -Index ([int]($indexCode)))" })
            } elseif ($array.Kind -eq 'DynamicByteArray') {
                $stack.Add([pscustomobject]@{ Kind = 'DynamicInt32'; Value = "(Get-TranslatedByteArrayItem -Array ([byte[]]($arrayCode)) -Index ([int]($indexCode)))" })
            } else { throw 'Unsupported helper byte-sized array load type.' }
            continue
        }
        if ($op -eq 0x96) {
            if ($stack.Count -lt 2) { throw 'Malformed helper ldelem.i8 stack.' }
            $index = $stack[$stack.Count - 1]; $stack.RemoveAt($stack.Count - 1)
            $array = $stack[$stack.Count - 1]; $stack.RemoveAt($stack.Count - 1)
            if ($array.Kind -ne 'DynamicInt64Array' -or $index.Kind -notin @('Int32','DynamicInt32')) { throw 'Unsupported helper ldelem.i8 operands.' }
            $arrayCode = Get-DirectValueExpression $array; $indexCode = Get-DirectValueExpression $index
            $stack.Add([pscustomobject]@{ Kind = 'DynamicInt64'; Value = "(Get-TranslatedInt64ArrayItem -Array ([long[]]($arrayCode)) -Index ([int]($indexCode)))" })
            continue
        }
        if ($op -eq 0x9d) {
            if ($stack.Count -lt 3) { throw 'Malformed helper stelem.i2 stack.' }
            $value = $stack[$stack.Count - 1]; $stack.RemoveAt($stack.Count - 1)
            $index = $stack[$stack.Count - 1]; $stack.RemoveAt($stack.Count - 1)
            $array = $stack[$stack.Count - 1]; $stack.RemoveAt($stack.Count - 1)
            if ($array.Kind -eq 'CharArray' -and $index.Kind -eq 'Int32' -and $value.Kind -eq 'Int32') {
                if ($index.Value -lt 0 -or $index.Value -ge $array.Value.Length -or $value.Value -lt 0 -or $value.Value -gt 65535) { throw 'Helper constant Char array index or value is out of range.' }
                $array.Value[[int]$index.Value] = [char][int]$value.Value
            } elseif ($array.Kind -eq 'DynamicInt16Array' -and $index.Kind -in @('Int32','DynamicInt32') -and $value.Kind -in @('Int32','DynamicInt32')) {
                $arrayCode = Get-DirectValueExpression $array; $indexCode = Get-DirectValueExpression $index; $valueCode = Get-DirectValueExpression $value
                $Commands.Add("Set-TranslatedInt16ArrayItem -Array ([int16[]]($arrayCode)) -Index ([int]($indexCode)) -Value ([int16](Convert-IlInt16 -Value ([long]($valueCode))))")
            } elseif ($array.Kind -eq 'DynamicUInt16Array' -and $index.Kind -in @('Int32','DynamicInt32') -and $value.Kind -in @('Int32','DynamicInt32')) {
                $arrayCode = Get-DirectValueExpression $array; $indexCode = Get-DirectValueExpression $index; $valueCode = Get-DirectValueExpression $value
                $Commands.Add("Set-TranslatedUInt16ArrayItem -Array ([uint16[]]($arrayCode)) -Index ([int]($indexCode)) -Value ([uint16](Convert-IlUInt16 -Value ([long]($valueCode))))")
            } else { throw 'Unsupported helper stelem.i2 operands.' }
            continue
        }
        if ($op -eq 0x92) {
            if ($stack.Count -lt 2) { throw 'Malformed helper ldelem.i2 stack.' }
            $index = $stack[$stack.Count - 1]; $stack.RemoveAt($stack.Count - 1)
            $array = $stack[$stack.Count - 1]; $stack.RemoveAt($stack.Count - 1)
            if ($array.Kind -ne 'DynamicInt16Array' -or $index.Kind -notin @('Int32','DynamicInt32')) { throw 'Unsupported helper ldelem.i2 operands.' }
            $arrayCode = Get-DirectValueExpression $array; $indexCode = Get-DirectValueExpression $index
            $stack.Add([pscustomobject]@{ Kind = 'DynamicInt32'; Value = "(Get-TranslatedInt16ArrayItem -Array ([int16[]]($arrayCode)) -Index ([int]($indexCode)))" })
            continue
        }
        if ($op -eq 0x8e) {
            if ($stack.Count -eq 0) { throw 'Malformed helper array length stack.' }
            $array = $stack[$stack.Count - 1]; $stack.RemoveAt($stack.Count - 1)
            if ($array.Kind -in @('StringArrayLiteral','CharArray')) { $stack.Add([pscustomobject]@{ Kind = 'Int32'; Value = $array.Value.Length }); continue }
            if ($array.Kind -eq 'DynamicObjectArray') { $arrayCode = Get-DirectValueExpression $array; $stack.Add([pscustomobject]@{ Kind = 'DynamicInt32'; Value = "([object[]]($arrayCode)).Length" }); continue }
            if ($array.Kind -eq 'DynamicStringArray') { $arrayCode = Get-DirectValueExpression $array; $stack.Add([pscustomobject]@{ Kind = 'DynamicInt32'; Value = "([string[]]($arrayCode)).Length" }); continue }
            if ($array.Kind -eq 'DynamicInt32Array') { $arrayCode = Get-DirectValueExpression $array; $stack.Add([pscustomobject]@{ Kind = 'DynamicInt32'; Value = "([int[]]($arrayCode)).Length" }); continue }
            if ($array.Kind -eq 'DynamicInt16Array') { $arrayCode = Get-DirectValueExpression $array; $stack.Add([pscustomobject]@{ Kind = 'DynamicInt32'; Value = "([int16[]]($arrayCode)).Length" }); continue }
            if ($array.Kind -eq 'DynamicUInt16Array') { $arrayCode = Get-DirectValueExpression $array; $stack.Add([pscustomobject]@{ Kind = 'DynamicInt32'; Value = "([uint16[]]($arrayCode)).Length" }); continue }
            if ($array.Kind -eq 'DynamicSingleArray') { $arrayCode = Get-DirectValueExpression $array; $stack.Add([pscustomobject]@{ Kind = 'DynamicInt32'; Value = "([single[]]($arrayCode)).Length" }); continue }
            if ($array.Kind -eq 'DynamicDoubleArray') { $arrayCode = Get-DirectValueExpression $array; $stack.Add([pscustomobject]@{ Kind = 'DynamicInt32'; Value = "([double[]]($arrayCode)).Length" }); continue }
            if ($array.Kind -eq 'DynamicInt64Array') { $arrayCode = Get-DirectValueExpression $array; $stack.Add([pscustomobject]@{ Kind = 'DynamicInt32'; Value = "([long[]]($arrayCode)).Length" }); continue }
            if ($array.Kind -eq 'DynamicBooleanArray') { $arrayCode = Get-DirectValueExpression $array; $stack.Add([pscustomobject]@{ Kind = 'DynamicInt32'; Value = "([bool[]]($arrayCode)).Length" }); continue }
            if ($array.Kind -eq 'DynamicByteArray') { $arrayCode = Get-DirectValueExpression $array; $stack.Add([pscustomobject]@{ Kind = 'DynamicInt32'; Value = "([byte[]]($arrayCode)).Length" }); continue }
            if ($array.Kind -in @('StringArray','DynamicStringArray')) {
                $arrayCode = if ($array.Kind -eq 'StringArray') { $array.Value } else { Get-DirectValueExpression $array }
                $stack.Add([pscustomobject]@{ Kind = 'DynamicInt32'; Value = "(Get-TranslatedStringArrayLength -Array ([string[]]($arrayCode)))" }); continue
            }
            if ($array.Kind -eq 'DynamicCharArray') { $stack.Add([pscustomobject]@{ Kind = 'DynamicInt32'; Value = "([char[]]($($array.Value))).Length" }); continue }
            throw 'Unsupported helper array length operand.'
        }
        if ($op -eq 0x9a) {
            if ($stack.Count -lt 2) { throw 'Malformed helper string-array index stack.' }
            $index = $stack[$stack.Count - 1]; $stack.RemoveAt($stack.Count - 1)
            $array = $stack[$stack.Count - 1]; $stack.RemoveAt($stack.Count - 1)
            if ($index.Kind -notin @('Int32','DynamicInt32')) { throw 'Unsupported helper array index type.' }
            if ($array.Kind -eq 'DynamicObjectArray') {
                $arrayCode = Get-DirectValueExpression $array; $indexCode = Get-DirectValueExpression $index
                $stack.Add([pscustomobject]@{ Kind = 'DynamicObject'; Value = "(Get-TranslatedObjectArrayItem -Array ([object[]]($arrayCode)) -Index ([int]($indexCode)))" }); continue
            }
            if ($array.Kind -notin @('StringArray','StringArrayLiteral','DynamicStringArray')) { throw 'Unsupported helper string-array index operands.' }
            $arrayCode = if ($array.Kind -eq 'StringArray') { $array.Value } elseif ($array.Kind -eq 'StringArrayLiteral') { Get-DirectStringArrayExpression $array } else { Get-DirectValueExpression $array }
            $indexCode = Get-DirectValueExpression $index
            $stack.Add([pscustomobject]@{ Kind = 'DynamicString'; Value = "(Get-TranslatedStringArrayItem -Array ([string[]]($arrayCode)) -Index ([int]($indexCode)))" }); continue
        }
        if ($op -eq 0x93) {
            if ($stack.Count -lt 2) { throw 'Malformed helper Char-array index stack.' }
            $index = $stack[$stack.Count - 1]; $stack.RemoveAt($stack.Count - 1)
            $array = $stack[$stack.Count - 1]; $stack.RemoveAt($stack.Count - 1)
            if ($index.Kind -notin @('Int32','DynamicInt32')) { throw 'Unsupported helper Char-array index operands.' }
            if ($array.Kind -eq 'DynamicUInt16Array') {
                $arrayCode = Get-DirectValueExpression $array; $indexCode = Get-DirectValueExpression $index
                $stack.Add([pscustomobject]@{ Kind = 'DynamicInt32'; Value = "(Get-TranslatedUInt16ArrayItem -Array ([uint16[]]($arrayCode)) -Index ([int]($indexCode)))" }); continue
            }
            if ($array.Kind -notin @('CharArray','DynamicCharArray')) { throw 'Unsupported helper Char-array index operands.' }
            if ($array.Kind -eq 'CharArray' -and $index.Kind -eq 'Int32') {
                if ($index.Value -lt 0 -or $index.Value -ge $array.Value.Length) { throw 'Helper constant Char-array index is out of range.' }
                $stack.Add([pscustomobject]@{ Kind = 'Int32'; Value = [int][char]$array.Value[[int]$index.Value] }); continue
            }
            $arrayCode = if ($array.Kind -eq 'CharArray') { Get-DirectCharArrayExpression $array } else { Get-DirectValueExpression $array }
            $indexCode = Get-DirectValueExpression $index
            $stack.Add([pscustomobject]@{ Kind = 'DynamicInt32'; Value = "(Get-TranslatedCharArrayItem -Array ([char[]]($arrayCode)) -Index ([int]($indexCode)))" }); continue
        }
        if ($op -in @(0x58,0x59,0x5a,0x5b,0x5d,0xfe01,0xfe02,0xfe04)) {
            if ($stack.Count -lt 2) { throw 'Malformed helper binary operation stack.' }
            $right = $stack[$stack.Count - 1]; $stack.RemoveAt($stack.Count - 1)
            $left = $stack[$stack.Count - 1]; $stack.RemoveAt($stack.Count - 1)
            if ($op -eq 0xfe01) {
                if ($left.Kind -in @('String','DynamicString') -and $right.Kind -in @('String','DynamicString')) {
                    $leftCode = Get-DirectValueExpression $left; $rightCode = Get-DirectValueExpression $right
                    $stack.Add([pscustomobject]@{ Kind = 'DynamicBoolean'; Value = "[string]::Equals([string]($leftCode),[string]($rightCode),[StringComparison]::Ordinal)" }); continue
                }
                $leftCode = Get-DirectValueExpression $left; $rightCode = Get-DirectValueExpression $right
                if ($left.Kind -in @('Boolean','DynamicBoolean')) { $leftCode = "([int]([bool]($leftCode)))" }
                if ($right.Kind -in @('Boolean','DynamicBoolean')) { $rightCode = "([int]([bool]($rightCode)))" }
                $stack.Add([pscustomobject]@{ Kind = 'DynamicBoolean'; Value = "(([long]($leftCode)) -eq ([long]($rightCode)))" }); continue
            }
            if ($op -in @(0xfe02,0xfe04)) {
                if ($left.Kind -notin @('Int32','DynamicInt32','Int64','DynamicInt64','Single','DynamicSingle','Double','DynamicDouble') -or $right.Kind -notin @('Int32','DynamicInt32','Int64','DynamicInt64','Single','DynamicSingle','Double','DynamicDouble')) { throw 'Unsupported helper comparison operands.' }
                $operator = if ($op -eq 0xfe02) { '-gt' } else { '-lt' }
                $leftCode = Get-DirectValueExpression $left; $rightCode = Get-DirectValueExpression $right
                $numberType = if ($left.Kind -in @('Double','DynamicDouble') -or $right.Kind -in @('Double','DynamicDouble')) { 'double' } elseif ($left.Kind -in @('Single','DynamicSingle') -or $right.Kind -in @('Single','DynamicSingle')) { 'single' } else { 'long' }
                $stack.Add([pscustomobject]@{ Kind = 'DynamicBoolean'; Value = "(([$numberType]($leftCode)) $operator ([$numberType]($rightCode)))" }); continue
            }
            if ($left.Kind -in @('Single','DynamicSingle','Double','DynamicDouble') -or $right.Kind -in @('Single','DynamicSingle','Double','DynamicDouble')) {
                $operator = switch ($op) { 0x58 { '+' } 0x59 { '-' } 0x5a { '*' } 0x5b { '/' } 0x5d { '%' } }
                if (-not $operator) { throw 'Unsupported helper floating-point binary operation.' }
                $stack.Add((Invoke-DirectFloatingBinary -Left $left -Right $right -Operator $operator)); continue
            }
            if ($left.Kind -notin @('Int32','DynamicInt32','Int64','DynamicInt64') -or $right.Kind -notin @('Int32','DynamicInt32','Int64','DynamicInt64')) { throw 'Unsupported helper arithmetic operands.' }
            $leftCode = Get-DirectValueExpression $left; $rightCode = Get-DirectValueExpression $right
            if ($op -in @(0x5b,0x5d)) {
                if ($left.Kind -in @('Int64','DynamicInt64') -or $right.Kind -in @('Int64','DynamicInt64')) {
                    $helperNumericKind = 'DynamicInt64'
                    $helperNumericExpression = if ($op -eq 0x5b) { "(Invoke-IlInt64Divide -Left ([long]($leftCode)) -Right ([long]($rightCode)))" } else { "(Invoke-IlInt64Remainder -Left ([long]($leftCode)) -Right ([long]($rightCode)))" }
                } else {
                    $helperNumericKind = 'DynamicInt32'
                    $helperNumericExpression = if ($op -eq 0x5b) { "(Invoke-IlInt32Divide -Left ([int]($leftCode)) -Right ([int]($rightCode)))" } else { "(Invoke-IlInt32Remainder -Left ([int]($leftCode)) -Right ([int]($rightCode)))" }
                }
                $stack.Add([pscustomobject]@{ Kind = $helperNumericKind; Value = $helperNumericExpression }); continue
            }
            $operator = switch ($op) { 0x58 { '+' } 0x59 { '-' } 0x5a { '*' } 0x5b { '/' } 0x5d { '%' } }
            if ($left.Kind -in @('Int64','DynamicInt64') -or $right.Kind -in @('Int64','DynamicInt64')) {
                $stack.Add([pscustomobject]@{ Kind = 'DynamicInt64'; Value = "(Convert-IlInt64 ([System.Numerics.BigInteger]($leftCode) $operator [System.Numerics.BigInteger]($rightCode)))" })
            } else {
                $stack.Add([pscustomobject]@{ Kind = 'DynamicInt32'; Value = "(Convert-IlInt32 (([long]($leftCode)) $operator ([long]($rightCode))))" })
            }
            continue
        }
        if ($op -eq 0x69) { continue } # conv.i4 is a no-op for Int32 values.
        if ($op -eq 0x68) {
            if ($stack.Count -eq 0) { throw 'Malformed helper conv.i2 stack.' }
            $value = $stack[$stack.Count - 1]; $stack.RemoveAt($stack.Count - 1)
            if ($value.Kind -eq 'Int32') { $stack.Add([pscustomobject]@{ Kind = 'Int32'; Value = [BitConverter]::ToInt16([BitConverter]::GetBytes([int]$value.Value), 0) }) }
            elseif ($value.Kind -eq 'DynamicInt32') { $stack.Add([pscustomobject]@{ Kind = 'DynamicInt32'; Value = "(Convert-IlInt16 -Value ([long]($($value.Value))))" }) }
            else { throw 'Unsupported helper conv.i2 input type.' }
            continue
        }
        if ($op -eq 0x6a) {
            if ($stack.Count -eq 0) { throw 'Malformed helper conv.i8 stack.' }
            $value = $stack[$stack.Count - 1]; $stack.RemoveAt($stack.Count - 1)
            if ($value.Kind -eq 'Int32') { $stack.Add([pscustomobject]@{ Kind = 'Int64'; Value = [long]$value.Value }) }
            elseif ($value.Kind -eq 'DynamicInt32') { $stack.Add([pscustomobject]@{ Kind = 'DynamicInt64'; Value = "[long]($($value.Value))" }) }
            elseif ($value.Kind -in @('Int64','DynamicInt64')) { $stack.Add($value) }
            else { throw 'Unsupported helper conv.i8 input type.' }
            continue
        }
        if ($op -in @(0x6b,0x6c,0x76)) {
            if ($stack.Count -eq 0) { throw 'Malformed helper floating-point conversion stack.' }
            $value = $stack[$stack.Count - 1]; $stack.RemoveAt($stack.Count - 1)
            $targetKind = if ($op -eq 0x6b) { 'Single' } else { 'Double' }
            $targetType = if ($targetKind -eq 'Single') { 'single' } else { 'double' }
            if ($value.Kind -in @('Int32','Int64','UInt64','Single','Double')) {
                $convertedNumber = if ($targetKind -eq 'Single') { [single]$value.Value } else { [double]$value.Value }
                $stack.Add([pscustomobject]@{ Kind = $targetKind; Value = $convertedNumber })
            }
            elseif ($value.Kind -like 'Dynamic*') { $stack.Add([pscustomobject]@{ Kind = ('Dynamic' + $targetKind); Value = "[$targetType]($(Get-DirectValueExpression $value))" }) }
            else { throw ('Unsupported helper floating-point conversion input kind: {0}.' -f $value.Kind) }
            continue
        }
        if ($op -eq 0x65) {
            if ($stack.Count -eq 0) { throw 'Malformed helper negation stack.' }
            $value = $stack[$stack.Count - 1]; $stack.RemoveAt($stack.Count - 1)
            if ($value.Kind -in @('Single','DynamicSingle','Double','DynamicDouble')) {
                $targetType = if ($value.Kind -in @('Single','DynamicSingle')) { 'single' } else { 'double' }
                $targetKind = if ($targetType -eq 'single') { 'Single' } else { 'Double' }
                if ($value.Kind -like 'Dynamic*') { $targetKind = 'Dynamic' + $targetKind }
                if ($targetKind -like 'Dynamic*') { $stack.Add([pscustomobject]@{ Kind = $targetKind; Value = "[$targetType](-[$targetType]($(Get-DirectValueExpression $value)))" }) }
                else { $stack.Add([pscustomobject]@{ Kind = $targetKind; Value = -$value.Value }) }
                continue
            }
            throw ('Unsupported helper negation kind: {0}.' -f $value.Kind)
        }
        if ($op -eq 0x2a) {
            if ($Method.ReturnType.FullName -eq 'System.Void') {
                if ($stack.Count -ne 0) { throw 'Unsupported void helper return stack shape.' }
                return [pscustomobject]@{ Kind = 'Void'; Value = $null }
            }
            if ($stack.Count -ne 1) { throw 'Unsupported helper return stack shape.' }
            return $stack[0]
        }
        throw ('Unsupported helper IL opcode 0x{0:X2}.' -f $op)
    }
    throw 'Helper method has no return instruction.'
}

function Convert-SimpleManagedEntryPoint {
    param([Parameter(Mandatory = $true)][string] $AssemblyPath)

    $script:DirectHelperTemporaryIndex = 0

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
    $loopAnalysis = Get-ManagedLoopLocalIndexes -IL $il
    $runtimeLoopLocals = $loopAnalysis.LocalIndexes
    $runtimeLoopBreakOffsets = $loopAnalysis.BreakBranchOffsets
    $runtimeLoopContinueOffsets = $loopAnalysis.ContinueBranchOffsets

    $output = New-Object 'System.Collections.Generic.List[string]'
    $stack = New-Object 'System.Collections.Generic.List[object]'
    $locals = New-Object 'System.Collections.Generic.List[object]'
    $conditionalEnds = New-Object 'System.Collections.Generic.List[object]'
    $offsetOutputPositions = @{}
    $translatedLoopHeaders = @{}
    $pendingPreTestBranches = @{}
    $nextTemporary = 0
    if (-not $body.InitLocals -and $body.LocalVariables.Count -gt 0) {
        throw 'Unsupported IL: the entry point uses uninitialized local variables.'
    }
    foreach ($local in $body.LocalVariables) {
        switch ($local.LocalType.FullName) {
            'System.Int32' { $locals.Add([pscustomobject]@{ Kind = 'Int32'; Value = 0 }) }
            'System.Int16' { $locals.Add([pscustomobject]@{ Kind = 'Int32'; Value = 0 }) }
            'System.UInt16' { $locals.Add([pscustomobject]@{ Kind = 'Int32'; Value = 0 }) }
            'System.Single' { $locals.Add([pscustomobject]@{ Kind = 'Single'; Value = [single]0 }) }
            'System.Double' { $locals.Add([pscustomobject]@{ Kind = 'Double'; Value = [double]0 }) }
            'System.Int64' { $locals.Add([pscustomobject]@{ Kind = 'Int64'; Value = [long]0 }) }
            'System.StringComparison' { $locals.Add([pscustomobject]@{ Kind = 'Int32'; Value = 0 }) }
            'System.UInt64' { $locals.Add([pscustomobject]@{ Kind = 'UInt64'; Value = [uint64]0 }) }
            'System.String' { $locals.Add([pscustomobject]@{ Kind = 'String'; Value = '' }) }
            'System.Boolean' { $locals.Add([pscustomobject]@{ Kind = 'Boolean'; Value = $false }) }
            'System.Char' { $locals.Add([pscustomobject]@{ Kind = 'Int32'; Value = 0 }) }
            'System.Char[]' { $locals.Add([pscustomobject]@{ Kind = 'CharArray'; Value = $null }) }
            'System.String[]' { $locals.Add([pscustomobject]@{ Kind = 'DynamicStringArray'; Value = '$null' }) }
            'System.Object[]' { $locals.Add([pscustomobject]@{ Kind = 'DynamicObjectArray'; Value = '$null' }) }
            'System.Int32[]' { $locals.Add([pscustomobject]@{ Kind = 'DynamicInt32Array'; Value = '$null' }) }
            'System.Int64[]' { $locals.Add([pscustomobject]@{ Kind = 'DynamicInt64Array'; Value = '$null' }) }
            'System.Boolean[]' { $locals.Add([pscustomobject]@{ Kind = 'DynamicBooleanArray'; Value = '$null' }) }
            'System.Byte[]' { $locals.Add([pscustomobject]@{ Kind = 'DynamicByteArray'; Value = '$null' }) }
            'System.Int16[]' { $locals.Add([pscustomobject]@{ Kind = 'DynamicInt16Array'; Value = '$null' }) }
            'System.UInt16[]' { $locals.Add([pscustomobject]@{ Kind = 'DynamicUInt16Array'; Value = '$null' }) }
            'System.Single[]' { $locals.Add([pscustomobject]@{ Kind = 'DynamicSingleArray'; Value = '$null' }) }
            'System.Double[]' { $locals.Add([pscustomobject]@{ Kind = 'DynamicDoubleArray'; Value = '$null' }) }
            default { throw ('Unsupported IL local type: {0}.' -f $local.LocalType.FullName) }
        }
    }
    $offset = 0
    $returned = $false
    $steps = 0
    while ($offset -lt $il.Length) {
        while ($conditionalEnds.Count -gt 0 -and $conditionalEnds[$conditionalEnds.Count - 1].EndOffset -eq $offset -and -not $pendingPreTestBranches.ContainsKey([string]$offset)) {
            $output.Add('}')
            $conditionalEnds.RemoveAt($conditionalEnds.Count - 1)
        }
        if (-not $offsetOutputPositions.ContainsKey([string]$offset)) { $offsetOutputPositions[[string]$offset] = $output.Count }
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
            $branchInstructionOffset = $offset - 1
            $delta = [int]$il[$offset]
            if ($delta -ge 128) { $delta -= 256 }
            $offset++
            $branchOp = $op + 0x0d
            if ($branchOp -eq 0x38 -and $runtimeLoopContinueOffsets.ContainsKey([string]$branchInstructionOffset)) {
                $output.Add('continue')
                continue
            }
            if ($branchOp -eq 0x38 -and $runtimeLoopBreakOffsets.ContainsKey([string]$branchInstructionOffset)) {
                $output.Add('break')
                continue
            }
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
                if ($left.Kind -in @('Int32','DynamicInt32','Int64','DynamicInt64','Single','DynamicSingle','Double','DynamicDouble') -and $right.Kind -in @('Int32','DynamicInt32','Int64','DynamicInt64','Single','DynamicSingle','Double','DynamicDouble') -and ($left.Kind -like 'Dynamic*' -or $right.Kind -like 'Dynamic*')) {
                    $leftCode = if ($left.Kind -like 'Dynamic*') { $left.Value } else { [string]$left.Value }
                    $rightCode = if ($right.Kind -like 'Dynamic*') { $right.Value } else { [string]$right.Value }
                    $isFloatingBranch = $left.Kind -in @('Single','DynamicSingle','Double','DynamicDouble') -or $right.Kind -in @('Single','DynamicSingle','Double','DynamicDouble')
                    $isDoubleBranch = $left.Kind -in @('Double','DynamicDouble') -or $right.Kind -in @('Double','DynamicDouble')
                    $isInt64Branch = $left.Kind -in @('Int64','DynamicInt64') -or $right.Kind -in @('Int64','DynamicInt64')
                    $operandType = if ($isFloatingBranch) { if ($isDoubleBranch) { 'double' } else { 'single' } } elseif ($isInt64Branch) { 'long' } else { 'int' }
                    if (-not $isFloatingBranch -and $branchOp -ge 0x41 -and $branchOp -le 0x44) {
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
                        if ($left.Kind -ne 'Int32' -and $left.Kind -notin @('Single','Double')) { throw 'Unsupported IL: ordered branch comparisons require numeric values.' }
                    }
                    if ($left.Kind -notin @('Single','Double') -and $branchOp -ge 0x41 -and $branchOp -le 0x44) {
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
                $branchTakenPredicate = if ($branchOp -eq 0x39) { "-not ($runtimeConditionCode)" } else { $runtimeConditionCode }
                if ($runtimeLoopBreakOffsets.ContainsKey([string]$branchInstructionOffset)) {
                    $output.Add("if ($branchTakenPredicate) { break }")
                    continue
                }
                if ($targetOffset -gt $offset) {
                    if ($targetOffset -gt $il.Length) { throw 'Malformed IL branch target.' }
                    $predicate = "-not ($branchTakenPredicate)"
                    $output.Add("if ($predicate) {")
                    $conditionalEnds.Add([pscustomobject]@{ EndOffset = $targetOffset; HasElse = $false })
                } else {
                    $predicate = $branchTakenPredicate
                    $loopKey = [string]$targetOffset
                    if ($targetOffset -lt 0 -or -not $offsetOutputPositions.ContainsKey($loopKey)) { throw 'Unsupported IL: backward branch target could not be mapped to a PowerShell loop body.' }
                    if ($translatedLoopHeaders.ContainsKey($loopKey)) { throw 'Unsupported IL: multiple runtime back edges to the same loop header are not supported.' }
                    $preTestTargets = @($pendingPreTestBranches.Keys | Where-Object { ([int]$_ -gt $targetOffset) -and ([int]$_ -le $branchInstructionOffset) } | Sort-Object { [int]$_ } -Descending)
                    $hasPreTest = $preTestTargets.Count -gt 0
                    if ($hasPreTest) {
                        $preTestOffset = [int]$preTestTargets[0]
                        [void]$pendingPreTestBranches.Remove([string]$preTestOffset)
                        for ($conditionalIndex = $conditionalEnds.Count - 1; $conditionalIndex -ge 0; $conditionalIndex--) {
                            if ($conditionalEnds[$conditionalIndex].EndOffset -eq $preTestOffset) { $conditionalEnds[$conditionalIndex].EndOffset = $offset; break }
                        }
                    }
                    $preTestCommands = New-Object 'System.Collections.Generic.List[string]'
                    if ($hasPreTest -and $offsetOutputPositions.ContainsKey([string]$preTestOffset) -and $offsetOutputPositions.ContainsKey([string]$branchInstructionOffset)) {
                        $preTestStartIndex = [int]$offsetOutputPositions[[string]$preTestOffset]
                        $preTestEndIndex = [int]$offsetOutputPositions[[string]$branchInstructionOffset]
                        for ($copyIndex = $preTestStartIndex; $copyIndex -lt $preTestEndIndex; $copyIndex++) { $preTestCommands.Add([string]$output[$copyIndex]) }
                    }
                    $loopPredicate = $predicate
                    if ($hasPreTest) {
                        $conditionLocalMatch = [regex]::Match($predicate, '\$script:TranslatedLocal\d+')
                        if ($conditionLocalMatch.Success) {
                            $conditionLocalName = $conditionLocalMatch.Value
                            foreach ($preTestCommand in $preTestCommands) {
                                $conditionAssignmentPrefix = $conditionLocalName + ' = '
                                if ($preTestCommand.StartsWith($conditionAssignmentPrefix, [StringComparison]::Ordinal)) {
                                    $conditionExpression = $preTestCommand.Substring($conditionAssignmentPrefix.Length)
                                    $loopPredicate = $predicate.Replace($conditionLocalName, "($conditionExpression)")
                                }
                            }
                        }
                    }
                    $insertPosition = [int]$offsetOutputPositions[$loopKey]
                    foreach ($preTestCommand in $preTestCommands) {
                        $output.Insert($insertPosition, $preTestCommand)
                        foreach ($mappedOffset in @($offsetOutputPositions.Keys)) {
                            if ($offsetOutputPositions[$mappedOffset] -ge $insertPosition) { $offsetOutputPositions[$mappedOffset]++ }
                        }
                        $insertPosition++
                    }
                    $loopOpening = if ($hasPreTest) { "while ($loopPredicate) {" } else { 'do {' }
                    $output.Insert($insertPosition, $loopOpening)
                    foreach ($mappedOffset in @($offsetOutputPositions.Keys)) {
                        if ($offsetOutputPositions[$mappedOffset] -ge $insertPosition) { $offsetOutputPositions[$mappedOffset]++ }
                    }
                    $translatedLoopHeaders[$loopKey] = $true
                    if ($hasPreTest) { $output.Add('}') } else { $output.Add("} while ($predicate)") }
                }
                continue
            }
            if ($runtimeLoopBreakOffsets.ContainsKey([string]$branchInstructionOffset)) {
                if ($takeBranch) { $output.Add('break') }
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
            if ($branchOp -eq 0x38) {
                $preTestTarget = $offset + $delta
                if ($preTestTarget -lt 0 -or $preTestTarget -gt $il.Length) { throw 'Malformed IL branch target.' }
                if ($preTestTarget -gt $offset) {
                    $pendingPreTestBranches[[string]$preTestTarget] = $true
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
            $branchInstructionOffset = $offset - 1
            $delta = [BitConverter]::ToInt32($il, $offset)
            $offset += 4
            $branchOp = $op
            if ($branchOp -eq 0x38 -and $runtimeLoopContinueOffsets.ContainsKey([string]$branchInstructionOffset)) {
                $output.Add('continue')
                continue
            }
            if ($branchOp -eq 0x38 -and $runtimeLoopBreakOffsets.ContainsKey([string]$branchInstructionOffset)) {
                $output.Add('break')
                continue
            }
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
                if ($left.Kind -in @('Int32','DynamicInt32','Int64','DynamicInt64','Single','DynamicSingle','Double','DynamicDouble') -and $right.Kind -in @('Int32','DynamicInt32','Int64','DynamicInt64','Single','DynamicSingle','Double','DynamicDouble') -and ($left.Kind -like 'Dynamic*' -or $right.Kind -like 'Dynamic*')) {
                    $leftCode = if ($left.Kind -like 'Dynamic*') { $left.Value } else { [string]$left.Value }
                    $rightCode = if ($right.Kind -like 'Dynamic*') { $right.Value } else { [string]$right.Value }
                    $isFloatingBranch = $left.Kind -in @('Single','DynamicSingle','Double','DynamicDouble') -or $right.Kind -in @('Single','DynamicSingle','Double','DynamicDouble')
                    $isDoubleBranch = $left.Kind -in @('Double','DynamicDouble') -or $right.Kind -in @('Double','DynamicDouble')
                    $isInt64Branch = $left.Kind -in @('Int64','DynamicInt64') -or $right.Kind -in @('Int64','DynamicInt64')
                    $operandType = if ($isFloatingBranch) { if ($isDoubleBranch) { 'double' } else { 'single' } } elseif ($isInt64Branch) { 'long' } else { 'int' }
                    if (-not $isFloatingBranch -and $branchOp -ge 0x41 -and $branchOp -le 0x44) {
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
                        if ($left.Kind -ne 'Int32' -and $left.Kind -notin @('Single','Double')) { throw 'Unsupported IL: ordered branch comparisons require numeric values.' }
                    }
                    if ($left.Kind -notin @('Single','Double') -and $branchOp -ge 0x41 -and $branchOp -le 0x44) {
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
                $branchTakenPredicate = if ($branchOp -eq 0x39) { "-not ($runtimeConditionCode)" } else { $runtimeConditionCode }
                if ($runtimeLoopBreakOffsets.ContainsKey([string]$branchInstructionOffset)) {
                    $output.Add("if ($branchTakenPredicate) { break }")
                    continue
                }
                if ($targetOffset -gt $offset) {
                    if ($targetOffset -gt $il.Length) { throw 'Malformed IL branch target.' }
                    $predicate = "-not ($branchTakenPredicate)"
                    $output.Add("if ($predicate) {")
                    $conditionalEnds.Add([pscustomobject]@{ EndOffset = $targetOffset; HasElse = $false })
                } else {
                    $predicate = $branchTakenPredicate
                    $loopKey = [string]$targetOffset
                    if ($targetOffset -lt 0 -or -not $offsetOutputPositions.ContainsKey($loopKey)) { throw 'Unsupported IL: backward branch target could not be mapped to a PowerShell loop body.' }
                    if ($translatedLoopHeaders.ContainsKey($loopKey)) { throw 'Unsupported IL: multiple runtime back edges to the same loop header are not supported.' }
                    $preTestTargets = @($pendingPreTestBranches.Keys | Where-Object { ([int]$_ -gt $targetOffset) -and ([int]$_ -le $branchInstructionOffset) } | Sort-Object { [int]$_ } -Descending)
                    $hasPreTest = $preTestTargets.Count -gt 0
                    if ($hasPreTest) {
                        $preTestOffset = [int]$preTestTargets[0]
                        [void]$pendingPreTestBranches.Remove([string]$preTestOffset)
                        for ($conditionalIndex = $conditionalEnds.Count - 1; $conditionalIndex -ge 0; $conditionalIndex--) {
                            if ($conditionalEnds[$conditionalIndex].EndOffset -eq $preTestOffset) { $conditionalEnds[$conditionalIndex].EndOffset = $offset; break }
                        }
                    }
                    $preTestCommands = New-Object 'System.Collections.Generic.List[string]'
                    if ($hasPreTest -and $offsetOutputPositions.ContainsKey([string]$preTestOffset) -and $offsetOutputPositions.ContainsKey([string]$branchInstructionOffset)) {
                        $preTestStartIndex = [int]$offsetOutputPositions[[string]$preTestOffset]
                        $preTestEndIndex = [int]$offsetOutputPositions[[string]$branchInstructionOffset]
                        for ($copyIndex = $preTestStartIndex; $copyIndex -lt $preTestEndIndex; $copyIndex++) { $preTestCommands.Add([string]$output[$copyIndex]) }
                    }
                    $loopPredicate = $predicate
                    if ($hasPreTest) {
                        $conditionLocalMatch = [regex]::Match($predicate, '\$script:TranslatedLocal\d+')
                        if ($conditionLocalMatch.Success) {
                            $conditionLocalName = $conditionLocalMatch.Value
                            foreach ($preTestCommand in $preTestCommands) {
                                $conditionAssignmentPrefix = $conditionLocalName + ' = '
                                if ($preTestCommand.StartsWith($conditionAssignmentPrefix, [StringComparison]::Ordinal)) {
                                    $conditionExpression = $preTestCommand.Substring($conditionAssignmentPrefix.Length)
                                    $loopPredicate = $predicate.Replace($conditionLocalName, "($conditionExpression)")
                                }
                            }
                        }
                    }
                    $insertPosition = [int]$offsetOutputPositions[$loopKey]
                    foreach ($preTestCommand in $preTestCommands) {
                        $output.Insert($insertPosition, $preTestCommand)
                        foreach ($mappedOffset in @($offsetOutputPositions.Keys)) {
                            if ($offsetOutputPositions[$mappedOffset] -ge $insertPosition) { $offsetOutputPositions[$mappedOffset]++ }
                        }
                        $insertPosition++
                    }
                    $loopOpening = if ($hasPreTest) { "while ($loopPredicate) {" } else { 'do {' }
                    $output.Insert($insertPosition, $loopOpening)
                    foreach ($mappedOffset in @($offsetOutputPositions.Keys)) {
                        if ($offsetOutputPositions[$mappedOffset] -ge $insertPosition) { $offsetOutputPositions[$mappedOffset]++ }
                    }
                    $translatedLoopHeaders[$loopKey] = $true
                    if ($hasPreTest) { $output.Add('}') } else { $output.Add("} while ($predicate)") }
                }
                continue
            }
            if ($runtimeLoopBreakOffsets.ContainsKey([string]$branchInstructionOffset)) {
                if ($takeBranch) { $output.Add('break') }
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
            if ($branchOp -eq 0x38) {
                $preTestTarget = $offset + $delta
                if ($preTestTarget -lt 0 -or $preTestTarget -gt $il.Length) { throw 'Malformed IL branch target.' }
                if ($preTestTarget -gt $offset) {
                    $pendingPreTestBranches[[string]$preTestTarget] = $true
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
            0x14 { # ldnull
                $stack.Add([pscustomobject]@{ Kind = 'String'; Value = $null }); continue
            }
            0x72 { # ldstr <metadata token>
                if (($offset + 4) -gt $il.Length) { throw 'Malformed IL string token.' }
                $token = [BitConverter]::ToInt32($il, $offset)
                $offset += 4
                $stack.Add([pscustomobject]@{ Kind = 'String'; Value = $entry.Module.ResolveString($token) })
                continue
            }
            0x8c { # box value types; PowerShell boxes value arguments at the call boundary.
                if (($offset + 4) -gt $il.Length -or $stack.Count -eq 0) { throw 'Malformed IL box token.' }
                $token = [BitConverter]::ToInt32($il, $offset); $offset += 4
                $boxedType = $entry.Module.ResolveType($token)
                if ($boxedType.FullName -notin @('System.Int32','System.Int64','System.Boolean','System.Char','System.Single','System.Double')) { throw ('Unsupported boxed value type: {0}.' -f $boxedType.FullName) }
                if ($boxedType.FullName -eq 'System.Boolean') {
                    $boxedValue = $stack[$stack.Count - 1]
                    if ($boxedValue.Kind -eq 'Int32') { $stack[$stack.Count - 1] = [pscustomobject]@{ Kind = 'Boolean'; Value = ([int]$boxedValue.Value -ne 0) } }
                    elseif ($boxedValue.Kind -eq 'DynamicInt32') { $stack[$stack.Count - 1] = [pscustomobject]@{ Kind = 'DynamicBoolean'; Value = "([bool]($($boxedValue.Value)))" } }
                    else { throw 'Unsupported IL Boolean boxing operand.' }
                }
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
            0x22 { # ldc.r4 <single>
                if (($offset + 4) -gt $il.Length) { throw 'Malformed IL Single operand.' }
                $value = [BitConverter]::ToSingle($il, $offset)
                $offset += 4
                $stack.Add([pscustomobject]@{ Kind = 'Single'; Value = [single]$value })
                continue
            }
            0x23 { # ldc.r8 <double>
                if (($offset + 8) -gt $il.Length) { throw 'Malformed IL Double operand.' }
                $value = [BitConverter]::ToDouble($il, $offset)
                $offset += 8
                $stack.Add([pscustomobject]@{ Kind = 'Double'; Value = [double]$value })
                continue
            }
            0x06 { $stack.Add($locals[0]); continue } # ldloc.0
            0x07 { $stack.Add($locals[1]); continue } # ldloc.1
            0x08 { $stack.Add($locals[2]); continue } # ldloc.2
            0x09 { $stack.Add($locals[3]); continue } # ldloc.3
            0x0a { # stloc.0
                if ($stack.Count -eq 0) { throw 'Malformed IL: evaluation stack underflow.' }
                $locals[0] = Set-DirectLocalValue $stack[$stack.Count - 1] $body.LocalVariables[0].LocalType.FullName 0 $output $runtimeLoopLocals; $stack.RemoveAt($stack.Count - 1); continue
            }
            0x0b { if ($stack.Count -eq 0) { throw 'Malformed IL: evaluation stack underflow.' }; $locals[1] = Set-DirectLocalValue $stack[$stack.Count - 1] $body.LocalVariables[1].LocalType.FullName 1 $output $runtimeLoopLocals; $stack.RemoveAt($stack.Count - 1); continue }
            0x0c { if ($stack.Count -eq 0) { throw 'Malformed IL: evaluation stack underflow.' }; $locals[2] = Set-DirectLocalValue $stack[$stack.Count - 1] $body.LocalVariables[2].LocalType.FullName 2 $output $runtimeLoopLocals; $stack.RemoveAt($stack.Count - 1); continue }
            0x0d { if ($stack.Count -eq 0) { throw 'Malformed IL: evaluation stack underflow.' }; $locals[3] = Set-DirectLocalValue $stack[$stack.Count - 1] $body.LocalVariables[3].LocalType.FullName 3 $output $runtimeLoopLocals; $stack.RemoveAt($stack.Count - 1); continue }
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
                $locals[$index] = Set-DirectLocalValue $stack[$stack.Count - 1] $body.LocalVariables[$index].LocalType.FullName $index $output $runtimeLoopLocals; $stack.RemoveAt($stack.Count - 1); continue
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
                if ($array.Kind -eq 'StringArray') {
                    $stack.Add([pscustomobject]@{ Kind = 'DynamicInt32'; Value = '$script:TranslatedArguments.Length' })
                } elseif ($array.Kind -eq 'StringArrayLiteral') {
                    $stack.Add([pscustomobject]@{ Kind = 'Int32'; Value = $array.Value.Length })
                } elseif ($array.Kind -eq 'DynamicStringArray') {
                    $arrayExpression = Get-DirectValueExpression $array
                    $stack.Add([pscustomobject]@{ Kind = 'DynamicInt32'; Value = "(Get-TranslatedStringArrayLength -Array ([string[]]($arrayExpression)))" })
                } elseif ($array.Kind -eq 'DynamicObjectArray') {
                    $arrayExpression = Get-DirectValueExpression $array
                    $stack.Add([pscustomobject]@{ Kind = 'DynamicInt32'; Value = "([object[]]($arrayExpression)).Length" })
                } elseif ($array.Kind -eq 'DynamicInt32Array') {
                    $arrayExpression = Get-DirectValueExpression $array
                    $stack.Add([pscustomobject]@{ Kind = 'DynamicInt32'; Value = "([int[]]($arrayExpression)).Length" })
                } elseif ($array.Kind -eq 'DynamicInt64Array') {
                    $arrayExpression = Get-DirectValueExpression $array
                    $stack.Add([pscustomobject]@{ Kind = 'DynamicInt32'; Value = "([long[]]($arrayExpression)).Length" })
                } elseif ($array.Kind -eq 'DynamicBooleanArray') {
                    $arrayExpression = Get-DirectValueExpression $array
                    $stack.Add([pscustomobject]@{ Kind = 'DynamicInt32'; Value = "([bool[]]($arrayExpression)).Length" })
                } elseif ($array.Kind -eq 'DynamicByteArray') {
                    $arrayExpression = Get-DirectValueExpression $array
                    $stack.Add([pscustomobject]@{ Kind = 'DynamicInt32'; Value = "([byte[]]($arrayExpression)).Length" })
                } elseif ($array.Kind -eq 'DynamicInt16Array') {
                    $arrayExpression = Get-DirectValueExpression $array
                    $stack.Add([pscustomobject]@{ Kind = 'DynamicInt32'; Value = "([int16[]]($arrayExpression)).Length" })
                } elseif ($array.Kind -eq 'DynamicUInt16Array') {
                    $arrayExpression = Get-DirectValueExpression $array
                    $stack.Add([pscustomobject]@{ Kind = 'DynamicInt32'; Value = "([uint16[]]($arrayExpression)).Length" })
                } elseif ($array.Kind -eq 'DynamicSingleArray') {
                    $arrayExpression = Get-DirectValueExpression $array
                    $stack.Add([pscustomobject]@{ Kind = 'DynamicInt32'; Value = "([single[]]($arrayExpression)).Length" })
                } elseif ($array.Kind -eq 'DynamicDoubleArray') {
                    $arrayExpression = Get-DirectValueExpression $array
                    $stack.Add([pscustomobject]@{ Kind = 'DynamicInt32'; Value = "([double[]]($arrayExpression)).Length" })
                } else { throw 'Unsupported IL: ldlen requires a supported string array.' }
                continue
            }
            0x8d { # newarr
                if (($offset + 4) -gt $il.Length -or $stack.Count -eq 0) { throw 'Malformed IL newarr.' }
                $token = [BitConverter]::ToInt32($il, $offset); $offset += 4
                $elementType = $entry.Module.ResolveType($token)
                $length = $stack[$stack.Count - 1]; $stack.RemoveAt($stack.Count - 1)
                if ($elementType.FullName -eq 'System.Char' -and $length.Kind -eq 'Int32' -and $length.Value -ge 0 -and $length.Value -le 4096) {
                    $characters = New-Object 'System.Char[]' ([int]$length.Value)
                    $stack.Add([pscustomobject]@{ Kind = 'CharArray'; Value = $characters }); continue
                }
                if ($elementType.FullName -eq 'System.Object' -and $length.Kind -in @('Int32','DynamicInt32')) {
                    $lengthExpression = Get-DirectValueExpression $length
                    $temporaryName = '$script:TranslatedTemporary{0}' -f $nextTemporary; $nextTemporary++
                    $output.Add("$temporaryName = [Array]::CreateInstance([object], [int]($lengthExpression))")
                    $stack.Add([pscustomobject]@{ Kind = 'DynamicObjectArray'; Value = $temporaryName }); continue
                }
                if ($elementType.FullName -eq 'System.String' -and $length.Kind -in @('Int32','DynamicInt32')) {
                    $lengthExpression = Get-DirectValueExpression $length
                    $temporaryName = '$script:TranslatedTemporary{0}' -f $nextTemporary; $nextTemporary++
                    $output.Add("$temporaryName = [Array]::CreateInstance([string], [int]($lengthExpression))")
                    $stack.Add([pscustomobject]@{ Kind = 'DynamicStringArray'; Value = $temporaryName }); continue
                }
                if ($elementType.FullName -eq 'System.Int32' -and $length.Kind -in @('Int32','DynamicInt32')) {
                    $lengthExpression = Get-DirectValueExpression $length
                    $temporaryName = '$script:TranslatedTemporary{0}' -f $nextTemporary; $nextTemporary++
                    $output.Add("$temporaryName = [Array]::CreateInstance([int], [int]($lengthExpression))")
                    $stack.Add([pscustomobject]@{ Kind = 'DynamicInt32Array'; Value = $temporaryName }); continue
                }
                if ($elementType.FullName -eq 'System.Int64' -and $length.Kind -in @('Int32','DynamicInt32')) {
                    $lengthExpression = Get-DirectValueExpression $length
                    $temporaryName = '$script:TranslatedTemporary{0}' -f $nextTemporary; $nextTemporary++
                    $output.Add("$temporaryName = [Array]::CreateInstance([long], [int]($lengthExpression))")
                    $stack.Add([pscustomobject]@{ Kind = 'DynamicInt64Array'; Value = $temporaryName }); continue
                }
                if ($elementType.FullName -eq 'System.Boolean' -and $length.Kind -in @('Int32','DynamicInt32')) {
                    $lengthExpression = Get-DirectValueExpression $length
                    $temporaryName = '$script:TranslatedTemporary{0}' -f $nextTemporary; $nextTemporary++
                    $output.Add("$temporaryName = [Array]::CreateInstance([bool], [int]($lengthExpression))")
                    $stack.Add([pscustomobject]@{ Kind = 'DynamicBooleanArray'; Value = $temporaryName }); continue
                }
                if ($elementType.FullName -eq 'System.Byte' -and $length.Kind -in @('Int32','DynamicInt32')) {
                    $lengthExpression = Get-DirectValueExpression $length
                    $temporaryName = '$script:TranslatedTemporary{0}' -f $nextTemporary; $nextTemporary++
                    $output.Add("$temporaryName = [Array]::CreateInstance([byte], [int]($lengthExpression))")
                    $stack.Add([pscustomobject]@{ Kind = 'DynamicByteArray'; Value = $temporaryName }); continue
                }
                if ($elementType.FullName -eq 'System.Int16' -and $length.Kind -in @('Int32','DynamicInt32')) {
                    $lengthExpression = Get-DirectValueExpression $length
                    $temporaryName = '$script:TranslatedTemporary{0}' -f $nextTemporary; $nextTemporary++
                    $output.Add("$temporaryName = [Array]::CreateInstance([int16], [int]($lengthExpression))")
                    $stack.Add([pscustomobject]@{ Kind = 'DynamicInt16Array'; Value = $temporaryName }); continue
                }
                if ($elementType.FullName -eq 'System.UInt16' -and $length.Kind -in @('Int32','DynamicInt32')) {
                    $lengthExpression = Get-DirectValueExpression $length
                    $temporaryName = '$script:TranslatedTemporary{0}' -f $nextTemporary; $nextTemporary++
                    $output.Add("$temporaryName = [Array]::CreateInstance([uint16], [int]($lengthExpression))")
                    $stack.Add([pscustomobject]@{ Kind = 'DynamicUInt16Array'; Value = $temporaryName }); continue
                }
                if ($elementType.FullName -eq 'System.Single' -and $length.Kind -in @('Int32','DynamicInt32')) {
                    $lengthExpression = Get-DirectValueExpression $length
                    $temporaryName = '$script:TranslatedTemporary{0}' -f $nextTemporary; $nextTemporary++
                    $output.Add("$temporaryName = [Array]::CreateInstance([single], [int]($lengthExpression))")
                    $stack.Add([pscustomobject]@{ Kind = 'DynamicSingleArray'; Value = $temporaryName }); continue
                }
                if ($elementType.FullName -eq 'System.Double' -and $length.Kind -in @('Int32','DynamicInt32')) {
                    $lengthExpression = Get-DirectValueExpression $length
                    $temporaryName = '$script:TranslatedTemporary{0}' -f $nextTemporary; $nextTemporary++
                    $output.Add("$temporaryName = [Array]::CreateInstance([double], [int]($lengthExpression))")
                    $stack.Add([pscustomobject]@{ Kind = 'DynamicDoubleArray'; Value = $temporaryName }); continue
                }
                throw 'Unsupported IL: newarr supports bounded constant Char arrays and runtime-length Object, String, Int32, Int64, Int16, UInt16, Single, Double, Boolean, or Byte arrays.'
            }
            0x9c { # stelem.i1 (Boolean array element)
                if ($stack.Count -lt 3) { throw 'Malformed IL: evaluation stack underflow at stelem.i1.' }
                $value = $stack[$stack.Count - 1]; $stack.RemoveAt($stack.Count - 1)
                $index = $stack[$stack.Count - 1]; $stack.RemoveAt($stack.Count - 1)
                $array = $stack[$stack.Count - 1]; $stack.RemoveAt($stack.Count - 1)
                if ($index.Kind -notin @('Int32','DynamicInt32')) { throw 'Unsupported IL stelem.i1 index type.' }
                $arrayExpression = Get-DirectValueExpression $array; $indexExpression = Get-DirectValueExpression $index; $valueExpression = Get-DirectValueExpression $value
                if ($array.Kind -eq 'DynamicBooleanArray' -and $value.Kind -in @('Int32','DynamicInt32','Boolean','DynamicBoolean')) {
                    if ($value.Kind -in @('Int32','DynamicInt32')) { $valueExpression = "([int]($valueExpression) -ne 0)" }
                    $output.Add("Set-TranslatedBooleanArrayItem -Array ([bool[]]($arrayExpression)) -Index ([int]($indexExpression)) -Value ([bool]($valueExpression))")
                } elseif ($array.Kind -eq 'DynamicByteArray' -and $value.Kind -in @('Int32','DynamicInt32')) {
                    $valueExpression = "(Convert-IlByte -Value ([long]($valueExpression)))"
                    $output.Add("Set-TranslatedByteArrayItem -Array ([byte[]]($arrayExpression)) -Index ([int]($indexExpression)) -Value ([byte]($valueExpression))")
                } else { throw 'Unsupported IL stelem.i1 array or value type.' }
                continue
            }
            0x9f { # stelem.i8 (Int64 array element)
                if ($stack.Count -lt 3) { throw 'Malformed IL: evaluation stack underflow at stelem.i8.' }
                $value = $stack[$stack.Count - 1]; $stack.RemoveAt($stack.Count - 1)
                $index = $stack[$stack.Count - 1]; $stack.RemoveAt($stack.Count - 1)
                $array = $stack[$stack.Count - 1]; $stack.RemoveAt($stack.Count - 1)
                if ($array.Kind -ne 'DynamicInt64Array' -or $index.Kind -notin @('Int32','DynamicInt32') -or $value.Kind -notin @('Int64','DynamicInt64')) { throw 'Unsupported IL stelem.i8 array or value type.' }
                $arrayExpression = Get-DirectValueExpression $array; $indexExpression = Get-DirectValueExpression $index; $valueExpression = Get-DirectValueExpression $value
                $output.Add("Set-TranslatedInt64ArrayItem -Array ([long[]]($arrayExpression)) -Index ([int]($indexExpression)) -Value ([long]($valueExpression))")
                continue
            }
            0x9e { # stelem.i4 (Int32 array element)
                if ($stack.Count -lt 3) { throw 'Malformed IL: evaluation stack underflow at stelem.i4.' }
                $value = $stack[$stack.Count - 1]; $stack.RemoveAt($stack.Count - 1)
                $index = $stack[$stack.Count - 1]; $stack.RemoveAt($stack.Count - 1)
                $array = $stack[$stack.Count - 1]; $stack.RemoveAt($stack.Count - 1)
                if ($array.Kind -ne 'DynamicInt32Array' -or $index.Kind -notin @('Int32','DynamicInt32') -or $value.Kind -notin @('Int32','DynamicInt32')) { throw 'Unsupported IL stelem.i4 array or value type.' }
                $arrayExpression = Get-DirectValueExpression $array; $indexExpression = Get-DirectValueExpression $index; $valueExpression = Get-DirectValueExpression $value
                $output.Add("Set-TranslatedInt32ArrayItem -Array ([int[]]($arrayExpression)) -Index ([int]($indexExpression)) -Value ([int]($valueExpression))")
                continue
            }
            0xa0 { # stelem.r4 (Single array element)
                if ($stack.Count -lt 3) { throw 'Malformed IL: evaluation stack underflow at stelem.r4.' }
                $value = $stack[$stack.Count - 1]; $stack.RemoveAt($stack.Count - 1)
                $index = $stack[$stack.Count - 1]; $stack.RemoveAt($stack.Count - 1)
                $array = $stack[$stack.Count - 1]; $stack.RemoveAt($stack.Count - 1)
                if ($array.Kind -ne 'DynamicSingleArray' -or $index.Kind -notin @('Int32','DynamicInt32') -or $value.Kind -notin @('Single','DynamicSingle')) { throw 'Unsupported IL stelem.r4 array or value type.' }
                $arrayExpression = Get-DirectValueExpression $array; $indexExpression = Get-DirectValueExpression $index; $valueExpression = Get-DirectValueExpression $value
                $output.Add("Set-TranslatedSingleArrayItem -Array ([single[]]($arrayExpression)) -Index ([int]($indexExpression)) -Value ([single]($valueExpression))")
                continue
            }
            0xa1 { # stelem.r8 (Double array element)
                if ($stack.Count -lt 3) { throw 'Malformed IL: evaluation stack underflow at stelem.r8.' }
                $value = $stack[$stack.Count - 1]; $stack.RemoveAt($stack.Count - 1)
                $index = $stack[$stack.Count - 1]; $stack.RemoveAt($stack.Count - 1)
                $array = $stack[$stack.Count - 1]; $stack.RemoveAt($stack.Count - 1)
                if ($array.Kind -ne 'DynamicDoubleArray' -or $index.Kind -notin @('Int32','DynamicInt32') -or $value.Kind -notin @('Double','DynamicDouble')) { throw 'Unsupported IL stelem.r8 array or value type.' }
                $arrayExpression = Get-DirectValueExpression $array; $indexExpression = Get-DirectValueExpression $index; $valueExpression = Get-DirectValueExpression $value
                $output.Add("Set-TranslatedDoubleArrayItem -Array ([double[]]($arrayExpression)) -Index ([int]($indexExpression)) -Value ([double]($valueExpression))")
                continue
            }
            0xa2 { # stelem.ref (Object array element)
                if ($stack.Count -lt 3) { throw 'Malformed IL: evaluation stack underflow at stelem.ref.' }
                $value = $stack[$stack.Count - 1]; $stack.RemoveAt($stack.Count - 1)
                $index = $stack[$stack.Count - 1]; $stack.RemoveAt($stack.Count - 1)
                $array = $stack[$stack.Count - 1]; $stack.RemoveAt($stack.Count - 1)
                if ($index.Kind -notin @('Int32','DynamicInt32')) { throw 'Unsupported IL stelem.ref index type.' }
                $arrayExpression = Get-DirectValueExpression $array; $indexExpression = Get-DirectValueExpression $index; $valueExpression = Get-DirectValueExpression $value
                if ($array.Kind -eq 'DynamicObjectArray' -and $value.Kind -in @('String','DynamicString','Int32','DynamicInt32','Int64','DynamicInt64','UInt64','DynamicUInt64','Boolean','DynamicBoolean','Single','DynamicSingle','Double','DynamicDouble')) {
                    $output.Add("Set-TranslatedObjectArrayItem -Array ([object[]]($arrayExpression)) -Index ([int]($indexExpression)) -Value ([object]($valueExpression))")
                } elseif ($array.Kind -eq 'DynamicStringArray' -and $value.Kind -in @('String','DynamicString')) {
                    $output.Add("Set-TranslatedStringArrayItem -Array ([string[]]($arrayExpression)) -Index ([int]($indexExpression)) -Value ([string]($valueExpression))")
                } else { throw 'Unsupported IL stelem.ref array or value type.' }
                continue
            }
            0x9d { # stelem.i2 (Char array element)
                if ($stack.Count -lt 3) { throw 'Malformed IL: evaluation stack underflow at stelem.i2.' }
                $value = $stack[$stack.Count - 1]; $stack.RemoveAt($stack.Count - 1)
                $index = $stack[$stack.Count - 1]; $stack.RemoveAt($stack.Count - 1)
                $array = $stack[$stack.Count - 1]; $stack.RemoveAt($stack.Count - 1)
                if ($array.Kind -eq 'CharArray' -and $index.Kind -eq 'Int32' -and $value.Kind -eq 'Int32') {
                    if ($index.Value -lt 0 -or $index.Value -ge $array.Value.Length -or $value.Value -lt 0 -or $value.Value -gt 65535) { throw 'Unsupported IL: stelem.i2 requires an in-range constant Char array index and value.' }
                    $array.Value[[int]$index.Value] = [char][int]$value.Value
                } elseif ($array.Kind -eq 'DynamicInt16Array' -and $index.Kind -in @('Int32','DynamicInt32') -and $value.Kind -in @('Int32','DynamicInt32')) {
                    $arrayExpression = Get-DirectValueExpression $array; $indexExpression = Get-DirectValueExpression $index; $valueExpression = Get-DirectValueExpression $value
                    $output.Add("Set-TranslatedInt16ArrayItem -Array ([int16[]]($arrayExpression)) -Index ([int]($indexExpression)) -Value ([int16](Convert-IlInt16 -Value ([long]($valueExpression))))")
                } elseif ($array.Kind -eq 'DynamicUInt16Array' -and $index.Kind -in @('Int32','DynamicInt32') -and $value.Kind -in @('Int32','DynamicInt32')) {
                    $arrayExpression = Get-DirectValueExpression $array; $indexExpression = Get-DirectValueExpression $index; $valueExpression = Get-DirectValueExpression $value
                    $output.Add("Set-TranslatedUInt16ArrayItem -Array ([uint16[]]($arrayExpression)) -Index ([int]($indexExpression)) -Value ([uint16](Convert-IlUInt16 -Value ([long]($valueExpression))))")
                } else { throw 'Unsupported IL stelem.i2 array or value type.' }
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
                } elseif ($array.Kind -eq 'DynamicObjectArray') {
                    $arrayExpression = Get-DirectValueExpression $array
                    $stack.Add([pscustomobject]@{ Kind = 'DynamicObject'; Value = "(Get-TranslatedObjectArrayItem -Array ([object[]]($arrayExpression)) -Index ($indexCode))" })
                } elseif ($array.Kind -eq 'DynamicStringArray') {
                    $arrayExpression = Get-DirectValueExpression $array
                    $stack.Add([pscustomobject]@{ Kind = 'DynamicString'; Value = "(Get-TranslatedStringArrayItem -Array ([string[]]($arrayExpression)) -Index ($indexCode))" })
                } elseif ($array.Kind -eq 'StringArrayLiteral' -and $index.Kind -eq 'Int32') {
                    if ($index.Value -lt 0 -or $index.Value -ge $array.Value.Length) { throw 'Unsupported IL: constant string array index is out of range.' }
                    $stack.Add([pscustomobject]@{ Kind = 'String'; Value = [string]$array.Value[[int]$index.Value] })
                } elseif ($array.Kind -in @('StringArrayLiteral','DynamicStringArray')) {
                    $arrayExpression = if ($array.Kind -eq 'StringArrayLiteral') { Get-DirectStringArrayExpression $array } else { Get-DirectValueExpression $array }
                    $stack.Add([pscustomobject]@{ Kind = 'DynamicString'; Value = "(Get-TranslatedStringArrayItem -Array ([string[]]($arrayExpression)) -Index ($indexCode))" })
                } else { throw 'Unsupported IL: ldelem.ref requires a supported string array.' }
                continue
            }
            0x94 { # ldelem.i4 (Int32 array element)
                if ($stack.Count -lt 2) { throw 'Malformed IL: evaluation stack underflow at ldelem.i4.' }
                $index = $stack[$stack.Count - 1]; $stack.RemoveAt($stack.Count - 1)
                $array = $stack[$stack.Count - 1]; $stack.RemoveAt($stack.Count - 1)
                if ($array.Kind -ne 'DynamicInt32Array' -or $index.Kind -notin @('Int32','DynamicInt32')) { throw 'Unsupported IL ldelem.i4 array or index type.' }
                $arrayExpression = Get-DirectValueExpression $array; $indexExpression = Get-DirectValueExpression $index
                $stack.Add([pscustomobject]@{ Kind = 'DynamicInt32'; Value = "(Get-TranslatedInt32ArrayItem -Array ([int[]]($arrayExpression)) -Index ([int]($indexExpression)))" })
                continue
            }
            0x90 { # ldelem.i1 (Boolean array element)
                if ($stack.Count -lt 2) { throw 'Malformed IL: evaluation stack underflow at ldelem.i1.' }
                $index = $stack[$stack.Count - 1]; $stack.RemoveAt($stack.Count - 1)
                $array = $stack[$stack.Count - 1]; $stack.RemoveAt($stack.Count - 1)
                if ($index.Kind -notin @('Int32','DynamicInt32')) { throw 'Unsupported IL ldelem.i1 index type.' }
                $arrayExpression = Get-DirectValueExpression $array; $indexExpression = Get-DirectValueExpression $index
                if ($array.Kind -eq 'DynamicBooleanArray') { $stack.Add([pscustomobject]@{ Kind = 'DynamicBoolean'; Value = "(Get-TranslatedBooleanArrayItem -Array ([bool[]]($arrayExpression)) -Index ([int]($indexExpression)))" }) }
                elseif ($array.Kind -eq 'DynamicByteArray') { $stack.Add([pscustomobject]@{ Kind = 'DynamicInt32'; Value = "(Get-TranslatedByteArrayItem -Array ([byte[]]($arrayExpression)) -Index ([int]($indexExpression)))" }) }
                else { throw 'Unsupported IL ldelem.i1 array type.' }
                continue
            }
            0x91 { # ldelem.u1 (Boolean array element)
                if ($stack.Count -lt 2) { throw 'Malformed IL: evaluation stack underflow at ldelem.u1.' }
                $index = $stack[$stack.Count - 1]; $stack.RemoveAt($stack.Count - 1)
                $array = $stack[$stack.Count - 1]; $stack.RemoveAt($stack.Count - 1)
                if ($index.Kind -notin @('Int32','DynamicInt32')) { throw 'Unsupported IL ldelem.u1 index type.' }
                $arrayExpression = Get-DirectValueExpression $array; $indexExpression = Get-DirectValueExpression $index
                if ($array.Kind -eq 'DynamicBooleanArray') { $stack.Add([pscustomobject]@{ Kind = 'DynamicBoolean'; Value = "(Get-TranslatedBooleanArrayItem -Array ([bool[]]($arrayExpression)) -Index ([int]($indexExpression)))" }) }
                elseif ($array.Kind -eq 'DynamicByteArray') { $stack.Add([pscustomobject]@{ Kind = 'DynamicInt32'; Value = "(Get-TranslatedByteArrayItem -Array ([byte[]]($arrayExpression)) -Index ([int]($indexExpression)))" }) }
                else { throw 'Unsupported IL ldelem.u1 array type.' }
                continue
            }
            0x96 { # ldelem.i8 (Int64 array element)
                if ($stack.Count -lt 2) { throw 'Malformed IL: evaluation stack underflow at ldelem.i8.' }
                $index = $stack[$stack.Count - 1]; $stack.RemoveAt($stack.Count - 1)
                $array = $stack[$stack.Count - 1]; $stack.RemoveAt($stack.Count - 1)
                if ($array.Kind -ne 'DynamicInt64Array' -or $index.Kind -notin @('Int32','DynamicInt32')) { throw 'Unsupported IL ldelem.i8 array or index type.' }
                $arrayExpression = Get-DirectValueExpression $array; $indexExpression = Get-DirectValueExpression $index
                $stack.Add([pscustomobject]@{ Kind = 'DynamicInt64'; Value = "(Get-TranslatedInt64ArrayItem -Array ([long[]]($arrayExpression)) -Index ([int]($indexExpression)))" })
                continue
            }
            0x98 { # ldelem.r4 (Single array element)
                if ($stack.Count -lt 2) { throw 'Malformed IL: evaluation stack underflow at ldelem.r4.' }
                $index = $stack[$stack.Count - 1]; $stack.RemoveAt($stack.Count - 1)
                $array = $stack[$stack.Count - 1]; $stack.RemoveAt($stack.Count - 1)
                if ($array.Kind -ne 'DynamicSingleArray' -or $index.Kind -notin @('Int32','DynamicInt32')) { throw 'Unsupported IL ldelem.r4 array or index type.' }
                $arrayExpression = Get-DirectValueExpression $array; $indexExpression = Get-DirectValueExpression $index
                $stack.Add([pscustomobject]@{ Kind = 'DynamicSingle'; Value = "(Get-TranslatedSingleArrayItem -Array ([single[]]($arrayExpression)) -Index ([int]($indexExpression)))" })
                continue
            }
            0x99 { # ldelem.r8 (Double array element)
                if ($stack.Count -lt 2) { throw 'Malformed IL: evaluation stack underflow at ldelem.r8.' }
                $index = $stack[$stack.Count - 1]; $stack.RemoveAt($stack.Count - 1)
                $array = $stack[$stack.Count - 1]; $stack.RemoveAt($stack.Count - 1)
                if ($array.Kind -ne 'DynamicDoubleArray' -or $index.Kind -notin @('Int32','DynamicInt32')) { throw 'Unsupported IL ldelem.r8 array or index type.' }
                $arrayExpression = Get-DirectValueExpression $array; $indexExpression = Get-DirectValueExpression $index
                $stack.Add([pscustomobject]@{ Kind = 'DynamicDouble'; Value = "(Get-TranslatedDoubleArrayItem -Array ([double[]]($arrayExpression)) -Index ([int]($indexExpression)))" })
                continue
            }
            0x93 { # ldelem.u2 (Char[] element)
                if ($stack.Count -lt 2) { throw 'Malformed IL: evaluation stack underflow at ldelem.u2.' }
                $index = $stack[$stack.Count - 1]; $stack.RemoveAt($stack.Count - 1)
                $array = $stack[$stack.Count - 1]; $stack.RemoveAt($stack.Count - 1)
                if ($index.Kind -notin @('Int32','DynamicInt32')) { throw 'Unsupported IL: ldelem.u2 requires an Int32 index.' }
                $indexCode = Get-DirectValueExpression $index
                if ($array.Kind -eq 'CharArray' -and $index.Kind -eq 'Int32') {
                    if ($index.Value -lt 0 -or $index.Value -ge $array.Value.Length) { throw 'Unsupported IL: constant Char array index is out of range.' }
                    $stack.Add([pscustomobject]@{ Kind = 'Int32'; Value = [int][char]$array.Value[[int]$index.Value] })
                } elseif ($array.Kind -in @('CharArray','DynamicCharArray')) {
                    $arrayExpression = if ($array.Kind -eq 'CharArray') { '[char[]]@({0})' -f (($array.Value | ForEach-Object { '[char]{0}' -f [int][char]$_ }) -join ', ') } else { Get-DirectValueExpression $array }
                    if ($array.Kind -eq 'CharArray' -and $array.Value.Length -eq 0) { $arrayExpression = '[char[]]@()' }
                    $stack.Add([pscustomobject]@{ Kind = 'DynamicInt32'; Value = "(Get-TranslatedCharArrayItem -Array ([char[]]($arrayExpression)) -Index ([int]($indexCode)))" })
                } elseif ($array.Kind -eq 'DynamicUInt16Array') {
                    $arrayExpression = Get-DirectValueExpression $array
                    $stack.Add([pscustomobject]@{ Kind = 'DynamicInt32'; Value = "(Get-TranslatedUInt16ArrayItem -Array ([uint16[]]($arrayExpression)) -Index ([int]($indexCode)))" })
                } else { throw 'Unsupported IL: ldelem.u2 requires a supported Char array.' }
                continue
            }
            0x92 { # ldelem.i2 (Int16 array element)
                if ($stack.Count -lt 2) { throw 'Malformed IL: evaluation stack underflow at ldelem.i2.' }
                $index = $stack[$stack.Count - 1]; $stack.RemoveAt($stack.Count - 1)
                $array = $stack[$stack.Count - 1]; $stack.RemoveAt($stack.Count - 1)
                if ($array.Kind -ne 'DynamicInt16Array' -or $index.Kind -notin @('Int32','DynamicInt32')) { throw 'Unsupported IL ldelem.i2 array or index type.' }
                $arrayExpression = Get-DirectValueExpression $array; $indexExpression = Get-DirectValueExpression $index
                $stack.Add([pscustomobject]@{ Kind = 'DynamicInt32'; Value = "(Get-TranslatedInt16ArrayItem -Array ([int16[]]($arrayExpression)) -Index ([int]($indexExpression)))" })
                continue
            }
            0x69 { # conv.i4
                if ($stack.Count -eq 0) { throw 'Malformed IL: evaluation stack underflow.' }
                $value = $stack[$stack.Count - 1]
                if ($value.Kind -notin @('Int32','DynamicInt32')) { throw 'Unsupported IL: conv.i4 input type is unsupported.' }
                continue
            }
            0x68 { # conv.i2
                if ($stack.Count -eq 0) { throw 'Malformed IL: evaluation stack underflow at conv.i2.' }
                $value = $stack[$stack.Count - 1]; $stack.RemoveAt($stack.Count - 1)
                if ($value.Kind -eq 'Int32') { $stack.Add([pscustomobject]@{ Kind = 'Int32'; Value = [BitConverter]::ToInt16([BitConverter]::GetBytes([int]$value.Value), 0) }) }
                elseif ($value.Kind -eq 'DynamicInt32') { $stack.Add([pscustomobject]@{ Kind = 'DynamicInt32'; Value = "(Convert-IlInt16 -Value ([long]($($value.Value))))" }) }
                else { throw 'Unsupported IL conv.i2 input type.' }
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
            0x6b { # conv.r4
                if ($stack.Count -eq 0) { throw 'Malformed IL: evaluation stack underflow at conv.r4.' }
                $value = $stack[$stack.Count - 1]; $stack.RemoveAt($stack.Count - 1)
                if ($value.Kind -in @('Int32','Int64','UInt64','Single','Double')) { $stack.Add([pscustomobject]@{ Kind = 'Single'; Value = [single]$value.Value }) }
                elseif ($value.Kind -like 'Dynamic*') { $stack.Add([pscustomobject]@{ Kind = 'DynamicSingle'; Value = "[single]($(Get-DirectValueExpression $value))" }) }
                else { throw ('Unsupported IL conv.r4 input kind: {0}.' -f $value.Kind) }
                continue
            }
            0x6c { # conv.r8
                if ($stack.Count -eq 0) { throw 'Malformed IL: evaluation stack underflow at conv.r8.' }
                $value = $stack[$stack.Count - 1]; $stack.RemoveAt($stack.Count - 1)
                if ($value.Kind -in @('Int32','Int64','UInt64','Single','Double')) { $stack.Add([pscustomobject]@{ Kind = 'Double'; Value = [double]$value.Value }) }
                elseif ($value.Kind -like 'Dynamic*') { $stack.Add([pscustomobject]@{ Kind = 'DynamicDouble'; Value = "[double]($(Get-DirectValueExpression $value))" }) }
                else { throw ('Unsupported IL conv.r8 input kind: {0}.' -f $value.Kind) }
                continue
            }
            0x76 { # conv.r.un
                if ($stack.Count -eq 0) { throw 'Malformed IL: evaluation stack underflow at conv.r.un.' }
                $value = $stack[$stack.Count - 1]; $stack.RemoveAt($stack.Count - 1)
                if ($value.Kind -in @('Int32','Int64','UInt64','Single','Double')) { $stack.Add([pscustomobject]@{ Kind = 'Double'; Value = [double]$value.Value }) }
                elseif ($value.Kind -like 'Dynamic*') { $stack.Add([pscustomobject]@{ Kind = 'DynamicDouble'; Value = "[double]($(Get-DirectValueExpression $value))" }) }
                else { throw ('Unsupported IL conv.r.un input kind: {0}.' -f $value.Kind) }
                continue
            }
            0x58 { # add
                if ($stack.Count -lt 2) { throw 'Malformed IL: evaluation stack underflow.' }
                $right = $stack[$stack.Count - 1]; $stack.RemoveAt($stack.Count - 1)
                $left = $stack[$stack.Count - 1]; $stack.RemoveAt($stack.Count - 1)
                if ($left.Kind -in @('Single','Double','DynamicSingle','DynamicDouble') -or $right.Kind -in @('Single','Double','DynamicSingle','DynamicDouble')) { $stack.Add((Invoke-DirectFloatingBinary -Left $left -Right $right -Operator '+')); continue }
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
                if ($left.Kind -in @('Single','Double','DynamicSingle','DynamicDouble') -or $right.Kind -in @('Single','Double','DynamicSingle','DynamicDouble')) { $stack.Add((Invoke-DirectFloatingBinary -Left $left -Right $right -Operator '-')); continue }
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
                if ($left.Kind -in @('Single','Double','DynamicSingle','DynamicDouble') -or $right.Kind -in @('Single','Double','DynamicSingle','DynamicDouble')) { $stack.Add((Invoke-DirectFloatingBinary -Left $left -Right $right -Operator '*')); continue }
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
                if ($left.Kind -in @('Single','Double','DynamicSingle','DynamicDouble') -or $right.Kind -in @('Single','Double','DynamicSingle','DynamicDouble')) { $stack.Add((Invoke-DirectFloatingBinary -Left $left -Right $right -Operator '/')); continue }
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
                if ($left.Kind -in @('Single','Double','DynamicSingle','DynamicDouble') -or $right.Kind -in @('Single','Double','DynamicSingle','DynamicDouble')) { $stack.Add((Invoke-DirectFloatingBinary -Left $left -Right $right -Operator '%')); continue }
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
                if ($value.Kind -eq 'DynamicSingle') { $stack.Add([pscustomobject]@{ Kind = 'DynamicSingle'; Value = "[single](-[single]($($value.Value)))" }); continue }
                if ($value.Kind -eq 'DynamicDouble') { $stack.Add([pscustomobject]@{ Kind = 'DynamicDouble'; Value = "[double](-[double]($($value.Value)))" }); continue }
                if ($value.Kind -eq 'Single') { $stack.Add([pscustomobject]@{ Kind = 'Single'; Value = [single](-[single]$value.Value) }); continue }
                if ($value.Kind -eq 'Double') { $stack.Add([pscustomobject]@{ Kind = 'Double'; Value = [double](-[double]$value.Value) }); continue }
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
                    if ($left.Kind -notin @('Int32','DynamicInt32','Int64','DynamicInt64','Single','DynamicSingle','Double','DynamicDouble','Boolean','DynamicBoolean','String','DynamicString') -or $right.Kind -notin @('Int32','DynamicInt32','Int64','DynamicInt64','Single','DynamicSingle','Double','DynamicDouble','Boolean','DynamicBoolean','String','DynamicString')) { throw 'Unsupported IL: runtime-dependent comparison types are not supported.' }
                    if ($left.Kind -like '*String' -and $right.Kind -like '*String') {
                        $leftCode = if ($left.Kind -eq 'DynamicString') { $left.Value } else { "[Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('$([Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes([string]$left.Value)))'))" }
                        $rightCode = if ($right.Kind -eq 'DynamicString') { $right.Value } else { "[Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('$([Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes([string]$right.Value)))'))" }
                        $compareCode = "([string]::Equals([string]($leftCode), [string]($rightCode), [StringComparison]::Ordinal))"
                    } else {
                            $isInt64 = $left.Kind -in @('Int64','DynamicInt64') -or $right.Kind -in @('Int64','DynamicInt64')
                            $isDouble = $left.Kind -in @('Double','DynamicDouble') -or $right.Kind -in @('Double','DynamicDouble')
                            $isSingle = $left.Kind -in @('Single','DynamicSingle') -or $right.Kind -in @('Single','DynamicSingle')
                        $leftCode = if ($left.Kind -like 'Dynamic*') { $left.Value } else { [string]$left.Value }
                        $rightCode = if ($right.Kind -like 'Dynamic*') { $right.Value } else { [string]$right.Value }
                        $leftIsBoolean = $left.Kind -in @('Boolean','DynamicBoolean')
                        $rightIsBoolean = $right.Kind -in @('Boolean','DynamicBoolean')
                        if ($leftIsBoolean -or $rightIsBoolean) {
                            if ($left.Kind -eq 'Boolean') { $leftCode = if ($left.Value) { '$true' } else { '$false' } }
                            if ($right.Kind -eq 'Boolean') { $rightCode = if ($right.Value) { '$true' } else { '$false' } }
                            if ($leftIsBoolean) { $leftCode = "([int]([bool]($leftCode)))" }
                            if ($rightIsBoolean) { $rightCode = "([int]([bool]($rightCode)))" }
                            $compareCode = "(([int]($leftCode)) -eq ([int]($rightCode)))"
                        } else {
                            $numberType = if ($isDouble) { 'double' } elseif ($isSingle) { 'single' } elseif ($isInt64) { 'long' } else { 'int' }
                            $compareCode = "(([$numberType]($leftCode)) -eq ([$numberType]($rightCode)))"
                        }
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
                    if ($left.Kind -notin @('Int32','DynamicInt32','Int64','DynamicInt64','Single','DynamicSingle','Double','DynamicDouble') -or $right.Kind -notin @('Int32','DynamicInt32','Int64','DynamicInt64','Single','DynamicSingle','Double','DynamicDouble')) { throw 'Unsupported IL: cgt requires numeric values.' }
                    $leftCode = if ($left.Kind -like 'Dynamic*') { $left.Value } else { [string]$left.Value }
                    $rightCode = if ($right.Kind -like 'Dynamic*') { $right.Value } else { [string]$right.Value }
                    $numberType = if ($left.Kind -in @('Double','DynamicDouble') -or $right.Kind -in @('Double','DynamicDouble')) { 'double' } elseif ($left.Kind -in @('Single','DynamicSingle') -or $right.Kind -in @('Single','DynamicSingle')) { 'single' } elseif ($left.Kind -in @('Int64','DynamicInt64') -or $right.Kind -in @('Int64','DynamicInt64')) { 'long' } else { 'int' }
                    $stack.Add([pscustomobject]@{ Kind = 'DynamicBoolean'; Value = "(([$numberType]($leftCode)) -gt ([$numberType]($rightCode)))" }); continue
                }
                if ($left.Kind -in @('Double','DynamicDouble','Single','DynamicSingle') -and $right.Kind -in @('Double','DynamicDouble','Single','DynamicSingle')) { $stack.Add([pscustomobject]@{ Kind = 'Boolean'; Value = ([double]$left.Value -gt [double]$right.Value) }); continue }
                if ($left.Kind -in @('Int64','DynamicInt64') -and $right.Kind -in @('Int64','DynamicInt64')) { $stack.Add([pscustomobject]@{ Kind = 'Boolean'; Value = ([long]$left.Value -gt [long]$right.Value) }); continue }
                if ($left.Kind -ne 'Int32' -or $right.Kind -ne 'Int32') { throw 'Unsupported IL: cgt currently requires integer values.' }
                $stack.Add([pscustomobject]@{ Kind = 'Boolean'; Value = ($left.Value -gt $right.Value) }); continue
            }
            0xfe04 { # clt
                if ($stack.Count -lt 2) { throw 'Malformed IL: evaluation stack underflow.' }
                $right = $stack[$stack.Count - 1]; $stack.RemoveAt($stack.Count - 1)
                $left = $stack[$stack.Count - 1]; $stack.RemoveAt($stack.Count - 1)
                if ($left.Kind -like 'Dynamic*' -or $right.Kind -like 'Dynamic*') {
                    if ($left.Kind -notin @('Int32','DynamicInt32','Int64','DynamicInt64','Single','DynamicSingle','Double','DynamicDouble') -or $right.Kind -notin @('Int32','DynamicInt32','Int64','DynamicInt64','Single','DynamicSingle','Double','DynamicDouble')) { throw 'Unsupported IL: clt requires numeric values.' }
                    $leftCode = if ($left.Kind -like 'Dynamic*') { $left.Value } else { [string]$left.Value }
                    $rightCode = if ($right.Kind -like 'Dynamic*') { $right.Value } else { [string]$right.Value }
                    $numberType = if ($left.Kind -in @('Double','DynamicDouble') -or $right.Kind -in @('Double','DynamicDouble')) { 'double' } elseif ($left.Kind -in @('Single','DynamicSingle') -or $right.Kind -in @('Single','DynamicSingle')) { 'single' } elseif ($left.Kind -in @('Int64','DynamicInt64') -or $right.Kind -in @('Int64','DynamicInt64')) { 'long' } else { 'int' }
                    $stack.Add([pscustomobject]@{ Kind = 'DynamicBoolean'; Value = "(([$numberType]($leftCode)) -lt ([$numberType]($rightCode)))" }); continue
                }
                if ($left.Kind -in @('Double','DynamicDouble','Single','DynamicSingle') -and $right.Kind -in @('Double','DynamicDouble','Single','DynamicSingle')) { $stack.Add([pscustomobject]@{ Kind = 'Boolean'; Value = ([double]$left.Value -lt [double]$right.Value) }); continue }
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
                if ($target.DeclaringType.FullName -eq 'System.String' -and $target.Name -eq 'Join' -and $parameters.Count -eq 2 -and $parameters[0].ParameterType.FullName -eq 'System.String' -and $parameters[1].ParameterType.FullName -eq 'System.String[]' -and $target.ReturnType.FullName -eq 'System.String') {
                    if ($stack.Count -lt 2) { throw 'Malformed IL: evaluation stack underflow at String.Join.' }
                    $array = $stack[$stack.Count - 1]; $stack.RemoveAt($stack.Count - 1)
                    $separator = $stack[$stack.Count - 1]; $stack.RemoveAt($stack.Count - 1)
                    if ($separator.Kind -notin @('String','DynamicString') -or $array.Kind -notin @('StringArray','StringArrayLiteral','DynamicStringArray')) { throw 'Unsupported IL: String.Join requires a supported separator and string array.' }
                    if ($separator.Kind -eq 'String' -and $array.Kind -eq 'StringArrayLiteral') {
                        $joinedString = [string]::Join([string]$separator.Value, [string[]]$array.Value)
                        $stack.Add([pscustomobject]@{ Kind = 'String'; Value = $joinedString })
                    } else {
                        $separatorExpression = Get-DirectValueExpression $separator
                        $arrayExpression = if ($array.Kind -eq 'StringArray') { '$script:TranslatedArguments' } elseif ($array.Kind -eq 'StringArrayLiteral') { Get-DirectStringArrayExpression $array } else { Get-DirectValueExpression $array }
                        $stack.Add([pscustomobject]@{ Kind = 'DynamicString'; Value = "[string]::Join([string]($separatorExpression), [string[]]($arrayExpression))" })
                    }
                    continue
                }
                if ($target.DeclaringType.FullName -eq 'System.String' -and $target.Name -eq 'Concat' -and $parameters.Count -eq 1 -and $parameters[0].ParameterType.FullName -eq 'System.String[]' -and $target.ReturnType.FullName -eq 'System.String') {
                    if ($stack.Count -lt 1) { throw 'Malformed IL: evaluation stack underflow at String.Concat(string[]).' }
                    $array = $stack[$stack.Count - 1]; $stack.RemoveAt($stack.Count - 1)
                    if ($array.Kind -notin @('StringArray','StringArrayLiteral','DynamicStringArray')) { throw 'Unsupported IL: String.Concat(string[]) requires a supported string array.' }
                    if ($array.Kind -eq 'StringArrayLiteral') {
                        $stack.Add([pscustomobject]@{ Kind = 'String'; Value = [string]::Concat([string[]]$array.Value) })
                    } else {
                        $arrayExpression = if ($array.Kind -eq 'StringArray') { '$script:TranslatedArguments' } else { Get-DirectValueExpression $array }
                        $stack.Add([pscustomobject]@{ Kind = 'DynamicString'; Value = "[string]::Concat([string[]]($arrayExpression))" })
                    }
                    continue
                }
                if ($target.DeclaringType.FullName -eq 'System.String' -and $target.Name -eq 'Concat' -and $parameters.Count -ge 2 -and $parameters.Count -le 4 -and @($parameters | Where-Object { $_.ParameterType.FullName -ne 'System.String' }).Count -eq 0 -and $target.ReturnType.FullName -eq 'System.String') {
                    if ($stack.Count -lt $parameters.Count) { throw 'Malformed IL: evaluation stack underflow at String.Concat.' }
                    $concatArguments = New-Object object[] $parameters.Count
                    for ($argumentIndex = $parameters.Count - 1; $argumentIndex -ge 0; $argumentIndex--) {
                        $concatArguments[$argumentIndex] = $stack[$stack.Count - 1]
                        $stack.RemoveAt($stack.Count - 1)
                    }
                    foreach ($concatArgument in $concatArguments) { if ($concatArgument.Kind -notin @('String','DynamicString')) { throw 'Unsupported IL: String.Concat requires supported string values.' } }
                    if (@($concatArguments | Where-Object { $_.Kind -eq 'DynamicString' }).Count -eq 0) {
                        $concatResult = [string]::Concat([string[]]@($concatArguments | ForEach-Object { [string]$_.Value }))
                        $stack.Add([pscustomobject]@{ Kind = 'String'; Value = $concatResult })
                    } else {
                        $concatExpressions = New-Object 'System.Collections.Generic.List[string]'
                        foreach ($concatArgument in $concatArguments) { $concatExpressions.Add("([string]($(Get-DirectValueExpression $concatArgument)))") }
                        $stack.Add([pscustomobject]@{ Kind = 'DynamicString'; Value = "($($concatExpressions -join ' + '))" })
                    }
                    continue
                }
                if ($target.DeclaringType.FullName -eq 'System.String' -and $target.Name -eq 'Format' -and $parameters.Count -eq 2 -and $parameters[0].ParameterType.FullName -eq 'System.String' -and $parameters[1].ParameterType.FullName -eq 'System.Object[]' -and $target.ReturnType.FullName -eq 'System.String') {
                    if ($stack.Count -lt 2) { throw 'Malformed IL: evaluation stack underflow at String.Format(string, object[]).' }
                    $array = $stack[$stack.Count - 1]; $stack.RemoveAt($stack.Count - 1)
                    $format = $stack[$stack.Count - 1]; $stack.RemoveAt($stack.Count - 1)
                    if ($format.Kind -notin @('String','DynamicString') -or $array.Kind -ne 'DynamicObjectArray') { throw 'Unsupported IL: String.Format(string, object[]) requires a supported format string and object array.' }
                    $formatExpression = Get-DirectValueExpression $format; $arrayExpression = Get-DirectValueExpression $array
                    $stack.Add([pscustomobject]@{ Kind = 'DynamicString'; Value = "[string]::Format([string]($formatExpression), [object[]]($arrayExpression))" })
                    continue
                }
                if ($target.DeclaringType.FullName -eq 'System.String' -and $target.Name -eq 'Format' -and $parameters.Count -in @(2,3,4) -and $parameters[0].ParameterType.FullName -eq 'System.String' -and @($parameters | Select-Object -Skip 1 | Where-Object { $_.ParameterType.FullName -ne 'System.Object' }).Count -eq 0 -and $target.ReturnType.FullName -eq 'System.String') {
                    if ($stack.Count -lt $parameters.Count) { throw 'Malformed IL: evaluation stack underflow at String.Format.' }
                    $formatArguments = New-Object object[] $parameters.Count
                    for ($argumentIndex = $parameters.Count - 1; $argumentIndex -ge 0; $argumentIndex--) {
                        $formatArguments[$argumentIndex] = $stack[$stack.Count - 1]
                        $stack.RemoveAt($stack.Count - 1)
                    }
                    if ($formatArguments[0].Kind -notin @('String','DynamicString')) { throw 'Unsupported IL: String.Format format string type.' }
                    $formatExpression = Get-DirectValueExpression $formatArguments[0]
                    $boxedExpressions = New-Object 'System.Collections.Generic.List[string]'
                    for ($argumentIndex = 1; $argumentIndex -lt $formatArguments.Count; $argumentIndex++) {
                        $formatArgument = $formatArguments[$argumentIndex]
                        if ($formatArgument.Kind -notin @('String','DynamicString','DynamicObject','Int32','DynamicInt32','Int64','DynamicInt64','UInt64','DynamicUInt64','Boolean','DynamicBoolean','Single','DynamicSingle','Double','DynamicDouble')) { throw ('Unsupported IL String.Format value type: {0}.' -f $formatArgument.Kind) }
                        $boxedExpressions.Add("[object]($(Get-DirectValueExpression $formatArgument))")
                    }
                    $stack.Add([pscustomobject]@{ Kind = 'DynamicString'; Value = "[string]::Format([string]($formatExpression), $($boxedExpressions -join ', '))" })
                    continue
                }
                if ($target.DeclaringType.FullName -eq 'System.String' -and $target.Name -eq 'Equals' -and $parameters.Count -in @(2,3) -and $parameters[0].ParameterType.FullName -eq 'System.String' -and $parameters[1].ParameterType.FullName -eq 'System.String' -and ($parameters.Count -eq 2 -or $parameters[2].ParameterType.FullName -eq 'System.StringComparison') -and $target.ReturnType.FullName -eq 'System.Boolean') {
                    if ($stack.Count -lt $parameters.Count) { throw 'Malformed IL: evaluation stack underflow at String.Equals.' }
                    $mode = if ($parameters.Count -eq 3) { $stack[$stack.Count - 1] } else { $null }
                    if ($parameters.Count -eq 3) { $stack.RemoveAt($stack.Count - 1) }
                    $right = $stack[$stack.Count - 1]; $stack.RemoveAt($stack.Count - 1)
                    $left = $stack[$stack.Count - 1]; $stack.RemoveAt($stack.Count - 1)
                    if ($left.Kind -notin @('String','DynamicString') -or $right.Kind -notin @('String','DynamicString')) { throw 'Unsupported IL: String.Equals requires supported string operands.' }
                    if ($null -ne $mode -and $mode.Kind -notin @('Int32','DynamicInt32')) { throw 'Unsupported IL: String.Equals comparison mode is not an Int32 enum value.' }
                    if ($left.Kind -eq 'String' -and $right.Kind -eq 'String' -and $null -eq $mode) {
                        $stack.Add([pscustomobject]@{ Kind = 'Boolean'; Value = [string]::Equals([string]$left.Value, [string]$right.Value, [StringComparison]::Ordinal) })
                    } else {
                        $leftExpression = Get-DirectValueExpression $left
                        $rightExpression = Get-DirectValueExpression $right
                        $modeExpression = if ($null -eq $mode) { '[StringComparison]::Ordinal' } else { "[StringComparison]($(Get-DirectValueExpression $mode))" }
                        $stack.Add([pscustomobject]@{ Kind = 'DynamicBoolean'; Value = "[string]::Equals($leftExpression,$rightExpression,$modeExpression)" })
                    }
                    continue
                }
                if ($target.DeclaringType.FullName -eq 'System.String' -and $target.Name -in @('Compare','CompareOrdinal') -and $parameters.Count -in @(2,3) -and $parameters[0].ParameterType.FullName -eq 'System.String' -and $parameters[1].ParameterType.FullName -eq 'System.String' -and ($parameters.Count -eq 2 -or ($target.Name -eq 'Compare' -and $parameters[2].ParameterType.FullName -eq 'System.StringComparison')) -and $target.ReturnType.FullName -eq 'System.Int32') {
                    if ($stack.Count -lt $parameters.Count) { throw ('Malformed IL: evaluation stack underflow at String.{0}.' -f $target.Name) }
                    $mode = if ($parameters.Count -eq 3) { $stack[$stack.Count - 1] } else { $null }
                    if ($parameters.Count -eq 3) { $stack.RemoveAt($stack.Count - 1) }
                    $right = $stack[$stack.Count - 1]; $stack.RemoveAt($stack.Count - 1)
                    $left = $stack[$stack.Count - 1]; $stack.RemoveAt($stack.Count - 1)
                    if ($left.Kind -notin @('String','DynamicString') -or $right.Kind -notin @('String','DynamicString')) { throw ('Unsupported IL: String.{0} requires supported string operands.' -f $target.Name) }
                    if ($null -ne $mode -and $mode.Kind -notin @('Int32','DynamicInt32')) { throw ('Unsupported IL: String.{0} comparison mode is not an Int32 enum value.' -f $target.Name) }
                    $compareMethod = if ($target.Name -eq 'CompareOrdinal') { 'CompareOrdinal' } else { 'Compare' }
                    if ($null -ne $mode) {
                        $leftExpression = Get-DirectValueExpression $left; $rightExpression = Get-DirectValueExpression $right
                        $modeExpression = Get-DirectValueExpression $mode
                        $stack.Add([pscustomobject]@{ Kind = 'DynamicInt32'; Value = "[string]::Compare($leftExpression,$rightExpression,[StringComparison]($modeExpression))" })
                    } elseif ($left.Kind -eq 'String' -and $right.Kind -eq 'String') {
                        $compareResult = if ($compareMethod -eq 'CompareOrdinal') { [string]::CompareOrdinal([string]$left.Value, [string]$right.Value) } else { [string]::Compare([string]$left.Value, [string]$right.Value) }
                        $stack.Add([pscustomobject]@{ Kind = 'Int32'; Value = [int]$compareResult })
                    } else {
                        $leftExpression = Get-DirectValueExpression $left; $rightExpression = Get-DirectValueExpression $right
                        $stack.Add([pscustomobject]@{ Kind = 'DynamicInt32'; Value = "[string]::$compareMethod($leftExpression,$rightExpression)" })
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
                if ($target.DeclaringType.FullName -eq 'System.UInt16' -and $target.Name -eq 'Parse' -and $parameters.Count -eq 1 -and $parameters[0].ParameterType.FullName -eq 'System.String' -and $target.ReturnType.FullName -eq 'System.UInt16') {
                    if ($stack.Count -eq 0) { throw 'Malformed IL: evaluation stack underflow at UInt16.Parse.' }
                    $value = $stack[$stack.Count - 1]; $stack.RemoveAt($stack.Count - 1)
                    if ($value.Kind -notin @('String','DynamicString')) { throw 'Unsupported IL: UInt16.Parse requires a supported string value.' }
                    if ($value.Kind -eq 'String') { $stack.Add([pscustomobject]@{ Kind = 'Int32'; Value = [int][uint16]::Parse([string]$value.Value) }) }
                    else { $stack.Add([pscustomobject]@{ Kind = 'DynamicInt32'; Value = "[int]([uint16]::Parse([string]($($value.Value))))" }) }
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
                if ($target.DeclaringType.FullName -in @('System.Single','System.Double') -and $target.Name -eq 'Parse' -and $parameters.Count -eq 1 -and $parameters[0].ParameterType.FullName -eq 'System.String' -and $target.ReturnType.FullName -eq $target.DeclaringType.FullName) {
                    if ($stack.Count -eq 0) { throw ('Malformed IL: evaluation stack underflow at {0}.Parse.' -f $target.DeclaringType.Name) }
                    $value = $stack[$stack.Count - 1]; $stack.RemoveAt($stack.Count - 1)
                    if ($value.Kind -notin @('String','DynamicString')) { throw ('Unsupported IL: {0}.Parse requires a supported string value.' -f $target.DeclaringType.Name) }
                    $numericKind = if ($target.DeclaringType.FullName -eq 'System.Single') { 'Single' } else { 'Double' }
                    $numericType = if ($numericKind -eq 'Single') { 'single' } else { 'double' }
                    if ($value.Kind -eq 'String') {
                        $parsedNumber = if ($numericKind -eq 'Single') { [single]::Parse([string]$value.Value) } else { [double]::Parse([string]$value.Value) }
                        $stack.Add([pscustomobject]@{ Kind = $numericKind; Value = $parsedNumber })
                    }
                    else { $stack.Add([pscustomobject]@{ Kind = ('Dynamic' + $numericKind); Value = "[$numericType]::Parse([string]($($value.Value)))" }) }
                    continue
                }
                if ($target.DeclaringType.FullName -eq 'System.Math' -and $target.Name -in @('Abs','Min','Max') -and $parameters.Count -in @(1,2)) {
                    $numericType = $parameters[0].ParameterType.FullName
                    if ($numericType -notin @('System.Int32','System.Int64','System.Single','System.Double') -or $target.ReturnType.FullName -ne $numericType) { throw ('Unsupported System.Math overload: {0}.' -f $target) }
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
                    $expectedKinds = switch ($numericType) {
                        'System.Int32' { @('Int32','DynamicInt32') }
                        'System.UInt16' { @('Int32','DynamicInt32') }
                        'System.Int64' { @('Int64','DynamicInt64') }
                        'System.Single' { @('Single','DynamicSingle') }
                        'System.Double' { @('Double','DynamicDouble') }
                    }
                    foreach ($mathArgument in $mathArguments) { if ($mathArgument.Kind -notin $expectedKinds) { throw ('Unsupported Math.{0} argument kind: {1}.' -f $target.Name, $mathArgument.Kind) } }
                    $psNumericType = switch ($numericType) { 'System.Int32' { 'int' } 'System.Int64' { 'long' } 'System.Single' { 'single' } 'System.Double' { 'double' } }
                    if (@($mathArguments | Where-Object { $_.Kind -like 'Dynamic*' }).Count -eq 0) {
                        $mathValues = New-Object object[] $mathArguments.Count
                        for ($mathIndex = 0; $mathIndex -lt $mathArguments.Count; $mathIndex++) { $mathValues[$mathIndex] = [Convert]::ChangeType($mathArguments[$mathIndex].Value, [type]([type]::GetType($numericType)), [Globalization.CultureInfo]::InvariantCulture) }
                        if ($target.Name -eq 'Abs') {
                            $mathResult = [Math]::Abs($mathValues[0])
                        } elseif ($target.Name -eq 'Min') {
                            $mathResult = [Math]::Min($mathValues[0], $mathValues[1])
                        } else {
                            $mathResult = [Math]::Max($mathValues[0], $mathValues[1])
                        }
                        $resultKind = switch ($numericType) { 'System.Int32' { 'Int32' } 'System.Int64' { 'Int64' } 'System.Single' { 'Single' } 'System.Double' { 'Double' } }
                        $stack.Add([pscustomobject]@{ Kind = $resultKind; Value = $mathResult })
                    } else {
                        $mathCodes = New-Object 'System.Collections.Generic.List[string]'
                        foreach ($mathArgument in $mathArguments) {
                            $mathExpression = Get-DirectValueExpression $mathArgument
                            $mathCodes.Add("[$psNumericType]($mathExpression)")
                        }
                        $mathCall = "[Math]::$($target.Name)($($mathCodes -join ', '))"
                        $resultKind = switch ($numericType) { 'System.Int32' { 'DynamicInt32' } 'System.Int64' { 'DynamicInt64' } 'System.Single' { 'DynamicSingle' } 'System.Double' { 'DynamicDouble' } }
                        $stack.Add([pscustomobject]@{ Kind = $resultKind; Value = $mathCall })
                    }
                    continue
                }
                if ($target.DeclaringType.FullName -eq 'System.Math' -and $target.Name -in @('Sqrt','Pow','Round','Floor','Ceiling','Truncate','Sin','Cos','Tan','Asin','Acos','Atan','Atan2','Exp','Log','Log10','Sinh','Cosh','Tanh')) {
                    if ($target.ReturnType.FullName -ne 'System.Double') { throw ('Unsupported System.Math return type: {0}.' -f $target) }
                    $validSignature = $false
                    if ($target.Name -in @('Pow','Atan2') -or ($target.Name -eq 'Log' -and $parameters.Count -eq 2)) { $validSignature = ($parameters.Count -eq 2 -and @($parameters | Where-Object { $_.ParameterType.FullName -ne 'System.Double' }).Count -eq 0) }
                    elseif ($target.Name -eq 'Round' -and $parameters.Count -eq 2) { $validSignature = ($parameters[0].ParameterType.FullName -eq 'System.Double' -and $parameters[1].ParameterType.FullName -eq 'System.Int32') }
                    else { $validSignature = ($parameters.Count -eq 1 -and $parameters[0].ParameterType.FullName -eq 'System.Double') }
                    if (-not $validSignature) { throw ('Unsupported System.Math overload: {0}.' -f $target) }
                    if ($stack.Count -lt $parameters.Count) { throw ('Malformed IL: evaluation stack underflow at Math.{0}.' -f $target.Name) }
                    $mathArguments = New-Object object[] $parameters.Count
                    for ($argumentIndex = $parameters.Count - 1; $argumentIndex -ge 0; $argumentIndex--) {
                        $mathArguments[$argumentIndex] = $stack[$stack.Count - 1]
                        $stack.RemoveAt($stack.Count - 1)
                    }
                    for ($argumentIndex = 0; $argumentIndex -lt $mathArguments.Count; $argumentIndex++) {
                        $expectedKind = if ($parameters[$argumentIndex].ParameterType.FullName -eq 'System.Double') { @('Double','DynamicDouble') } else { @('Int32','DynamicInt32') }
                        if ($mathArguments[$argumentIndex].Kind -notin $expectedKind) { throw ('Unsupported Math.{0} argument kind: {1}.' -f $target.Name, $mathArguments[$argumentIndex].Kind) }
                    }
                    $mathCodes = New-Object 'System.Collections.Generic.List[string]'
                    $allStatic = $true
                    foreach ($mathArgument in $mathArguments) {
                        $mathCodes.Add("[$(if($mathArgument.Kind -in @('Int32','DynamicInt32')){'int'}else{'double'})]($(Get-DirectValueExpression $mathArgument))")
                        if ($mathArgument.Kind -like 'Dynamic*') { $allStatic = $false }
                    }
                    if ($allStatic) {
                        $staticValues = New-Object object[] $mathArguments.Count
                        for ($argumentIndex = 0; $argumentIndex -lt $mathArguments.Count; $argumentIndex++) { $staticValues[$argumentIndex] = $mathArguments[$argumentIndex].Value }
                        $mathResult = switch ($target.Name) {
                            'Sqrt' { [Math]::Sqrt([double]$staticValues[0]) }
                            'Pow' { [Math]::Pow([double]$staticValues[0], [double]$staticValues[1]) }
                            'Sin' { [Math]::Sin([double]$staticValues[0]) }
                            'Cos' { [Math]::Cos([double]$staticValues[0]) }
                            'Tan' { [Math]::Tan([double]$staticValues[0]) }
                            'Asin' { [Math]::Asin([double]$staticValues[0]) }
                            'Acos' { [Math]::Acos([double]$staticValues[0]) }
                            'Atan' { [Math]::Atan([double]$staticValues[0]) }
                            'Atan2' { [Math]::Atan2([double]$staticValues[0], [double]$staticValues[1]) }
                            'Exp' { [Math]::Exp([double]$staticValues[0]) }
                            'Log' { if ($staticValues.Count -eq 1) { [Math]::Log([double]$staticValues[0]) } else { [Math]::Log([double]$staticValues[0], [double]$staticValues[1]) } }
                            'Log10' { [Math]::Log10([double]$staticValues[0]) }
                            'Sinh' { [Math]::Sinh([double]$staticValues[0]) }
                            'Cosh' { [Math]::Cosh([double]$staticValues[0]) }
                            'Tanh' { [Math]::Tanh([double]$staticValues[0]) }
                            'Round' { if ($staticValues.Count -eq 1) { [Math]::Round([double]$staticValues[0]) } else { [Math]::Round([double]$staticValues[0], [int]$staticValues[1]) } }
                            'Floor' { [Math]::Floor([double]$staticValues[0]) }
                            'Ceiling' { [Math]::Ceiling([double]$staticValues[0]) }
                            'Truncate' { [Math]::Truncate([double]$staticValues[0]) }
                        }
                        $stack.Add([pscustomobject]@{ Kind = 'Double'; Value = [double]$mathResult })
                    } else {
                        $stack.Add([pscustomobject]@{ Kind = 'DynamicDouble'; Value = "[Math]::$($target.Name)($($mathCodes -join ', '))" })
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
                if ($target.Module.ModuleVersionId -eq $entry.Module.ModuleVersionId -and $target.IsStatic) {
                    if ($stack.Count -lt $parameters.Count) { throw 'Malformed IL: evaluation stack underflow at a static helper call.' }
                    $helperArguments = New-Object object[] $parameters.Count
                    for ($argumentIndex = $parameters.Count - 1; $argumentIndex -ge 0; $argumentIndex--) {
                        $helperArguments[$argumentIndex] = $stack[$stack.Count - 1]
                        $stack.RemoveAt($stack.Count - 1)
                    }
                    $helperResult = Convert-ManagedStaticHelperCall -Method $target -Arguments $helperArguments -Commands $output
                    $expectedReturnKinds = switch ($target.ReturnType.FullName) {
                        'System.Void' { @('Void') }
                        'System.Int32' { @('Int32','DynamicInt32') }
                        'System.UInt16' { @('Int32','DynamicInt32') }
                        'System.Int64' { @('Int64','DynamicInt64') }
                        'System.String' { @('String','DynamicString') }
                        'System.Char' { @('Int32','DynamicInt32') }
                        'System.String[]' { @('StringArray','StringArrayLiteral','DynamicStringArray') }
                        'System.Char[]' { @('CharArray','DynamicCharArray') }
                        'System.Int32[]' { @('DynamicInt32Array') }
                        'System.Int64[]' { @('DynamicInt64Array') }
                        'System.Boolean[]' { @('DynamicBooleanArray') }
                        'System.Byte[]' { @('DynamicByteArray') }
                        'System.Int16[]' { @('DynamicInt16Array') }
                        'System.UInt16[]' { @('DynamicUInt16Array') }
                        'System.Single' { @('Single','DynamicSingle') }
                        'System.Double' { @('Double','DynamicDouble') }
                        'System.Single[]' { @('DynamicSingleArray') }
                        'System.Double[]' { @('DynamicDoubleArray') }
                        'System.Boolean' { @('Boolean','DynamicBoolean') }
                        default { @() }
                    }
                    if ($helperResult.Kind -notin $expectedReturnKinds) { throw ('Unsupported static helper return type: {0}.' -f $target.ReturnType.FullName) }
                    if ($target.ReturnType.FullName -ne 'System.Void') { $stack.Add($helperResult) }
                    continue
                }
                if ($target.DeclaringType.FullName -ne 'System.Console' -or $target.Name -notin @('Write','WriteLine') -or $parameters.Count -gt 1) {
                    throw 'Unsupported IL call. Supported calls are String.Concat, basic Console.Write/WriteLine, and formatted Console.Write/WriteLine.'
                }
                if ($parameters.Count -eq 0) { $output.Add("[Console]::$($target.Name)()"); continue }
                if ($stack.Count -eq 0) { throw ('Malformed IL: evaluation stack underflow at Console.{0}.' -f $target.Name) }
                $value = $stack[$stack.Count - 1]; $stack.RemoveAt($stack.Count - 1)
                $isCharArgument = $parameters[0].ParameterType.FullName -eq 'System.Char'
                $isUInt16Argument = $parameters[0].ParameterType.FullName -eq 'System.UInt16'
                $expected = if ($parameters[0].ParameterType.FullName -eq 'System.String') { @('String','DynamicString') } elseif ($parameters[0].ParameterType.FullName -eq 'System.Int32' -or $isCharArgument -or $isUInt16Argument) { @('Int32','DynamicInt32') } elseif ($parameters[0].ParameterType.FullName -eq 'System.Int64') { @('Int64','DynamicInt64') } elseif ($parameters[0].ParameterType.FullName -eq 'System.UInt64') { @('UInt64','DynamicUInt64') } elseif ($parameters[0].ParameterType.FullName -eq 'System.Boolean') { @('Boolean','DynamicBoolean') } elseif ($parameters[0].ParameterType.FullName -eq 'System.Single') { @('Single','DynamicSingle') } elseif ($parameters[0].ParameterType.FullName -eq 'System.Double') { @('Double','DynamicDouble') } else { @() }
                if ($value.Kind -notin $expected) { throw ('Unsupported IL: Console.{0} argument type is not supported.' -f $target.Name) }
                if ($isCharArgument) {
                    if ($value.Kind -eq 'DynamicInt32') { $output.Add("[Console]::$($target.Name)([char]($($value.Value)))") }
                    else { $output.Add("[Console]::$($target.Name)([char]$([int]$value.Value))") }
                } elseif ($isUInt16Argument) {
                    if ($value.Kind -eq 'DynamicInt32') { $output.Add("[Console]::$($target.Name)([uint16]($($value.Value)))") }
                    else { $output.Add("[Console]::$($target.Name)([uint16]$([int]$value.Value))") }
                } elseif ($value.Kind -eq 'String') {
                    $literalBytes = [Text.Encoding]::UTF8.GetBytes([string]$value.Value)
                    $literalBase64 = [Convert]::ToBase64String($literalBytes)
                    $output.Add("[Console]::$($target.Name)([Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('$literalBase64')))")
                } elseif ($value.Kind -eq 'Boolean') {
                    $boolLiteral = if ($value.Value) { '$true' } else { '$false' }
                    $output.Add("[Console]::$($target.Name)($boolLiteral)")
                } elseif ($value.Kind -eq 'DynamicString' -or $value.Kind -eq 'DynamicInt32' -or $value.Kind -eq 'DynamicInt64' -or $value.Kind -eq 'DynamicUInt64' -or $value.Kind -eq 'DynamicBoolean' -or $value.Kind -eq 'DynamicSingle' -or $value.Kind -eq 'DynamicDouble') {
                    $output.Add("[Console]::$($target.Name)($($value.Value))")
                } elseif ($value.Kind -eq 'UInt64') { $output.Add("[Console]::$($target.Name)([uint64]$([uint64]$value.Value))")
                } elseif ($value.Kind -eq 'Int64') { $output.Add("[Console]::$($target.Name)([long]$([long]$value.Value))")
                } elseif ($value.Kind -eq 'Single' -or $value.Kind -eq 'Double') { $output.Add("[Console]::$($target.Name)($(Get-DirectValueExpression $value))")
                } else { $output.Add("[Console]::$($target.Name)($([int]$value.Value))") }
                continue
            }
            0x6f { # callvirt; currently supports selected pure System.String members only.
                if (($offset + 4) -gt $il.Length) { throw 'Malformed IL virtual method token.' }
                $token = [BitConverter]::ToInt32($il, $offset)
                $offset += 4
                $target = $entry.Module.ResolveMethod($token)
                $parameters = @($target.GetParameters())
                if ($target.DeclaringType.FullName -eq 'System.String' -and $stack.Count -gt $parameters.Count) {
                    $receiverCandidate = $stack[$stack.Count - $parameters.Count - 1]
                    if ($receiverCandidate.Kind -eq 'String' -and $null -eq $receiverCandidate.Value) { throw 'Unsupported IL: a null String instance method must throw NullReferenceException at runtime.' }
                }
                if ($target.DeclaringType.FullName -eq 'System.String' -and $target.Name -eq 'get_Chars' -and $parameters.Count -eq 1 -and $parameters[0].ParameterType.FullName -eq 'System.Int32' -and $target.ReturnType.FullName -eq 'System.Char') {
                    if ($stack.Count -lt 2) { throw 'Malformed IL: evaluation stack underflow at String.Chars.' }
                    $index = $stack[$stack.Count - 1]; $stack.RemoveAt($stack.Count - 1)
                    $receiver = $stack[$stack.Count - 1]; $stack.RemoveAt($stack.Count - 1)
                    if ($receiver.Kind -notin @('String','DynamicString') -or $index.Kind -notin @('Int32','DynamicInt32')) { throw 'Unsupported IL: String.Chars requires a supported string and Int32 index.' }
                    if ($receiver.Kind -eq 'String' -and $index.Kind -eq 'Int32') {
                        if ($index.Value -lt 0 -or $index.Value -ge ([string]$receiver.Value).Length) { throw 'Unsupported IL: constant String.Chars index is out of range.' }
                        $stack.Add([pscustomobject]@{ Kind = 'Int32'; Value = [int][char]([string]$receiver.Value[[int]$index.Value]) })
                    } else {
                        $receiverExpression = Get-DirectValueExpression $receiver
                        $indexExpression = Get-DirectValueExpression $index
                        $stack.Add([pscustomobject]@{ Kind = 'DynamicInt32'; Value = "(Get-TranslatedStringCharacter -Value ([string]($receiverExpression)) -Index ([int]($indexExpression)))" })
                    }
                    continue
                }
                if ($target.DeclaringType.FullName -eq 'System.String' -and $target.Name -eq 'ToCharArray' -and $parameters.Count -eq 0 -and $target.ReturnType.FullName -eq 'System.Char[]') {
                    if ($stack.Count -eq 0) { throw 'Malformed IL: evaluation stack underflow at String.ToCharArray.' }
                    $receiver = $stack[$stack.Count - 1]; $stack.RemoveAt($stack.Count - 1)
                    if ($receiver.Kind -notin @('String','DynamicString')) { throw 'Unsupported IL: String.ToCharArray requires a supported string.' }
                    if ($receiver.Kind -eq 'String') {
                        $stack.Add([pscustomobject]@{ Kind = 'CharArray'; Value = ([string]$receiver.Value).ToCharArray() })
                    } else {
                        $receiverExpression = Get-DirectValueExpression $receiver
                        $temporaryName = '$script:TranslatedTemporary{0}' -f $nextTemporary
                        $nextTemporary++
                        $output.Add("$temporaryName = ([string]($receiverExpression)).ToCharArray()")
                        $stack.Add([pscustomobject]@{ Kind = 'DynamicCharArray'; Value = $temporaryName })
                    }
                    continue
                }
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
                if ($target.DeclaringType.FullName -eq 'System.String' -and $target.Name -eq 'Equals' -and $parameters.Count -eq 2 -and $parameters[0].ParameterType.FullName -eq 'System.String' -and $parameters[1].ParameterType.FullName -eq 'System.StringComparison' -and $target.ReturnType.FullName -eq 'System.Boolean') {
                    if ($stack.Count -lt 3) { throw 'Malformed IL: evaluation stack underflow at String.Equals instance call.' }
                    $mode = $stack[$stack.Count - 1]; $stack.RemoveAt($stack.Count - 1)
                    $argument = $stack[$stack.Count - 1]; $stack.RemoveAt($stack.Count - 1)
                    $receiver = $stack[$stack.Count - 1]; $stack.RemoveAt($stack.Count - 1)
                    if ($receiver.Kind -notin @('String','DynamicString') -or $argument.Kind -notin @('String','DynamicString') -or $mode.Kind -notin @('Int32','DynamicInt32')) { throw 'Unsupported IL: String.Equals instance call requires string operands and a StringComparison value.' }
                    $receiverExpression = Get-DirectValueExpression $receiver; $argumentExpression = Get-DirectValueExpression $argument; $modeExpression = Get-DirectValueExpression $mode
                    $stack.Add([pscustomobject]@{ Kind = 'DynamicBoolean'; Value = "[string]::Equals($receiverExpression,$argumentExpression,[StringComparison]($modeExpression))" })
                    continue
                }
                throw ('Unsupported IL virtual call: {0}.{1}.' -f $target.DeclaringType.FullName, $target.Name)
            }
            0x2a { # ret
                if ($pendingPreTestBranches.Count -gt 0) { throw 'Unsupported IL: an unconditional forward branch could not be paired with a runtime loop back edge.' }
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
                        $locals[$index] = Set-DirectLocalValue $stack[$stack.Count - 1] $body.LocalVariables[$index].LocalType.FullName $index $output $runtimeLoopLocals; $stack.RemoveAt($stack.Count - 1)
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

$nativeEmulatorPython = @'
import os
import shutil
import socket
import sys
import ctypes
import struct
import re
from qiling.os.windows import registry

class EmptyRegistry:
    def __init__(self, ql, hivedir):
        self.ql = ql
    def exists(self, *args): return False
    def read(self, *args): return (None, None)
    def write(self, *args): pass
    def create(self, *args): pass
    def delete(self, *args): pass
    def save(self, *args): pass

registry.RegistryManager = EmptyRegistry
from qiling import Qiling
from qiling.const import QL_ARCH, QL_OS, QL_STOP, QL_VERBOSE
from qiling.os.const import BOOL, DWORD, HANDLE, INT, POINTER, UINT, WSTRING
from qiling.os.windows.api import LPDWORD, LPVOID, LPWSTR, ULONG, ULONGLONG, SIZE_T
from qiling.os.windows.const import STD_ERROR_HANDLE, STD_OUTPUT_HANDLE
from qiling.os.windows.fncc import CDECL, STDCALL, winsdkapi
from unicorn import UC_HOOK_INSN_INVALID, UC_HOOK_MEM_INVALID
from unicorn import x86_const as unicorn_x86
from capstone import Cs, CS_ARCH_X86, CS_MODE_32, CS_MODE_64
from capstone.x86_const import X86_OP_REG, X86_OP_MEM, X86_OP_IMM

target = sys.argv[1]
rootfs = sys.argv[2]
arch = QL_ARCH.X8664 if sys.argv[3] == 'x64' else QL_ARCH.X86
host_system_dir = sys.argv[4]
source_dir = sys.argv[5]
original_filename = os.path.basename(sys.argv[6]) if len(sys.argv) > 6 else ''
ui_language = sys.argv[7] if len(sys.argv) > 7 else 'en-US'
program_args = sys.argv[8:]
guest_system_dir = os.path.join(rootfs, 'Windows', 'System32')
guest_program_dir = os.path.dirname(target)
os.makedirs(guest_system_dir, exist_ok=True)

import pefile

def read_host_api_set_map():
    if ctypes.sizeof(ctypes.c_void_p) != 8:
        return {}
    class PROCESS_BASIC_INFORMATION(ctypes.Structure):
        _fields_ = [('Reserved1', ctypes.c_void_p),
                    ('PebBaseAddress', ctypes.c_void_p),
                    ('Reserved2', ctypes.c_void_p * 2),
                    ('UniqueProcessId', ctypes.c_size_t),
                    ('Reserved3', ctypes.c_void_p)]
    ntdll = ctypes.WinDLL('ntdll')
    query_process = ntdll.NtQueryInformationProcess
    query_process.argtypes = [ctypes.c_void_p, ctypes.c_ulong, ctypes.c_void_p,
                              ctypes.c_ulong, ctypes.c_void_p]
    query_process.restype = ctypes.c_long
    basic_info = PROCESS_BASIC_INFORMATION()
    status = query_process(ctypes.windll.kernel32.GetCurrentProcess(), 0,
                           ctypes.byref(basic_info), ctypes.sizeof(basic_info), None)
    if status != 0 or not basic_info.PebBaseAddress:
        return {}
    api_map_pointer = struct.unpack('<Q', ctypes.string_at(basic_info.PebBaseAddress + 0x68, 8))[0]
    version, size, flags, count, entries_offset, hashes_offset, hash_factor = struct.unpack(
        '<7I', ctypes.string_at(api_map_pointer, 28))
    if version != 6 or size < 28 or count > 100000 or entries_offset > size:
        return {}
    api_map = ctypes.string_at(api_map_pointer, size)
    resolved = {}
    for index in range(count):
        entry_offset = entries_offset + index * 24
        if entry_offset + 24 > size:
            break
        entry_flags, name_offset, name_length, hashed_length, value_offset, value_count = struct.unpack_from(
            '<6I', api_map, entry_offset)
        if name_offset + name_length > size or value_offset + value_count * 20 > size:
            continue
        contract = api_map[name_offset:name_offset + name_length].decode('utf-16le', errors='ignore').casefold()
        default_host = None
        fallback_host = None
        for value_index in range(value_count):
            value_entry = value_offset + value_index * 20
            value_flags, alias_offset, alias_length, host_offset, host_length = struct.unpack_from(
                '<5I', api_map, value_entry)
            if host_offset + host_length > size or not host_length:
                continue
            host = api_map[host_offset:host_offset + host_length].decode('utf-16le', errors='ignore')
            if not fallback_host:
                fallback_host = host
            if not alias_length:
                default_host = host
                break
        host = default_host or fallback_host
        if contract and host:
            if not host.casefold().endswith('.dll'):
                host += '.dll'
            resolved[contract + '.dll'] = host
    return resolved

api_set_hosts = read_host_api_set_map()

def resolve_api_set_host(imported_dll):
    contract = imported_dll.casefold()
    host = api_set_hosts.get(contract)
    if host:
        return host
    contract_name = contract[:-4] if contract.endswith('.dll') else contract
    family = re.sub(r'-l[0-9]+(?:-[0-9]+)*$', '', contract_name)
    family_hosts = [mapped_host for known_contract, mapped_host in api_set_hosts.items()
                    if re.sub(r'-l[0-9]+(?:-[0-9]+)*$', '', known_contract[:-4]) == family]
    if family_hosts:
        return family_hosts[0]
    return None

pending = [target]
pending.extend(os.path.join(host_system_dir, name) for name in
               ('ntdll.dll', 'kernel32.dll', 'kernelbase.dll', 'ucrtbase.dll', 'mscoree.dll'))
seen = set()
while pending:
    candidate = pending.pop()
    key = os.path.basename(candidate).lower()
    if key == 'aiprompts.txt' or '(m)' in key:
        continue
    if key in seen:
        continue
    seen.add(key)

    source = candidate if os.path.isfile(candidate) else None
    if source is None:
        for folder in (source_dir, host_system_dir):
            probe = os.path.join(folder, key)
            if os.path.isfile(probe):
                source = probe
                break
    if source is None:
        continue

    source_path = os.path.abspath(source).lower()
    target_path = os.path.abspath(target).lower()
    host_dir = os.path.abspath(host_system_dir).lower()
    source_folder = os.path.abspath(source_dir).lower()
    if source_path == target_path or (os.path.dirname(source_path) == source_folder and source_folder != host_dir):
        destination_dir = guest_program_dir
    else:
        destination_dir = guest_system_dir
    destination = os.path.join(destination_dir, os.path.basename(source))
    if os.path.abspath(source).lower() != os.path.abspath(destination).lower():
        shutil.copy2(source, destination)

    try:
        image = pefile.PE(source, fast_load=True)
        image.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY['IMAGE_DIRECTORY_ENTRY_IMPORT']])
        if hasattr(image, 'DIRECTORY_ENTRY_IMPORT'):
            for entry in image.DIRECTORY_ENTRY_IMPORT:
                imported_dll = entry.dll.decode('ascii', errors='ignore').casefold()
                api_host = resolve_api_set_host(imported_dll)
                if api_host:
                    pending.append(os.path.join(host_system_dir, api_host))
                elif not imported_dll.startswith(('api-ms-win-', 'ext-ms-win-')):
                    pending.append(os.path.join(host_system_dir, imported_dll))
        image.close()
    except Exception:
        pass

from qiling.loader.pe import Process
original_init_imports = Process.init_imports
original_call_dll_entrypoint = Process.call_dll_entrypoint
original_load_dll = Process.load_dll
deferred_dll_entrypoints = []
def init_imports_with_host_api_sets(self, pe, is_driver):
    original_names = []
    original_full_load = None
    if hasattr(pe, 'DIRECTORY_ENTRY_IMPORT'):
        original_full_load = pe.full_load
        pe.full_load()
        for entry in pe.DIRECTORY_ENTRY_IMPORT:
            original_name = entry.dll
            imported_dll = original_name.decode('ascii', errors='ignore').casefold()
            api_host = resolve_api_set_host(imported_dll)
            if api_host:
                entry.dll = api_host.encode('ascii')
                original_names.append((entry, original_name))
                if os.environ.get('EXETOPS1_DEBUG') == '1':
                    print('APISET_RESOLVE %s => %s' % (imported_dll, api_host), file=sys.stderr)
            elif imported_dll.startswith(('api-ms-win-', 'ext-ms-win-')) and os.environ.get('EXETOPS1_DEBUG') == '1':
                print('APISET_UNRESOLVED %s' % imported_dll, file=sys.stderr)
        pe.full_load = lambda: None
    try:
        return original_init_imports(self, pe, is_driver)
    finally:
        if original_full_load:
            pe.full_load = original_full_load
        for entry, original_name in original_names:
            entry.dll = original_name
Process.init_imports = init_imports_with_host_api_sets
def load_dll_with_host_api_sets(self, name, is_driver=False):
    requested_name = os.path.basename(str(name)).casefold()
    api_host = resolve_api_set_host(requested_name)
    if api_host:
        if '(m)' not in api_host.casefold() and api_host.casefold() != 'aiprompts.txt':
            host_path = os.path.join(host_system_dir, api_host)
            guest_path = os.path.join(guest_system_dir, api_host)
            if os.path.isfile(host_path) and not os.path.isfile(guest_path):
                shutil.copy2(host_path, guest_path)
        if os.environ.get('EXETOPS1_DEBUG') == '1':
            print('APISET_LOAD %s => %s' % (requested_name, api_host), file=sys.stderr)
        name = api_host
    return original_load_dll(self, name, is_driver)
Process.load_dll = load_dll_with_host_api_sets
def defer_dll_entrypoint(self, dll, dll_base, dll_len, dll_name):
    deferred_dll_entrypoints.append((self, dll, dll_base, dll_len, dll_name))
Process.call_dll_entrypoint = defer_dll_entrypoint

ql = Qiling([target] + program_args, rootfs=rootfs, ostype=QL_OS.WINDOWS,
            archtype=arch, verbose=QL_VERBOSE.OFF, stop=QL_STOP.EXIT_TRAP)
avx_disassembler = Cs(CS_ARCH_X86, CS_MODE_64 if arch == QL_ARCH.X8664 else CS_MODE_32)
avx_disassembler.detail = True
def emulate_decoder_missing_avx(uc, user_data):
    pc = int(uc.reg_read(unicorn_x86.UC_X86_REG_RIP if arch == QL_ARCH.X8664
                         else unicorn_x86.UC_X86_REG_EIP))
    try:
        raw = bytes(ql.mem.read(pc, 15))
        instruction = next(avx_disassembler.disasm(raw, pc, count=1), None)
        if instruction is None:
            return False
        mnemonic = instruction.mnemonic.lower()
        if mnemonic == 'vinsertf128' and len(instruction.operands) == 4:
            destination, source, lane_source, immediate = instruction.operands
            if (destination.type != X86_OP_REG or source.type != X86_OP_REG
                    or lane_source.type != X86_OP_REG or immediate.type != X86_OP_IMM):
                return False
            dest_name = instruction.reg_name(destination.reg).upper()
            source_name = instruction.reg_name(source.reg).upper()
            lane_name = instruction.reg_name(lane_source.reg).upper()
            dest_reg = getattr(unicorn_x86, 'UC_X86_REG_' + dest_name)
            source_reg = getattr(unicorn_x86, 'UC_X86_REG_' + source_name)
            lane_reg = getattr(unicorn_x86, 'UC_X86_REG_' + lane_name)
            mask128 = (1 << 128) - 1
            result = int(uc.reg_read(source_reg)) & ((1 << 256) - 1)
            selected_lane = int(uc.reg_read(lane_reg)) & mask128
            if int(immediate.imm) & 1:
                selected_lane = (int(uc.reg_read(lane_reg)) >> 128) & mask128
            destination_lane = (int(immediate.imm) >> 1) & 1
            lane_mask = mask128 << (destination_lane * 128)
            result = (result & ~lane_mask) | (selected_lane << (destination_lane * 128))
            uc.reg_write(dest_reg, result)
        elif mnemonic == 'vzeroupper':
            for index in range(16):
                try:
                    ymm = getattr(unicorn_x86, 'UC_X86_REG_YMM%d' % index)
                    uc.reg_write(ymm, int(uc.reg_read(ymm)) & ((1 << 128) - 1))
                except AttributeError:
                    break
        elif mnemonic in ('vmovups', 'vmovaps', 'vmovdqu', 'vmovdqa',
                          'vmovntps', 'vmovntdq') and len(instruction.operands) == 2:
            destination, source = instruction.operands
            width = int(destination.size)
            if width not in (16, 32):
                return False
            if source.type == X86_OP_REG:
                source_reg = getattr(unicorn_x86, 'UC_X86_REG_' + instruction.reg_name(source.reg).upper())
                value = int(uc.reg_read(source_reg)) & ((1 << (width * 8)) - 1)
            elif source.type == X86_OP_MEM:
                mem = source.mem
                base_name = instruction.reg_name(mem.base).upper() if mem.base else ''
                index_name = instruction.reg_name(mem.index).upper() if mem.index else ''
                pc_name = 'RIP' if arch == QL_ARCH.X8664 else 'EIP'
                address = int(mem.disp)
                if mem.base:
                    address += int(uc.reg_read(getattr(unicorn_x86, 'UC_X86_REG_' + base_name)))
                if mem.index:
                    address += int(uc.reg_read(getattr(unicorn_x86, 'UC_X86_REG_' + index_name))) * int(mem.scale)
                if base_name == pc_name:
                    address += instruction.address + instruction.size - int(uc.reg_read(getattr(unicorn_x86, 'UC_X86_REG_' + pc_name)))
                value = int.from_bytes(bytes(uc.mem_read(address, width)), 'little')
            else:
                return False
            if destination.type == X86_OP_REG:
                dest_name = instruction.reg_name(destination.reg).upper()
                dest_reg = getattr(unicorn_x86, 'UC_X86_REG_' + dest_name)
                uc.reg_write(dest_reg, value)
                if width == 16 and dest_name.startswith('XMM'):
                    upper_name = 'YMM' + dest_name[3:]
                    upper_reg = getattr(unicorn_x86, 'UC_X86_REG_' + upper_name, None)
                    if upper_reg is not None:
                        uc.reg_write(upper_reg, value)
            elif destination.type == X86_OP_MEM:
                mem = destination.mem
                base_name = instruction.reg_name(mem.base).upper() if mem.base else ''
                index_name = instruction.reg_name(mem.index).upper() if mem.index else ''
                pc_name = 'RIP' if arch == QL_ARCH.X8664 else 'EIP'
                address = int(mem.disp)
                if mem.base:
                    address += int(uc.reg_read(getattr(unicorn_x86, 'UC_X86_REG_' + base_name)))
                if mem.index:
                    address += int(uc.reg_read(getattr(unicorn_x86, 'UC_X86_REG_' + index_name))) * int(mem.scale)
                if base_name == pc_name:
                    address += instruction.address + instruction.size - int(uc.reg_read(getattr(unicorn_x86, 'UC_X86_REG_' + pc_name)))
                uc.mem_write(address, value.to_bytes(width, 'little'))
            else:
                return False
        else:
            return False
        pc_reg = unicorn_x86.UC_X86_REG_RIP if arch == QL_ARCH.X8664 else unicorn_x86.UC_X86_REG_EIP
        uc.reg_write(pc_reg, pc + instruction.size)
        if os.environ.get('EXETOPS1_DEBUG') == '1':
            print('AVX_EMULATED %s at 0x%x' % (mnemonic, pc), file=sys.stderr)
        return True
    except Exception as error:
        if os.environ.get('EXETOPS1_DEBUG') == '1':
            print('AVX_EMULATION_SKIPPED at 0x%x: %s' % (pc, error), file=sys.stderr)
        return False
ql.uc.hook_add(UC_HOOK_INSN_INVALID, emulate_decoder_missing_avx)
def report_invalid_guest_memory(uc, access, address, size, value, user_data):
    if os.environ.get('EXETOPS1_DEBUG') == '1':
        pc_reg = unicorn_x86.UC_X86_REG_RIP if arch == QL_ARCH.X8664 else unicorn_x86.UC_X86_REG_EIP
        names = ('RAX', 'RBX', 'RCX', 'RDX', 'RSI', 'RDI', 'RSP', 'RBP') if arch == QL_ARCH.X8664 else ('EAX', 'EBX', 'ECX', 'EDX', 'ESI', 'EDI', 'ESP', 'EBP')
        registers = {name: '0x%x' % int(uc.reg_read(getattr(unicorn_x86, 'UC_X86_REG_' + name))) for name in names}
        print('INVALID_GUEST_MEMORY access=%d address=0x%x size=%d pc=0x%x regs=%r' %
              (access, address, size, int(uc.reg_read(pc_reg)), registers), file=sys.stderr)
    return False
ql.uc.hook_add(UC_HOOK_MEM_INVALID, report_invalid_guest_memory)
host_username = os.environ.get('USERNAME') or str(ql.os.username)
host_domain = os.environ.get('USERDOMAIN') or socket.gethostname()
try:
    ql.os.profile['USER']['username'] = host_username
    ql.os.username = host_username
except Exception:
    pass
@winsdkapi(cc=STDCALL, params={'uExitCode': UINT})
def emulate_exit_process(ql, address, params):
    ql.os.exit_code = params['uExitCode']
    ql.emu_stop()
ql.os.set_api('ExitProcess', emulate_exit_process)
@winsdkapi(cc=CDECL, params={'status': INT})
def emulate_crt_exit(ql, address, params):
    ql.os.exit_code = int(params['status']) & 0xff
    ql.emu_stop()
    return None
for exit_api in ('exit', '_exit', '_Exit', 'quick_exit'):
    ql.os.set_api(exit_api, emulate_crt_exit)
@winsdkapi(cc=STDCALL, params={'hProcess': HANDLE, 'uExitCode': UINT})
def emulate_terminate_process(ql, address, params):
    ql.os.exit_code = int(params['uExitCode']) & 0xff
    ql.emu_stop()
    return 1
ql.os.set_api('TerminateProcess', emulate_terminate_process)
def verify_guest_windows_version(ql, version_info, type_mask, condition_mask):
    version_info = int(version_info)
    type_mask = int(type_mask) & 0xffffffff
    condition_mask = int(condition_mask) & 0xffffffffffffffff
    os_section = 'OS64' if ql.arch.pointersize == 8 else 'OS32'
    try:
        profile = ql.os.profile
        current = {
            1: int(profile.getint(os_section, 'minorVersion', fallback=0)),
            2: int(profile.getint(os_section, 'majorVersion', fallback=10)),
            3: int(profile.getint(os_section, 'buildNumber', fallback=22621)),
            4: 2,
            5: int(profile.getint(os_section, 'VER_SERVICEPACKMINOR', fallback=0)),
            6: int(profile.getint(os_section, 'VER_SERVICEPACKMAJOR', fallback=0)),
            7: int(profile.getint(os_section, 'suiteMask', fallback=0)),
            8: int(profile.getint(os_section, 'productType', fallback=1)),
        }
        offsets = {1: (8, 4), 2: (4, 4), 3: (12, 4), 4: (16, 4),
                   5: (278, 2), 6: (276, 2), 7: (280, 2), 8: (282, 1)}
        version_fields = set()
        major_requested = bool(type_mask & (1 << 1))
        minor_requested = bool(type_mask & (1 << 0))
        major_condition = (condition_mask >> 3) & 7
        minor_condition = condition_mask & 7
        if major_requested and minor_requested and major_condition == minor_condition:
            requested_major = ql.mem.read_ptr(version_info + offsets[2][0], offsets[2][1])
            requested_minor = ql.mem.read_ptr(version_info + offsets[1][0], offsets[1][1])
            actual_version = (current[2], current[1])
            requested_version = (requested_major, requested_minor)
            if major_condition == 1:
                version_matches = actual_version == requested_version
            elif major_condition == 2:
                version_matches = actual_version > requested_version
            elif major_condition == 3:
                version_matches = actual_version >= requested_version
            elif major_condition == 4:
                version_matches = actual_version < requested_version
            elif major_condition == 5:
                version_matches = actual_version <= requested_version
            else:
                version_matches = False
            if os.environ.get('EXETOPS1_DEBUG') == '1':
                print('VERSION_PAIR requested=%d.%d actual=%d.%d condition=%d match=%s' %
                      (requested_major, requested_minor, current[2], current[1],
                       major_condition, version_matches), file=sys.stderr)
            if not version_matches:
                return False
            version_fields = {1, 2}
        for field_bit, (offset, width) in offsets.items():
            if not (type_mask & (1 << (field_bit - 1))):
                continue
            if field_bit in version_fields:
                continue
            requested = ql.mem.read_ptr(version_info + offset, width)
            condition = (condition_mask >> ((field_bit - 1) * 3)) & 7
            actual = current[field_bit]
            if condition == 1:
                matches = actual == requested
            elif condition == 2:
                matches = actual > requested
            elif condition == 3:
                matches = actual >= requested
            elif condition == 4:
                matches = actual < requested
            elif condition == 5:
                matches = actual <= requested
            elif condition == 6:
                matches = (actual & requested) == requested
            elif condition == 7:
                matches = (actual & requested) != 0
            else:
                if os.environ.get('EXETOPS1_DEBUG') == '1':
                    print('VERSION_CHECK_INVALID bit=%d type=0x%x mask=0x%x requested=%d actual=%d' %
                          (field_bit, type_mask, condition_mask, requested, actual), file=sys.stderr)
                return False
            if os.environ.get('EXETOPS1_DEBUG') == '1':
                print('VERSION_CHECK bit=%d requested=%d actual=%d condition=%d match=%s' %
                      (field_bit, requested, actual, condition, matches), file=sys.stderr)
            if not matches:
                return False
        return True
    except Exception:
        return False
@winsdkapi(cc=STDCALL, params={
    'VersionInfo': LPVOID, 'TypeMask': ULONG, 'ConditionMask': ULONGLONG
})
def emulate_rtl_verify_version_info(ql, address, params):
    if verify_guest_windows_version(ql, params['VersionInfo'], params['TypeMask'], params['ConditionMask']):
        return 0
    return 0xC0000059
ql.os.set_api('RtlVerifyVersionInfo', emulate_rtl_verify_version_info)
@winsdkapi(cc=STDCALL, params={
    'lpVersionInformation': LPVOID, 'dwTypeMask': DWORD, 'dwlConditionMask': ULONGLONG
})
def emulate_verify_version_info_w(ql, address, params):
    if verify_guest_windows_version(ql, params['lpVersionInformation'], params['dwTypeMask'], params['dwlConditionMask']):
        return 1
    ql.os.last_error = 1150
    return 0
ql.os.set_api('VerifyVersionInfoW', emulate_verify_version_info_w)
@winsdkapi(cc=STDCALL, params={'name': LPWSTR, 'namelen': INT})
def emulate_gethostname(ql, address, params):
    name = params['name']
    namelen = params['namelen']
    encoded = (socket.gethostname() + chr(0)).encode('utf-16le')
    if not name or namelen < len(encoded) // 2:
        ql.os.last_error = 10014
        return -1
    ql.mem.write(name, encoded)
    return 0
ql.os.set_api('GetHostNameW', emulate_gethostname)
@winsdkapi(cc=CDECL, params={'stream': POINTER, 'format': WSTRING})
def emulate_fwprintf(ql, address, params):
    format_string = params['format'] or ''
    args = ql.os.fcall.readEllipsis(params.values())
    count, update_args = ql.os.utils.printf(format_string, args, wstring=True)
    update_args(params)
    return count
ql.os.set_api('fwprintf', emulate_fwprintf)
@winsdkapi(cc=CDECL, params={'fd': INT, 'buffer': POINTER, 'count': UINT})
def emulate_crt_write(ql, address, params):
    fd = params['fd']
    count = params['count']
    if fd not in (1, 2) or not params['buffer']:
        return -1
    data = ql.mem.read(params['buffer'], count)
    stream = ql.os.stdout if fd == 1 else ql.os.stderr
    stream.write(bytes(data))
    host_stream = sys.stdout if fd == 1 else sys.stderr
    host_stream.buffer.write(bytes(data))
    host_stream.flush()
    return count
ql.os.set_api('_write', emulate_crt_write)
crt_file_size = 48 if ql.arch.pointersize == 8 else 32
crt_iob_table = ql.os.heap.alloc(crt_file_size * 3)
crt_file_offset = 28 if ql.arch.pointersize == 8 else 16
crt_flag_offset = 24 if ql.arch.pointersize == 8 else 12
for crt_fd in range(3):
    crt_stream = crt_iob_table + crt_fd * crt_file_size
    ql.mem.write_ptr(crt_stream, 0, ql.arch.pointersize)
    ql.mem.write_ptr(crt_stream + ql.arch.pointersize, 0, 4)
    ql.mem.write_ptr(crt_stream + ql.arch.pointersize * 2, 0, ql.arch.pointersize)
    ql.mem.write_ptr(crt_stream + crt_flag_offset, 1 if crt_fd == 0 else 2, 4)
    ql.mem.write_ptr(crt_stream + crt_file_offset, crt_fd, 4)
@winsdkapi(cc=CDECL, params={'stream': POINTER})
def emulate_crt_fileno(ql, address, params):
    stream_offset = int(params['stream']) - crt_iob_table
    if stream_offset < 0 or stream_offset % crt_file_size or stream_offset // crt_file_size > 2:
        return -1
    return stream_offset // crt_file_size
ql.os.set_api('_fileno', emulate_crt_fileno)
@winsdkapi(cc=CDECL, params={'fd': INT})
def emulate_crt_get_osfhandle(ql, address, params):
    if params['fd'] == 0:
        return 0xfffffff6
    return STD_ERROR_HANDLE if params['fd'] == 2 else STD_OUTPUT_HANDLE
ql.os.set_api('_get_osfhandle', emulate_crt_get_osfhandle)
@winsdkapi(cc=STDCALL, params={'hFile': HANDLE})
def emulate_get_file_type(ql, address, params):
    handle_value = int(params['hFile']) & 0xffffffff
    if handle_value in (0xfffffff6, STD_OUTPUT_HANDLE, STD_ERROR_HANDLE):
        return 2
    handle = ql.os.handle_manager.get(params['hFile'])
    if handle is None:
        ql.os.last_error = 6
        return 0
    return 1
ql.os.set_api('GetFileType', emulate_get_file_type)
@winsdkapi(cc=STDCALL, params={'hConsoleHandle': HANDLE, 'lpMode': LPDWORD})
def emulate_get_console_mode(ql, address, params):
    handle_value = int(params['hConsoleHandle']) & 0xffffffff
    if handle_value not in (0xfffffff6, STD_OUTPUT_HANDLE, STD_ERROR_HANDLE):
        ql.os.last_error = 6
        return 0
    if params['lpMode']:
        ql.mem.write_ptr(params['lpMode'], 7, 4)
    return 1
ql.os.set_api('GetConsoleMode', emulate_get_console_mode)
@winsdkapi(cc=CDECL, params={'fd': INT, 'mode': INT})
def emulate_crt_setmode(ql, address, params):
    return 0
ql.os.set_api('_setmode', emulate_crt_setmode)
@winsdkapi(cc=CDECL, params={'fd': INT})
def emulate_crt_isatty(ql, address, params):
    return 1 if params['fd'] in (0, 1, 2) else 0
ql.os.set_api('_isatty', emulate_crt_isatty)
@winsdkapi(cc=CDECL, params={'stream': POINTER})
def emulate_crt_fflush(ql, address, params):
    return 0
ql.os.set_api('fflush', emulate_crt_fflush)
@winsdkapi(cc=CDECL, params={'locknum': INT})
def emulate_crt_lock(ql, address, params):
    return 0
ql.os.set_api('_lock', emulate_crt_lock)
ql.os.set_api('_unlock', emulate_crt_lock)
@winsdkapi(cc=CDECL, params={'codepage': INT})
def emulate_crt_setmbcp(ql, address, params):
    return 0
ql.os.set_api('_setmbcp', emulate_crt_setmbcp)
@winsdkapi(cc=CDECL, params={})
def emulate_crt_iob_func(ql, address, params):
    return crt_iob_table
ql.os.set_api('__iob_func', emulate_crt_iob_func)
@winsdkapi(cc=STDCALL, params={
    'hConsoleOutput': HANDLE,
    'lpBuffer': LPVOID,
    'nNumberOfCharsToWrite': DWORD,
    'lpNumberOfCharsWritten': LPDWORD,
    'lpReserved': LPVOID
})
def emulate_write_console_w(ql, address, params):
    handle = int(params['hConsoleOutput']) & 0xffffffff
    if handle not in (STD_OUTPUT_HANDLE, STD_ERROR_HANDLE) or not params['lpBuffer']:
        ql.os.last_error = 6
        return 0
    count = max(0, min(int(params['nNumberOfCharsToWrite']), 1024 * 1024))
    data = ql.mem.read(params['lpBuffer'], count * 2)
    text = data.decode('utf-16le', errors='replace')
    if os.environ.get('EXETOPS1_DEBUG') == '1':
        print('CONSOLE_WRITE handle=0x%x count=%d text=%r' % (handle, count, text), file=sys.stderr)
    stream = ql.os.stdout if handle == STD_OUTPUT_HANDLE else ql.os.stderr
    stream.write(text.encode('utf-8'))
    host_stream = sys.stdout if handle == STD_OUTPUT_HANDLE else sys.stderr
    host_stream.write(text)
    host_stream.flush()
    if params['lpNumberOfCharsWritten']:
        ql.mem.write_ptr(params['lpNumberOfCharsWritten'], count, 4)
    return 1
ql.os.set_api('WriteConsoleW', emulate_write_console_w)
@winsdkapi(cc=STDCALL, params={
    'hFile': HANDLE,
    'lpBuffer': LPVOID,
    'nNumberOfBytesToWrite': DWORD,
    'lpNumberOfBytesWritten': LPDWORD,
    'lpOverlapped': LPVOID
})
def emulate_write_file(ql, address, params):
    raw_handle = int(params['hFile']) & 0xffffffff
    buffer = params['lpBuffer']
    count = max(0, min(int(params['nNumberOfBytesToWrite']), 16 * 1024 * 1024))
    if not buffer and count:
        ql.os.last_error = 998
        return 0
    data = bytes(ql.mem.read(buffer, count)) if count else b''
    if raw_handle in (STD_OUTPUT_HANDLE, STD_ERROR_HANDLE):
        stream = ql.os.stdout if raw_handle == STD_OUTPUT_HANDLE else ql.os.stderr
        stream.write(data)
        host_stream = sys.stdout if raw_handle == STD_OUTPUT_HANDLE else sys.stderr
        host_stream.buffer.write(data)
        host_stream.flush()
        if ql.os.stats:
            ql.os.stats.log_string(data.decode('utf-8', errors='replace'))
        written = count
    else:
        handle = ql.os.handle_manager.get(params['hFile'])
        if handle is None:
            ql.os.last_error = 6
            return 0
        written = handle.obj.write(data)
    if params['lpNumberOfBytesWritten']:
        ql.mem.write_ptr(params['lpNumberOfBytesWritten'], written, 4)
    return 1
ql.os.set_api('WriteFile', emulate_write_file)
@winsdkapi(cc=STDCALL, params={
    'dwFlags': DWORD,
    'lpSource': LPVOID,
    'dwMessageId': DWORD,
    'dwLanguageId': DWORD,
    'lpBuffer': LPWSTR,
    'nSize': DWORD,
    'Arguments': LPVOID
})
def emulate_format_message_w(ql, address, params):
    flags = int(params['dwFlags'])
    allocated = bool(flags & 0x100)
    capacity = max(1, min(int(params['nSize']), 65536))
    output = ''
    if os.environ.get('EXETOPS1_DEBUG') == '1':
        print('HOOK FormatMessageW flags=0x%x message=0x%x source=0x%x size=%d' %
              (flags, int(params['dwMessageId']), int(params['lpSource'] or 0), int(params['nSize'])), file=sys.stderr)
    if flags & 0x400:
        source = params['lpSource']
        if not source:
            ql.os.last_error = 87
            return 0
        output = ql.os.utils.read_wstring(source)
    elif flags & 0x1000:
        capacity = max(capacity, 2048 if allocated else capacity)
        native_buffer = ctypes.create_unicode_buffer(capacity)
        native_format_message = ctypes.WinDLL('kernel32', use_last_error=True).FormatMessageW
        native_format_message.argtypes = [ctypes.c_uint32, ctypes.c_void_p, ctypes.c_uint32,
                                          ctypes.c_uint32, ctypes.c_wchar_p, ctypes.c_uint32, ctypes.c_void_p]
        native_format_message.restype = ctypes.c_uint32
        native_flags = (flags & ~0x100) | 0x200
        written = native_format_message(native_flags, None, int(params['dwMessageId']),
                                        int(params['dwLanguageId']), native_buffer, capacity, None)
        if not written:
            ql.os.last_error = ctypes.get_last_error() or 317
            return 0
        output = native_buffer.value
    elif flags & 0x800:
        capacity = max(capacity, 2048 if allocated else capacity)
        source_handle = int(params['lpSource']) if params['lpSource'] else 0
        image = ql.loader.find_containing_image(source_handle) if source_handle else None
        if image is None:
            ql.os.last_error = 317
            return 0
        load_library = ctypes.WinDLL('kernel32', use_last_error=True).LoadLibraryExW
        load_library.argtypes = [ctypes.c_wchar_p, ctypes.c_void_p, ctypes.c_uint32]
        load_library.restype = ctypes.c_void_p
        module = load_library(image.path, None, 0x2)
        if not module:
            ql.os.last_error = ctypes.get_last_error() or 126
            return 0
        try:
            native_buffer = ctypes.create_unicode_buffer(capacity)
            native_format_message = ctypes.WinDLL('kernel32', use_last_error=True).FormatMessageW
            native_format_message.argtypes = [ctypes.c_uint32, ctypes.c_void_p, ctypes.c_uint32,
                                              ctypes.c_uint32, ctypes.c_wchar_p, ctypes.c_uint32, ctypes.c_void_p]
            native_format_message.restype = ctypes.c_uint32
            native_flags = (flags & ~0x100) | 0x200
            written = native_format_message(native_flags, module, int(params['dwMessageId']),
                                            int(params['dwLanguageId']), native_buffer, capacity, None)
            if not written:
                ql.os.last_error = ctypes.get_last_error() or 317
                return 0
            output = native_buffer.value
        finally:
            free_library = ctypes.WinDLL('kernel32').FreeLibrary
            free_library.argtypes = [ctypes.c_void_p]
            free_library.restype = ctypes.c_int
            free_library(module)
    else:
        ql.os.last_error = 317
        return 0
    if os.environ.get('EXETOPS1_DEBUG') == '1':
        print('HOOK FormatMessageW result=' + repr(output), file=sys.stderr)
    output = output[:max(0, capacity - 1)]
    if allocated:
        guest_buffer = ql.os.heap.alloc((len(output) + 1) * 2)
        ql.mem.write(guest_buffer, (output + chr(0)).encode('utf-16le'))
        if not params['lpBuffer']:
            ql.os.last_error = 87
            return 0
        ql.mem.write_ptr(params['lpBuffer'], guest_buffer, ql.arch.pointersize)
    elif params['lpBuffer']:
        ql.mem.write(params['lpBuffer'], (output + chr(0)).encode('utf-16le'))
    else:
        ql.os.last_error = 87
        return 0
    return len(output)
ql.os.set_api('FormatMessageW', emulate_format_message_w)
@winsdkapi(cc=STDCALL, params={'hHeap': HANDLE, 'dwFlags': DWORD, 'lpMem': LPVOID})
def emulate_heap_validate(ql, address, params):
    return 1
ql.os.set_api('HeapValidate', emulate_heap_validate)
@winsdkapi(cc=STDCALL, params={'HeapHandle': HANDLE, 'Flags': ULONG, 'BaseAddress': LPVOID})
def emulate_rtl_validate_heap(ql, address, params):
    return 1
ql.os.set_api('RtlValidateHeap', emulate_rtl_validate_heap)
@winsdkapi(cc=STDCALL, params={})
def emulate_service_session_id(ql, address, params):
    return 0
ql.os.set_api('RtlGetCurrentServiceSessionId', emulate_service_session_id)
def read_pe_string_resource(ql, module_handle, string_id):
    try:
        image = ql.loader.find_containing_image(int(module_handle)) if module_handle else None
        if image is None:
            image = ql.loader.images[0] if ql.loader.images else None
        if image is None:
            return None
        def read_string_from_path(path):
            pe = pefile.PE(path, fast_load=False)
            try:
                resources = getattr(pe, 'DIRECTORY_ENTRY_RESOURCE', None)
                if resources is None:
                    return None
                block_id = (int(string_id) >> 4) + 1
                slot = int(string_id) & 15
                for type_entry in resources.entries:
                    if type_entry.id != 6 or not type_entry.directory:
                        continue
                    for block_entry in type_entry.directory.entries:
                        if block_entry.id != block_id or not block_entry.directory:
                            continue
                        for language_entry in block_entry.directory.entries:
                            data_entry = language_entry.data.struct
                            raw = pe.get_data(data_entry.OffsetToData, data_entry.Size)
                            offset = 0
                            for index in range(16):
                                if offset + 2 > len(raw):
                                    return None
                                length = int.from_bytes(raw[offset:offset + 2], 'little')
                                offset += 2
                                size = length * 2
                                if offset + size > len(raw):
                                    return None
                                if index == slot:
                                    return raw[offset:offset + size].decode('utf-16le', errors='replace')
                                offset += size
            finally:
                pe.close()
            return None
        image_path = os.path.abspath(image.path)
        value = read_string_from_path(image_path)
        if value is not None:
            return value
        resource_names = []
        for name in (os.path.basename(image_path), original_filename):
            if name and name.casefold() not in [n.casefold() for n in resource_names]:
                resource_names.append(name)
        languages = []
        for language in (ui_language, ui_language.split('-')[0], 'en-US', 'en'):
            if language and language.casefold() not in [n.casefold() for n in languages]:
                languages.append(language)
        resource_paths = []
        for directory in (source_dir, host_system_dir):
            if not directory:
                continue
            for resource_name in resource_names:
                for language in languages:
                    resource_paths.append(os.path.join(directory, language, resource_name + '.mui'))
                resource_paths.append(os.path.join(directory, resource_name + '.mui'))
        for resource_path in resource_paths:
            normalized_path = os.path.abspath(resource_path)
            if '(m)' in normalized_path.casefold() or os.path.basename(normalized_path).casefold() == 'aiprompts.txt':
                continue
            if not os.path.isfile(normalized_path):
                continue
            try:
                value = read_string_from_path(normalized_path)
                if value is not None:
                    if os.environ.get('EXETOPS1_DEBUG') == '1':
                        print('STRING_RESOURCE_MUI %s id=%d' %
                              (normalized_path, int(string_id)), file=sys.stderr)
                    return value
            except Exception:
                pass
    except Exception:
        return None
    return None
@winsdkapi(cc=STDCALL, params={
    'hInstance': HANDLE, 'uID': UINT, 'lpBuffer': LPWSTR, 'cchBufferMax': INT
})
def emulate_load_string_w(ql, address, params):
    value = read_pe_string_resource(ql, params['hInstance'], params['uID'])
    if value is None:
        if os.environ.get('EXETOPS1_DEBUG') == '1':
            print('STRING_RESOURCE_MISSING module=0x%x id=%d' %
                  (int(params['hInstance']), int(params['uID'])), file=sys.stderr)
        ql.os.last_error = 1813
        return 0
    count = max(0, int(params['cchBufferMax']))
    if count and params['lpBuffer']:
        value = value[:max(0, count - 1)]
        ql.mem.write(params['lpBuffer'], (value + chr(0)).encode('utf-16le'))
    return len(value)
ql.os.set_api('LoadStringW', emulate_load_string_w)
@winsdkapi(cc=STDCALL, params={
    'hInstance': HANDLE, 'uID': UINT, 'lpBuffer': LPVOID, 'cchBufferMax': INT
})
def emulate_load_string_a(ql, address, params):
    value = read_pe_string_resource(ql, params['hInstance'], params['uID'])
    if value is None:
        ql.os.last_error = 1813
        return 0
    count = max(0, int(params['cchBufferMax']))
    if count and params['lpBuffer']:
        encoded = value.encode('mbcs', errors='replace')[:max(0, count - 1)]
        ql.mem.write(params['lpBuffer'], encoded + bytes([0]))
        return len(encoded)
    return len(value)
ql.os.set_api('LoadStringA', emulate_load_string_a)
def format_extended_username(name_format):
    if name_format == 2:
        return host_domain + '\\' + host_username
    if name_format in (8,):
        return host_username
    if name_format in (3, 7, 9):
        return host_username
    if name_format == 12:
        return host_domain
    return host_username
def write_extended_username(ql, name_format, buffer, size_pointer, wide):
    value = format_extended_username(int(name_format))
    encoded = (value + chr(0)).encode('utf-16le') if wide else (value + chr(0)).encode('mbcs', errors='replace')
    required = len(encoded) // 2 if wide else len(encoded)
    available = ql.mem.read_ptr(size_pointer, 4) if size_pointer else 0
    if os.environ.get('EXETOPS1_DEBUG') == '1':
        print('HOOK GetUserNameEx name_format=%d available=%d required=%d wide=%s' %
              (int(name_format), available, required, wide), file=sys.stderr)
    if not buffer or available < required:
        if size_pointer:
            ql.mem.write_ptr(size_pointer, required, 4)
        ql.os.last_error = 234
        return 0
    ql.mem.write(buffer, encoded)
    if size_pointer:
        ql.mem.write_ptr(size_pointer, required - 1, 4)
    return 1
@winsdkapi(cc=STDCALL, params={
    'NameFormat': DWORD, 'lpNameBuffer': LPWSTR, 'nSize': LPDWORD
})
def emulate_get_user_name_ex_w(ql, address, params):
    return write_extended_username(ql, params['NameFormat'], params['lpNameBuffer'], params['nSize'], True)
ql.os.set_api('GetUserNameExW', emulate_get_user_name_ex_w)
@winsdkapi(cc=STDCALL, params={
    'NameFormat': DWORD, 'lpNameBuffer': LPVOID, 'nSize': LPDWORD
})
def emulate_get_user_name_ex_a(ql, address, params):
    return write_extended_username(ql, params['NameFormat'], params['lpNameBuffer'], params['nSize'], False)
ql.os.set_api('GetUserNameExA', emulate_get_user_name_ex_a)
errno_storage = ql.os.heap.alloc(4)
ql.mem.write(errno_storage, bytes(4))
@winsdkapi(cc=CDECL, params={
    'buffer': LPWSTR, 'count': SIZE_T, 'format': WSTRING, 'locale': HANDLE, 'arglist': LPVOID
})
def emulate_vsnwprintf_l(ql, address, params):
    buffer = params['buffer']
    capacity = max(0, min(int(params['count']), 1024 * 1024))
    if not buffer or capacity == 0:
        return -1
    format_string = params['format'] or ''
    temporary = ql.os.heap.alloc((capacity + 1) * 2)
    args = ql.os.utils.va_list(params['arglist'])
    count, update_args = ql.os.utils.sprintf(temporary, format_string, args, wstring=True)
    update_args(params)
    copied = min(count, capacity - 1)
    ql.mem.write(buffer, bytes(ql.mem.read(temporary, copied * 2)) + bytes([0, 0]))
    return count if count < capacity else -1
ql.os.set_api('_vsnwprintf_l', emulate_vsnwprintf_l)
@winsdkapi(cc=CDECL, params={})
def emulate_crt_errno(ql, address, params):
    return errno_storage
ql.os.set_api('_errno', emulate_crt_errno)
@winsdkapi(cc=CDECL, params={'table': LPVOID})
def emulate_initialize_onexit_table(ql, address, params):
    table = params['table']
    if table:
        pointer_size = ql.arch.pointersize
        ql.mem.write(table, bytes(pointer_size * 3))
    return 1
ql.os.set_api('_initialize_onexit_table', emulate_initialize_onexit_table)
@winsdkapi(cc=STDCALL, params={'TraceGuid': LPVOID, 'GuidReg': LPVOID, 'EnableCallback': LPVOID, 'EnableContext': LPVOID, 'RegHandle': LPVOID})
def emulate_etw_registration(ql, address, params):
    if params.get('RegHandle'):
        ql.mem.write_ptr(params['RegHandle'], 0, ql.arch.pointersize)
    return 0
ql.os.set_api('EtwRegisterTraceGuidsW', emulate_etw_registration)
@winsdkapi(cc=STDCALL, params={'ProviderId': LPVOID, 'Callback': LPVOID, 'Context': LPVOID, 'RegHandle': LPVOID})
def emulate_etw_notification_register(ql, address, params):
    if params.get('RegHandle'):
        ql.mem.write_ptr(params['RegHandle'], 0, ql.arch.pointersize)
    return 0
ql.os.set_api('EtwNotificationRegister', emulate_etw_notification_register)
@winsdkapi(cc=CDECL, params={'buffer1': LPVOID, 'buffer2': LPVOID, 'count': SIZE_T})
def emulate_memicmp(ql, address, params):
    count = max(0, min(int(params['count']), 1024 * 1024))
    if count == 0:
        return 0
    left = bytes(ql.mem.read(params['buffer1'], count)).lower()
    right = bytes(ql.mem.read(params['buffer2'], count)).lower()
    return (left > right) - (left < right)
ql.os.set_api('_memicmp', emulate_memicmp)
@winsdkapi(cc=STDCALL, params={'LangId': UINT})
def emulate_set_thread_ui_language(ql, address, params):
    return params['LangId'] or 1033
ql.os.set_api('SetThreadUILanguage', emulate_set_thread_ui_language)
@winsdkapi(cc=STDCALL, params={})
def emulate_get_thread_ui_language(ql, address, params):
    return 1033
ql.os.set_api('GetThreadUILanguage', emulate_get_thread_ui_language)
@winsdkapi(cc=STDCALL, params={'CriticalSection': LPVOID})
def emulate_noop_lock(ql, address, params):
    return None
for lock_api in ('RtlEnterCriticalSection', 'RtlLeaveCriticalSection',
                 'RtlAcquireSRWLockExclusive', 'RtlReleaseSRWLockExclusive'):
    ql.os.set_api(lock_api, emulate_noop_lock)
def read_rtl_image_nt_header(ql, base):
    try:
        if not base or ql.mem.read(base, 2) != b'MZ':
            return 0
        nt_offset = int.from_bytes(ql.mem.read(base + 0x3c, 4), 'little')
        if nt_offset < 0x40 or nt_offset > 0x1000000:
            return 0
        if ql.mem.read(base + nt_offset, 4) != b'PE\x00\x00':
            return 0
        return base + nt_offset
    except Exception:
        return 0
@winsdkapi(cc=STDCALL, params={'BaseAddress': LPVOID})
def emulate_rtl_image_nt_header(ql, address, params):
    return read_rtl_image_nt_header(ql, params['BaseAddress'])
ql.os.set_api('RtlImageNtHeader', emulate_rtl_image_nt_header)
@winsdkapi(cc=STDCALL, params={
    'Flags': DWORD, 'BaseAddress': LPVOID, 'Size': SIZE_T, 'OutHeaders': LPVOID
})
def emulate_rtl_image_nt_header_ex(ql, address, params):
    header = read_rtl_image_nt_header(ql, params['BaseAddress'])
    if not header:
        return 0xC000007B
    if params['OutHeaders']:
        ql.mem.write_ptr(params['OutHeaders'], header, ql.arch.pointersize)
    return 0
ql.os.set_api('RtlImageNtHeaderEx', emulate_rtl_image_nt_header_ex)
@winsdkapi(cc=STDCALL, params={'UnicodeString': LPVOID})
def emulate_rtl_free_unicode_string(ql, address, params):
    return None
ql.os.set_api('RtlFreeUnicodeString', emulate_rtl_free_unicode_string)
@winsdkapi(cc=STDCALL, params={'Status': DWORD})
def emulate_rtl_status_to_dos_error(ql, address, params):
    status = int(params['Status']) & 0xffffffff
    return 0 if status == 0 else {0xC0000005: 998, 0xC0000022: 5, 0xC0000008: 6}.get(status, 317)
ql.os.set_api('RtlNtStatusToDosError', emulate_rtl_status_to_dos_error)
@winsdkapi(cc=STDCALL, params={'Flags': DWORD, 'LanguageCount': LPDWORD,
                              'LanguageBuffer': LPWSTR, 'BufferLength': LPDWORD})
def emulate_rtl_get_thread_preferred_ui_languages(ql, address, params):
    languages = 'en-US' + chr(0) + chr(0)
    required = len(languages)
    if params['LanguageCount']:
        ql.mem.write_ptr(params['LanguageCount'], 1, 4)
    capacity = ql.mem.read_ptr(params['BufferLength'], 4) if params['BufferLength'] else 0
    if params['BufferLength']:
        ql.mem.write_ptr(params['BufferLength'], required, 4)
    if params['LanguageBuffer'] and capacity >= required:
        ql.mem.write(params['LanguageBuffer'], languages.encode('utf-16le'))
        return 0
    return 0xC0000023
ql.os.set_api('RtlGetThreadPreferredUILanguages', emulate_rtl_get_thread_preferred_ui_languages)
Process.call_dll_entrypoint = original_call_dll_entrypoint
for loader, dll, dll_base, dll_len, dll_name in deferred_dll_entrypoints:
    try:
        original_call_dll_entrypoint(loader, dll, dll_base, dll_len, dll_name)
    except Exception as error:
        if os.environ.get('EXETOPS1_DEBUG') == '1':
            print('DLLMAIN_FAILED %s: %s: %s' % (dll_name, type(error).__name__, error), file=sys.stderr)
def dump_emulator_api_trace():
    if os.environ.get('EXETOPS1_DEBUG') == '1':
        ordered_calls = []
        for api_name, calls in sorted(ql.os.stats.syscalls.items()):
            print('API_TRACE %s calls=%d last_return=%r' %
                  (api_name, len(calls), calls[-1].get('retval') if calls else None), file=sys.stderr)
            ordered_calls.extend((call.get('position', 0), api_name, call) for call in calls)
        for position, api_name, call in sorted(ordered_calls)[-50:]:
            print('API_LAST %d pc=0x%x ret=0x%x %s retval=%r params=%r' %
                  (position, int(call.get('address', 0)), int(call.get('retaddr', 0)),
                   api_name, call.get('retval'), call.get('params')), file=sys.stderr)
try:
    ql.run(timeout=300000000, count=50000000)
    dump_emulator_api_trace()
except Exception as error:
    dump_emulator_api_trace()
    pc = int(getattr(ql.arch.regs, 'arch_pc', 0))
    print(f'QILING_EMULATION_FAILED at 0x{pc:x}: {type(error).__name__}: {error}', file=sys.stderr)
    if os.environ.get('EXETOPS1_DEBUG') == '1':
        try:
            code_start = max(0, pc - 16)
            print('QILING_PC_BYTES at 0x%x: %s' % (code_start, bytes(ql.mem.read(code_start, 32)).hex()), file=sys.stderr)
        except Exception:
            pass
    sys.exit(1)
sys.exit(int(getattr(ql.os, 'exit_code', 0)) & 0xff)
'@
$nativeEmulatorPythonB64 = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($nativeEmulatorPython))

if (-not $Path -or $Path.Count -eq 0) {
    Write-Host 'Usage: Drag one or more .exe files onto this script.' -ForegroundColor Yellow
    [void](Read-Host 'Press Enter to close')
    exit 1
}

foreach ($inputPath in $Path) {
    try {
        $inputCandidate = [IO.Path]::GetFullPath([string]$inputPath)
        if ($inputCandidate -match '\([Mm]\)' -or [IO.Path]::GetFileName($inputCandidate) -ieq 'aiprompts.txt') {
            throw 'Refusing to inspect a path covered by the local protected-file rules.'
        }
        $resolved = (Resolve-Path -LiteralPath $inputPath).Path
        if ([IO.Path]::GetExtension($resolved) -ine '.exe') { throw 'The input file must have an .exe extension.' }
        $item = Get-Item -LiteralPath $resolved
        if ($item.PSIsContainer) { throw 'The input path is a folder, not an executable file.' }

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
        $nativeEmulationAvailable = $false
        $translationDetails = 'No translation was attempted for this file type.'
        $translatedCommands = @()
        if ($pe.Kind -eq '.NET managed PE') {
            try {
                $translatedCommands = @(Convert-SimpleManagedEntryPoint -AssemblyPath $resolved)
                $translationSucceeded = $true
            $translationDetails = 'Translated supported IL to PowerShell statements: constants, locals including Single and Double scalars and arrays, Char, Char[], String[], Object[], Int32[], Int64[], Boolean[], Byte[], Int16[], UInt16[], and StringComparison, Single.Parse/Double.Parse/UInt16.Parse, floating-point arithmetic and conversions, Int32.Parse and Int32 operations, Int64.Parse and unchecked Int64 arithmetic, bitwise operations, signed and unsigned shifts, comparisons, Math.Abs/Min/Max, Math.Sqrt/Pow/Round/Floor/Ceiling/Truncate/Sin/Cos/Tan/Asin/Acos/Atan/Atan2/Exp/Log/Log10/Sinh/Cosh/Tanh for Double in Main and inlined helpers, forward runtime branches over Int32, Int64, Single, Double, Boolean, or String values, constant-driven bounded loops and runtime while/do-while/for/foreach loops over supported arrays, constant and runtime Main(string[] args) indexing, String.Chars/ToCharArray, String.Concat for string arrays and two-to-four string arguments, String.Join(string, string[]), String.Compare/CompareOrdinal and String.Equals with StringComparison options, String.Format with one to three primitive values or an Object[] argument, and string equality, String.Contains/StartsWith/EndsWith/Replace/IndexOf/LastIndexOf/Substring/Split(char[] and StringSplitOptions), String.IsNullOrEmpty, String.IsNullOrWhiteSpace, String.Length, String.ToUpperInvariant/ToLowerInvariant/Trim/TrimStart/TrimEnd including character lists, Console.ReadLine, Console.Write/WriteLine including Char, Single, Double, UInt16, and one- and two-argument formatting, inlined static helpers using supported primitive including Single, Double, and UInt16, String[], Object[], Int32[], Int64[], Boolean[], Byte[], Int16[], UInt16[], Char[], StringComparison, Single[], and Double[] arguments, array allocation/length/indexing including Single[] and Double[], arithmetic, comparisons, forward conditional branches, switch dispatch, branch-specific helper side effects and return values, Math.Abs/Min/Max, String.Concat/Join/Split and selected instance String methods, Console.Write/WriteLine, and Int32 Main exit codes.'
            } catch {
                $directTranslationError = $_.Exception.Message
                $translationDetails = ('Direct PowerShell translation unavailable: {0}. The source EXE was not started.' -f $directTranslationError)
            }
        }
        elseif ($pe.Kind -eq 'Native PE' -and $pe.Architecture -in @('x86', 'x64')) {
            $nativeEmulationAvailable = $true
            $translationDetails = 'Runs the PE inside the Qiling/Unicorn x86/x64 emulator with Qiling Windows API hooks. Python and Qiling are required. API coverage is finite; this is emulation, not a static PowerShell translation.'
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
            OriginalFilename = $version.OriginalFilename
            AsciiRuns = $asciiCount
            Utf16Runs = $unicodeCount
            TranslationSucceeded = $translationSucceeded
            TranslationDetails = $translationDetails
        }
        $json = $data | ConvertTo-Json -Compress
        $encoded = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($json))
        if ($translationSucceeded) {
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
function Get-TranslatedStringCharacter {
    param([string] $Value, [int] $Index)
    if ($Index -lt 0 -or $Index -ge $Value.Length) {
        throw (New-Object System.IndexOutOfRangeException)
    }
    return [int][char]$Value[$Index]
}
function Get-TranslatedStringArrayLength {
    param([string[]] $Array)
    if ($null -eq $Array) { throw (New-Object System.NullReferenceException) }
    return $Array.Length
}
function Get-TranslatedStringArrayItem {
    param([string[]] $Array, [int] $Index)
    if ($null -eq $Array) { throw (New-Object System.NullReferenceException) }
    if ($Index -lt 0 -or $Index -ge $Array.Length) { throw (New-Object System.IndexOutOfRangeException) }
    return $Array[$Index]
}
function Set-TranslatedStringArrayItem {
    param([string[]] $Array, [int] $Index, [AllowNull()][string] $Value)
    if ($null -eq $Array) { throw (New-Object System.NullReferenceException) }
    if ($Index -lt 0 -or $Index -ge $Array.Length) { throw (New-Object System.IndexOutOfRangeException) }
    [void]($Array[$Index] = $Value)
}
function Get-TranslatedCharArrayItem {
    param([char[]] $Array, [int] $Index)
    if ($null -eq $Array) { throw (New-Object System.NullReferenceException) }
    if ($Index -lt 0 -or $Index -ge $Array.Length) { throw (New-Object System.IndexOutOfRangeException) }
    return [int][char]$Array[$Index]
}
function Get-TranslatedObjectArrayItem {
    param([object[]] $Array, [int] $Index)
    if ($null -eq $Array) { throw (New-Object System.NullReferenceException) }
    if ($Index -lt 0 -or $Index -ge $Array.Length) { throw (New-Object System.IndexOutOfRangeException) }
    return ,$Array[$Index]
}
function Set-TranslatedObjectArrayItem {
    param([object[]] $Array, [int] $Index, [object] $Value)
    if ($null -eq $Array) { throw (New-Object System.NullReferenceException) }
    if ($Index -lt 0 -or $Index -ge $Array.Length) { throw (New-Object System.IndexOutOfRangeException) }
    [void]($Array[$Index] = $Value)
}
function Get-TranslatedInt32ArrayItem {
    param([int[]] $Array, [int] $Index)
    if ($null -eq $Array) { throw (New-Object System.NullReferenceException) }
    if ($Index -lt 0 -or $Index -ge $Array.Length) { throw (New-Object System.IndexOutOfRangeException) }
    return [int]$Array[$Index]
}
function Set-TranslatedInt32ArrayItem {
    param([int[]] $Array, [int] $Index, [int] $Value)
    if ($null -eq $Array) { throw (New-Object System.NullReferenceException) }
    if ($Index -lt 0 -or $Index -ge $Array.Length) { throw (New-Object System.IndexOutOfRangeException) }
    [void]($Array[$Index] = $Value)
}
function Get-TranslatedInt64ArrayItem {
    param([long[]] $Array, [int] $Index)
    if ($null -eq $Array) { throw (New-Object System.NullReferenceException) }
    if ($Index -lt 0 -or $Index -ge $Array.Length) { throw (New-Object System.IndexOutOfRangeException) }
    return [long]$Array[$Index]
}
function Set-TranslatedInt64ArrayItem {
    param([long[]] $Array, [int] $Index, [long] $Value)
    if ($null -eq $Array) { throw (New-Object System.NullReferenceException) }
    if ($Index -lt 0 -or $Index -ge $Array.Length) { throw (New-Object System.IndexOutOfRangeException) }
    [void]($Array[$Index] = $Value)
}
function Get-TranslatedBooleanArrayItem {
    param([bool[]] $Array, [int] $Index)
    if ($null -eq $Array) { throw (New-Object System.NullReferenceException) }
    if ($Index -lt 0 -or $Index -ge $Array.Length) { throw (New-Object System.IndexOutOfRangeException) }
    return [bool]$Array[$Index]
}
function Set-TranslatedBooleanArrayItem {
    param([bool[]] $Array, [int] $Index, [bool] $Value)
    if ($null -eq $Array) { throw (New-Object System.NullReferenceException) }
    if ($Index -lt 0 -or $Index -ge $Array.Length) { throw (New-Object System.IndexOutOfRangeException) }
    [void]($Array[$Index] = $Value)
}
function Get-TranslatedByteArrayItem {
    param([byte[]] $Array, [int] $Index)
    if ($null -eq $Array) { throw (New-Object System.NullReferenceException) }
    if ($Index -lt 0 -or $Index -ge $Array.Length) { throw (New-Object System.IndexOutOfRangeException) }
    return [int]$Array[$Index]
}
function Set-TranslatedByteArrayItem {
    param([byte[]] $Array, [int] $Index, [byte] $Value)
    if ($null -eq $Array) { throw (New-Object System.NullReferenceException) }
    if ($Index -lt 0 -or $Index -ge $Array.Length) { throw (New-Object System.IndexOutOfRangeException) }
    [void]($Array[$Index] = $Value)
}
function Convert-IlByte {
    param([long] $Value)
    return [byte]($Value -band 255)
}
function Get-TranslatedInt16ArrayItem {
    param([int16[]] $Array, [int] $Index)
    if ($null -eq $Array) { throw (New-Object System.NullReferenceException) }
    if ($Index -lt 0 -or $Index -ge $Array.Length) { throw (New-Object System.IndexOutOfRangeException) }
    return [int]$Array[$Index]
}
function Set-TranslatedInt16ArrayItem {
    param([int16[]] $Array, [int] $Index, [int16] $Value)
    if ($null -eq $Array) { throw (New-Object System.NullReferenceException) }
    if ($Index -lt 0 -or $Index -ge $Array.Length) { throw (New-Object System.IndexOutOfRangeException) }
    [void]($Array[$Index] = $Value)
}
function Get-TranslatedUInt16ArrayItem {
    param([uint16[]] $Array, [int] $Index)
    if ($null -eq $Array) { throw (New-Object System.NullReferenceException) }
    if ($Index -lt 0 -or $Index -ge $Array.Length) { throw (New-Object System.IndexOutOfRangeException) }
    return [int]$Array[$Index]
}
function Set-TranslatedUInt16ArrayItem {
    param([uint16[]] $Array, [int] $Index, [uint16] $Value)
    if ($null -eq $Array) { throw (New-Object System.NullReferenceException) }
    if ($Index -lt 0 -or $Index -ge $Array.Length) { throw (New-Object System.IndexOutOfRangeException) }
    [void]($Array[$Index] = $Value)
}
function Get-TranslatedSingleArrayItem {
    param([single[]] $Array, [int] $Index)
    if ($null -eq $Array) { throw (New-Object System.NullReferenceException) }
    if ($Index -lt 0 -or $Index -ge $Array.Length) { throw (New-Object System.IndexOutOfRangeException) }
    return [single]$Array[$Index]
}
function Set-TranslatedSingleArrayItem {
    param([single[]] $Array, [int] $Index, [single] $Value)
    if ($null -eq $Array) { throw (New-Object System.NullReferenceException) }
    if ($Index -lt 0 -or $Index -ge $Array.Length) { throw (New-Object System.IndexOutOfRangeException) }
    [void]($Array[$Index] = $Value)
}
function Get-TranslatedDoubleArrayItem {
    param([double[]] $Array, [int] $Index)
    if ($null -eq $Array) { throw (New-Object System.NullReferenceException) }
    if ($Index -lt 0 -or $Index -ge $Array.Length) { throw (New-Object System.IndexOutOfRangeException) }
    return [double]$Array[$Index]
}
function Set-TranslatedDoubleArrayItem {
    param([double[]] $Array, [int] $Index, [double] $Value)
    if ($null -eq $Array) { throw (New-Object System.NullReferenceException) }
    if ($Index -lt 0 -or $Index -ge $Array.Length) { throw (New-Object System.IndexOutOfRangeException) }
    [void]($Array[$Index] = $Value)
}
function Convert-IlInt16 {
    param([long] $Value)
    return [BitConverter]::ToInt16([BitConverter]::GetBytes([int]$Value), 0)
}
function Convert-IlUInt16 {
    param([long] $Value)
    return [uint16]($Value -band 65535)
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
        } elseif ($nativeEmulationAvailable) {
            $compressedPayloadStream = New-Object System.IO.MemoryStream
            $payloadCompressor = [IO.Compression.GZipStream]::new($compressedPayloadStream, [IO.Compression.CompressionMode]::Compress, $true)
            $payloadCompressor.Write($bytes, 0, $bytes.Length)
            $payloadCompressor.Dispose()
            $sourcePayload = [Convert]::ToBase64String($compressedPayloadStream.ToArray())
            $compressedPayloadStream.Dispose()
            $sourcePayloadLines = New-Object System.Text.StringBuilder
            for ($payloadOffset = 0; $payloadOffset -lt $sourcePayload.Length; $payloadOffset += 76) {
                $payloadLength = [Math]::Min(76, $sourcePayload.Length - $payloadOffset)
                [void]$sourcePayloadLines.Append("    '")
                [void]$sourcePayloadLines.AppendLine($sourcePayload.Substring($payloadOffset, $payloadLength))
                [void]$sourcePayloadLines.Insert($sourcePayloadLines.Length - [Environment]::NewLine.Length, "'")
            }
            $generated = @'
[CmdletBinding()]
param(
    [Parameter(ValueFromRemainingArguments = $true)]
    [string[]] $ProgramArguments
)
Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'
$script:ExeReport = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('__REPORT_B64__')) | ConvertFrom-Json
$exePath = [string]$script:ExeReport.Path
$sourcePayloadLines = @(
__SOURCE_PAYLOAD_LINES__
)
$sourcePayload = $sourcePayloadLines -join ''
$compressedPayload = [Convert]::FromBase64String($sourcePayload)

$pythonCommand = Get-Command python.exe -ErrorAction SilentlyContinue | Select-Object -First 1
if (-not $pythonCommand) { throw 'Native PE emulation requires Python 3.10 or newer. Install Python, then run this script again.' }
$pythonRuntime = & $pythonCommand.Source -c "import sys, struct; print('%d.%d,%d' % (sys.version_info.major, sys.version_info.minor, struct.calcsize('P') * 8))"
if ($LASTEXITCODE -ne 0) { throw 'Could not query the selected Python runtime.' }
$pythonRuntimeParts = [string]$pythonRuntime -split ','
if ($pythonRuntimeParts.Count -ne 2 -or [version]$pythonRuntimeParts[0] -lt [version]'3.10' -or [int]$pythonRuntimeParts[1] -ne 64) {
    throw 'Native PE emulation requires 64-bit Python 3.10 or newer.'
}
$supportRoot = Join-Path $env:LOCALAPPDATA 'ExeToPs1\Qiling-1.4.11'
if (-not (Test-Path -LiteralPath (Join-Path $supportRoot 'qiling\__init__.py'))) {
    New-Item -ItemType Directory -Path $supportRoot -Force | Out-Null
    & $pythonCommand.Source -m pip install --disable-pip-version-check --target $supportRoot 'https://github.com/qilingframework/qiling/archive/refs/tags/v1.4.11.zip'
    if ($LASTEXITCODE -ne 0) { throw 'Could not install the Qiling emulator dependency with pip.' }
}
$previousPythonPath = $env:PYTHONPATH
$env:PYTHONPATH = if ($previousPythonPath) { $supportRoot + [IO.Path]::PathSeparator + $previousPythonPath } else { $supportRoot }
$tempRoot = Join-Path $env:TEMP ('ExeToPs1-Qiling-' + [Guid]::NewGuid().ToString('N'))
$windowsRoot = Join-Path $tempRoot 'Windows'
$system32Path = Join-Path $windowsRoot 'System32'
$systemDllDirectory = Join-Path $env:SystemRoot 'System32'
if ([string]$script:ExeReport.Architecture -eq 'x86' -and (Test-Path -LiteralPath (Join-Path $env:SystemRoot 'SysWOW64'))) {
    $systemDllDirectory = Join-Path $env:SystemRoot 'SysWOW64'
}
$programDirectory = Join-Path $windowsRoot 'Temp'
$runnerPath = Join-Path $programDirectory 'qiling_runner.py'
$emulatedExePath = Join-Path $programDirectory ([IO.Path]::GetFileName($exePath))
$pythonRunner = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('__PYRUNNER_B64__'))
$emulatedExitCode = 1
try {
    New-Item -ItemType Directory -Path $windowsRoot -Force | Out-Null
    New-Item -ItemType Directory -Path $system32Path -Force | Out-Null
    New-Item -ItemType Directory -Path $programDirectory -Force | Out-Null
    $compressedStream = [IO.MemoryStream]::new($compressedPayload)
    $decompressor = [IO.Compression.GZipStream]::new($compressedStream, [IO.Compression.CompressionMode]::Decompress)
    $emulatedExeStream = [IO.File]::Create($emulatedExePath)
    try { $decompressor.CopyTo($emulatedExeStream) }
    finally {
        $emulatedExeStream.Dispose()
        $decompressor.Dispose()
        $compressedStream.Dispose()
    }
    $payloadSha256 = [BitConverter]::ToString([Security.Cryptography.SHA256]::Create().ComputeHash([IO.File]::ReadAllBytes($emulatedExePath))).Replace('-', '')
    if ($payloadSha256 -ne [string]$script:ExeReport.SHA256) {
        throw 'The embedded EXE payload failed its SHA-256 integrity check.'
    }
    [IO.File]::WriteAllText($runnerPath, $pythonRunner, (New-Object Text.UTF8Encoding($false)))
    $sourceDirectory = [IO.Path]::GetDirectoryName($exePath)
    $pythonArguments = @($runnerPath, $emulatedExePath, $tempRoot, [string]$script:ExeReport.Architecture, $systemDllDirectory, $sourceDirectory, [string]$script:ExeReport.OriginalFilename, [Globalization.CultureInfo]::CurrentUICulture.Name) + @($ProgramArguments)
    & $pythonCommand.Source @pythonArguments
    $emulatedExitCode = [int]$LASTEXITCODE
}
finally {
    $env:PYTHONPATH = $previousPythonPath
    $compressedPayload = $null
    $tempRootFull = [IO.Path]::GetFullPath($tempRoot)
    $tempBaseFull = [IO.Path]::GetFullPath($env:TEMP).TrimEnd([IO.Path]::DirectorySeparatorChar) + [IO.Path]::DirectorySeparatorChar
    if ($tempRootFull.StartsWith($tempBaseFull, [StringComparison]::OrdinalIgnoreCase) -and (Test-Path -LiteralPath $tempRootFull)) {
        Remove-Item -LiteralPath $tempRootFull -Recurse -Force
    }
}
exit $emulatedExitCode
'@
            $generated = $generated.Replace('__REPORT_B64__', $encoded).Replace('__PYRUNNER_B64__', $nativeEmulatorPythonB64).Replace('__SOURCE_PAYLOAD_LINES__', $sourcePayloadLines.ToString())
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
        if ($translationSucceeded) {
            Write-Host ('  Direct PowerShell translation: supported. {0}' -f $translationDetails)
        } elseif ($nativeEmulationAvailable) {
            Write-Host ('  Native emulator: available. {0}' -f $translationDetails)
        } else {
            Write-Host ('  Direct PowerShell translation: unavailable. {0}' -f $translationDetails)
        }
    }
    catch {
        Write-Warning ('Could not process {0}: {1}' -f $inputPath, $_.Exception.Message)
    }
}

if ($Host.Name -match 'ConsoleHost') { [void](Read-Host 'Press Enter to close') }
