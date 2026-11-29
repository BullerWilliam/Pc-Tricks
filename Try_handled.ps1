# PowerShell IL interpreter generated from a whitelisted managed entry point.
# It interprets embedded IL and never starts or loads the source EXE.
$script:__IlVm = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('eyJNZXRob2RzIjpbeyJJbnN0cnVjdGlvbnMiOlt7Ik9wIjoibGRhcmciLCJBcmciOjAsIlRhcmdldHMiOltdfSx7Ik9wIjoibGRjLmk0IiwiQXJnIjowLCJUYXJnZXRzIjpbXX0seyJPcCI6ImxkZWxlbS5yZWYiLCJBcmciOm51bGwsIlRhcmdldHMiOltdfSx7Ik9wIjoiY2FsbC5pbnQ2NC5wYXJzZSIsIkFyZyI6bnVsbCwiVGFyZ2V0cyI6W119LHsiT3AiOiJzdGxvYy4wIiwiQXJnIjpudWxsLCJUYXJnZXRzIjpbXX0seyJPcCI6ImxkbG9jLjAiLCJBcmciOm51bGwsIlRhcmdldHMiOltdfSx7Ik9wIjoibGRjLmk0IiwiQXJnIjowLCJUYXJnZXRzIjpbXX0seyJPcCI6ImNvbnYuaTgiLCJBcmciOm51bGwsIlRhcmdldHMiOltdfSx7Ik9wIjoiYmxlIiwiQXJnIjpudWxsLCJUYXJnZXRzIjpbMTFdfSx7Ik9wIjoibGRzdHIiLCJBcmciOiJjRzl6YVhScGRtVT0iLCJUYXJnZXRzIjpbXX0seyJPcCI6ImNhbGwud3JpdGVsaW5lIiwiQXJnIjoiU3lzdGVtLlN0cmluZyIsIlRhcmdldHMiOltdfSx7Ik9wIjoibGRjLmk0IiwiQXJnIjowLCJUYXJnZXRzIjpbXX0seyJPcCI6InJldCIsIkFyZyI6bnVsbCwiVGFyZ2V0cyI6W119XSwiTG9jYWxLaW5kcyI6WyJJbnQ2NCJdLCJQYXJhbWV0ZXJLaW5kcyI6WyJTdHJpbmdBcnJheSJdLCJSZXR1cm5LaW5kIjoiSW50MzIifV19')) | ConvertFrom-Json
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
