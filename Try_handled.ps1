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
$script:TranslatedTemporary0 = ([string]((Get-TranslatedArgument -Index (0)))).Split([char[]]@([char]44), [StringSplitOptions]1)
[Console]::WriteLine(([string]($script:TranslatedTemporary0)[[int](0)]))
[Console]::WriteLine(([string]((Get-TranslatedArgument -Index (0)))).TrimStart([char[]]@([char]120)))
exit [int]0
