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
$script:TranslatedHelperArray0 = [Array]::CreateInstance([uint16], [int](2))
Set-TranslatedUInt16ArrayItem -Array ([uint16[]]($script:TranslatedHelperArray0)) -Index ([int](0)) -Value ([uint16](Convert-IlUInt16 -Value ([long](65535))))
Set-TranslatedUInt16ArrayItem -Array ([uint16[]]($script:TranslatedHelperArray0)) -Index ([int](1)) -Value ([uint16](Convert-IlUInt16 -Value ([long](2))))
$script:TranslatedLocal0 = $script:TranslatedHelperArray0
[Console]::WriteLine((Get-TranslatedUInt16ArrayItem -Array ([uint16[]]($script:TranslatedLocal0)) -Index ([int](0))))
[Console]::WriteLine((Convert-IlInt32 (([long]((Get-TranslatedUInt16ArrayItem -Array ([uint16[]]($script:TranslatedLocal0)) -Index ([int](0))))) + ([long]((Get-TranslatedUInt16ArrayItem -Array ([uint16[]]($script:TranslatedLocal0)) -Index ([int](1))))))))
[Console]::WriteLine(([uint16[]]($script:TranslatedLocal0)).Length)
exit [int]0
