# set_strings.ps1
# Rewrites encoded string blocks in src\encoded_strings.cpp.
# Usage: powershell -File set_strings.ps1 -Pairs @{ kPath = '/repos/...'; kPat = 'ghp_...' }
# Values are WIDE-ENCODED (2 bytes per char, no null terminator) with the same
# SKey stream cipher used by encoded_strings.cpp, roundtrip-verified via the
# same wide decode StreamDecodeWide uses, then the block is replaced wholesale.

param(
    [Parameter(Mandatory = $true)]
    [hashtable]$Pairs,
    [string]$Root = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
)

$ErrorActionPreference = 'Stop'

function Get-SKey([int]$i) {
    0x37 -band (0x37 + ((($i * 7) + ($i -shr 2)) -band 0x0F))
}

function Encode-Plain([string]$plain) {
    # StreamDecodeWide consumes 2 bytes per character (lo, hi), no terminator.
    $wide = New-Object byte[] ($plain.Length * 2)
    for ($i = 0; $i -lt $plain.Length; $i++) {
        $c = [int][char]$plain[$i]
        $wide[$i * 2]     = [byte]($c -band 0xFF)
        $wide[$i * 2 + 1] = [byte](($c -shr 8) -band 0xFF)
    }
    $encoded = New-Object byte[] $wide.Length
    for ($i = 0; $i -lt $wide.Length; $i++) {
        $encoded[$i] = [byte](([int]$wide[$i] + (Get-SKey $i)) -band 0xFF)
    }
    return $encoded
}

function Test-Roundtrip([byte[]]$encoded, [string]$plain) {
    # Mirror of StreamDecodeWide: subtract SKey per byte index, then pair.
    $plain2 = New-Object byte[] $encoded.Length
    for ($i = 0; $i -lt $encoded.Length; $i++) {
        $plain2[$i] = [byte](([int]$encoded[$i] - (Get-SKey $i)) -band 0xFF)
    }
    $chars = New-Object System.Collections.Generic.List[char]
    for ($i = 0; $i + 1 -lt $plain2.Length; $i += 2) {
        $chars.Add([char]([int]$plain2[$i] -bor ($plain2[$i + 1] -shl 8)))
    }
    $decoded = -join $chars
    return ($decoded -eq $plain)
}

function Build-Block([string]$name, [byte[]]$encoded) {
    $sb = New-Object System.Text.StringBuilder
    [void]$sb.AppendLine("const BYTE $name" + "[] = {")
    $count = $encoded.Length
    $perRow = 16
    for ($row = 0; $row -lt $count; $row += $perRow) {
        $end = [Math]::Min($row + $perRow, $count) - 1
        $vals = for ($k = $row; $k -le $end; $k++) {
            '0x{0:X2}' -f $encoded[$k]
        }
        $line = '    ' + ($vals -join ',')
        if ($end -lt $count - 1) { $line += ',' }
        [void]$sb.AppendLine($line)
    }
    [void]$sb.Append('};')
    return $sb.ToString()
}

$strings = Join-Path $Root 'src\common\encoded_strings.cpp'
if (-not (Test-Path -LiteralPath $strings)) {
    Write-Error "encoded_strings.cpp not found at $strings"
    exit 1
}
$text = [System.IO.File]::ReadAllText($strings)
$changed = 0

foreach ($name in $Pairs.Keys) {
    $plain = [string]$Pairs[$name]
    $plain = $plain.TrimEnd()
    if ($plain.Length -eq 0) {
        Write-Error "Empty value for $name"
        exit 1
    }

    $encoded = Encode-Plain $plain
    if (-not (Test-Roundtrip $encoded $plain)) {
        Write-Error "Roundtrip decode mismatch for $name - aborting."
        exit 1
    }
    $newBlock = Build-Block $name $encoded
    $pattern = "(?s)const BYTE $name\[\] = \{.*?\};"
    $updated = [regex]::Replace($text, $pattern, { param($m) $newBlock }, 1)
    if ($updated -eq $text) {
        Write-Error "Block $name not found or replacement produced no change - aborting."
        exit 1
    }
    $text = $updated
    $changed++
    Write-Host "[+] $name rewritten: '$plain' ($($encoded.Length) bytes encoded)"
}

if ($changed -gt 0) {
    [System.IO.File]::WriteAllText($strings, $text)
    Write-Host "[+] $changed block(s) written to $strings"
} else {
    Write-Host "[-] nothing to change"
}
