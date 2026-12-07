# patch_orcus_admin.ps1 - remove the "Cracked by Wardow" popup from the Orcus admin.
#
#   powershell -File tools\patch_orcus_admin.ps1
#
# Byte-level IL patch: the MessageBox.Show call in App.OnStartup is replaced by
# four pops (its arguments) and a nop, and the pop that discarded the
# MessageBoxResult becomes a nop too. Every offset stays identical, so the
# assembly metadata is never rewritten (Cecil/dnlib rewrites of this exe
# produced assemblies that crashed with InvalidProgramException).
param(
    [string]$AdminExe = 'C:\Users\procat\Documents\spy\administration\Orcus.Administration.patched.exe',
    [string]$OutExe = '',
    [string]$Libraries = 'C:\Users\procat\Documents\spy\administration\libraries'
)

$ErrorActionPreference = 'Stop'
if (-not $OutExe) { $OutExe = $AdminExe }

Add-Type -Path (Join-Path $Libraries 'Mono.Cecil.dll')
$asm = [Mono.Cecil.AssemblyDefinition]::ReadAssembly($AdminExe)
$app = $asm.MainModule.Types | Where-Object { $_.FullName -eq 'Orcus.Administration.App' }
if (-not $app) { throw 'Orcus.Administration.App not found - wrong exe?' }
$method = $app.Methods | Where-Object { $_.Name -eq 'OnStartup' }
if (-not $method) { throw 'App.OnStartup not found' }

# The popup call: MessageBox.Show whose argument block mentions the crack.
$instructions = $method.Body.Instructions
$call = $null
for ($i = 0; $i -lt $instructions.Count; $i++) {
    if ($instructions[$i].OpCode.Name -ne 'call' -or -not $instructions[$i].Operand -or
        $instructions[$i].Operand.Name -ne 'Show') { continue }
    for ($j = [Math]::Max(0, $i - 6); $j -lt $i; $j++) {
        if ($instructions[$j].OpCode.Name -eq 'ldstr' -and
            ([string]$instructions[$j].Operand) -match 'Cracked') { $call = $instructions[$i]; break }
    }
    if ($call) { break }
}
if (-not $call) { throw 'crack MessageBox call not found' }
Write-Host ('[+] call at IL offset 0x{0:X}' -f $call.Offset)

# RVA -> file offset via the section table.
$bytes = [IO.File]::ReadAllBytes($AdminExe)
$pe = [BitConverter]::ToInt32($bytes, 0x3C)
$sectionCount = [BitConverter]::ToUInt16($bytes, $pe + 6)
$optionalSize = [BitConverter]::ToUInt16($bytes, $pe + 20)
$sectionTable = $pe + 24 + $optionalSize
function Convert-Rva([int]$rva) {
    for ($s = 0; $s -lt $sectionCount; $s++) {
        $o = $sectionTable + $s * 40
        $va = [BitConverter]::ToUInt32($bytes, $o + 12)
        $vs = [BitConverter]::ToUInt32($bytes, $o + 8)
        $raw = [BitConverter]::ToUInt32($bytes, $o + 20)
        if ($rva -ge $va -and $rva -lt ($va + $vs)) { return [int]($rva - $va + $raw) }
    }
    throw ('rva 0x{0:X} not mapped' -f $rva)
}
$bodyStart = Convert-Rva ([int]$method.RVA)
# tiny header: 1 byte; fat header: 12 bytes
$codeStart = if (($bytes[$bodyStart] -band 3) -eq 2) { $bodyStart + 1 } else { $bodyStart + 12 }
$target = $codeStart + $call.Offset
Write-Host ('[+] call at file offset 0x{0:X}' -f $target)
if ($bytes[$target] -ne 0x28) { throw 'expected a call opcode at that offset' }
if ($bytes[$target + 5] -ne 0x26) { throw 'expected the MessageBoxResult pop after the call' }

$bytes[$target]     = 0x26   # pop arg
$bytes[$target + 1] = 0x26   # pop arg
$bytes[$target + 2] = 0x26   # pop arg
$bytes[$target + 3] = 0x26   # pop arg
$bytes[$target + 4] = 0x00   # nop - the call is gone
$bytes[$target + 5] = 0x00   # nop - nothing left to pop
[IO.File]::WriteAllBytes($OutExe, $bytes)
Write-Host "[+] written -> $OutExe"
