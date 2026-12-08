param([string]$InExe, [string]$OutExe, [string]$NewName = 'SpeechRuntimeHost')
$ErrorActionPreference = 'Stop'
$lib = 'C:\Users\procat\Documents\spy\administration\libraries'
Add-Type -Path "$lib\Mono.Cecil.dll"
$resolver = [Mono.Cecil.DefaultAssemblyResolver]::new()
$resolver.AddSearchDirectory($lib)
$rp = [Mono.Cecil.ReaderParameters]::new()
$rp.AssemblyResolver = $resolver
$asm = [Mono.Cecil.AssemblyDefinition]::ReadAssembly($InExe, $rp)

# Assembly + module identity
$asm.Name.Name = $NewName
$asm.MainModule.Name = $NewName + '.exe'

# Namespaces: Orcus.X -> NewName.X (all types, nested included)
$renamed = 0
foreach ($t in $asm.MainModule.GetTypes()) {
    if ($t.Namespace -and $t.Namespace.StartsWith('Orcus')) {
        $t.Namespace = $NewName + $t.Namespace.Substring(5)
        $renamed++
    }
}
"namespaces renamed: $renamed"

# Embedded resource names (leave costura.* - it resolves dependencies by name)
$res = 0
foreach ($r in @($asm.MainModule.Resources)) {
    if ($r.Name.StartsWith('Orcus.')) {
        $asm.MainModule.Resources.Remove($r)
        $newName = $NewName + $r.Name.Substring(5)
        if ($r -is [Mono.Cecil.EmbeddedResource]) {
            $asm.MainModule.Resources.Add([Mono.Cecil.EmbeddedResource]::new($newName, $r.Attributes, $r.GetResourceData())) | Out-Null
        }
        $res++
    }
}
"resources renamed: $res"

$wp = [Mono.Cecil.WriterParameters]::new()
$asm.Write($OutExe, $wp)
"written -> $OutExe"
