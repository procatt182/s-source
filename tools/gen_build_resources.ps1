param(
    [Parameter(Mandatory = $true)][string]$RcOutput,
    [Parameter(Mandatory = $true)][string]$ManifestOutput
)

$major = 10
$minor = 0
$build = Get-Random -Minimum 22000 -Maximum 29000
$revision = Get-Random -Minimum 100 -Maximum 9000
$versionComma = "$major,$minor,$build,$revision"
$versionText = "$major.$minor.$build.$revision"

$manifest = @"
<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<assembly xmlns="urn:schemas-microsoft-com:asm.v1" manifestVersion="1.0">
  <assemblyIdentity type="win32" name="Microsoft.Windows.RuntimeBroker" version="$versionText" processorArchitecture="amd64"/>
  <description>Runtime Broker</description>
  <trustInfo xmlns="urn:schemas-microsoft-com:asm.v3">
    <security>
      <requestedPrivileges>
        <requestedExecutionLevel level="asInvoker" uiAccess="false"/>
      </requestedPrivileges>
    </security>
  </trustInfo>
  <application xmlns="urn:schemas-microsoft-com:asm.v3">
    <windowsSettings>
      <dpiAware xmlns="http://schemas.microsoft.com/SMI/2005/WindowsSettings">true/pm</dpiAware>
    </windowsSettings>
  </application>
</assembly>
"@
[System.IO.File]::WriteAllText($ManifestOutput, $manifest)

$manifestPath = $ManifestOutput -replace '\\', '/'
$rc = @"
#include <windows.h>
#include <winver.h>

CREATEPROCESS_MANIFEST_RESOURCE_ID RT_MANIFEST "$manifestPath"

VS_VERSION_INFO VERSIONINFO
FILEVERSION     $versionComma
PRODUCTVERSION  $versionComma
FILEFLAGSMASK   VS_FFI_FILEFLAGSMASK
FILEFLAGS       0
FILEOS          VOS_NT_WINDOWS32
FILETYPE        VFT_APP
FILESUBTYPE     VFT2_UNKNOWN
BEGIN
    BLOCK "StringFileInfo"
    BEGIN
        BLOCK "040904b0"
        BEGIN
            VALUE "CompanyName",      "Microsoft Corporation\0"
            VALUE "FileDescription",  "Runtime Broker\0"
            VALUE "FileVersion",      "$versionText\0"
            VALUE "InternalName",     "RuntimeBroker.exe\0"
            VALUE "LegalCopyright",   "Copyright (C) 2026 Microsoft Corporation. All rights reserved.\0"
            VALUE "OriginalFilename", "RuntimeBroker.exe\0"
            VALUE "ProductName",      "Microsoft\Windows\Operating System\0"
            VALUE "ProductVersion",   "$versionText\0"
        END
    END
    BLOCK "VarFileInfo"
    BEGIN
        VALUE "Translation", 0x0409, 0x04B0
    END
END

STRINGTABLE
BEGIN
    1, "Runtime Broker"
    2, "Microsoft Corporation"
    3, "$versionText"
END
"@
[System.IO.File]::WriteAllText($RcOutput, $rc)
