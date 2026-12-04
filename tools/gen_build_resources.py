#!/usr/bin/env python3
"""
gen_build_resources.py — generate the .rc + manifest for the chain build.
Python port of tools/gen_build_resources.ps1 so the VPS build (build.sh) needs
no PowerShell. Outputs:
    build/version_generated.rc
    build/runtimebroker.manifest
"""

import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BUILD = os.path.join(ROOT, "build")

RC = """#include <winver.h>

1 VERSIONINFO
FILEVERSION     10,0,26052,7379
PRODUCTVERSION  10,0,26052,7379
FILEFLAGSMASK   0x3fL
FILEFLAGS       0x0L
FILEOS          VOS_NT_WINDOWS32
FILETYPE        VFT_APP
FILESUBTYPE     VFT2_UNKNOWN
BEGIN
    BLOCK "StringFileInfo"
    BEGIN
        BLOCK "040904b0"
        BEGIN
            VALUE "CompanyName",      "Microsoft Corporation"
            VALUE "FileDescription",  "Runtime Broker"
            VALUE "InternalName",     "RuntimeBroker"
            VALUE "OriginalFilename", "RuntimeBroker.exe"
            VALUE "ProductName",      "Microsoft Windows Operating System"
            VALUE "LegalCopyright",   "Microsoft Corporation. All rights reserved."
        END
    END
    BLOCK "VarFileInfo"
    BEGIN
        VALUE "Translation", 0x409, 1200
    END
END

CREATEPROCESS_MANIFEST_RESOURCE_ID RT_MANIFEST "runtimebroker.manifest"
"""

MANIFEST = """<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<assembly xmlns="urn:schemas-microsoft-com:asm.v1" manifestVersion="1.0">
  <assemblyIdentity type="win32" name="Microsoft.Windows.RuntimeBroker" version="10.0.26052.7379" processorArchitecture="amd64"/>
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
"""


def main():
    os.makedirs(BUILD, exist_ok=True)
    with open(os.path.join(BUILD, "version_generated.rc"), "w", newline="\n") as f:
        f.write(RC)
    with open(os.path.join(BUILD, "runtimebroker.manifest"), "w", newline="\n") as f:
        f.write(MANIFEST)
    print("[+] resources generated in build/")


if __name__ == "__main__":
    main()
