@echo off
setlocal
cd /d "%~dp0"
set VCVARS="C:\Program Files (x86)\Microsoft Visual Studio\18\BuildTools\VC\Auxiliary\Build\vcvars64.bat"
if not exist %VCVARS% (
  for /f "usebackq tokens=*" %%i in (`"%ProgramFiles(x86)%\Microsoft Visual Studio\Installer\vswhere.exe" -latest -property installationPath`) do set VCVARS="%%i\VC\Auxiliary\Build\vcvars64.bat"
)
call %VCVARS% >nul || goto :fail
if not exist dist mkdir dist
if not exist dist\tools mkdir dist\tools
if not exist build_cpp mkdir build_cpp
del /q build_cpp\*.obj 2>nul
for %%f in (src\*.cpp) do (
  cl /nologo /std:c++17 /W4 /permissive- /utf-8 /O2 /EHsc /c "%%f" /Fo:"build_cpp\%%~nf.obj" || goto :fail
)
cl /nologo /c /O2 /w /Ivendor\miniz /DMINIZ_NO_ARCHIVE_APIS /DMINIZ_NO_STDIO /DMINIZ_NO_ZLIB_APIS /DMINIZ_NO_TIME vendor\miniz\miniz.c vendor\miniz\miniz_tdef.c /Fo:build_cpp\ || goto :fail
cl /nologo /std:c11 /O2 /w /DSQLITE_THREADSAFE=0 /c vendor\sqlite3.c /Fo:build_cpp\sqlite3.obj || goto :fail
rc /nologo /fo build_cpp\collector.res collector.rc || goto :fail
link /nologo /OUT:dist\collector.exe /SUBSYSTEM:WINDOWS /ENTRY:mainCRTStartup /OPT:REF /OPT:ICF build_cpp\*.obj build_cpp\collector.res advapi32.lib bcrypt.lib ncrypt.lib crypt32.lib ole32.lib oleaut32.lib shell32.lib shlwapi.lib winhttp.lib vssapi.lib || goto :fail
copy /Y tools\chromelevator_x64.exe dist\tools\ >nul || goto :fail
echo built dist\collector.exe
exit /b 0
:fail
echo build failed
exit /b 1
