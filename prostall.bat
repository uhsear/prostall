@echo off
rem prostall: one-click ArcGIS Pro workstation check.
rem
rem Double-click this file to check the workstation. It writes the report as
rem text, JSON and a web page, opens the web page, and changes nothing else.
rem Keep it in the same folder as prostall.py, and run it as the user whose
rem ArcGIS Pro is slow, with Pro closed, and not as administrator.
rem It needs no administrator rights. Elevate only as that same user, to read
rem Defender exclusions; the README Quick start says when.
rem This launcher only checks. It refuses --apply: run prostall.py for that.
setlocal

rem -- Settings ---------------------------------------------------------------
rem Where the reports go. Outside OneDrive, so the report itself is not synced.
set "REPORT_DIR=%LOCALAPPDATA%\prostall\reports"
rem Extra options for every run, such as: --sde-server gisdb01 --portal gis.example.org
set "PROSTALL_ARGS="
rem ---------------------------------------------------------------------------

title prostall: ArcGIS Pro workstation check
set "SCRIPT=%~dp0prostall.py"
if not exist "%SCRIPT%" goto :noscript

rem Read the options once. --apply changes the machine and this launcher says it
rem changes nothing, so it stops here. --self-test and --help print no result
rem about the workstation, and --report sends the reports elsewhere.
set "DIAGNOSTIC=1"
set "OWN_REPORT="
for %%A in (%PROSTALL_ARGS% %*) do (
    if /i "%%~A"=="--apply" goto :noapply
    if "%%~A"=="--self-test" set "DIAGNOSTIC="
    if "%%~A"=="--help" set "DIAGNOSTIC="
    if "%%~A"=="-h" set "DIAGNOSTIC="
    if "%%~A"=="--report" set "OWN_REPORT=1"
)

rem Find a Python that is 3.9 or later, the least prostall runs on. ArcGIS Pro
rem ships its own, so try that first: the registry says where Pro is, even when
rem it went to another drive or to the user's own profile. A 32-bit cmd.exe
rem sees the 32-bit registry and Program Files, where 64-bit Pro is not, so the
rem lookups ask for the 64-bit view and the 64-bit Program Files folder.
set "PYEXE="
set "PYARG="
set "PROINST="
for /f "tokens=2,*" %%A in ('reg query "HKLM\SOFTWARE\ESRI\ArcGISPro" /v InstallDir /reg:64 2^>nul') do set "PROINST=%%B"
if not defined PROINST for /f "tokens=2,*" %%A in ('reg query "HKCU\Software\ESRI\ArcGISPro" /v InstallDir /reg:64 2^>nul') do set "PROINST=%%B"
if defined PROINST call :try "%PROINST%\bin\Python\envs\arcgispro-py3\python.exe"
if defined PYEXE goto :run
call :try "%ProgramW6432%\ArcGIS\Pro\bin\Python\envs\arcgispro-py3\python.exe"
if defined PYEXE goto :run
call :try "%LOCALAPPDATA%\Programs\ArcGIS\Pro\bin\Python\envs\arcgispro-py3\python.exe"
if defined PYEXE goto :run
call :try py -3
if defined PYEXE goto :run
rem The Microsoft Store stand-in for python.exe fails the version test, so it is
rem never mistaken for a real Python.
call :try python
if defined PYEXE goto :run
goto :nopython

:try
rem %1 is a Python, %2 an option the py launcher needs. Accept it only if it
rem exists and is 3.9 or later: an old Python on the PATH, such as the one
rem ArcMap installs, would fail in a way that looks like a finding.
if /i "%~x1"==".exe" if not exist "%~1" exit /b 1
"%~1" %~2 -I -c "import sys; sys.exit(sys.version_info < (3, 9))" >nul 2>&1
if errorlevel 1 exit /b 1
set "PYEXE=%~1"
set "PYARG=%~2"
exit /b 0

:run
if defined DIAGNOSTIC echo Checking this workstation. This takes a minute or two and changes nothing.
if defined DIAGNOSTIC echo.
rem -I starts Python isolated: it ignores PYTHONHOME, PYTHONPATH and the user's
rem site packages, which a broken machine may set and which would stop it.
"%PYEXE%" %PYARG% -I "%SCRIPT%" --report "%REPORT_DIR%" %PROSTALL_ARGS% %*
set "CODE=%ERRORLEVEL%"
echo.
if not defined DIAGNOSTIC goto :notaresult
if "%CODE%"=="0" goto :code0
if "%CODE%"=="1" goto :code1
if "%CODE%"=="2" goto :code2
if "%CODE%"=="3" goto :code3
if "%CODE%"=="64" goto :code64
if "%CODE%"=="70" goto :code70
echo Result: prostall stopped unexpectedly, with code %CODE%. Nothing was
echo determined about this workstation. See the message above, and report it
echo at https://github.com/uhsear/prostall/issues if it is not clear.
goto :finish

:code0
echo Result: nothing needs fixing.
goto :saved
:code1
echo Result: some things are slowing ArcGIS Pro down. See the report.
goto :saved
:code2
echo Result: at least one problem can cause lost edits. See the report.
goto :saved
:code3
echo Result: almost nothing could be checked. See the report.
goto :saved
:code64
echo Result: prostall could not run as asked. See the message above.
goto :finish
:code70
echo Result: prostall stopped unexpectedly. See the message above. Nothing was
echo determined about this workstation.
goto :finish
:notaresult
echo prostall finished with code %CODE%. This run was not a workstation check.
goto :finish

:saved
if defined OWN_REPORT goto :ownreport
echo Reports are saved in %REPORT_DIR%
goto :finish
:ownreport
echo Reports are saved where --report pointed. See the lines above.
:finish
echo.
pause
exit /b %CODE%

:noapply
echo prostall.bat only checks. It never changes the workstation, so it does not
echo run --apply. To apply the fixes, close ArcGIS Pro, open a command prompt
echo and run:
echo   python "%SCRIPT%" --apply
echo Use ArcGIS Pro's own Python if python is not on the PATH.
echo.
pause
exit /b 64

:noscript
echo prostall.py was not found next to this file:
echo   %SCRIPT%
echo Keep prostall.bat and prostall.py in the same folder.
echo.
pause
exit /b 64

:nopython
echo No Python 3.9 or later was found. ArcGIS Pro's own Python was not where the
echo registry or its usual folders say, and neither the py launcher nor python is
echo 3.9 or later.
echo Install ArcGIS Pro or Python 3.9 or later, or ask IT, then run this again.
echo.
pause
exit /b 64
