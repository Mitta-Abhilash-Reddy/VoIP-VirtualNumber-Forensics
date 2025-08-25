@echo off
echo ========================================
echo    VoIP Analysis Tool - Easy Runner
echo ========================================
echo.

REM Check if Python environment exists
if not exist "voip_env\Scripts\activate.bat" (
    echo Creating Python environment...
    python -m venv voip_env
    echo.
)

REM Activate environment
echo Activating Python environment...
call voip_env\Scripts\activate.bat

REM Check if packages are installed
echo Checking packages...
pip show pyshark >nul 2>&1
if errorlevel 1 (
    echo Installing required packages...
    pip install -r requirements.txt
    echo.
)

echo.
echo ========================================
echo    Choose Analysis Type:
echo ========================================
echo 1. Basic Analysis (Simple)
echo 2. Enhanced Analysis (Advanced)
echo 3. Run All Examples
echo 4. Exit
echo.

set /p choice="Enter your choice (1-4): "

if "%choice%"=="1" goto basic
if "%choice%"=="2" goto enhanced
if "%choice%"=="3" goto examples
if "%choice%"=="4" goto exit
goto invalid

:basic
echo.
echo Running Basic Analysis...
echo.
set /p pcap_file="Enter PCAP filename (e.g., aaa.pcap): "
if "%pcap_file%"=="" (
    echo No filename entered. Using default...
    set pcap_file=aaa.pcap
)
python voip_analyzer.py "%pcap_file%"
goto end

:enhanced
echo.
echo Running Enhanced Analysis...
echo.
set /p pcap_file="Enter PCAP filename (e.g., aaa.pcap): "
if "%pcap_file%"=="" (
    echo No filename entered. Using default...
    set pcap_file=aaa.pcap
)
python enhanced_voip_analyzer.py "%pcap_file%"
goto end

:examples
echo.
echo Running All Examples...
echo.
set /p pcap_file="Enter PCAP filename (e.g., aaa.pcap): "
if "%pcap_file%"=="" (
    echo No filename entered. Using default...
    set pcap_file=aaa.pcap
)
python example_usage.py "%pcap_file%"
goto end

:invalid
echo Invalid choice. Please enter 1, 2, 3, or 4.
goto end

:exit
echo Goodbye!
goto end

:end
echo.
echo ========================================
echo Analysis complete!
echo Check the generated files above.
echo ========================================
echo.
pause
