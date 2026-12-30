@echo off
setlocal
set "APP_DIR=%~dp0"
if exist "%APP_DIR%venv\Scripts\python.exe" (
    "%APP_DIR%venv\Scripts\python.exe" "%APP_DIR%project.py" %*
) else (
    where py >nul 2>nul
    if %errorlevel%==0 (
        py -3 "%APP_DIR%project.py" %*
    ) else (
        python "%APP_DIR%project.py" %*
    )
)
set "RC=%ERRORLEVEL%"
endlocal & exit /b %RC%
