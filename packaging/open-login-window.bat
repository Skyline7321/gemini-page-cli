@echo off
chcp 65001 >nul
setlocal EnableExtensions
title Gemini 专用登录窗口
set "SCRIPT_DIR=%~dp0"
set "EXE=%SCRIPT_DIR%gemini-page-cli.exe"
if not exist "%EXE%" goto :missing_exe
echo 正在打开专用 Chrome 登录窗口，请稍候（绝不自动登录）...
"%EXE%" show-chrome %*
set "RC=%ERRORLEVEL%"
if not "%RC%"=="0" goto :failed
echo.
echo [完成] 登录完成后关闭 Chrome 窗口，再双击 gemini-page-cli.exe 即可使用。
if /I not "%PAGE_CLI_NO_PAUSE%"=="1" pause
exit /b 0
:missing_exe
echo [错误] 同目录未找到 gemini-page-cli.exe："%SCRIPT_DIR%"
echo 请勿单独移动此脚本，请保留在解压文件夹内使用（桌面入口请右键创建快捷方式）。
if /I not "%PAGE_CLI_NO_PAUSE%"=="1" pause
exit /b 1
:failed
echo.
echo [失败] 无法唤出登录窗口（退出码：%RC%），请按上方提示处理后重试。
if /I not "%PAGE_CLI_NO_PAUSE%"=="1" pause
exit /b %RC%
