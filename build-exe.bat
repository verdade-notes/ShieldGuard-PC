@echo off
chcp 65001 >nul
cd /d %~dp0
where go >nul 2>nul
if errorlevel 1 (
  echo [错误] 未找到 Go，请先安装 Go 1.23+ : https://go.dev/dl/
  pause & exit /b 1
)
set GOOS=windows
set GOARCH=amd64
set CGO_ENABLED=0
go build -trimpath -ldflags "-s -w -H windowsgui" -o ShieldGuard-PC.exe .
if errorlevel 1 ( echo [错误] 打包失败 & pause & exit /b 1 )
echo 完成: ShieldGuard-PC.exe（单文件，双击即用）
pause
