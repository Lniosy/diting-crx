@echo off
cd /d %~dp0

python -c "import fastapi, uvicorn, docx, playwright" >nul 2>&1
if errorlevel 1 (
  echo 正在安装依赖...
  python -m pip install -r requirements.txt
  if errorlevel 1 (
    echo 依赖安装失败
    pause
    exit /b 1
  )
)

echo.
echo   谛听 Diting  -^>  http://127.0.0.1:8787
echo   按 Ctrl+C 停止
echo.
python -m uvicorn server.main:app --host 127.0.0.1 --port 8787
pause
