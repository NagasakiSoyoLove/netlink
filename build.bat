@echo off
chcp 65001 >nul
echo ========================================
echo   校园网登录器 - 打包工具
echo ========================================
echo.

:: 检查Python
python --version >nul 2>&1
if %errorlevel% neq 0 (
    echo [错误] 未检测到Python，请先安装Python 3.x
    pause
    exit /b 1
)

echo [1/3] 安装依赖...
pip install pyinstaller requests -i https://pypi.tuna.tsinghua.edu.cn/simple

echo.
echo [2/3] 开始打包...
pyinstaller --onefile --windowed --name "校园网登录器" --icon=NONE campus_login.py

echo.
echo [3/3] 打包完成！
echo 生成的EXE位于: dist\校园网登录器.exe
echo.
echo 提示：将 dist\校园网登录器.exe 复制到任意目录运行即可。
echo       首次运行时请勾选"开机自动启动"。
pause
