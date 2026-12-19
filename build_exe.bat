@echo off
cd /d "%~dp0"
echo === Gerando MiniCoin.exe ===
py -m pip install --upgrade pip
py -m pip install pyinstaller cryptography mnemonic segno
if errorlevel 1 goto erro
py -m PyInstaller --noconfirm --onefile --windowed --name MiniCoin --icon assets\coin.ico --collect-data mnemonic minicoin_wallet.py
if errorlevel 1 goto erro
echo.
echo Pronto! O programa esta em: dist\MiniCoin.exe
pause
exit /b 0
:erro
echo.
echo Algo deu errado. Confira se o Python 3.10+ esta instalado (marque "Add python.exe to PATH" na instalacao).
pause
exit /b 1
