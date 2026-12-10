@echo off
REM Builds DFIP.exe with PyInstaller. Run from inside the dfip folder.
pip install pyinstaller
pyinstaller --onefile --windowed --name DFIP --add-data "data/layouts.json;data" main.py
echo.
echo Done. Your program is in the dist folder: dist\DFIP.exe
pause