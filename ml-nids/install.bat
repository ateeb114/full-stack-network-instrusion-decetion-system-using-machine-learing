@echo off
echo ===========================================
echo       Machine Learning NIDS Installer      
echo ===========================================

echo [1/5] Creating Python virtual environment...
python -m venv venv
call venv\Scripts\activate.bat

echo.
echo [2/5] Installing Sniffer dependencies...
pip install -r sniffer\requirements.txt

echo.
echo [3/5] Installing ML API dependencies...
pip install -r ml-api\requirements.txt

echo.
echo [*] Training preliminary Random Forest Model...
python ml-api\train_model.py

echo.
echo [4/5] Installing Node.js Backend dependencies...
cd backend
call npm install
cd ..

echo.
echo [5/5] Installing React Frontend dependencies...
cd frontend
call npm install
cd ..

echo.
echo ===========================================
echo    Installation Complete Successfully!     
echo ===========================================
echo Next steps: Run start_all.bat to launch everything.
pause
