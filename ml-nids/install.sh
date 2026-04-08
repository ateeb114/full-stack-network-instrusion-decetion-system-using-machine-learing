#!/bin/bash
echo "==========================================="
echo "      Machine Learning NIDS Installer      "
echo "==========================================="

echo "[1/5] Creating Python virtual environment..."
python3 -m venv venv
source venv/bin/activate

echo ""
echo "[2/5] Installing Sniffer dependencies..."
pip install -r sniffer/requirements.txt

echo ""
echo "[3/5] Installing ML API dependencies..."
pip install -r ml-api/requirements.txt

echo ""
echo "[*] Training preliminary Random Forest Model..."
python ml-api/train_model.py

echo ""
echo "[4/5] Installing Node.js Backend dependencies..."
cd backend
npm install
cd ..

echo ""
echo "[5/5] Installing React Frontend dependencies..."
cd frontend
npm install
cd ..

echo ""
echo "==========================================="
echo "   Installation Complete Successfully!     "
echo "==========================================="
echo "You can now start the individual components."
