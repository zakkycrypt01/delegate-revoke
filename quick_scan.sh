#!/bin/bash

# Quick start script for scanning common chains

echo "🔐 Wallet Security Scanner - Quick Start"
echo "========================================"
echo ""

# Determine the correct Python executable
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

if [ -f "$SCRIPT_DIR/.venv/bin/python" ]; then
    PYTHON="$SCRIPT_DIR/.venv/bin/python"
elif command -v python3 &> /dev/null; then
    PYTHON="python3"
else
    echo "❌ Python 3 is not installed. Please install Python 3.7 or higher."
    exit 1
fi

# Check if dependencies are installed
if ! $PYTHON -c "import web3" &> /dev/null; then
    echo "❌ Dependencies not installed. Please run:"
    echo "   python3 -m pip install -r requirements.txt"
    exit 1
fi

# Get wallet address
echo "Enter your wallet address:"
read WALLET_ADDRESS

# Chain selection
echo ""
echo "Select chain to scan:"
echo "1) Ethereum Mainnet"
echo "2) Binance Smart Chain"
echo "3) Polygon"
echo "4) Arbitrum"
echo "5) Optimism"
echo "6) Custom RPC"
read -p "Choice (1-6): " CHAIN_CHOICE

case $CHAIN_CHOICE in
    1)
        CHAIN_NAME="Ethereum"
        RPC_URL="https://eth.llamarpc.com"
        ;;
    2)
        CHAIN_NAME="BSC"
        RPC_URL="https://bsc-dataseed1.binance.org/"
        ;;
    3)
        CHAIN_NAME="Polygon"
        RPC_URL="https://polygon-rpc.com/"
        ;;
    4)
        CHAIN_NAME="Arbitrum"
        RPC_URL="https://arb1.arbitrum.io/rpc"
        ;;
    5)
        CHAIN_NAME="Optimism"
        RPC_URL="https://mainnet.optimism.io"
        ;;
    6)
        echo "Enter custom RPC URL:"
        read RPC_URL
        CHAIN_NAME="Custom"
        ;;
    *)
        echo "❌ Invalid choice"
        exit 1
        ;;
esac

echo ""
echo "🔍 Scanning $CHAIN_NAME for wallet: $WALLET_ADDRESS"
echo ""

# Run the scanner
$PYTHON wallet_scanner.py "$WALLET_ADDRESS" \
    --rpc "$RPC_URL" \
    --chain "$CHAIN_NAME" \
    --output "scan_results_${CHAIN_NAME}.json"

SCAN_EXIT_CODE=$?

echo ""
if [ $SCAN_EXIT_CODE -eq 1 ]; then
    echo "⚠️  Dangerous approvals found!"
    echo ""
    read -p "Do you want to revoke them now? (y/n): " REVOKE_CHOICE
    
    if [ "$REVOKE_CHOICE" = "y" ]; then
        echo ""
        echo "🔧 Starting revocation process..."
        $PYTHON revoke_approvals.py \
            --rpc "$RPC_URL" \
            --input "scan_results_${CHAIN_NAME}.json"
    else
        echo "ℹ️  You can revoke later using:"
        echo "   $PYTHON revoke_approvals.py --rpc $RPC_URL --input scan_results_${CHAIN_NAME}.json"
    fi
else
    echo "✅ No active approvals found. Your wallet is safe on $CHAIN_NAME!"
fi
