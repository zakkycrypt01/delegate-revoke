# 🔐 Wallet Security Scanner - Web Interface

A modern web application for scanning and revoking dangerous token approvals on EVM-compatible blockchains. **Your private keys never leave your browser!**

## ✨ Features

- 🔌 **Secure Wallet Connection** - Connect with MetaMask, WalletConnect, or Coinbase Wallet
- 🔍 **Multi-Chain Support** - Ethereum, BSC, Polygon, Arbitrum, Avalanche
- ⚡ **Real-time Scanning** - Detect dangerous token approvals instantly
- 🛡️ **One-Click Revoke** - Remove malicious approvals with a single click
- 🎨 **Modern UI** - Beautiful, responsive interface
- 🔒 **Privacy First** - All operations happen in your browser, no private keys stored

## 🚀 Quick Start

### Prerequisites

- Python 3.7+
- A Web3 wallet (MetaMask recommended)
- Modern web browser

### Installation

1. Install dependencies:
```bash
pip install -r requirements.txt
```

2. Start the web server:
```bash
python app.py
```

3. Open your browser and navigate to:
```
http://localhost:5000
```

### Usage

1. **Connect Wallet** - Click "Connect Wallet" and approve the connection in your wallet
2. **Select Network** - Choose the blockchain network you want to scan
3. **Scan for Approvals** - Click "Start Scanning" to find all active approvals
4. **Review Results** - See all your token approvals, with dangerous ones highlighted
5. **Revoke Approvals** - Click "Revoke" next to any approval you want to remove

## 🔐 Security Features

### Why This is Safer Than Private Keys

The original CLI version required pasting your private key, which is dangerous:
- ❌ Private keys could be logged
- ❌ Risk of copy/paste hijacking
- ❌ Private keys stored in terminal history

The new web interface uses **wallet connection**:
- ✅ Private keys stay in your wallet
- ✅ You approve each transaction
- ✅ All signing happens locally
- ✅ Zero trust architecture

### What Are Dangerous Approvals?

When you interact with DeFi protocols or dApps, you grant them permission to spend your tokens. However:

- **Infinite Approvals** 🚨 - Many dApps request unlimited access
- **Forgotten Approvals** ⚠️ - Old approvals to contracts you no longer use  
- **Malicious Contracts** 💀 - Scam sites that trick you into approving
- **Compromised Contracts** 🐛 - Even legitimate contracts can be exploited

**Any contract with approval can drain your tokens at any time!**

## 🌐 Supported Networks

- **Ethereum** (Chain ID: 1)
- **BSC** (Chain ID: 56)
- **Polygon** (Chain ID: 137)
- **Arbitrum** (Chain ID: 42161)
- **Avalanche** (Chain ID: 43114)

## 📁 Project Structure

```
delegate-revoke/
├── app.py                 # Flask web server
├── index.html            # Main web interface
├── static/
│   ├── app.js           # Frontend JavaScript (Web3 integration)
│   └── styles.css       # Styling
├── wallet_scanner.py    # Original CLI scanner (still works)
├── revoke_approvals.py  # Original CLI revoker (still works)
└── requirements.txt     # Python dependencies
```

## 🛠️ Legacy CLI Tools

The original Python CLI tools are still available:

### Scan Wallet (CLI)
```bash
python wallet_scanner.py YOUR_WALLET_ADDRESS \
  --rpc https://eth.llamarpc.com \
  --output results.json
```

### Revoke Approvals (CLI)
```bash
python revoke_approvals.py \
  --rpc https://eth.llamarpc.com \
  --input results.json \
  --private-key YOUR_PRIVATE_KEY
```

**Note:** The web interface is recommended for better security.

## 🎯 How It Works

1. **Wallet Connection** - Uses ethers.js to connect to your Web3 wallet
2. **Event Scanning** - Queries blockchain for all ERC20 Approval events
3. **Allowance Check** - Verifies current allowance for each approval
4. **Token Info** - Fetches token symbols and decimals
5. **Display Results** - Shows all active approvals with risk indicators
6. **Revoke** - Sends approve(spender, 0) transaction to revoke

## 🔧 Configuration

### Custom RPC Endpoints

Edit [static/app.js](static/app.js#L2) to add custom RPC endpoints:

```javascript
const NETWORK_CONFIGS = {
    1: { name: 'Ethereum', rpc: 'YOUR_RPC_URL', explorer: 'https://etherscan.io' },
    // Add more networks...
};
```

### Scan Depth

By default, scans the last 50,000 blocks. Modify in [static/app.js](static/app.js#L168):

```javascript
const fromBlock = Math.max(0, currentBlock - 50000); // Adjust this number
```

## 🐛 Troubleshooting

### Wallet Won't Connect
- Make sure MetaMask or another Web3 wallet is installed
- Check that you're not blocking popups
- Try refreshing the page

### Scan Returns No Results
- Verify you're on the correct network
- Check that the RPC endpoint is working
- Try scanning from an earlier block

### Transaction Failed
- Ensure you have enough ETH/BNB/MATIC for gas
- Check network congestion - try increasing gas price
- Verify the approval still exists

## 🤝 Contributing

Contributions welcome! Feel free to:
- Report bugs
- Suggest features
- Submit pull requests

## ⚠️ Disclaimer

This tool is provided as-is. Always verify transactions before signing. The developers are not responsible for any loss of funds.

## 📄 License

MIT License - Use at your own risk

## 🙏 Acknowledgments

- Built with [ethers.js](https://docs.ethers.org/)
- Inspired by [revoke.cash](https://revoke.cash)
- Network data from various RPC providers

---

**Stay safe! Regularly audit your token approvals.** 🛡️
