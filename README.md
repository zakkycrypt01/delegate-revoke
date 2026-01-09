# 🔐 Wallet Security Scanner & Approval Revoker

A comprehensive security toolkit to scan EVM-compatible wallets for dangerous token approvals and delegate permissions that could allow wallet drainers to steal your funds.

## 🚨 What This Tool Does

This toolkit helps you:
- **Scan** your wallet for all active ERC20 token approvals
- **Identify** dangerous approvals (especially infinite approvals)
- **Revoke** suspicious approvals to protect your funds
- **Prevent** wallet draining attacks

## ⚠️ What Are Dangerous Approvals?

When you interact with DeFi protocols, DEXes, or dApps, you often grant them permission to spend your tokens. This is done through ERC20 "approve" transactions. However:

- **Infinite Approvals**: Many dApps request unlimited access to your tokens
- **Forgotten Approvals**: Old approvals to contracts you no longer use
- **Malicious Contracts**: Scam sites that trick you into approving malicious contracts
- **Compromised Contracts**: Even legitimate contracts can be exploited

**Any contract with approval can drain the approved tokens from your wallet at any time!**

## 📋 Prerequisites

- Python 3.7 or higher
- RPC endpoint for the EVM chain you want to scan (Ethereum, BSC, Polygon, etc.)
- Your wallet address (for scanning)
- Your private key (only for revoking approvals)

## 🔧 Installation

1. Clone or download this repository:
```bash
cd delegate-revoke
```

2. Install dependencies:
```bash
pip install -r requirements.txt
```

## 📖 Usage

### 1. Scan Your Wallet

First, scan your wallet to find all active approvals:

```bash
python wallet_scanner.py YOUR_WALLET_ADDRESS \
  --rpc https://eth-mainnet.g.alchemy.com/v2/YOUR_API_KEY \
  --chain ETH \
  --output scan_results.json
```

**Parameters:**
- `YOUR_WALLET_ADDRESS`: Your wallet address (0x...)
- `--rpc`: RPC endpoint URL for the blockchain
- `--chain`: Chain name (for display only)
- `--from-block`: Starting block number (default: 0, scans entire history)
- `--output`: Save results to JSON file (optional)

**Example output:**
```
🔍 Scanning approval events from block 0 to latest...
✅ Found 45 approval events

📊 Found 12 unique token-spender pairs to check

================================================================================
🚨 SECURITY SCAN RESULTS
================================================================================

⚠️  WARNING: Found 3 active approvals!

[1] USDT (Tether USD)
    Token Address: 0xdac17f958d2ee523a2206206994597c13d831ec7
    Spender: 0x1111111254fb6c44bAC0beD2854e76F90643097d
    Your Balance: 1,250.0000 USDT
    🔴 DANGER: INFINITE APPROVAL
    ⚠️  This spender can drain ALL your USDT tokens!

[2] DAI (Dai Stablecoin)
    Token Address: 0x6b175474e89094c44da98b954eedeac495271d0f
    Spender: 0x7a250d5630B4cF539739dF2C5dAcb4c659F2488D
    Your Balance: 500.0000 DAI
    Approved Amount: 750.0000 DAI
    🟡 CAUTION: Partial approval active
```

### 2. Revoke Dangerous Approvals

After scanning, you can revoke approvals:

#### Option A: Revoke from scan results (recommended)

```bash
python revoke_approvals.py \
  --rpc https://eth-mainnet.g.alchemy.com/v2/YOUR_API_KEY \
  --input scan_results.json \
  --gas-price 30
```

#### Option B: Revoke specific approval

```bash
python revoke_approvals.py \
  --rpc https://eth-mainnet.g.alchemy.com/v2/YOUR_API_KEY \
  --token 0xTOKEN_ADDRESS \
  --spender 0xSPENDER_ADDRESS \
  --gas-price 30
```

**Parameters:**
- `--rpc`: RPC endpoint URL
- `--input`: JSON file from scanner (for batch revocation)
- `--token`: Token contract address (for single revocation)
- `--spender`: Spender contract address (for single revocation)
- `--gas-price`: Gas price in gwei (optional, uses network default if not set)
- `--dry-run`: Simulate without sending transactions
- `--yes`: Skip confirmation prompts (use with caution!)

**Security Note:** The script will prompt you for your private key. It's only used to sign transactions and is never stored or transmitted.

### 3. Test Before Revoking (Dry Run)

Always test first with `--dry-run`:

```bash
python revoke_approvals.py \
  --rpc YOUR_RPC_URL \
  --input scan_results.json \
  --dry-run
```

This simulates the revocation without sending any transactions.

## 🌐 Supported Networks

This tool works with any EVM-compatible chain. Popular options:

### Ethereum Mainnet
```bash
--rpc https://eth-mainnet.g.alchemy.com/v2/YOUR_API_KEY
```

### Binance Smart Chain
```bash
--rpc https://bsc-dataseed1.binance.org/
```

### Polygon
```bash
--rpc https://polygon-rpc.com/
```

### Arbitrum
```bash
--rpc https://arb1.arbitrum.io/rpc
```

### Optimism
```bash
--rpc https://mainnet.optimism.io
```

### Avalanche C-Chain
```bash
--rpc https://api.avax.network/ext/bc/C/rpc
```

## 🔍 Understanding the Output

### Approval Status Indicators

- 🔴 **DANGER: INFINITE APPROVAL** - Contract can drain unlimited tokens
- 🟠 **WARNING: Approval covers entire balance** - Contract can drain all your tokens
- 🟡 **CAUTION: Partial approval** - Contract has limited access

### What to Look For

**High Risk:**
- Infinite approvals to unknown contracts
- Approvals to contracts you don't recognize
- Old approvals from protocols you no longer use

**Medium Risk:**
- Large approvals that exceed your current balance
- Approvals to aggregators or routers

**Lower Risk:**
- Small approvals to known, actively-used protocols
- Approvals to audited DEXes you regularly use

## 🛡️ Best Practices

1. **Scan Regularly**: Check your approvals monthly or after interacting with new dApps
2. **Revoke Unused Approvals**: Remove approvals to protocols you no longer use
3. **Avoid Infinite Approvals**: Some wallets let you set limited approvals instead
4. **Research Before Approving**: Verify contract addresses before granting approvals
5. **Use Hardware Wallets**: For extra security when managing large amounts
6. **Monitor Your Wallet**: Set up alerts for unexpected transactions

## 💰 Gas Costs

Revoking approvals requires gas fees. Each revocation is a transaction that:
- Calls the token's `approve()` function with amount = 0
- Typically costs 30,000-50,000 gas
- At 30 gwei: ~0.0009-0.0015 ETH per revocation

The script estimates gas costs before sending transactions.

## 🚨 Security Warnings

1. **Never share your private key** - The revoke script needs it only for signing
2. **Use dry-run first** - Always test with `--dry-run` before actual revocation
3. **Verify addresses** - Double-check token and spender addresses
4. **Use trusted RPCs** - Use reputable RPC providers (Alchemy, Infura, etc.)
5. **Keep software updated** - Regularly update dependencies

## 📚 How Token Approvals Work

When you approve a contract:
```solidity
token.approve(spenderAddress, amount)
```

The spender can then transfer up to `amount` tokens from your wallet:
```solidity
token.transferFrom(yourAddress, destination, amount)
```

To revoke, we set the approval to 0:
```solidity
token.approve(spenderAddress, 0)
```

## 🤔 Common Questions

**Q: Will revoking approvals break my active positions?**
A: No, revoking only removes future spending permission. Your deposited funds stay where they are.

**Q: Do I need to revoke before withdrawing from a protocol?**
A: No, but it's good practice to revoke afterwards if you won't use the protocol again.

**Q: What if I don't recognize a spender address?**
A: Look it up on Etherscan. If it's not a known protocol, strongly consider revoking it.

**Q: How often should I scan?**
A: Monthly, or after interacting with new dApps, especially unfamiliar ones.

**Q: Can I revoke approvals through my wallet?**
A: Some wallets support this, but this tool gives you complete visibility and control.

## 🔗 Useful Resources

- [Etherscan Token Approvals](https://etherscan.io/tokenapprovalchecker)
- [Revoke.cash](https://revoke.cash) - Web-based approval manager
- [ERC20 Standard](https://eips.ethereum.org/EIPS/eip-20)

## 📄 License

MIT License - Feel free to use and modify for your security needs.

## ⚠️ Disclaimer

This tool is provided as-is for educational and security purposes. Always verify transactions before sending them. The authors are not responsible for any loss of funds due to misuse or errors. Use at your own risk.

---

**Stay safe and protect your crypto! 🛡️**
