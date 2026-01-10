# EIP-7702 Delegation Revocation Guide

## Critical Information

The wallet `0x464ada0b210d3f2239f23b91cd4e5e8db1f28c8f` has an active EIP-7702 delegation to `0x74df27b812583d3764fc841a58ff88acea319804`.

**⚠️ EXTREME DANGER**: This delegation allows the delegate address to:
- Transfer all tokens and NFTs
- Send all ETH
- Execute any contract calls
- Completely drain the wallet

## Detection

Both tools now detect EIP-7702 delegations:

### CLI Tool
```bash
python3 wallet_scanner.py 0x464ada0b210d3f2239f23b91cd4e5e8db1f28c8f \
  --rpc https://eth.llamarpc.com \
  --chain ETH \
  --from-block 21000000
```

### Web Interface
1. Start server: `python3 app.py`
2. Open http://localhost:5000
3. Connect wallet or paste address
4. Select Ethereum network
5. Click "Scan Wallet"
6. Delegations appear first with critical warnings

## Revocation Methods

### Method 1: CLI Tool (Interactive)

```bash
python3 wallet_scanner.py 0x464ada0b210d3f2239f23b91cd4e5e8db1f28c8f \
  --rpc https://eth.llamarpc.com \
  --chain ETH \
  --from-block 21000000 \
  --revoke
```

The tool will:
1. Scan for delegations and approvals
2. Prompt for your private key (securely, not displayed)
3. Allow you to interactively revoke each item
4. Send transactions to clear delegations

### Method 2: Web Interface

1. Open http://localhost:5000
2. Connect with MetaMask (browser wallet mode)
3. Scan your wallet
4. Click "🔥 Revoke NOW" on delegation
5. Confirm transaction in MetaMask

**OR** for view-only mode:
1. Paste wallet address
2. Scan wallet
3. Click "🔥 Revoke NOW"
4. Enter private key when prompted
5. Confirm revocation

### Method 3: Manual Transaction

If automated methods don't work (EIP-7702 not fully supported):

1. **IMMEDIATELY** transfer all assets to a new wallet:
   - All tokens (use revoke.cash or similar)
   - All NFTs
   - All ETH
   
2. Consider the old wallet compromised

3. For proper revocation, you need:
   - A wallet with EIP-7702 transaction support
   - Send a transaction with `authorizationList: []`
   - This resets account code to `0x`

## Technical Details

### EIP-7702 Delegation Format

```
Account Code: 0xef0100 + <20 bytes delegate address>

Example:
ef010074df27b812583d3764fc841a58ff88acea319804
       ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^
       Delegate: 0x74df27b812583d3764fc841a58ff88acea319804
```

### Revocation Transaction

To properly revoke an EIP-7702 delegation:

```javascript
// Requires EIP-7702 transaction type (0x04)
{
  type: 0x04,
  chainId: 1,
  nonce: <current_nonce>,
  maxPriorityFeePerGas: <tip>,
  maxFeePerGas: <max_fee>,
  gas: 21000,
  to: <self_address>,
  value: 0,
  data: "0x",
  authorizationList: []  // Empty list clears delegation
}
```

### Current Limitations

- ethers.js v5 doesn't support EIP-7702 transactions natively
- Most RPC providers don't accept EIP-7702 transactions yet
- MetaMask support is being added

### Fallback Strategy

Our tools attempt to revoke by:
1. Sending a self-transaction (0 ETH to self)
2. This may trigger code reset on some implementations
3. Verifying if code is cleared after transaction

If this doesn't work:
- **Transfer all assets to new wallet IMMEDIATELY**
- The delegate can drain your wallet at any time
- Wait for wallet provider to add EIP-7702 support

## Verification

After revocation, verify with:

```bash
# CLI
python3 wallet_scanner.py <address> --rpc https://eth.llamarpc.com

# Or direct check
python3 -c "
from web3 import Web3
w3 = Web3(Web3.HTTPProvider('https://eth.llamarpc.com'))
code = w3.eth.get_code('<address>')
print('Code:', code.hex())
print('Status:', 'CLEAR ✅' if code.hex() == '' else 'STILL DELEGATED ⚠️')
"
```

## Emergency Contacts

If you cannot revoke the delegation:

1. **MetaMask**: Support for EIP-7702 transactions
2. **Ethereum Foundation**: EIP-7702 implementation status
3. **Security Teams**: Report active drainage

## Prevention

To avoid EIP-7702 delegations in the future:

1. Never sign transactions you don't understand
2. Review all authorization lists in transactions
3. Use hardware wallets with transaction review
4. Regularly scan your wallet with these tools
5. Be suspicious of "gas optimization" requests

## Files Modified

- `wallet_scanner.py`: Added `check_eip7702_delegation()`, `revoke_delegation()`, `revoke_approval()`
- `static/app.js`: Updated `scanDelegations()`, `executeRevokeDelegation()`
- `static/styles.css`: Added critical warning styling

## Usage Examples

### Scan Only
```bash
python3 wallet_scanner.py 0x464ada0b210d3f2239f23b91cd4e5e8db1f28c8f \
  --rpc https://eth.llamarpc.com \
  --from-block 21000000
```

### Scan and Revoke (Interactive)
```bash
python3 wallet_scanner.py 0x464ada0b210d3f2239f23b91cd4e5e8db1f28c8f \
  --rpc https://eth.llamarpc.com \
  --from-block 21000000 \
  --revoke
```

### Scan and Save Results
```bash
python3 wallet_scanner.py 0x464ada0b210d3f2239f23b91cd4e5e8db1f28c8f \
  --rpc https://eth.llamarpc.com \
  --from-block 21000000 \
  --output scan_results.json
```

### Start Web Interface
```bash
python3 app.py
# Open http://localhost:5000
```

## Support

For issues or questions:
1. Check console logs in browser (F12)
2. Review transaction on Etherscan
3. Verify RPC endpoint is responsive
4. Ensure sufficient ETH for gas fees
