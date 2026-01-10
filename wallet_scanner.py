#!/usr/bin/env python3
"""
Wallet Security Scanner for EVM Chains
Scans for dangerous delegate permissions and approvals that could allow wallet drainers.
"""

import json
from web3 import Web3
from decimal import Decimal
from typing import List, Dict, Any
import argparse
import sys
from token_risk_db import get_token_risk_scorer

# ERC20 ABI - only the functions we need
ERC20_ABI = json.loads('''[
    {
        "constant": true,
        "inputs": [{"name": "_owner", "type": "address"}, {"name": "_spender", "type": "address"}],
        "name": "allowance",
        "outputs": [{"name": "", "type": "uint256"}],
        "type": "function"
    },
    {
        "constant": true,
        "inputs": [],
        "name": "name",
        "outputs": [{"name": "", "type": "string"}],
        "type": "function"
    },
    {
        "constant": true,
        "inputs": [],
        "name": "symbol",
        "outputs": [{"name": "", "type": "string"}],
        "type": "function"
    },
    {
        "constant": true,
        "inputs": [],
        "name": "decimals",
        "outputs": [{"name": "", "type": "uint8"}],
        "type": "function"
    },
    {
        "constant": true,
        "inputs": [{"name": "_owner", "type": "address"}],
        "name": "balanceOf",
        "outputs": [{"name": "balance", "type": "uint256"}],
        "type": "function"
    }
]''')

# Common ERC20 event signature for Approval
APPROVAL_EVENT_SIGNATURE = "0x8c5be1e5ebec7d5bd14f71427d1e84f3dd0314c0f7b2291e5b200ac8c7c3b925"

# EIP-7702 specific constants
AUTHORITY_SET_SIGNATURE = "0x8c5be1e5ebec7d5bd14f71427d1e84f3dd0314c0f7b2291e5b200ac8c7c3b926"
EIP7702_MAGIC = "ef0100"  # EIP-7702 delegation designator prefix (without 0x)

# Infinite approval threshold (commonly used value)
INFINITE_APPROVAL = 2**256 - 1

class WalletScanner:
    def __init__(self, rpc_url: str, wallet_address: str, api_key: str = None):
        """
        Initialize the wallet scanner
        
        Args:
            rpc_url: RPC endpoint URL for the EVM chain
            wallet_address: The wallet address to scan
            api_key: Optional API key for block explorer (Etherscan, BSCScan, etc.)
        """
        self.w3 = Web3(Web3.HTTPProvider(rpc_url))
        if not self.w3.is_connected():
            raise ConnectionError(f"Failed to connect to RPC endpoint: {rpc_url}")
        
        self.wallet_address = Web3.to_checksum_address(wallet_address)
        self.api_key = api_key
        self.risk_scorer = get_token_risk_scorer()  # Initialize risk scorer
        
    def get_approval_events(self, from_block: int = 0, to_block: str = 'latest') -> List[Dict[str, Any]]:
        """
        Get all approval events for the wallet with chunked scanning
        
        Args:
            from_block: Starting block number
            to_block: Ending block number or 'latest'
            
        Returns:
            List of approval events
        """
        print(f"🔍 Scanning approval events from block {from_block} to {to_block}...")
        
        try:
            # Get current block if using 'latest'
            if to_block == 'latest':
                to_block = self.w3.eth.block_number
            else:
                to_block = int(to_block)
            
            # Scan in chunks to avoid RPC limits
            # Some RPC providers limit to 1k-10k blocks per request
            chunk_size = 1000  # Conservative 1k blocks per chunk
            all_logs = []
            current_from = from_block
            chunk_num = 0
            
            while current_from < to_block:
                current_to = min(current_from + chunk_size, to_block)
                chunk_num += 1
                
                try:
                    # Show progress every 10 chunks
                    if chunk_num % 10 == 0 or chunk_num == 1:
                        progress = ((current_from - from_block) / (to_block - from_block)) * 100
                        print(f"   Progress: {progress:.1f}% ({chunk_num} chunks scanned, {len(all_logs)} events found)")
                    
                    filter_params = {
                        'fromBlock': current_from,
                        'toBlock': current_to,
                        'topics': [
                            APPROVAL_EVENT_SIGNATURE,
                            '0x' + self.wallet_address[2:].lower().zfill(64)
                        ]
                    }
                    
                    chunk_logs = self.w3.eth.get_logs(filter_params)
                    all_logs.extend(chunk_logs)
                    
                except Exception as chunk_error:
                    if chunk_num == 1:
                        # First chunk failed - show error
                        print(f"   Chunk {chunk_num} failed: {chunk_error}")
                    # Continue with next chunk
                
                current_from = current_to + 1
                
                # Small delay to avoid rate limiting
                if current_from < to_block:
                    import time
                    time.sleep(0.05)  # Reduced to 50ms
            
            print(f"✅ Total approval events found: {len(all_logs)}")
            return all_logs
            
        except Exception as e:
            print(f"⚠️  Error fetching approval events: {e}")
            return []
    
    def get_approval_transaction_history(self, log: Dict[str, Any]) -> Dict[str, Any]:
        """
        Get transaction details for an approval event
        
        Args:
            log: Approval event log from blockchain
            
        Returns:
            Dictionary with transaction history
        """
        try:
            tx_hash = log.get('transactionHash', '').hex() if isinstance(log.get('transactionHash'), bytes) else log.get('transactionHash')
            block_number = log.get('blockNumber', 0)
            log_index = log.get('logIndex', 0)
            
            # Try to get transaction details
            try:
                tx = self.w3.eth.get_transaction(tx_hash)
                timestamp = self.w3.eth.get_block(block_number)['timestamp']
                
                return {
                    'tx_hash': tx_hash,
                    'block_number': block_number,
                    'log_index': log_index,
                    'timestamp': timestamp,
                    'from_address': tx['from'],
                    'gas_used': tx.get('gas', 'N/A'),
                    'gas_price_gwei': Web3.from_wei(tx.get('gasPrice', 0), 'gwei')
                }
            except Exception as e:
                print(f"⚠️  Could not fetch transaction details: {e}")
                return {
                    'tx_hash': tx_hash,
                    'block_number': block_number,
                    'log_index': log_index,
                    'timestamp': None,
                    'from_address': None,
                    'gas_used': 'N/A',
                    'gas_price_gwei': 0
                }
        except Exception as e:
            print(f"⚠️  Error getting transaction history: {e}")
            return {}
    
    def check_approval(self, token_address: str, spender_address: str, log: Dict[str, Any] = None) -> Dict[str, Any]:
        """
        Check the current approval amount for a specific token and spender
        
        Args:
            token_address: ERC20 token contract address
            spender_address: Spender contract address
            log: Optional approval event log for history
            
        Returns:
            Dictionary with approval details
        """
        try:
            token_contract = self.w3.eth.contract(
                address=Web3.to_checksum_address(token_address),
                abi=ERC20_ABI
            )
            
            # Get token info
            try:
                name = token_contract.functions.name().call()
                symbol = token_contract.functions.symbol().call()
                decimals = token_contract.functions.decimals().call()
            except Exception:
                name = "Unknown"
                symbol = "???"
                decimals = 18
            
            # Get current allowance
            allowance = token_contract.functions.allowance(
                self.wallet_address,
                Web3.to_checksum_address(spender_address)
            ).call()
            
            # Get wallet's token balance
            try:
                balance = token_contract.functions.balanceOf(self.wallet_address).call()
            except Exception:
                balance = 0
            
            # Get transaction history if log provided
            tx_history = {}
            if log:
                tx_history = self.get_approval_transaction_history(log)
            
            return {
                'token_address': token_address,
                'token_name': name,
                'token_symbol': symbol,
                'decimals': decimals,
                'spender': spender_address,
                'allowance': allowance,
                'balance': balance,
                'is_infinite': allowance >= INFINITE_APPROVAL * 0.9,  # Check if close to infinite
                'is_dangerous': allowance > 0,
                'risk_assessment': self.risk_scorer.score_approval(
                    spender_address, allowance, allowance >= INFINITE_APPROVAL * 0.9, symbol
                ),
                'transaction_history': tx_history
            }
        except Exception as e:
            print(f"⚠️  Error checking approval for {token_address}: {e}")
            return None
    
    def scan_wallet(self, from_block: int = None) -> Dict[str, Any]:
        """
        Scan wallet for all active approvals and delegations
        
        Args:
            from_block: Starting block to scan from (None for auto-calculate based on chain)
            
        Returns:
            Dictionary with 'approvals' and 'delegations' lists
        """
        print(f"\n🔐 Starting wallet security scan for: {self.wallet_address}\n")
        
        # Get current block for range calculation
        try:
            current_block = self.w3.eth.block_number
            print(f"📈 Current block: {current_block:,}")
            
            # Auto-calculate from_block if not specified
            if from_block is None:
                # Default ranges optimized for both speed and coverage
                # Conservative ranges to work with RPC limits
                chain_id = self.w3.eth.chain_id
                if chain_id == 1:  # Ethereum
                    default_range = 50000  # ~1 week
                elif chain_id == 56:  # BSC
                    default_range = 200000  # ~1 week
                elif chain_id == 137:  # Polygon
                    default_range = 300000  # ~1 week
                elif chain_id == 42161:  # Arbitrum
                    default_range = 500000  # ~1 week
                else:
                    default_range = 50000
                
                from_block = max(0, current_block - default_range)
                print(f"📏 Auto-calculated scan range: {default_range:,} blocks (~1 week)")
            
            print(f"🔍 Scanning from block {from_block:,} to {current_block:,}\n")
        except Exception as e:
            print(f"⚠️  Error getting current block: {e}")
            print("💡 Using default range...\n")
            if from_block is None:
                from_block = 0
        
        # Check for EIP-7702 delegations (most critical)
        print("\n=== STEP 1: Check for EIP-7702 Delegations ===")
        delegations = self.check_eip7702_delegation()
        
        # Get all approval events
        print("\n=== STEP 2: Scan Token Approvals ===")
        approval_events = self.get_approval_events(from_block=from_block)
        
        # Create a map of token-spender pairs to their logs for history tracking
        approval_logs_map = {}
        
        # Extract unique token-spender pairs
        unique_approvals = set()
        for event in approval_events:
            token_address = '0x' + event['address'].hex() if isinstance(event['address'], bytes) else event['address']
            spender_address = '0x' + event['topics'][2].hex()[-40:] if len(event['topics']) > 2 else None
            
            if spender_address:
                pair = (token_address.lower(), spender_address.lower())
                unique_approvals.add(pair)
                # Store the most recent log for this pair
                approval_logs_map[pair] = event
        
        print(f"\n📊 Found {len(unique_approvals)} unique token-spender pairs to check\n")
        
        # Check current approval status for each pair
        dangerous_approvals = []
        checked = 0
        
        for token_addr, spender_addr in unique_approvals:
            checked += 1
            if checked % 10 == 0:
                print(f"Progress: {checked}/{len(unique_approvals)} checked...")
            
            # Get the log for this approval pair
            approval_log = approval_logs_map.get((token_addr, spender_addr))
            
            approval_info = self.check_approval(token_addr, spender_addr, approval_log)
            
            if approval_info and approval_info['is_dangerous']:
                dangerous_approvals.append(approval_info)
        
        print(f"\n⚠️  Security Scan Complete!")
        print(f"Found {len(dangerous_approvals)} dangerous approvals")
        print(f"Found {len(delegations)} active delegations\n")
        
        return {'approvals': dangerous_approvals, 'delegations': delegations}
    
    def revoke_approval(self, token_address: str, spender_address: str, private_key: str) -> bool:
        """
        Revoke a token approval by setting allowance to 0
        
        Args:
            token_address: ERC20 token contract address
            spender_address: Spender address to revoke
            private_key: Private key for signing transaction
            
        Returns:
            True if successful, False otherwise
        """
        from eth_account import Account
        
        try:
            print(f"\n🔄 Revoking approval for {token_address}...")
            
            # Create account from private key
            account = Account.from_key(private_key)
            
            if account.address.lower() != self.wallet_address.lower():
                print(f"❌ Private key mismatch! Key belongs to {account.address}")
                return False
            
            # Create token contract
            token_contract = self.w3.eth.contract(
                address=Web3.to_checksum_address(token_address),
                abi=ERC20_ABI
            )
            
            # Build approve(spender, 0) transaction
            nonce = self.w3.eth.get_transaction_count(self.wallet_address)
            
            tx = token_contract.functions.approve(
                Web3.to_checksum_address(spender_address),
                0
            ).build_transaction({
                'from': self.wallet_address,
                'nonce': nonce,
                'gas': 100000,
                'gasPrice': self.w3.eth.gas_price
            })
            
            # Sign transaction
            signed_tx = account.sign_transaction(tx)
            
            # Send transaction
            tx_hash = self.w3.eth.send_raw_transaction(signed_tx.raw_transaction)
            print(f"📤 Transaction sent: {tx_hash.hex()}")
            
            # Wait for receipt
            print("⏳ Waiting for confirmation...")
            receipt = self.w3.eth.wait_for_transaction_receipt(tx_hash, timeout=120)
            
            if receipt['status'] == 1:
                print(f"✅ Approval revoked successfully! Gas used: {receipt['gasUsed']}")
                return True
            else:
                print(f"❌ Transaction failed!")
                return False
                
        except Exception as e:
            print(f"❌ Error revoking approval: {e}")
            return False
    
    def revoke_delegation(self, private_key: str) -> bool:
        """
        Revoke EIP-7702 delegation by sending a transaction to clear account code
        
        Args:
            private_key: Private key for signing transaction
            
        Returns:
            True if successful, False otherwise
        """
        from eth_account import Account
        
        try:
            print(f"\n🔥 Attempting to revoke EIP-7702 delegation...")
            print("⚠️  WARNING: Standard RPC endpoints may not fully support EIP-7702 revocation yet.")
            print("⚠️  This will attempt to send a self-transaction which may clear the delegation.\n")
            
            # Create account from private key
            account = Account.from_key(private_key)
            
            if account.address.lower() != self.wallet_address.lower():
                print(f"❌ Private key mismatch! Key belongs to {account.address}")
                return False
            
            # Build a self-transaction (send 0 ETH to self)
            # In theory, this should trigger account code reset if sent from the delegated account
            nonce = self.w3.eth.get_transaction_count(self.wallet_address)
            
            tx = {
                'from': self.wallet_address,
                'to': self.wallet_address,
                'value': 0,
                'nonce': nonce,
                'gas': 21000,
                'gasPrice': self.w3.eth.gas_price,
                'data': '0x'
            }
            
            print("📝 Transaction details:")
            print(f"   From: {tx['from']}")
            print(f"   To: {tx['to']}")
            print(f"   Nonce: {tx['nonce']}")
            print(f"   Gas Price: {self.w3.from_wei(tx['gasPrice'], 'gwei')} Gwei")
            
            # Sign transaction
            signed_tx = account.sign_transaction(tx)
            
            # Send transaction
            tx_hash = self.w3.eth.send_raw_transaction(signed_tx.raw_transaction)
            print(f"\n📤 Transaction sent: {tx_hash.hex()}")
            print(f"   View on Etherscan: https://etherscan.io/tx/{tx_hash.hex()}")
            
            # Wait for receipt
            print("\n⏳ Waiting for confirmation...")
            receipt = self.w3.eth.wait_for_transaction_receipt(tx_hash, timeout=120)
            
            if receipt['status'] == 1:
                print(f"✅ Transaction confirmed! Gas used: {receipt['gasUsed']}")
                
                # Check if delegation was cleared
                print("\n🔍 Verifying delegation removal...")
                code = self.w3.eth.get_code(self.wallet_address)
                code_hex = code.hex()
                
                if code_hex and code_hex != '':
                    print(f"⚠️  WARNING: Account still has code ({len(code)} bytes)")
                    print(f"   Code: {code_hex}")
                    print("\n💡 The delegation may require a proper EIP-7702 transaction with empty authorization list.")
                    print("   Consider using a wallet that supports EIP-7702, such as:")
                    print("   - MetaMask with EIP-7702 support")
                    print("   - A dedicated EIP-7702 revocation tool")
                    return False
                else:
                    print("✅ SUCCESS! Delegation has been cleared!")
                    print("   Your wallet is now safe.")
                    return True
            else:
                print(f"❌ Transaction failed!")
                return False
                
        except Exception as e:
            print(f"❌ Error revoking delegation: {e}")
            print("\n💡 Alternative revocation methods:")
            print("   1. Use the web interface with MetaMask")
            print("   2. Contact your wallet provider for EIP-7702 support")
            print("   3. Transfer all assets to a new wallet immediately")
            return False
    
    def display_results(self, results: Dict[str, Any]):
        """
        Display scan results in a readable format
        
        Args:
            results: Dictionary containing 'approvals' and 'delegations'
        """
        approvals = results.get('approvals', [])
        delegations = results.get('delegations', [])
        
        print("\n" + "="*80)
        print("🚨 SECURITY SCAN RESULTS")
        print("="*80 + "\n")
        
        # Display delegations first (more critical)
        if delegations:
            print(f"🔴 CRITICAL WARNING: Found {len(delegations)} ACTIVE DELEGATIONS!\n")
            print("⚠️  Delegations allow other addresses to execute transactions on your behalf!")
            print("⚠️  This is MORE DANGEROUS than token approvals!")
            print("⚠️  REVOKE IMMEDIATELY unless you explicitly trust these addresses!\n")
            
            for idx, delegation in enumerate(delegations, 1):
                print(f"[DELEGATION {idx}] - {delegation.get('type', 'Unknown')}")
                print(f"    Delegate Address: {delegation['delegate_address']}")
                print(f"    Description: {delegation.get('description', 'N/A')}")
                print(f"    Detected: {delegation.get('detected_at', 'N/A')}")
                if delegation.get('code_hash'):
                    print(f"    Code Hash: {delegation['code_hash']}")
                print(f"    🔴 EXTREME DANGER: This can execute ANY transaction from your wallet!")
                print(f"    🔴 Including: Transfer tokens, NFTs, ETH, make contract calls, etc.")
                print()
        
        if not approvals and not delegations:
            print("✅ No active approvals or delegations found. Your wallet is safe!")
            return
        
        if approvals:
            print(f"⚠️  WARNING: Found {len(approvals)} active token approvals!\n")
        
        for idx, approval in enumerate(approvals, 1):
            allowance_human = approval['allowance'] / (10 ** approval['decimals'])
            balance_human = approval['balance'] / (10 ** approval['decimals'])
            
            print(f"[{idx}] {approval['token_symbol']} ({approval['token_name']})")
            print(f"    Token Address: {approval['token_address']}")
            print(f"    Spender: {approval['spender']}")
            print(f"    Your Balance: {balance_human:,.4f} {approval['token_symbol']}")
            
            if approval['is_infinite']:
                print(f"    🔴 DANGER: INFINITE APPROVAL")
                print(f"    ⚠️  This spender can drain ALL your {approval['token_symbol']} tokens!")
            else:
                print(f"    Approved Amount: {allowance_human:,.4f} {approval['token_symbol']}")
                if allowance_human >= balance_human:
                    print(f"    🟠 WARNING: Approval covers your entire balance")
                else:
                    print(f"    🟡 CAUTION: Partial approval active")
            
            print()
        
        print("="*80)
        print("💡 RECOMMENDATION: Review these approvals and revoke any suspicious ones!")
        print("="*80 + "\n")


def main():
    parser = argparse.ArgumentParser(
        description='Scan EVM wallet for dangerous delegate permissions and approvals'
    )
    parser.add_argument('wallet', help='Wallet address to scan')
    parser.add_argument('--rpc', required=True, help='RPC endpoint URL')
    parser.add_argument('--from-block', type=int, default=None, 
                       help='Starting block number (default: auto-calculate based on chain)')
    parser.add_argument('--chain', default='ETH', 
                       help='Chain name (for display purposes)')
    parser.add_argument('--output', help='Output results to JSON file')
    parser.add_argument('--revoke', action='store_true',
                       help='Interactive mode to revoke approvals/delegations')
    parser.add_argument('--private-key', help='Private key for revocation (use with caution!)')
    
    args = parser.parse_args()
    
    try:
        # Initialize scanner
        scanner = WalletScanner(args.rpc, args.wallet)
        
        # Scan wallet
        results = scanner.scan_wallet(from_block=args.from_block)
        
        # Display results
        scanner.display_results(results)
        
        # Save to file if requested
        if args.output:
            with open(args.output, 'w') as f:
                json.dump(results, f, indent=2, default=str)
            print(f"📄 Results saved to: {args.output}")
        
        # Revocation mode
        if args.revoke and (results.get('approvals') or results.get('delegations')):
            import getpass
            
            print("\n" + "="*80)
            print("🔧 REVOCATION MODE")
            print("="*80 + "\n")
            
            # Get private key
            if args.private_key:
                private_key = args.private_key
                if not private_key.startswith('0x'):
                    private_key = '0x' + private_key
            else:
                print("⚠️  You need your private key to revoke approvals/delegations.")
                print("⚠️  Your private key will NOT be stored or transmitted anywhere.")
                private_key = getpass.getpass("\nEnter your private key (hidden): ")
                if not private_key.startswith('0x'):
                    private_key = '0x' + private_key
            
            # Revoke delegations first (more critical)
            if results.get('delegations'):
                print("\n" + "="*80)
                print("🔥 REVOKING DELEGATIONS")
                print("="*80)
                
                for idx, delegation in enumerate(results['delegations'], 1):
                    print(f"\nDelegation {idx}: {delegation['delegate_address']}")
                    response = input("Revoke this delegation? (yes/no): ").strip().lower()
                    
                    if response in ['yes', 'y']:
                        success = scanner.revoke_delegation(private_key)
                        if success:
                            print("✅ Delegation revoked!")
                        else:
                            print("❌ Failed to revoke delegation. See instructions above.")
                    else:
                        print("⏭️  Skipped")
            
            # Revoke approvals
            if results.get('approvals'):
                print("\n" + "="*80)
                print("🔄 REVOKING TOKEN APPROVALS")
                print("="*80)
                
                for idx, approval in enumerate(results['approvals'], 1):
                    print(f"\nApproval {idx}: {approval['token_symbol']} -> {approval['spender'][:10]}...")
                    response = input("Revoke this approval? (yes/no/all): ").strip().lower()
                    
                    if response in ['yes', 'y']:
                        success = scanner.revoke_approval(
                            approval['token_address'],
                            approval['spender'],
                            private_key
                        )
                        if success:
                            print("✅ Approval revoked!")
                    elif response == 'all':
                        # Revoke all remaining
                        for remaining in results['approvals'][idx-1:]:
                            print(f"\nRevoking {remaining['token_symbol']}...")
                            scanner.revoke_approval(
                                remaining['token_address'],
                                remaining['spender'],
                                private_key
                            )
                        break
                    else:
                        print("⏭️  Skipped")
            
            print("\n" + "="*80)
            print("✅ REVOCATION PROCESS COMPLETE")
            print("="*80 + "\n")
        
        # Exit with error code if dangerous approvals or delegations found
        if results.get('approvals') or results.get('delegations'):
            sys.exit(1)
        
    except Exception as e:
        print(f"\n❌ Error: {e}")
        sys.exit(1)


if __name__ == '__main__':
    main()
