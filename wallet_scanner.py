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
        Get all approval events for the wallet
        
        Args:
            from_block: Starting block number
            to_block: Ending block number or 'latest'
            
        Returns:
            List of approval events
        """
        print(f"🔍 Scanning approval events from block {from_block} to {to_block}...")
        
        try:
            # Get approval events where wallet is the owner
            filter_params = {
                'fromBlock': from_block,
                'toBlock': to_block,
                'topics': [
                    APPROVAL_EVENT_SIGNATURE,
                    '0x' + self.wallet_address[2:].lower().zfill(64)  # Pad address to 32 bytes
                ]
            }
            
            logs = self.w3.eth.get_logs(filter_params)
            print(f"✅ Found {len(logs)} approval events")
            return logs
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
    
    def scan_wallet(self, from_block: int = 0) -> List[Dict[str, Any]]:
        """
        Scan wallet for all active approvals
        
        Args:
            from_block: Starting block to scan from
            
        Returns:
            List of dangerous approvals found
        """
        print(f"\n🔐 Starting wallet security scan for: {self.wallet_address}\n")
        
        # Get all approval events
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
        
        return dangerous_approvals
    
    def display_results(self, approvals: List[Dict[str, Any]]):
        """
        Display scan results in a readable format
        
        Args:
            approvals: List of approval information
        """
        print("\n" + "="*80)
        print("🚨 SECURITY SCAN RESULTS")
        print("="*80 + "\n")
        
        if not approvals:
            print("✅ No active approvals found. Your wallet is safe!")
            return
        
        print(f"⚠️  WARNING: Found {len(approvals)} active approvals!\n")
        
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
    parser.add_argument('--from-block', type=int, default=0, 
                       help='Starting block number (default: 0)')
    parser.add_argument('--chain', default='ETH', 
                       help='Chain name (for display purposes)')
    parser.add_argument('--output', help='Output results to JSON file')
    
    args = parser.parse_args()
    
    try:
        # Initialize scanner
        scanner = WalletScanner(args.rpc, args.wallet)
        
        # Scan wallet
        approvals = scanner.scan_wallet(from_block=args.from_block)
        
        # Display results
        scanner.display_results(approvals)
        
        # Save to file if requested
        if args.output:
            with open(args.output, 'w') as f:
                json.dump(approvals, f, indent=2, default=str)
            print(f"📄 Results saved to: {args.output}")
        
        # Exit with error code if dangerous approvals found
        if approvals:
            sys.exit(1)
        
    except Exception as e:
        print(f"\n❌ Error: {e}")
        sys.exit(1)


if __name__ == '__main__':
    main()
