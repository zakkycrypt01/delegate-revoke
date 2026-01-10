#!/usr/bin/env python3
"""
Revoke Approvals Script
Revokes dangerous ERC20 token approvals to protect your wallet from drainers.
"""

import json
from web3 import Web3
from eth_account import Account
from typing import List
import argparse
import sys
import getpass

# ERC20 ABI for approve function
ERC20_ABI = json.loads('''[
    {
        "constant": false,
        "inputs": [
            {"name": "_spender", "type": "address"},
            {"name": "_value", "type": "uint256"}
        ],
        "name": "approve",
        "outputs": [{"name": "", "type": "bool"}],
        "type": "function"
    },
    {
        "constant": true,
        "inputs": [],
        "name": "symbol",
        "outputs": [{"name": "", "type": "string"}],
        "type": "function"
    }
]''')


class ApprovalRevoker:
    def __init__(self, rpc_url: str, private_key: str = None):
        """
        Initialize the approval revoker
        
        Args:
            rpc_url: RPC endpoint URL for the EVM chain
            private_key: Private key for signing transactions (optional, can prompt)
        """
        self.w3 = Web3(Web3.HTTPProvider(rpc_url))
        if not self.w3.is_connected():
            raise ConnectionError(f"Failed to connect to RPC endpoint: {rpc_url}")
        
        if private_key:
            if not private_key.startswith('0x'):
                private_key = '0x' + private_key
            self.account = Account.from_key(private_key)
        else:
            self.account = None
    
    def set_private_key(self, private_key: str):
        """Set private key after initialization"""
        if not private_key.startswith('0x'):
            private_key = '0x' + private_key
        self.account = Account.from_key(private_key)
    
    def revoke_approval(self, token_address: str, spender_address: str, 
                       gas_price_gwei: float = None, dry_run: bool = False) -> dict:
        """
        Revoke approval by setting allowance to 0
        
        Args:
            token_address: ERC20 token contract address
            spender_address: Spender contract address to revoke
            gas_price_gwei: Gas price in gwei (None for auto)
            dry_run: If True, simulate without sending transaction
            
        Returns:
            Transaction result dictionary
        """
        if not self.account:
            raise ValueError("No private key set. Cannot sign transactions.")
        
        token_contract = self.w3.eth.contract(
            address=Web3.to_checksum_address(token_address),
            abi=ERC20_ABI
        )
        
        # Get token symbol for display
        try:
            symbol = token_contract.functions.symbol().call()
        except:
            symbol = "Unknown"
        
        # Build transaction to set allowance to 0
        spender_checksum = Web3.to_checksum_address(spender_address)
        
        print(f"\n📝 Preparing to revoke {symbol} approval for {spender_checksum}...")
        
        # Build transaction
        nonce = self.w3.eth.get_transaction_count(self.account.address)
        
        tx_params = {
            'from': self.account.address,
            'nonce': nonce,
            'chainId': self.w3.eth.chain_id
        }
        
        # Set gas price if provided, otherwise use auto
        if gas_price_gwei:
            tx_params['gasPrice'] = self.w3.to_wei(gas_price_gwei, 'gwei')
        
        # Build the approve transaction with 0 amount
        transaction = token_contract.functions.approve(
            spender_checksum,
            0
        ).build_transaction(tx_params)
        
        # Estimate gas
        try:
            gas_estimate = self.w3.eth.estimate_gas(transaction)
            transaction['gas'] = int(gas_estimate * 1.2)  # Add 20% buffer
        except Exception as e:
            print(f"⚠️  Warning: Gas estimation failed: {e}")
            transaction['gas'] = 100000  # Default gas limit
        
        # Calculate cost
        gas_price = transaction.get('gasPrice', self.w3.eth.gas_price)
        tx_cost_eth = (transaction['gas'] * gas_price) / 10**18
        
        print(f"💰 Estimated gas cost: {tx_cost_eth:.6f} ETH")
        
        if dry_run:
            print("🔍 DRY RUN - Transaction not sent")
            return {
                'status': 'simulated',
                'transaction': transaction,
                'gas_cost': tx_cost_eth
            }
        
        # Sign and send transaction
        print("✍️  Signing transaction...")
        signed_txn = self.account.sign_transaction(transaction)
        
        print("📤 Sending transaction...")
        tx_hash = self.w3.eth.send_raw_transaction(signed_txn.rawTransaction)
        tx_hash_hex = tx_hash.hex()
        
        print(f"📨 Transaction sent: {tx_hash_hex}")
        print("⏳ Waiting for confirmation...")
        
        # Wait for transaction receipt
        receipt = self.w3.eth.wait_for_transaction_receipt(tx_hash, timeout=300)
        
        if receipt['status'] == 1:
            print(f"✅ SUCCESS! Approval revoked.")
            print(f"   Gas used: {receipt['gasUsed']}")
        else:
            print(f"❌ FAILED! Transaction reverted.")
        
        return {
            'status': 'success' if receipt['status'] == 1 else 'failed',
            'tx_hash': tx_hash_hex,
            'gas_used': receipt['gasUsed'],
            'gas_cost': tx_cost_eth,
            'block_number': receipt['blockNumber']
        }
    
    def revoke_delegation(self, gas_price_gwei: float = None, dry_run: bool = False) -> dict:
        """
        Revoke EIP-7702 delegation by sending a self-transaction
        
        Args:
            gas_price_gwei: Gas price in gwei (None for auto)
            dry_run: If True, simulate without sending transaction
            
        Returns:
            Transaction result dictionary
        """
        if not self.account:
            raise ValueError("No private key set. Cannot sign transactions.")
        
        print(f"\n🔥 Attempting to revoke EIP-7702 delegation...")
        print("⚠️  WARNING: This will send a self-transaction to attempt clearing account code.")
        print("⚠️  Standard RPC endpoints may not fully support EIP-7702 revocation yet.\n")
        
        # Build self-transaction (send 0 ETH to self)
        nonce = self.w3.eth.get_transaction_count(self.account.address)
        
        tx_params = {
            'from': self.account.address,
            'to': self.account.address,
            'value': 0,
            'nonce': nonce,
            'data': '0x',
            'chainId': self.w3.eth.chain_id
        }
        
        # Set gas price if provided, otherwise use auto
        if gas_price_gwei:
            tx_params['gasPrice'] = self.w3.to_wei(gas_price_gwei, 'gwei')
        
        # Estimate gas
        try:
            gas_estimate = self.w3.eth.estimate_gas(tx_params)
            tx_params['gas'] = int(gas_estimate * 1.2)  # Add 20% buffer
        except Exception as e:
            print(f"⚠️  Warning: Gas estimation failed: {e}")
            tx_params['gas'] = 21000  # Standard transfer gas
        
        # Calculate cost
        gas_price = tx_params.get('gasPrice', self.w3.eth.gas_price)
        tx_cost_eth = (tx_params['gas'] * gas_price) / 10**18
        
        print(f"💰 Estimated gas cost: {tx_cost_eth:.6f} ETH")
        
        if dry_run:
            print("🔍 DRY RUN - Transaction not sent")
            return {
                'status': 'simulated',
                'transaction': tx_params,
                'gas_cost': tx_cost_eth
            }
        
        # Sign and send transaction
        print("✍️  Signing transaction...")
        signed_txn = self.account.sign_transaction(tx_params)
        
        print("📤 Sending transaction...")
        tx_hash = self.w3.eth.send_raw_transaction(signed_txn.rawTransaction)
        tx_hash_hex = tx_hash.hex()
        
        print(f"📨 Transaction sent: {tx_hash_hex}")
        print("⏳ Waiting for confirmation...")
        
        # Wait for transaction receipt
        receipt = self.w3.eth.wait_for_transaction_receipt(tx_hash, timeout=300)
        
        if receipt['status'] == 1:
            print(f"✅ Transaction confirmed! Gas used: {receipt['gasUsed']}")
            
            # Verify if delegation was cleared
            print("\n🔍 Verifying delegation removal...")
            code = self.w3.eth.get_code(self.account.address)
            code_hex = code.hex()
            
            if code_hex and code_hex != '':
                print(f"⚠️  WARNING: Account still has code ({len(code)} bytes)")
                print(f"   Code: {code_hex}")
                print("\n💡 The delegation may require a proper EIP-7702 transaction with empty authorization list.")
                print("   Alternative actions:")
                print("   1. Transfer all assets to a new wallet immediately")
                print("   2. Contact your wallet provider for EIP-7702 support")
                print("   3. Use a wallet that supports EIP-7702 transactions")
                
                return {
                    'status': 'partial',
                    'tx_hash': tx_hash_hex,
                    'gas_used': receipt['gasUsed'],
                    'gas_cost': tx_cost_eth,
                    'block_number': receipt['blockNumber'],
                    'delegation_cleared': False,
                    'message': 'Transaction successful but delegation code still present'
                }
            else:
                print("✅ SUCCESS! Delegation has been cleared!")
                print("   Your wallet is now safe.")
                
                return {
                    'status': 'success',
                    'tx_hash': tx_hash_hex,
                    'gas_used': receipt['gasUsed'],
                    'gas_cost': tx_cost_eth,
                    'block_number': receipt['blockNumber'],
                    'delegation_cleared': True
                }
        else:
            print(f"❌ FAILED! Transaction reverted.")
            return {
                'status': 'failed',
                'tx_hash': tx_hash_hex,
                'gas_used': receipt.get('gasUsed', 0),
                'gas_cost': tx_cost_eth
            }
    
    def revoke_multiple(self, approvals: List[dict], gas_price_gwei: float = None,
                       dry_run: bool = False, confirm_each: bool = True) -> List[dict]:
        """
        Revoke multiple approvals
        
        Args:
            approvals: List of approval dictionaries with 'token_address' and 'spender'
            gas_price_gwei: Gas price in gwei
            dry_run: Simulate without sending
            confirm_each: Ask for confirmation before each revocation
            
        Returns:
            List of transaction results
        """
        results = []
        
        print(f"\n🎯 Planning to revoke {len(approvals)} approvals")
        
        for idx, approval in enumerate(approvals, 1):
            print(f"\n{'='*60}")
            print(f"[{idx}/{len(approvals)}] {approval.get('token_symbol', 'Unknown')}")
            print(f"Token: {approval['token_address']}")
            print(f"Spender: {approval['spender']}")
            
            if confirm_each and not dry_run:
                response = input("\n❓ Revoke this approval? (y/n/q): ").lower()
                if response == 'q':
                    print("🛑 Stopping revocation process")
                    break
                elif response != 'y':
                    print("⏭️  Skipped")
                    continue
            
            try:
                result = self.revoke_approval(
                    approval['token_address'],
                    approval['spender'],
                    gas_price_gwei,
                    dry_run
                )
                results.append({
                    **approval,
                    **result
                })
            except Exception as e:
                print(f"❌ Error revoking approval: {e}")
                results.append({
                    **approval,
                    'status': 'error',
                    'error': str(e)
                })
        
        return results


def main():
    parser = argparse.ArgumentParser(
        description='Revoke dangerous ERC20 token approvals and EIP-7702 delegations'
    )
    parser.add_argument('--rpc', required=True, help='RPC endpoint URL')
    parser.add_argument('--token', help='Token contract address to revoke')
    parser.add_argument('--spender', help='Spender address to revoke')
    parser.add_argument('--input', help='JSON file from wallet scanner')
    parser.add_argument('--gas-price', type=float, help='Gas price in gwei')
    parser.add_argument('--dry-run', action='store_true', 
                       help='Simulate without sending transactions')
    parser.add_argument('--yes', action='store_true',
                       help='Skip confirmation prompts')
    
    args = parser.parse_args()
    
    try:
        # Get private key (securely)
        if not args.dry_run:
            print("🔐 Enter your private key (input hidden):")
            private_key = getpass.getpass("Private Key: ")
        else:
            private_key = None
        
        # Initialize revoker
        revoker = ApprovalRevoker(args.rpc, private_key)
        
        # Process based on input method
        if args.input:
            # Load from scanner output
            with open(args.input, 'r') as f:
                data = json.load(f)
            
            # Handle both old format (list) and new format (dict with approvals/delegations)
            if isinstance(data, dict):
                approvals = data.get('approvals', [])
                delegations = data.get('delegations', [])
                
                # Warn about delegations
                if delegations:
                    print("\n" + "="*60)
                    print("🚨 CRITICAL: DELEGATIONS DETECTED!")
                    print("="*60)
                    print(f"\n⚠️  Found {len(delegations)} active delegation(s)!")
                    print("⚠️  Delegations are MORE DANGEROUS than approvals!")
                    print("⚠️  They allow complete control of your wallet!\n")
                    
                    for idx, delegation in enumerate(delegations, 1):
                        print(f"[{idx}] Delegate: {delegation.get('delegate_address', 'Unknown')}")
                        print(f"    Type: {delegation.get('type', 'Unknown')}")
                        print(f"    Description: {delegation.get('description', 'N/A')}\n")
                    
                    print("="*60 + "\n")
                    
                    # Ask if user wants to revoke delegations
                    if not args.yes:
                        response = input("Do you want to attempt to revoke delegation(s)? (yes/no): ").strip().lower()
                        if response not in ['yes', 'y']:
                            print("⏭️  Skipping delegation revocation.")
                            print("💡 TIP: Transfer all assets to a new wallet immediately!\n")
                            delegations = []  # Clear to skip processing
                    
                    # Process delegations
                    delegation_results = []
                    for idx, delegation in enumerate(delegations, 1):
                        print(f"\n{'='*60}")
                        print(f"🔥 Revoking Delegation {idx}/{len(delegations)}")
                        print(f"{'='*60}")
                        print(f"Delegate: {delegation.get('delegate_address', 'Unknown')}")
                        print(f"Type: {delegation.get('type', 'Unknown')}\n")
                        
                        if not args.yes and not args.dry_run:
                            confirm = input("Proceed with revocation? (yes/no): ").strip().lower()
                            if confirm not in ['yes', 'y']:
                                print("⏭️  Skipped")
                                continue
                        
                        try:
                            result = revoker.revoke_delegation(
                                args.gas_price,
                                args.dry_run
                            )
                            delegation_results.append({
                                **delegation,
                                **result
                            })
                        except Exception as e:
                            print(f"❌ Error revoking delegation: {e}")
                            delegation_results.append({
                                **delegation,
                                'status': 'error',
                                'error': str(e)
                            })
                    
                    if delegation_results:
                        print("\n" + "="*60)
                        print("📊 DELEGATION REVOCATION SUMMARY")
                        print("="*60)
                        successful = sum(1 for r in delegation_results if r.get('status') == 'success')
                        partial = sum(1 for r in delegation_results if r.get('status') == 'partial')
                        failed = sum(1 for r in delegation_results if r.get('status') == 'failed')
                        errors = sum(1 for r in delegation_results if r.get('status') == 'error')
                        
                        print(f"✅ Successful: {successful}")
                        print(f"⚠️  Partial: {partial} (transaction sent but code still present)")
                        print(f"❌ Failed: {failed}")
                        print(f"🔥 Errors: {errors}")
                        print()
            elif isinstance(data, list):
                approvals = data
            else:
                print("❌ Error: Invalid JSON format")
                sys.exit(1)
            
            if not approvals:
                print("✅ No approvals to revoke!")
                if not delegations:
                    print("   Your wallet has no dangerous approvals or delegations.")
                return
            
            # Revoke multiple
            results = revoker.revoke_multiple(
                approvals,
                args.gas_price,
                args.dry_run,
                confirm_each=not args.yes
            )
            
            # Summary
            print("\n" + "="*60)
            print("📊 REVOCATION SUMMARY")
            print("="*60)
            successful = sum(1 for r in results if r.get('status') == 'success')
            failed = sum(1 for r in results if r.get('status') == 'failed')
            errors = sum(1 for r in results if r.get('status') == 'error')
            
            print(f"✅ Successful: {successful}")
            print(f"❌ Failed: {failed}")
            print(f"⚠️  Errors: {errors}")
            
        elif args.token and args.spender:
            # Single revocation
            result = revoker.revoke_approval(
                args.token,
                args.spender,
                args.gas_price,
                args.dry_run
            )
            print(f"\n📊 Result: {result}")
        else:
            print("❌ Error: Must provide either --input or both --token and --spender")
            sys.exit(1)
        
    except KeyboardInterrupt:
        print("\n\n🛑 Operation cancelled by user")
        sys.exit(1)
    except Exception as e:
        print(f"\n❌ Error: {e}")
        sys.exit(1)


if __name__ == '__main__':
    main()
