#!/usr/bin/env python3
"""
Batch Operations for Multiple Approval Revocations
Handle revoking multiple approvals efficiently
"""

from typing import Dict, List, Any, Tuple
from web3 import Web3
from eth_account import Account
import json

class BatchRevoker:
    """Handles batch revocation of token approvals"""
    
    ERC20_ABI = [
        {
            "constant": False,
            "inputs": [
                {"name": "_spender", "type": "address"},
                {"name": "_value", "type": "uint256"}
            ],
            "name": "approve",
            "outputs": [{"name": "", "type": "bool"}],
            "type": "function"
        }
    ]
    
    def __init__(self, w3: Web3, chain_id: str):
        """
        Initialize batch revoker
        
        Args:
            w3: Web3 instance
            chain_id: Network chain ID
        """
        self.w3 = w3
        self.chain_id = chain_id
    
    def prepare_batch_revoke(self, approvals: List[Dict[str, Any]], 
                           user_address: str) -> Dict[str, Any]:
        """
        Prepare batch revocation transactions
        
        Args:
            approvals: List of approvals to revoke
            user_address: User's wallet address
            
        Returns:
            Prepared transaction data
        """
        transactions = []
        total_gas_estimate = 0
        
        for approval in approvals:
            token_address = approval.get('token_address', '')
            spender_address = approval.get('spender', '')
            
            # Create revoke transaction
            tx_data = self._create_revoke_tx(
                token_address, 
                spender_address,
                user_address
            )
            
            transactions.append(tx_data)
            total_gas_estimate += tx_data.get('gas_estimate', 45000)
        
        return {
            'transaction_count': len(transactions),
            'transactions': transactions,
            'total_gas_estimate': total_gas_estimate,
            'approvals_being_revoked': len(approvals),
            'status': 'ready'
        }
    
    def _create_revoke_tx(self, token_address: str, spender_address: str, 
                        user_address: str) -> Dict[str, Any]:
        """
        Create a single revoke transaction
        
        Args:
            token_address: Token contract address
            spender_address: Spender to revoke
            user_address: User's wallet
            
        Returns:
            Transaction data
        """
        try:
            contract = self.w3.eth.contract(
                address=Web3.to_checksum_address(token_address),
                abi=self.ERC20_ABI
            )
            
            # Build approve(spender, 0) transaction
            tx = contract.functions.approve(
                Web3.to_checksum_address(spender_address),
                0
            ).build_transaction({
                'from': Web3.to_checksum_address(user_address),
                'nonce': 0,  # Will be set by user before sending
                'gas': 45000,
                'gasPrice': self.w3.eth.gas_price
            })
            
            return {
                'token_address': token_address,
                'spender_address': spender_address,
                'function': 'approve(address,uint256)',
                'parameters': [spender_address, '0'],
                'gas_estimate': 45000,
                'tx_data': tx.get('data', ''),
                'value': '0'
            }
        except Exception as e:
            return {
                'token_address': token_address,
                'spender_address': spender_address,
                'error': str(e),
                'gas_estimate': 45000
            }
    
    def estimate_batch_cost(self, approvals: List[Dict[str, Any]], 
                          gas_price_gwei: float = None) -> Dict[str, Any]:
        """
        Estimate cost of batch revocation
        
        Args:
            approvals: Approvals to revoke
            gas_price_gwei: Gas price in gwei (uses current if None)
            
        Returns:
            Cost estimation
        """
        if gas_price_gwei is None:
            try:
                gas_price_wei = self.w3.eth.gas_price
                gas_price_gwei = gas_price_wei / (10 ** 9)
            except:
                gas_price_gwei = 20  # Default fallback
        
        # Gas per revoke (typical ERC20 approve = 45000 gas)
        gas_per_revoke = 45000
        total_gas = gas_per_revoke * len(approvals)
        
        # Calculate costs
        gas_cost_eth = (total_gas * gas_price_gwei) / (10 ** 9)
        eth_price_usd = 2500  # Placeholder
        gas_cost_usd = gas_cost_eth * eth_price_usd
        
        # Breakdown
        breakdown = []
        for i, approval in enumerate(approvals, 1):
            breakdown.append({
                'approval_num': i,
                'token': approval.get('token_symbol', 'Unknown'),
                'gas_cost_eth': round((gas_per_revoke * gas_price_gwei) / (10 ** 9), 8),
                'gas_cost_usd': round(((gas_per_revoke * gas_price_gwei) / (10 ** 9)) * eth_price_usd, 4)
            })
        
        return {
            'total_approvals': len(approvals),
            'total_gas_units': total_gas,
            'gas_per_approval': gas_per_revoke,
            'gas_price_gwei': round(gas_price_gwei, 2),
            'total_cost_eth': round(gas_cost_eth, 8),
            'total_cost_usd': round(gas_cost_usd, 2),
            'cost_breakdown': breakdown,
            'savings_summary': self._calculate_savings(approvals)
        }
    
    def _calculate_savings(self, approvals: List[Dict[str, Any]]) -> Dict[str, Any]:
        """
        Calculate what revoking these approvals will save
        
        Args:
            approvals: Approvals being revoked
            
        Returns:
            Savings analysis
        """
        high_risk = len([a for a in approvals if a.get('risk_assessment', {}).get('risk_level') in ['critical', 'high']])
        infinite = len([a for a in approvals if a.get('is_infinite', False)])
        
        risk_reduction = ''
        if infinite > 0:
            risk_reduction += f'Eliminates {infinite} unlimited approval(s). '
        if high_risk > 0:
            risk_reduction += f'Removes {high_risk} high-risk spender(s).'
        
        return {
            'approvals_being_secured': len(approvals),
            'infinite_approvals_removed': infinite,
            'high_risk_removed': high_risk,
            'security_impact': risk_reduction or 'Improves wallet security'
        }
    
    def get_batch_summary(self, approvals: List[Dict[str, Any]]) -> Dict[str, Any]:
        """
        Get a summary of batch operation
        
        Args:
            approvals: Approvals to revoke
            
        Returns:
            Summary information
        """
        by_risk = {}
        for risk in ['critical', 'high', 'medium', 'low', 'trusted']:
            by_risk[risk] = len([a for a in approvals 
                               if a.get('risk_assessment', {}).get('risk_level') == risk])
        
        return {
            'total_to_revoke': len(approvals),
            'by_risk_level': by_risk,
            'infinite_approvals': len([a for a in approvals if a.get('is_infinite', False)]),
            'protocols_affected': len(set(a.get('spender', '') for a in approvals)),
            'tokens_affected': len(set(a.get('token_address', '') for a in approvals))
        }


def get_batch_revoker(w3: Web3, chain_id: str) -> BatchRevoker:
    """Factory function to get batch revoker instance"""
    return BatchRevoker(w3, chain_id)
