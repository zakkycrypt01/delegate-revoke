#!/usr/bin/env python3
"""
Transaction Simulator for Token Approvals
Previews what an approval allows before revoking
"""

from typing import Dict, List, Any, Optional
from web3 import Web3

class TransactionSimulator:
    """Simulates transactions to preview approval risks"""
    
    # Known attack patterns
    ATTACK_PATTERNS = {
        'direct_drain': {
            'name': 'Direct Token Drain',
            'description': 'Spender can directly transfer all approved tokens to their address',
            'risk': 'critical',
            'example': 'transferFrom(user_address, attacker_address, approved_amount)'
        },
        'bridge_exploit': {
            'name': 'Bridge Manipulation',
            'description': 'Spender can bridge tokens to different chain with fees/slippage',
            'risk': 'high',
            'example': 'Tokens sent to bridge contract with uncontrolled parameters'
        },
        'swap_exploit': {
            'name': 'Swap with High Slippage',
            'description': 'Spender can swap tokens with very unfavorable rates',
            'risk': 'high',
            'example': 'Swap for minimal amount of another token'
        },
        'delegation_attack': {
            'name': 'Permission Delegation',
            'description': 'Spender can approve another malicious contract with your tokens',
            'risk': 'critical',
            'example': 'Calls approve() to transfer permissions to attacker'
        },
        'burning': {
            'name': 'Token Burning',
            'description': 'Spender can burn/destroy all approved tokens',
            'risk': 'high',
            'example': 'transferFrom(user_address, 0x0000..., approved_amount)'
        },
        'lending_liquidation': {
            'name': 'Forced Liquidation',
            'description': 'In lending protocols, spender can liquidate your collateral',
            'risk': 'critical',
            'example': 'Liquidation with unfavorable collateral rates'
        }
    }
    
    def simulate_approval(self, approval: Dict[str, Any], spender_type: str = 'unknown') -> Dict[str, Any]:
        """
        Simulate what an approval allows
        
        Args:
            approval: Approval dictionary with token, spender, allowance, risk info
            spender_type: Type of spender (dex, lending, bridge, unknown)
            
        Returns:
            Simulation results with possible outcomes
        """
        token_symbol = approval.get('token_symbol', 'Unknown')
        allowance = approval.get('allowance', '0')
        is_infinite = approval.get('is_infinite', False)
        risk_level = approval.get('risk_assessment', {}).get('risk_level', 'unknown')
        
        possible_outcomes = []
        estimated_loss = None
        
        if is_infinite:
            possible_outcomes.append({
                'scenario': 'Worst Case (Infinite Approval)',
                'description': f'ALL {token_symbol} in your wallet could be transferred',
                'risk': 'critical',
                'affected_amount': 'Entire balance'
            })
            estimated_loss = 'UNLIMITED'
        else:
            possible_outcomes.append({
                'scenario': 'Worst Case (Limited Approval)',
                'description': f'Up to {self._format_amount(allowance)} {token_symbol} could be transferred',
                'risk': 'high',
                'affected_amount': self._format_amount(allowance)
            })
            estimated_loss = self._format_amount(allowance)
        
        # Add protocol-specific scenarios
        if spender_type == 'dex':
            possible_outcomes.append({
                'scenario': 'Unfavorable Trade',
                'description': f'{token_symbol} swapped for minimal amount of another token',
                'risk': 'high',
                'affected_amount': estimated_loss
            })
            possible_outcomes.append({
                'scenario': 'Flash Loan Attack',
                'description': 'Contract uses flash loan to manipulate price and swap unfavorably',
                'risk': 'high',
                'affected_amount': estimated_loss
            })
        
        elif spender_type == 'lending':
            possible_outcomes.append({
                'scenario': 'Forced Liquidation',
                'description': 'Collateral liquidated with unfavorable rates if price drops',
                'risk': 'critical',
                'affected_amount': 'Full collateral'
            })
            possible_outcomes.append({
                'scenario': 'Borrowing Attack',
                'description': 'Attacker borrows against your collateral and abandons position',
                'risk': 'high',
                'affected_amount': estimated_loss
            })
        
        elif spender_type == 'bridge':
            possible_outcomes.append({
                'scenario': 'Bridge Exploit',
                'description': f'Tokens bridged with high fees or to attacker-controlled address',
                'risk': 'critical',
                'affected_amount': estimated_loss
            })
        
        elif spender_type == 'staking':
            possible_outcomes.append({
                'scenario': 'Unauthorized Unstaking',
                'description': f'Tokens unstaked and transferred to attacker',
                'risk': 'high',
                'affected_amount': estimated_loss
            })
        
        # Always include the delegation risk for unknown spenders
        if spender_type == 'unknown' or risk_level in ['critical', 'high']:
            possible_outcomes.append({
                'scenario': 'Permission Delegation',
                'description': 'Spender re-approves another contract with higher permissions',
                'risk': 'critical',
                'affected_amount': estimated_loss
            })
        
        return {
            'token': token_symbol,
            'allowance_status': 'UNLIMITED' if is_infinite else 'LIMITED',
            'allowance_amount': estimated_loss,
            'risk_level': risk_level,
            'possible_outcomes': possible_outcomes,
            'estimated_loss_worst_case': estimated_loss,
            'safe_to_keep': risk_level == 'trusted'
        }
    
    def simulate_batch_revoke(self, approvals: List[Dict[str, Any]], 
                            chain_id: str, gas_price_gwei: float) -> Dict[str, Any]:
        """
        Simulate revoking multiple approvals in a batch
        
        Args:
            approvals: List of approvals to revoke
            chain_id: Network chain ID
            gas_price_gwei: Current gas price
            
        Returns:
            Batch revoke simulation with cost estimates
        """
        # Gas costs per approval (typical ERC20 approve call)
        gas_per_approval = 45000  # wei units
        
        # Estimate total gas
        total_gas = gas_per_approval * len(approvals)
        
        # Calculate cost in ETH
        gas_cost_eth = (total_gas * gas_price_gwei) / (10 ** 18)
        
        # Estimate USD cost (approximate ETH price)
        eth_price_usd = 2500  # Placeholder - would be fetched in production
        gas_cost_usd = gas_cost_eth * eth_price_usd
        
        # Identify high-risk approvals
        high_risk = [a for a in approvals if a.get('risk_assessment', {}).get('risk_level') in ['critical', 'high']]
        infinite_risk = [a for a in approvals if a.get('is_infinite', False)]
        
        return {
            'total_approvals': len(approvals),
            'approvals_to_revoke': [
                {
                    'token': a.get('token_symbol', 'Unknown'),
                    'spender': a.get('spender', '')[:10] + '...',
                    'risk_level': a.get('risk_assessment', {}).get('risk_level', 'unknown'),
                    'is_infinite': a.get('is_infinite', False)
                }
                for a in approvals
            ],
            'gas_estimate': {
                'total_gas_units': total_gas,
                'gas_per_approval': gas_per_approval,
                'cost_eth': round(gas_cost_eth, 6),
                'cost_usd': round(gas_cost_usd, 2),
                'at_gas_price': f'{gas_price_gwei} gwei'
            },
            'risk_summary': {
                'total_high_risk': len(high_risk),
                'total_infinite': len(infinite_risk),
                'total_to_revoke': len(approvals),
                'will_save_from_risk': len([a for a in approvals if a.get('risk_assessment', {}).get('risk_level') in ['critical', 'high']])
            },
            'action_recommendation': self._get_recommendation(approvals)
        }
    
    def get_revoke_transaction_preview(self, approvals: List[Dict[str, Any]], 
                                      user_address: str) -> Dict[str, Any]:
        """
        Get a preview of the revoke transaction(s)
        
        Args:
            approvals: Approvals to revoke
            user_address: User's wallet address
            
        Returns:
            Transaction preview details
        """
        revoke_txs = []
        
        for approval in approvals:
            revoke_txs.append({
                'to': approval.get('token_address', ''),
                'from': user_address,
                'function': 'approve(address spender, uint256 amount)',
                'parameters': {
                    'spender': approval.get('spender', ''),
                    'amount': '0'
                },
                'description': f"Revoke {approval.get('token_symbol', 'Token')} approval from {approval.get('spender', '')[:10]}...",
                'is_dangerous': False
            })
        
        return {
            'transaction_count': len(revoke_txs),
            'transactions': revoke_txs,
            'total_value_at_risk': f"{len([a for a in approvals if a.get('is_infinite')])} infinite approvals",
            'recommendation': 'All revoke transactions are safe - they set approval to 0'
        }
    
    @staticmethod
    def _format_amount(amount_str: str, decimals: int = 18) -> str:
        """Format token amount nicely"""
        try:
            amount = float(amount_str)
            if amount > 10**15:
                return f"{amount / 10**decimals:.2f}"
            return amount_str[:20]
        except:
            return amount_str[:20]
    
    @staticmethod
    def _get_recommendation(approvals: List[Dict[str, Any]]) -> str:
        """Get action recommendation based on approvals"""
        high_risk_count = len([a for a in approvals if a.get('risk_assessment', {}).get('risk_level') in ['critical', 'high']])
        infinite_count = len([a for a in approvals if a.get('is_infinite', False)])
        
        if high_risk_count >= 3:
            return '🚨 URGENT: Multiple high-risk approvals detected. Revoke immediately.'
        elif infinite_count >= 2:
            return '⚠️ WARNING: Multiple unlimited approvals found. Recommend revoking these first.'
        elif high_risk_count > 0:
            return '⚠️ Recommend revoking high-risk approvals to reduce exposure.'
        else:
            return '✅ Safe to proceed with batch revoke operation.'


def get_transaction_simulator() -> TransactionSimulator:
    """Factory function to get simulator instance"""
    return TransactionSimulator()
