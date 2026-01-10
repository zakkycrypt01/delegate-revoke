#!/usr/bin/env python3
"""
Gas Cost Estimator for Approval Revocation
Estimates gas fees for revoking approvals on different networks
"""

from web3 import Web3
from typing import Dict, Any
import json

# Typical gas costs for different operations (in wei)
GAS_ESTIMATES = {
    'approve_zero': 45000,      # Revoking approval (approve with 0 amount)
    'approve_nonzero': 50000,   # Setting new approval
    'multicall_base': 50000,    # Base cost for multicall contract
    'multicall_per_call': 25000  # Per additional call in multicall
}

# Average gas prices per network (in Gwei) - will be fetched dynamically
NETWORK_GAS_PRICES = {
    '1': 30,        # Ethereum
    '10': 0.5,      # Optimism
    '56': 3,        # BSC
    '100': 1,       # Gnosis
    '137': 50,      # Polygon
    '324': 0.1,     # zkSync Era
    '280': 0.1,     # zkSync Lite
    '1101': 0.1,    # Polygon zkEVM
    '5000': 0.1,    # Mantle
    '8453': 0.05,   # Base
    '42161': 0.4,   # Arbitrum
    '42220': 0.5,   # Celo
    '43114': 2,     # Avalanche
    '59144': 0.5,   # Linea
    '81457': 0.1    # Blast
}

# ETH prices for USD conversion (will be updated)
ETH_PRICE_USD = 2500  # Placeholder, should be fetched from API

class GasCostEstimator:
    """Estimates and calculates gas costs for revocation operations"""
    
    def __init__(self, w3: Web3, chain_id: str):
        """
        Initialize gas estimator
        
        Args:
            w3: Web3 instance connected to the network
            chain_id: Network chain ID as string
        """
        self.w3 = w3
        self.chain_id = str(chain_id)
        self.gas_price_gwei = None
        self.eth_price_usd = ETH_PRICE_USD
        self.fetch_current_gas_price()
    
    def fetch_current_gas_price(self):
        """Fetch current gas price from the network"""
        try:
            # Get gas price from network
            gas_price_wei = self.w3.eth.gas_price
            self.gas_price_gwei = Web3.from_wei(gas_price_wei, 'gwei')
        except Exception as e:
            # Fallback to estimated price
            print(f"⚠️  Could not fetch gas price: {e}. Using default estimate.")
            self.gas_price_gwei = float(NETWORK_GAS_PRICES.get(self.chain_id, 1))
    
    def estimate_revoke_cost(self) -> Dict[str, Any]:
        """
        Estimate cost to revoke a single approval
        
        Returns:
            Dictionary with gas and cost estimates
        """
        gas_needed = GAS_ESTIMATES['approve_zero']
        
        return self._calculate_cost(gas_needed, 'single_revoke')
    
    def estimate_batch_revoke_cost(self, num_approvals: int) -> Dict[str, Any]:
        """
        Estimate cost to revoke multiple approvals using multicall
        
        Args:
            num_approvals: Number of approvals to revoke
            
        Returns:
            Dictionary with gas and cost estimates
        """
        # Base cost + cost per revocation
        total_gas = GAS_ESTIMATES['approve_zero'] * num_approvals
        
        return self._calculate_cost(total_gas, f'batch_revoke_{num_approvals}')
    
    def _calculate_cost(self, gas_needed: int, operation: str) -> Dict[str, Any]:
        """
        Calculate actual cost in different units
        
        Args:
            gas_needed: Amount of gas needed
            operation: Description of operation
            
        Returns:
            Dictionary with cost breakdown
        """
        gas_price_wei = Web3.to_wei(self.gas_price_gwei, 'gwei')
        total_cost_wei = gas_needed * gas_price_wei
        total_cost_eth = Web3.from_wei(total_cost_wei, 'ether')
        total_cost_usd = float(total_cost_eth) * self.eth_price_usd
        
        return {
            'operation': operation,
            'gas_needed': gas_needed,
            'gas_price_gwei': round(self.gas_price_gwei, 6),
            'cost_wei': int(total_cost_wei),
            'cost_eth': round(float(total_cost_eth), 8),
            'cost_usd': round(total_cost_usd, 2),
            'network': self.chain_id,
            'formatted': {
                'gas': f"{gas_needed:,} units",
                'price': f"{self.gas_price_gwei:.6f} Gwei",
                'eth': f"Ξ {total_cost_eth:.8f}",
                'usd': f"${total_cost_usd:.2f}"
            }
        }
    
    def get_cost_per_approval(self) -> Dict[str, Any]:
        """Get cost breakdown per individual approval"""
        return self.estimate_revoke_cost()
    
    def get_cost_summary(self, approval_count: int) -> Dict[str, Any]:
        """
        Get comprehensive cost summary for revoking multiple approvals
        
        Args:
            approval_count: Number of approvals user has
            
        Returns:
            Summary with individual and total costs
        """
        single_cost = self.estimate_revoke_cost()
        
        # Calculate costs for individual revokes
        total_gas_individual = single_cost['gas_needed'] * approval_count
        total_cost_eth_individual = Web3.from_wei(
            total_gas_individual * Web3.to_wei(self.gas_price_gwei, 'gwei'),
            'ether'
        )
        total_cost_usd_individual = float(total_cost_eth_individual) * self.eth_price_usd
        
        return {
            'approval_count': approval_count,
            'single_revoke_cost': single_cost,
            'total_individual_revokes': {
                'total_gas': total_gas_individual,
                'total_eth': round(float(total_cost_eth_individual), 8),
                'total_usd': round(total_cost_usd_individual, 2),
                'per_approval': {
                    'eth': round(float(total_cost_eth_individual) / approval_count, 8),
                    'usd': round(total_cost_usd_individual / approval_count, 2)
                }
            },
            'network_id': self.chain_id,
            'gas_price_current': f"{self.gas_price_gwei:.6f} Gwei"
        }


def get_gas_estimator(w3: Web3, chain_id: str) -> GasCostEstimator:
    """Factory function to create gas estimator"""
    return GasCostEstimator(w3, chain_id)
