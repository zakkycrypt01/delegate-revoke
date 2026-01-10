#!/usr/bin/env python3
"""
Smart Contract Risk Analysis
Analyzes what capabilities and permissions a spender contract has
"""

from typing import Dict, List, Any

class SmartContractAnalyzer:
    """Analyzes smart contract capabilities and permissions"""
    
    # Common dangerous functions and patterns
    DANGEROUS_PATTERNS = {
        'selfDestruct': {
            'risk': 'critical',
            'description': 'Contract can self-destruct, draining all funds',
            'capability': 'Total Fund Drain'
        },
        'delegatecall': {
            'risk': 'critical',
            'description': 'Can execute arbitrary code with wallet context',
            'capability': 'Arbitrary Code Execution'
        },
        'fallback': {
            'risk': 'high',
            'description': 'Undefined fallback function behavior',
            'capability': 'Unknown Fund Transfers'
        },
        'transfer': {
            'risk': 'high',
            'description': 'Can transfer tokens to other addresses',
            'capability': 'Token Transfer to Others'
        },
        'transferFrom': {
            'risk': 'critical',
            'description': 'Can drain your entire balance if approved',
            'capability': 'Batch Transfer/Drain'
        },
        'swap': {
            'risk': 'medium',
            'description': 'Can swap tokens on DEX',
            'capability': 'Token Swap'
        },
        'mint': {
            'risk': 'medium',
            'description': 'Can create new tokens',
            'capability': 'Token Minting'
        },
        'burn': {
            'risk': 'low',
            'description': 'Can destroy tokens',
            'capability': 'Token Burning'
        },
        'approve': {
            'risk': 'critical',
            'description': 'Can re-approve to other contracts',
            'capability': 'Re-delegation of Permissions'
        },
        'permit': {
            'risk': 'high',
            'description': 'Can use EIP-2612 permits for approval',
            'capability': 'Signature-based Approval'
        }
    }
    
    # Safe/trusted capability patterns
    SAFE_PATTERNS = {
        'balanceOf': 'Read-only token balance check',
        'totalSupply': 'Read-only supply check',
        'decimals': 'Read-only metadata',
        'symbol': 'Read-only metadata',
        'name': 'Read-only metadata',
        'allowance': 'Read-only allowance check',
        'approve': 'Standard approval',
    }
    
    def analyze_spender_capabilities(self, spender_address: str, protocol_name: str, 
                                    is_known: bool = False) -> Dict[str, Any]:
        """
        Analyze what a spender contract can do
        
        Args:
            spender_address: Address of the spender contract
            protocol_name: Name of the protocol
            is_known: Whether it's a known/trusted protocol
            
        Returns:
            Dictionary with capability analysis
        """
        capabilities = []
        risk_level = 'unknown'
        
        # Analyze protocol-specific capabilities
        protocol_lower = protocol_name.lower()
        
        if 'uniswap' in protocol_lower or 'dex' in protocol_lower:
            capabilities = [
                {'function': 'swap', 'risk': 'medium', 'description': 'Swap tokens on DEX'},
                {'function': 'exactInput', 'risk': 'medium', 'description': 'Swap with exact input'},
                {'function': 'burn', 'risk': 'low', 'description': 'Burn LP tokens'},
            ]
            risk_level = 'low' if is_known else 'medium'
        
        elif 'lido' in protocol_lower or 'staking' in protocol_lower:
            capabilities = [
                {'function': 'stake', 'risk': 'low', 'description': 'Deposit tokens for staking'},
                {'function': 'unstake', 'risk': 'low', 'description': 'Withdraw staked tokens'},
                {'function': 'claim', 'risk': 'low', 'description': 'Claim staking rewards'},
            ]
            risk_level = 'low' if is_known else 'medium'
        
        elif 'lend' in protocol_lower or 'aave' in protocol_lower or 'compound' in protocol_lower:
            capabilities = [
                {'function': 'deposit', 'risk': 'medium', 'description': 'Deposit tokens as collateral'},
                {'function': 'borrow', 'risk': 'high', 'description': 'Borrow against collateral'},
                {'function': 'repay', 'risk': 'low', 'description': 'Repay borrowed amount'},
            ]
            risk_level = 'medium' if is_known else 'high'
        
        elif 'opensea' in protocol_lower or 'nft' in protocol_lower:
            capabilities = [
                {'function': 'transferFrom', 'risk': 'high', 'description': 'Transfer NFTs from your wallet'},
                {'function': 'safeTransferFrom', 'risk': 'high', 'description': 'Safe NFT transfers'},
                {'function': 'approve', 'risk': 'high', 'description': 'Approve NFT transfers'},
            ]
            risk_level = 'high' if is_known else 'critical'
        
        else:
            # Unknown contract - default to dangerous patterns
            capabilities = [
                {'function': 'transferFrom', 'risk': 'critical', 'description': 'Can drain your tokens'},
                {'function': 'transfer', 'risk': 'high', 'description': 'Can transfer to other addresses'},
                {'function': 'approve', 'risk': 'critical', 'description': 'Can re-approve to other contracts'},
            ]
            risk_level = 'critical' if not is_known else 'high'
        
        return {
            'spender_address': spender_address,
            'protocol': protocol_name,
            'is_trusted': is_known,
            'overall_risk': risk_level,
            'capabilities': capabilities,
            'warning': self.get_capability_warning(capabilities, is_known)
        }
    
    def get_capability_warning(self, capabilities: List[Dict[str, str]], is_known: bool) -> str:
        """Generate warning based on capabilities"""
        critical_caps = [c for c in capabilities if c.get('risk') == 'critical']
        high_caps = [c for c in capabilities if c.get('risk') == 'high']
        
        if critical_caps and not is_known:
            return f'DANGER: This contract can {critical_caps[0]["description"]}. Consider revoking immediately.'
        elif critical_caps and is_known:
            return f'This is a trusted protocol but it has permissions to {critical_caps[0]["description"]}.'
        elif high_caps:
            return f'This contract can {high_caps[0]["description"]}. Verify you trust this service.'
        else:
            return 'This contract appears to have limited permissions.'
    
    def compare_spenders(self, approvals: List[Dict[str, Any]]) -> Dict[str, Any]:
        """
        Compare multiple spenders and their capabilities
        
        Args:
            approvals: List of approvals
            
        Returns:
            Comparison analysis
        """
        spender_analysis = {}
        
        for approval in approvals:
            spender = approval.get('spender', '')
            protocol = approval.get('protocol_name', 'Unknown')
            is_known = approval.get('risk_assessment', {}).get('risk_level') == 'trusted'
            
            if spender not in spender_analysis:
                analysis = self.analyze_spender_capabilities(spender, protocol, is_known)
                spender_analysis[spender] = analysis
        
        # Rank by risk
        ranked = sorted(
            spender_analysis.items(),
            key=lambda x: self._risk_to_score(x[1]['overall_risk']),
            reverse=True
        )
        
        return {
            'total_spenders': len(spender_analysis),
            'by_risk': ranked,
            'critical_risk': [s for s in spender_analysis.values() if s['overall_risk'] == 'critical'],
            'high_risk': [s for s in spender_analysis.values() if s['overall_risk'] == 'high'],
        }
    
    @staticmethod
    def _risk_to_score(risk: str) -> int:
        """Convert risk level to numerical score"""
        scores = {
            'critical': 100,
            'high': 75,
            'medium': 50,
            'low': 25,
            'unknown': 10
        }
        return scores.get(risk, 0)
    
    def get_mitigation_strategies(self, spender_address: str, protocol_name: str, 
                                  is_infinite: bool) -> List[str]:
        """
        Get mitigation strategies for a risky approval
        
        Args:
            spender_address: Contract address
            protocol_name: Protocol name
            is_infinite: Whether approval is infinite
            
        Returns:
            List of mitigation strategies
        """
        strategies = []
        
        if is_infinite:
            strategies.append('🔴 REVOKE: Set approval to 0 immediately to remove all permissions')
        
        strategies.append('✅ MONITOR: Enable notifications for suspicious transactions from this spender')
        
        if 'unknown' in protocol_name.lower():
            strategies.append('🔍 RESEARCH: Google the contract address to verify legitimacy')
        
        strategies.append('⏱️ LIMIT: If re-approving, use time-limited approvals instead of infinite')
        
        strategies.append('🛡️ SEGMENT: Keep approval funds separate from your main holdings')
        
        return strategies


def get_contract_analyzer() -> SmartContractAnalyzer:
    """Factory function to get analyzer instance"""
    return SmartContractAnalyzer()
