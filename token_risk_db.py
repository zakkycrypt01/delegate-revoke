#!/usr/bin/env python3
"""
Token Risk Database and Scoring System
Identifies potentially malicious tokens based on known databases and patterns
"""

import json

# Known phishing and scam contracts (lower case for comparison)
PHISHING_ADDRESSES = {
    '0x5a8d87eebaab6f1dffb7a76c3d4730dcf4f0f77e': 'known_phishing_swap',
    '0xd4a8d0891a57b5a6ae5a3e0e09a7a7f88e82c6c8': 'malicious_bridge',
    '0xc00e94cb662c3520282e6f5717214faf73c8ccca': 'compromised_token',
}

# Known whitelisted protocols (trusted DeFi protocols)
TRUSTED_PROTOCOLS = {
    '0x68b3465833fb72b37154e9c4e3cdb30f8d4bdbac': 'uniswap_v3_router',
    '0x1111111254fb6c44bac0bed2854e76f90643097d': 'oneinch_router',
    '0x3d6cbdce7b90ee3e00db3d7e7daa9497ef2a4bed': 'lido_staking',
    '0xae7ab96520de3a18e5e111b5eaab095312d7fe84': 'lido_stake_eth',
    '0x7f39c581f595b53c5cb19bd0b3f8da6c935e2ca0': 'wsteth',
    '0xdbdb4d16eda451d0503b691d75ea51612afc356c': 'reth',
    '0xae78736cd615f374d3085123a210448e74fc6393': 'rocketpool_eth',
}

# Risk levels
RISK_LEVELS = {
    'critical': {'score': 100, 'icon': '🔴', 'message': 'CRITICAL RISK - Likely Malicious'},
    'high': {'score': 75, 'icon': '🟠', 'message': 'HIGH RISK - Suspicious Activity'},
    'medium': {'score': 50, 'icon': '🟡', 'message': 'MEDIUM RISK - Proceed Caution'},
    'low': {'score': 25, 'icon': '🟢', 'message': 'LOW RISK - Generally Safe'},
    'trusted': {'score': 0, 'icon': '✅', 'message': 'TRUSTED - Known Good Contract'},
}

class TokenRiskScorer:
    """Analyzes tokens and contracts for security risks"""
    
    def __init__(self):
        self.phishing_db = {addr.lower(): risk for addr, risk in PHISHING_ADDRESSES.items()}
        self.trusted_db = {addr.lower(): name for addr, name in TRUSTED_PROTOCOLS.items()}
    
    def score_spender(self, spender_address: str, token_symbol: str = None) -> dict:
        """
        Score a spender contract for risk level
        
        Args:
            spender_address: Address of the spender contract
            token_symbol: Token symbol for additional context
            
        Returns:
            Dictionary with risk assessment
        """
        spender_lower = spender_address.lower()
        
        # Check if it's a known phishing address
        if spender_lower in self.phishing_db:
            return {
                'risk_level': 'critical',
                'score': 100,
                'icon': '🔴',
                'message': f'CRITICAL: {self.phishing_db[spender_lower]}',
                'reason': 'Known malicious contract'
            }
        
        # Check if it's a trusted protocol
        if spender_lower in self.trusted_db:
            return {
                'risk_level': 'trusted',
                'score': 0,
                'icon': '✅',
                'message': f'TRUSTED: {self.trusted_db[spender_lower]}',
                'reason': 'Known safe protocol'
            }
        
        # Default assessment based on patterns
        risk_score = self.analyze_address_patterns(spender_lower)
        
        if risk_score >= 75:
            level = 'high'
        elif risk_score >= 50:
            level = 'medium'
        elif risk_score >= 25:
            level = 'low'
        else:
            level = 'low'
        
        risk_info = RISK_LEVELS[level]
        
        return {
            'risk_level': level,
            'score': risk_score,
            'icon': risk_info['icon'],
            'message': risk_info['message'],
            'reason': f'Score based on address analysis: {risk_score}/100'
        }
    
    def analyze_address_patterns(self, address: str) -> int:
        """
        Analyze address for suspicious patterns
        
        Args:
            address: Contract address to analyze
            
        Returns:
            Risk score 0-100
        """
        score = 0
        
        # Check for common phishing patterns
        if address.count('0') > 30:  # Too many zeros - lazy pattern
            score += 10
        
        if address == '0x' + 'f' * 40:  # All F's
            score += 20
        
        # Check if address looks like a random contract
        # Most legitimate DeFi uses specific address ranges
        if address.startswith('0x0'):  # Often phishing
            score += 5
        
        return min(score, 100)
    
    def score_approval(self, spender_address: str, allowance: int, is_infinite: bool, 
                      token_symbol: str = None) -> dict:
        """
        Comprehensive risk assessment for an approval
        
        Args:
            spender_address: Address of the spender
            allowance: Approval amount
            is_infinite: Whether approval is infinite
            token_symbol: Token symbol for context
            
        Returns:
            Full risk assessment dictionary
        """
        spender_risk = self.score_spender(spender_address, token_symbol)
        
        # Increase risk if infinite approval
        if is_infinite:
            spender_risk['score'] = min(spender_risk['score'] + 20, 100)
            spender_risk['message'] += ' (INFINITE APPROVAL)'
        
        return {
            'spender_address': spender_address,
            'token_symbol': token_symbol or 'Unknown',
            'risk_assessment': spender_risk,
            'allowance_type': 'infinite' if is_infinite else f'{allowance}',
            'recommendation': self.get_recommendation(spender_risk)
        }
    
    def get_recommendation(self, risk_data: dict) -> str:
        """Get user recommendation based on risk level"""
        level = risk_data['risk_level']
        
        recommendations = {
            'critical': 'REVOKE IMMEDIATELY - This is a known malicious contract',
            'high': 'Strongly recommend revoking this approval',
            'medium': 'Consider revoking if you don\'t actively use this contract',
            'low': 'Generally safe, but revoke if unused',
            'trusted': 'This is a trusted protocol - approval appears safe'
        }
        
        return recommendations.get(level, 'Unable to determine risk')


def get_token_risk_scorer() -> TokenRiskScorer:
    """Factory function to get risk scorer instance"""
    return TokenRiskScorer()
