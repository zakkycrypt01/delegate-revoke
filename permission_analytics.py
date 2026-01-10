#!/usr/bin/env python3
"""
Permission Analytics
Analyzes and categorizes approvals by protocol and provides statistics
"""

from typing import List, Dict, Any
from collections import defaultdict

class ProtocolAnalyzer:
    """Analyzes protocols and their permissions across approvals"""
    
    # Known protocol addresses and their names
    KNOWN_PROTOCOLS = {
        '0x68b3465833fb72b37154e9c4e3cdb30f8d4bdbac': 'Uniswap V3 Router',
        '0xe592427a0aece92de3edee1f18e0157c05861564': 'Uniswap V3 SwapRouter',
        '0x1111111254fb6c44bac0bed2854e76f90643097d': '1inch Router',
        '0x11111112542d85b3ef69ae05771371b23a6b02af': '1inch V2',
        '0xdef1c0ded9bef7b39c9b84b74d5b0b6c1d9060d0': 'dYdX',
        '0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48': 'USDC',
        '0xae7ab96520de3a18e5e111b5eaab095312d7fe84': 'Lido Staking',
        '0x7f39c581f595b53c5cb19bd0b3f8da6c935e2ca0': 'wstETH',
        '0xdbdb4d16eda451d0503b691d75ea51612afc356c': 'rETH',
        '0xae78736cd615f374d3085123a210448e74fc6393': 'Rocket Pool ETH',
        '0xc02aaa39b223fe8d0a0e5c4f27ead9083c756cc2': 'WETH',
        '0xa0b69d5d8c7e0000665dfe2d00f0524e92c0acda': 'OpenSea',
        '0x00000000006c3852cbef3e08e8df289169ede467': 'Seaport',
        '0x74ee0a49cb6d63e6b0ff2b277146f8c14b74eeda': 'MEV Protect',
        '0x40a50cf069e992aa4804b13f6407a6e146b0fa38': 'Airdrop Check',
    }
    
    # Protocol categories
    PROTOCOL_CATEGORIES = {
        'DEX': ['Uniswap', '1inch', 'SushiSwap', 'Curve', 'Balancer', 'Dodo'],
        'Lending': ['Aave', 'Compound', 'dYdX', 'Euler', 'Rocket Pool'],
        'Staking': ['Lido', 'Rocket Pool', 'StakeFish', 'Coinbase'],
        'NFT': ['OpenSea', 'Seaport', 'LooksRare', 'X2Y2'],
        'Bridge': ['Stargate', 'Portal', 'LayerZero', 'Bridge'],
        'Governance': ['Snapshot', 'Compound Governance', 'Uniswap Governance'],
        'Other': []
    }
    
    def __init__(self):
        self.protocol_map = {addr.lower(): name for addr, name in self.KNOWN_PROTOCOLS.items()}
    
    def identify_protocol(self, spender_address: str, token_symbol: str = None) -> Dict[str, Any]:
        """
        Identify protocol from spender address
        
        Args:
            spender_address: Address of the spender
            token_symbol: Optional token symbol for additional context
            
        Returns:
            Dictionary with protocol info
        """
        spender_lower = spender_address.lower()
        
        # Check if it's a known protocol
        if spender_lower in self.protocol_map:
            protocol_name = self.protocol_map[spender_lower]
            category = self.categorize_protocol(protocol_name)
            return {
                'name': protocol_name,
                'address': spender_address,
                'category': category,
                'is_known': True,
                'risk_level': 'trusted'
            }
        
        # Unknown protocol
        category = self.categorize_by_symbol(token_symbol) if token_symbol else 'Other'
        return {
            'name': f'Unknown Contract',
            'address': spender_address,
            'category': category,
            'is_known': False,
            'risk_level': 'unknown'
        }
    
    def categorize_protocol(self, protocol_name: str) -> str:
        """Categorize protocol by type"""
        protocol_lower = protocol_name.lower()
        
        for category, keywords in self.PROTOCOL_CATEGORIES.items():
            if any(keyword.lower() in protocol_lower for keyword in keywords):
                return category
        
        return 'Other'
    
    def categorize_by_symbol(self, token_symbol: str) -> str:
        """Categorize based on token symbol"""
        if not token_symbol:
            return 'Other'
        
        symbol_lower = token_symbol.lower()
        if any(x in symbol_lower for x in ['lp', 'uni', 'slp']):
            return 'DEX'
        elif any(x in symbol_lower for x in ['eth', 'weth']):
            return 'Staking'
        
        return 'Other'
    
    def analyze_approvals(self, approvals: List[Dict[str, Any]]) -> Dict[str, Any]:
        """
        Analyze all approvals and generate statistics
        
        Args:
            approvals: List of approval dictionaries
            
        Returns:
            Dictionary with analytics
        """
        protocol_stats = defaultdict(lambda: {
            'count': 0,
            'approvals': [],
            'total_risk_score': 0,
            'infinite_count': 0,
            'is_known': False
        })
        
        category_stats = defaultdict(int)
        spender_map = {}
        
        for approval in approvals:
            spender_addr = approval.get('spender', '')
            token_symbol = approval.get('token_symbol', '')
            risk_level = approval.get('risk_assessment', {}).get('risk_level', 'unknown')
            is_infinite = approval.get('is_infinite', False)
            risk_score = approval.get('risk_assessment', {}).get('score', 0)
            
            # Identify protocol
            protocol_info = self.identify_protocol(spender_addr, token_symbol)
            protocol_name = protocol_info['name']
            category = protocol_info['category']
            
            # Update statistics
            protocol_stats[protocol_name]['count'] += 1
            protocol_stats[protocol_name]['is_known'] = protocol_info['is_known']
            protocol_stats[protocol_name]['approvals'].append({
                'token': token_symbol,
                'is_infinite': is_infinite,
                'risk_level': risk_level
            })
            protocol_stats[protocol_name]['total_risk_score'] += risk_score
            if is_infinite:
                protocol_stats[protocol_name]['infinite_count'] += 1
            
            category_stats[category] += 1
            spender_map[spender_addr.lower()] = protocol_name
        
        # Calculate averages and sort
        sorted_protocols = sorted(
            protocol_stats.items(),
            key=lambda x: x[1]['count'],
            reverse=True
        )
        
        # Format results
        protocol_analysis = []
        for protocol_name, stats in sorted_protocols:
            avg_risk = stats['total_risk_score'] / stats['count'] if stats['count'] > 0 else 0
            protocol_analysis.append({
                'protocol': protocol_name,
                'approval_count': stats['count'],
                'infinite_approvals': stats['infinite_count'],
                'average_risk_score': round(avg_risk, 2),
                'is_trusted': stats['is_known'],
                'tokens_approved': [a['token'] for a in stats['approvals']]
            })
        
        return {
            'total_protocols': len(protocol_stats),
            'by_protocol': protocol_analysis,
            'by_category': dict(sorted(category_stats.items(), key=lambda x: x[1], reverse=True)),
            'high_risk_protocols': [p for p in protocol_analysis if p['average_risk_score'] >= 50],
            'most_approved': protocol_analysis[0] if protocol_analysis else None,
            'spender_map': spender_map
        }


def get_protocol_analyzer() -> ProtocolAnalyzer:
    """Factory function to get analyzer instance"""
    return ProtocolAnalyzer()
