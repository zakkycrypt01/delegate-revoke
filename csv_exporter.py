#!/usr/bin/env python3
"""
CSV Export functionality for approval reports
Allows users to download their approval scan results as CSV
"""

import csv
import io
from typing import List, Dict, Any
from datetime import datetime

class ApprovalCSVExporter:
    """Handles exporting approval data to CSV format"""
    
    @staticmethod
    def generate_csv(approvals: List[Dict[str, Any]], wallet_address: str, chain_name: str) -> str:
        """
        Generate CSV content from approval data
        
        Args:
            approvals: List of approval dictionaries
            wallet_address: The wallet being scanned
            chain_name: Name of the blockchain network
            
        Returns:
            CSV string content
        """
        output = io.StringIO()
        
        # Define CSV headers
        fieldnames = [
            'Token Symbol',
            'Token Name',
            'Token Address',
            'Spender Address',
            'Current Allowance',
            'Is Infinite',
            'Risk Level',
            'Risk Score',
            'Recommendation',
            'Transaction Hash',
            'Block Number',
            'Created Timestamp',
            'Gas Price (Gwei)',
            'Wallet Address',
            'Chain',
            'Export Date'
        ]
        
        writer = csv.DictWriter(output, fieldnames=fieldnames)
        writer.writeheader()
        
        # Add approval rows
        for approval in approvals:
            tx_history = approval.get('transaction_history', {})
            risk_assessment = approval.get('risk_assessment', {})
            
            # Format timestamp if available
            timestamp = tx_history.get('timestamp')
            if timestamp:
                from datetime import datetime
                timestamp_str = datetime.fromtimestamp(timestamp).strftime('%Y-%m-%d %H:%M:%S UTC')
            else:
                timestamp_str = 'N/A'
            
            # Check if allowance is infinite
            is_infinite = approval.get('is_infinite', False)
            allowance = approval.get('allowance', 0)
            allowance_display = 'UNLIMITED' if is_infinite else str(allowance)
            
            row = {
                'Token Symbol': approval.get('token_symbol', 'Unknown'),
                'Token Name': approval.get('token_name', 'Unknown'),
                'Token Address': approval.get('token_address', ''),
                'Spender Address': approval.get('spender', ''),
                'Current Allowance': allowance_display,
                'Is Infinite': 'Yes' if is_infinite else 'No',
                'Risk Level': risk_assessment.get('risk_level', 'unknown').upper(),
                'Risk Score': risk_assessment.get('score', 0),
                'Recommendation': risk_assessment.get('message', 'Unable to assess'),
                'Transaction Hash': tx_history.get('tx_hash', 'N/A'),
                'Block Number': tx_history.get('block_number', 'N/A'),
                'Created Timestamp': timestamp_str,
                'Gas Price (Gwei)': round(tx_history.get('gas_price_gwei', 0), 6),
                'Wallet Address': wallet_address,
                'Chain': chain_name,
                'Export Date': datetime.now().strftime('%Y-%m-%d %H:%M:%S UTC')
            }
            
            writer.writerow(row)
        
        return output.getvalue()
    
    @staticmethod
    def generate_summary_csv(approvals: List[Dict[str, Any]], wallet_address: str, 
                            chain_name: str, gas_estimates: Dict[str, Any]) -> str:
        """
        Generate a summary CSV with key statistics
        
        Args:
            approvals: List of approval dictionaries
            wallet_address: The wallet being scanned
            chain_name: Name of the blockchain network
            gas_estimates: Gas cost estimates
            
        Returns:
            CSV string content
        """
        output = io.StringIO()
        
        # Summary statistics
        total_approvals = len(approvals)
        infinite_approvals = sum(1 for a in approvals if a.get('is_infinite', False))
        critical_approvals = sum(1 for a in approvals 
                                if a.get('risk_assessment', {}).get('risk_level') == 'critical')
        high_risk_approvals = sum(1 for a in approvals 
                                  if a.get('risk_assessment', {}).get('risk_level') == 'high')
        trusted_approvals = sum(1 for a in approvals 
                               if a.get('risk_assessment', {}).get('risk_level') == 'trusted')
        
        # Collect risk levels
        risk_distribution = {}
        for approval in approvals:
            level = approval.get('risk_assessment', {}).get('risk_level', 'unknown')
            risk_distribution[level] = risk_distribution.get(level, 0) + 1
        
        writer = csv.writer(output)
        
        # Write header
        writer.writerow(['WALLET APPROVAL SCAN SUMMARY REPORT'])
        writer.writerow([])
        
        # Scan details
        writer.writerow(['Scan Details:'])
        writer.writerow(['Wallet Address', wallet_address])
        writer.writerow(['Network', chain_name])
        writer.writerow(['Scan Date', datetime.now().strftime('%Y-%m-%d %H:%M:%S UTC')])
        writer.writerow([])
        
        # Approval statistics
        writer.writerow(['Approval Statistics:'])
        writer.writerow(['Total Approvals Found', total_approvals])
        writer.writerow(['Infinite Approvals', infinite_approvals])
        writer.writerow(['Critical Risk', critical_approvals])
        writer.writerow(['High Risk', high_risk_approvals])
        writer.writerow(['Trusted Contracts', trusted_approvals])
        writer.writerow([])
        
        # Risk distribution
        writer.writerow(['Risk Distribution:'])
        for level, count in sorted(risk_distribution.items()):
            writer.writerow([f'{level.capitalize()} Risk', count])
        writer.writerow([])
        
        # Gas estimates
        writer.writerow(['Estimated Revocation Costs:'])
        if gas_estimates:
            single_cost = gas_estimates.get('single_revoke_cost', {})
            writer.writerow(['Single Revoke Cost (ETH)', single_cost.get('cost_eth', 'N/A')])
            writer.writerow(['Single Revoke Cost (USD)', f"${single_cost.get('cost_usd', 'N/A')}"])
            
            total_info = gas_estimates.get('total_individual_revokes', {})
            if total_approvals > 0:
                writer.writerow(['Total Cost for All Revokes (ETH)', total_info.get('total_eth', 'N/A')])
                writer.writerow(['Total Cost for All Revokes (USD)', f"${total_info.get('total_usd', 'N/A')}"])
                per_approval = total_info.get('per_approval', {})
                writer.writerow(['Average Cost per Approval (ETH)', per_approval.get('eth', 'N/A')])
                writer.writerow(['Average Cost per Approval (USD)', f"${per_approval.get('usd', 'N/A')}"])
        
        return output.getvalue()
    
    @staticmethod
    def get_filename(wallet_address: str, chain_name: str, report_type: str = 'detailed') -> str:
        """Generate CSV filename"""
        timestamp = datetime.now().strftime('%Y%m%d_%H%M%S')
        short_address = wallet_address[:6] + '...' + wallet_address[-4:]
        return f"approvals_{short_address}_{chain_name}_{report_type}_{timestamp}.csv"
