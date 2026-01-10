#!/usr/bin/env python3
"""
Flask Web Server for Wallet Security Scanner
Serves the web interface for wallet connection
"""

from flask import Flask, send_from_directory, jsonify, request, Response
import os
import sys
from web3 import Web3
from wallet_scanner import WalletScanner
from gas_estimator import get_gas_estimator
from csv_exporter import ApprovalCSVExporter
from contract_analyzer import get_contract_analyzer
from notification_system import get_notification_system
from transaction_simulator import get_transaction_simulator
from batch_revoker import get_batch_revoker

app = Flask(__name__, static_folder='static')

# Network configurations
NETWORK_CONFIGS = {
    '1': {'name': 'Ethereum', 'rpc': 'https://rpc.ankr.com/eth'},
    '10': {'name': 'Optimism', 'rpc': 'https://rpc.ankr.com/optimism'},
    '56': {'name': 'BSC', 'rpc': 'https://rpc.ankr.com/bsc'},
    '100': {'name': 'Gnosis', 'rpc': 'https://rpc.ankr.com/gnosis'},
    '1101': {'name': 'Polygon zkEVM', 'rpc': 'https://zkevm-rpc.com'},
    '5000': {'name': 'Mantle', 'rpc': 'https://rpc.mantle.xyz'},
    '81457': {'name': 'Blast', 'rpc': 'https://rpc.blast.io'},
    '137': {'name': 'Polygon', 'rpc': 'https://rpc.ankr.com/polygon'},
    '324': {'name': 'zkSync Era', 'rpc': 'https://mainnet.era.zksync.io'},
    '280': {'name': 'zkSync Lite', 'rpc': 'https://mainnet-api.zksync.io'},
    '534352': {'name': 'Scroll', 'rpc': 'https://rpc.scroll.io'},
    '8453': {'name': 'Base', 'rpc': 'https://rpc.ankr.com/base'},
    '42161': {'name': 'Arbitrum', 'rpc': 'https://rpc.ankr.com/arbitrum'},
    '42220': {'name': 'Celo', 'rpc': 'https://rpc.ankr.com/celo'},
    '43114': {'name': 'Avalanche', 'rpc': 'https://rpc.ankr.com/avalanche'},
    '59144': {'name': 'Linea', 'rpc': 'https://rpc.ankr.com/linea'}
}

@app.route('/')
def index():
    """Serve the main HTML page"""
    return send_from_directory('.', 'index.html')

@app.route('/static/<path:path>')
def serve_static(path):
    """Serve static files"""
    return send_from_directory('static', path)

@app.route('/health')
def health():
    """Health check endpoint"""
    return jsonify({'status': 'ok'})

@app.route('/api/scan', methods=['POST'])
def scan_wallet():
    """Scan wallet for dangerous approvals"""
    try:
        data = request.get_json()
        wallet_address = data.get('wallet_address')
        chain_id = str(data.get('chain_id', '1'))
        from_block = data.get('from_block', 0)
        
        if not wallet_address:
            return jsonify({'error': 'Wallet address is required'}), 400
        
        # Get RPC URL for the chain
        network_config = NETWORK_CONFIGS.get(chain_id)
        if not network_config:
            return jsonify({'error': f'Unsupported chain ID: {chain_id}'}), 400
        
        rpc_url = network_config['rpc']
        
        # Initialize scanner
        scanner = WalletScanner(rpc_url, wallet_address)
        
        # Get gas estimator
        w3 = Web3(Web3.HTTPProvider(rpc_url))
        gas_estimator = get_gas_estimator(w3, chain_id)
        
        # Initialize notification system
        notification_system = get_notification_system()
        
        # Scan wallet
        approvals = scanner.scan_wallet(from_block=from_block)
        
        # Get gas cost estimates
        gas_estimates = gas_estimator.get_cost_summary(len(approvals))
        
        # Analyze smart contract capabilities
        contract_analyzer = get_contract_analyzer()
        spender_analysis = contract_analyzer.compare_spenders(approvals)
        
        # Track approvals and get notifications
        all_notifications = []
        for approval in approvals:
            tracking_result = notification_system.track_approval(
                wallet_address, chain_id, approval
            )
            all_notifications.extend(tracking_result.get('notifications', []))
        
        # Add contract analysis to each approval
        for approval in approvals:
            spender = approval.get('spender', '')
            protocol = approval.get('protocol_name', 'Unknown')
            is_known = approval.get('risk_assessment', {}).get('risk_level') == 'trusted'
            
            capability_analysis = contract_analyzer.analyze_spender_capabilities(
                spender, protocol, is_known
            )
            approval['spender_capabilities'] = capability_analysis
            approval['mitigation_strategies'] = contract_analyzer.get_mitigation_strategies(
                spender, protocol, approval.get('is_infinite', False)
            )
        
        # Get approval statistics
        stats = notification_system.get_statistics(wallet_address)
        
        # Return results
        return jsonify({
            'success': True,
            'wallet_address': wallet_address,
            'chain_id': chain_id,
            'chain_name': network_config['name'],
            'approvals': approvals,
            'total_approvals': len(approvals),
            'infinite_approvals': sum(1 for a in approvals if a.get('is_infinite', False)),
            'gas_estimates': gas_estimates,
            'spender_analysis': spender_analysis,
            'notifications': all_notifications,
            'statistics': stats
        })
        
    except Exception as e:
        print(f"Error scanning wallet: {e}", file=sys.stderr)
        return jsonify({'error': str(e)}), 500

@app.route('/api/export-csv', methods=['POST'])
def export_approvals_csv():
    """Export approval data to CSV"""
    try:
        data = request.get_json()
        approvals = data.get('approvals', [])
        wallet_address = data.get('wallet_address', '')
        chain_name = data.get('chain_name', 'Unknown')
        gas_estimates = data.get('gas_estimates', {})
        report_type = data.get('report_type', 'detailed')  # 'detailed' or 'summary'
        
        if report_type == 'summary':
            csv_content = ApprovalCSVExporter.generate_summary_csv(
                approvals, wallet_address, chain_name, gas_estimates
            )
        else:
            csv_content = ApprovalCSVExporter.generate_csv(
                approvals, wallet_address, chain_name
            )
        
        filename = ApprovalCSVExporter.get_filename(wallet_address, chain_name, report_type)
        
        return Response(
            csv_content,
            mimetype='text/csv',
            headers={'Content-Disposition': f'attachment; filename={filename}'}
        )
        
    except Exception as e:
        print(f"Error exporting CSV: {e}", file=sys.stderr)
        return jsonify({'error': str(e)}), 500

@app.route('/api/notifications/<wallet_address>', methods=['GET'])
def get_notifications(wallet_address):
    """Get pending notifications for a wallet"""
    try:
        notification_system = get_notification_system()
        notifications = notification_system.get_pending_notifications(wallet_address)
        
        return jsonify({
            'success': True,
            'wallet_address': wallet_address,
            'notifications': notifications,
            'total': len(notifications)
        })
    except Exception as e:
        print(f"Error fetching notifications: {e}", file=sys.stderr)
        return jsonify({'error': str(e)}), 500

@app.route('/api/notifications/<int:notification_id>/read', methods=['POST'])
def mark_notification_read(notification_id):
    """Mark a notification as read"""
    try:
        notification_system = get_notification_system()
        notification_system.mark_notification_read(notification_id)
        
        return jsonify({
            'success': True,
            'notification_id': notification_id,
            'status': 'read'
        })
    except Exception as e:
        print(f"Error updating notification: {e}", file=sys.stderr)
        return jsonify({'error': str(e)}), 500

@app.route('/api/notifications/<int:notification_id>/dismiss', methods=['POST'])
def dismiss_notification(notification_id):
    """Dismiss a notification"""
    try:
        notification_system = get_notification_system()
        notification_system.dismiss_notification(notification_id)
        
        return jsonify({
            'success': True,
            'notification_id': notification_id,
            'status': 'dismissed'
        })
    except Exception as e:
        print(f"Error dismissing notification: {e}", file=sys.stderr)
        return jsonify({'error': str(e)}), 500

@app.route('/api/approval-history/<wallet_address>', methods=['GET'])
def get_approval_history(wallet_address):
    """Get approval history for a wallet"""
    try:
        chain_id = request.args.get('chain_id')
        notification_system = get_notification_system()
        
        history = notification_system.get_approval_history(wallet_address, chain_id)
        suspicious = notification_system.get_suspicious_approvals(wallet_address)
        
        return jsonify({
            'success': True,
            'wallet_address': wallet_address,
            'history': history,
            'suspicious_approvals': suspicious,
            'total_tracked': len(history),
            'suspicious_count': len(suspicious)
        })
    except Exception as e:
        print(f"Error fetching approval history: {e}", file=sys.stderr)
        return jsonify({'error': str(e)}), 500

@app.route('/api/simulate-transaction', methods=['POST'])
def simulate_transaction():
    """Simulate what an approval allows before revoking"""
    try:
        data = request.get_json()
        approval = data.get('approval', {})
        spender_type = data.get('spender_type', 'unknown')
        
        simulator = get_transaction_simulator()
        simulation = simulator.simulate_approval(approval, spender_type)
        
        return jsonify({
            'success': True,
            'simulation': simulation
        })
    except Exception as e:
        print(f"Error simulating transaction: {e}", file=sys.stderr)
        return jsonify({'error': str(e)}), 500

@app.route('/api/batch-revoke/prepare', methods=['POST'])
def prepare_batch_revoke():
    """Prepare batch revocation with gas estimates"""
    try:
        data = request.get_json()
        approvals = data.get('approvals', [])
        chain_id = data.get('chain_id', '1')
        wallet_address = data.get('wallet_address', '')
        
        network_config = NETWORK_CONFIGS.get(chain_id)
        if not network_config:
            return jsonify({'error': 'Unknown chain ID'}), 400
        
        rpc_url = network_config['rpc']
        w3 = Web3(Web3.HTTPProvider(rpc_url))
        
        # Get batch revoker
        batch_revoker = get_batch_revoker(w3, chain_id)
        
        # Prepare batch
        prepared = batch_revoker.prepare_batch_revoke(approvals, wallet_address)
        
        # Get cost estimate
        try:
            gas_price_wei = w3.eth.gas_price
            gas_price_gwei = gas_price_wei / (10 ** 9)
        except:
            gas_price_gwei = 20
        
        cost_estimate = batch_revoker.estimate_batch_cost(approvals, gas_price_gwei)
        batch_summary = batch_revoker.get_batch_summary(approvals)
        
        # Get transaction simulator for preview
        simulator = get_transaction_simulator()
        batch_sim = simulator.simulate_batch_revoke(approvals, chain_id, gas_price_gwei)
        
        return jsonify({
            'success': True,
            'prepared': prepared,
            'cost_estimate': cost_estimate,
            'batch_summary': batch_summary,
            'simulation': batch_sim,
            'chain_name': network_config['name']
        })
    except Exception as e:
        print(f"Error preparing batch revoke: {e}", file=sys.stderr)
        return jsonify({'error': str(e)}), 500

@app.route('/api/batch-revoke/preview', methods=['POST'])
def preview_batch_revoke():
    """Get transaction preview for batch revoke"""
    try:
        data = request.get_json()
        approvals = data.get('approvals', [])
        user_address = data.get('wallet_address', '')
        
        simulator = get_transaction_simulator()
        preview = simulator.get_revoke_transaction_preview(approvals, user_address)
        
        return jsonify({
            'success': True,
            'preview': preview
        })
    except Exception as e:
        print(f"Error previewing batch revoke: {e}", file=sys.stderr)
        return jsonify({'error': str(e)}), 500

if __name__ == '__main__':
    print("🚀 Starting Wallet Security Scanner Web Interface...")
    print("📡 Server running at: http://localhost:5000")
    print("🔐 Connect your wallet to scan for dangerous approvals")
    print("\nPress Ctrl+C to stop the server\n")
    
    app.run(host='0.0.0.0', port=5000, debug=True)
