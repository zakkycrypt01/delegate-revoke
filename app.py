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
from webhook_monitor import get_webhook_monitor
from cache_manager import get_cache_manager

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
        force_refresh = data.get('force_refresh', False)
        
        if not wallet_address:
            return jsonify({'error': 'Wallet address is required'}), 400
        
        # Get RPC URL for the chain
        network_config = NETWORK_CONFIGS.get(chain_id)
        if not network_config:
            return jsonify({'error': f'Unsupported chain ID: {chain_id}'}), 400
        
        rpc_url = network_config['rpc']
        
        # Initialize cache manager
        cache_manager = get_cache_manager()
        
        # Check cache first (unless force refresh requested)
        cached_result = None
        from_cache = False
        cache_diff = None
        
        if not force_refresh:
            cached_result = cache_manager.get_cached_scan(wallet_address, chain_id)
            if cached_result:
                from_cache = True
        
        # If cache hit, use cached data but still check for changes
        if cached_result and not force_refresh:
            approvals = cached_result['approvals']
            cache_info = cached_result['cache_info']
            
            # Still scan for new approvals and detect diffs
            scanner = WalletScanner(rpc_url, wallet_address)
            current_approvals = scanner.scan_wallet(from_block=from_block)
            
            # Compare with cached data
            cache_diff = cache_manager.compare_scans(
                wallet_address, chain_id, current_approvals
            )
            
            # If there are changes, update cache and use fresh data
            if cache_diff['new_approvals'] or cache_diff['removed_approvals'] or cache_diff['changed_approvals']:
                from_cache = False
                approvals = current_approvals
                cache_manager.cache_scan(wallet_address, chain_id, current_approvals)
                cache_info = None
        else:
            # No cache or force refresh - perform full scan
            scanner = WalletScanner(rpc_url, wallet_address)
            approvals = scanner.scan_wallet(from_block=from_block)
            cache_manager.cache_scan(wallet_address, chain_id, approvals)
            cache_info = None
        
        # Get gas estimator
        w3 = Web3(Web3.HTTPProvider(rpc_url))
        gas_estimator = get_gas_estimator(w3, chain_id)
        
        # Initialize notification system
        notification_system = get_notification_system()
        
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
        
        # Send webhooks for suspicious approvals
        webhook_monitor = get_webhook_monitor()
        webhooks = webhook_monitor.get_webhooks(wallet_address)
        
        for approval in approvals:
            risk_level = approval.get('risk_assessment', {}).get('risk_level', 'unknown')
            is_infinite = approval.get('is_infinite', False)
            
            # Check if this approval warrants a webhook
            if risk_level in ['critical', 'high'] or is_infinite:
                for webhook in webhooks:
                    if webhook['is_active']:
                        try:
                            webhook_monitor.send_webhook(
                                webhook['id'],
                                'new_suspicious_approval',
                                {
                                    'wallet_address': wallet_address,
                                    'chain_id': chain_id,
                                    'token_symbol': approval.get('token_symbol', 'Unknown'),
                                    'token_address': approval.get('token_address', ''),
                                    'spender': approval.get('spender', ''),
                                    'allowance': approval.get('allowance', ''),
                                    'is_infinite': is_infinite,
                                    'risk_level': risk_level,
                                    'protocol_name': approval.get('protocol_name', 'Unknown')
                                }
                            )
                        except Exception as webhook_error:
                            print(f"Error sending webhook: {webhook_error}", file=sys.stderr)
        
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
        response = {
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
            'statistics': stats,
            'from_cache': from_cache,
        }
        
        # Add cache info if available
        if cache_info:
            response['cache_info'] = cache_info
        
        # Add cache diff if there were changes
        if cache_diff:
            response['cache_diff'] = cache_diff
        
        return jsonify(response)
        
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

# Webhook Monitoring Endpoints
@app.route('/api/webhooks/<wallet_address>', methods=['GET'])
def get_webhooks(wallet_address):
    """Get all webhooks for a wallet"""
    try:
        webhook_monitor = get_webhook_monitor()
        webhooks = webhook_monitor.get_webhooks(wallet_address)
        
        return jsonify({
            'success': True,
            'wallet_address': wallet_address,
            'webhooks': webhooks,
            'total': len(webhooks)
        })
    except Exception as e:
        print(f"Error fetching webhooks: {e}", file=sys.stderr)
        return jsonify({'error': str(e)}), 500

@app.route('/api/webhooks', methods=['POST'])
def add_webhook():
    """Add a new webhook"""
    try:
        data = request.get_json()
        wallet_address = data.get('wallet_address', '')
        webhook_url = data.get('webhook_url', '')
        webhook_type = data.get('webhook_type', 'custom')
        name = data.get('name')
        alert_settings = data.get('alert_settings')
        
        if not wallet_address or not webhook_url:
            return jsonify({'error': 'Missing required fields'}), 400
        
        webhook_monitor = get_webhook_monitor()
        result = webhook_monitor.add_webhook(
            wallet_address, webhook_url, webhook_type, name, alert_settings
        )
        
        return jsonify(result)
    except Exception as e:
        print(f"Error adding webhook: {e}", file=sys.stderr)
        return jsonify({'error': str(e)}), 500

@app.route('/api/webhooks/<int:webhook_id>', methods=['DELETE'])
def remove_webhook(webhook_id):
    """Remove a webhook"""
    try:
        webhook_monitor = get_webhook_monitor()
        webhook_monitor.remove_webhook(webhook_id)
        
        return jsonify({
            'success': True,
            'message': 'Webhook removed'
        })
    except Exception as e:
        print(f"Error removing webhook: {e}", file=sys.stderr)
        return jsonify({'error': str(e)}), 500

@app.route('/api/webhooks/<int:webhook_id>/toggle', methods=['POST'])
def toggle_webhook(webhook_id):
    """Enable/disable a webhook"""
    try:
        data = request.get_json()
        active = data.get('active', True)
        
        webhook_monitor = get_webhook_monitor()
        webhook_monitor.toggle_webhook(webhook_id, active)
        
        return jsonify({
            'success': True,
            'webhook_id': webhook_id,
            'active': active
        })
    except Exception as e:
        print(f"Error toggling webhook: {e}", file=sys.stderr)
        return jsonify({'error': str(e)}), 500

@app.route('/api/webhooks/<int:webhook_id>/test', methods=['POST'])
def test_webhook(webhook_id):
    """Test a webhook"""
    try:
        webhook_monitor = get_webhook_monitor()
        result = webhook_monitor.test_webhook(webhook_id)
        
        return jsonify(result)
    except Exception as e:
        print(f"Error testing webhook: {e}", file=sys.stderr)
        return jsonify({'error': str(e)}), 500

@app.route('/api/webhooks/<int:webhook_id>/logs', methods=['GET'])
def get_webhook_logs(webhook_id):
    """Get delivery logs for a webhook"""
    try:
        limit = request.args.get('limit', 50, type=int)
        
        webhook_monitor = get_webhook_monitor()
        logs = webhook_monitor.get_delivery_logs(webhook_id, limit)
        
        return jsonify({
            'success': True,
            'webhook_id': webhook_id,
            'logs': logs,
            'total': len(logs)
        })
    except Exception as e:
        print(f"Error fetching webhook logs: {e}", file=sys.stderr)
        return jsonify({'error': str(e)}), 500

@app.route('/api/cache/<wallet_address>/<chain_id>', methods=['GET'])
def get_cache_info(wallet_address, chain_id):
    """Get cache information for a wallet/chain"""
    try:
        cache_manager = get_cache_manager()
        cache_info = cache_manager.get_cache_info(wallet_address, chain_id)
        
        if cache_info:
            return jsonify({
                'success': True,
                'wallet_address': wallet_address,
                'chain_id': chain_id,
                'cache_info': cache_info
            })
        else:
            return jsonify({
                'success': True,
                'wallet_address': wallet_address,
                'chain_id': chain_id,
                'cache_info': None,
                'message': 'No cache found'
            })
    except Exception as e:
        print(f"Error getting cache info: {e}", file=sys.stderr)
        return jsonify({'error': str(e)}), 500

@app.route('/api/cache', methods=['GET'])
def get_cache_statistics():
    """Get global cache statistics"""
    try:
        cache_manager = get_cache_manager()
        stats = cache_manager.get_cache_statistics()
        
        return jsonify({
            'success': True,
            'statistics': stats
        })
    except Exception as e:
        print(f"Error getting cache statistics: {e}", file=sys.stderr)
        return jsonify({'error': str(e)}), 500

@app.route('/api/cache/<wallet_address>/<chain_id>', methods=['DELETE'])
def clear_cache(wallet_address, chain_id):
    """Clear cache for a wallet/chain"""
    try:
        cache_manager = get_cache_manager()
        cache_manager.clear_cache(wallet_address, chain_id)
        
        return jsonify({
            'success': True,
            'wallet_address': wallet_address,
            'chain_id': chain_id,
            'message': 'Cache cleared'
        })
    except Exception as e:
        print(f"Error clearing cache: {e}", file=sys.stderr)
        return jsonify({'error': str(e)}), 500

@app.route('/api/cache', methods=['DELETE'])
def clear_all_cache():
    """Clear all cache"""
    try:
        cache_manager = get_cache_manager()
        cache_manager.clear_cache()
        
        return jsonify({
            'success': True,
            'message': 'All cache cleared'
        })
    except Exception as e:
        print(f"Error clearing all cache: {e}", file=sys.stderr)
        return jsonify({'error': str(e)}), 500

if __name__ == '__main__':
    print("🚀 Starting Wallet Security Scanner Web Interface...")
    print("📡 Server running at: http://localhost:5000")
    print("🔐 Connect your wallet to scan for dangerous approvals")
    print("\nPress Ctrl+C to stop the server\n")
    
    app.run(host='0.0.0.0', port=5000, debug=True)
