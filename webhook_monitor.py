#!/usr/bin/env python3
"""
Webhook Monitoring System
Real-time alerts for new approvals via webhooks
"""

import json
import sqlite3
import requests
from datetime import datetime
from typing import Dict, List, Any, Optional
from enum import Enum
import time

class WebhookType(Enum):
    """Supported webhook types"""
    SLACK = "slack"
    DISCORD = "discord"
    CUSTOM = "custom"

class WebhookMonitor:
    """Monitors and delivers webhooks for approval events"""
    
    def __init__(self, db_path: str = 'webhooks.db'):
        """
        Initialize webhook monitor
        
        Args:
            db_path: Path to webhook database
        """
        self.db_path = db_path
        self.initialize_database()
    
    def initialize_database(self):
        """Create webhook tables"""
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        
        # Webhooks table
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS webhooks (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                wallet_address TEXT NOT NULL,
                webhook_url TEXT NOT NULL,
                webhook_type TEXT NOT NULL,
                name TEXT,
                is_active BOOLEAN DEFAULT 1,
                alert_on_critical BOOLEAN DEFAULT 1,
                alert_on_high BOOLEAN DEFAULT 1,
                alert_on_infinite BOOLEAN DEFAULT 1,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                last_tested TIMESTAMP,
                test_status TEXT,
                retry_count INTEGER DEFAULT 3,
                timeout_seconds INTEGER DEFAULT 10
            )
        ''')
        
        # Webhook delivery logs
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS webhook_deliveries (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                webhook_id INTEGER NOT NULL,
                wallet_address TEXT NOT NULL,
                event_type TEXT NOT NULL,
                approval_data TEXT,
                payload TEXT,
                status_code INTEGER,
                response TEXT,
                attempt INTEGER DEFAULT 1,
                max_attempts INTEGER DEFAULT 3,
                next_retry TIMESTAMP,
                delivered BOOLEAN DEFAULT 0,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY (webhook_id) REFERENCES webhooks(id) ON DELETE CASCADE
            )
        ''')
        
        conn.commit()
        conn.close()
    
    def add_webhook(self, wallet_address: str, webhook_url: str, 
                   webhook_type: str = 'custom', name: str = None,
                   alert_settings: Dict[str, bool] = None) -> Dict[str, Any]:
        """
        Add a new webhook
        
        Args:
            wallet_address: Wallet to monitor
            webhook_url: Webhook URL
            webhook_type: Type of webhook (slack, discord, custom)
            name: Friendly name for webhook
            alert_settings: Alert configuration
            
        Returns:
            Added webhook info
        """
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        
        try:
            if alert_settings is None:
                alert_settings = {
                    'critical': True,
                    'high': True,
                    'infinite': True
                }
            
            cursor.execute('''
                INSERT INTO webhooks 
                (wallet_address, webhook_url, webhook_type, name,
                 alert_on_critical, alert_on_high, alert_on_infinite)
                VALUES (?, ?, ?, ?, ?, ?, ?)
            ''', (
                wallet_address,
                webhook_url,
                webhook_type,
                name or f'{webhook_type}_webhook',
                alert_settings.get('critical', True),
                alert_settings.get('high', True),
                alert_settings.get('infinite', True)
            ))
            
            webhook_id = cursor.lastrowid
            conn.commit()
            
            return {
                'success': True,
                'webhook_id': webhook_id,
                'message': 'Webhook added successfully'
            }
        finally:
            conn.close()
    
    def get_webhooks(self, wallet_address: str) -> List[Dict[str, Any]]:
        """Get all webhooks for a wallet"""
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        
        try:
            cursor.execute('''
                SELECT id, name, webhook_url, webhook_type, is_active,
                       alert_on_critical, alert_on_high, alert_on_infinite,
                       created_at, last_tested, test_status
                FROM webhooks
                WHERE wallet_address = ?
                ORDER BY created_at DESC
            ''', (wallet_address,))
            
            webhooks = []
            for row in cursor.fetchall():
                webhooks.append({
                    'id': row[0],
                    'name': row[1],
                    'url': row[2],
                    'type': row[3],
                    'is_active': bool(row[4]),
                    'alerts': {
                        'critical': bool(row[5]),
                        'high': bool(row[6]),
                        'infinite': bool(row[7])
                    },
                    'created_at': row[8],
                    'last_tested': row[9],
                    'test_status': row[10]
                })
            
            return webhooks
        finally:
            conn.close()
    
    def remove_webhook(self, webhook_id: int) -> bool:
        """Remove a webhook"""
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        
        try:
            cursor.execute('DELETE FROM webhooks WHERE id = ?', (webhook_id,))
            conn.commit()
            return True
        finally:
            conn.close()
    
    def toggle_webhook(self, webhook_id: int, active: bool) -> bool:
        """Enable/disable a webhook"""
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        
        try:
            cursor.execute(
                'UPDATE webhooks SET is_active = ? WHERE id = ?',
                (active, webhook_id)
            )
            conn.commit()
            return True
        finally:
            conn.close()
    
    def send_webhook(self, webhook_id: int, event_type: str, 
                    approval_data: Dict[str, Any]) -> Dict[str, Any]:
        """
        Send webhook for an approval event
        
        Args:
            webhook_id: Webhook ID
            event_type: Type of event (new_approval, suspicious_approval, etc)
            approval_data: Approval data to send
            
        Returns:
            Delivery result
        """
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        
        try:
            # Get webhook details
            cursor.execute('''
                SELECT webhook_url, webhook_type, retry_count, timeout_seconds,
                       alert_on_critical, alert_on_high, alert_on_infinite
                FROM webhooks WHERE id = ? AND is_active = 1
            ''', (webhook_id,))
            
            webhook = cursor.fetchone()
            if not webhook:
                return {'success': False, 'error': 'Webhook not found or inactive'}
            
            webhook_url, webhook_type, retry_count, timeout, alert_critical, alert_high, alert_infinite = webhook
            
            # Check alert settings
            risk_level = approval_data.get('risk_level', 'unknown')
            should_alert = (
                (alert_critical and risk_level == 'critical') or
                (alert_high and risk_level == 'high') or
                (alert_infinite and approval_data.get('is_infinite', False))
            )
            
            if not should_alert:
                return {'success': False, 'reason': 'Alert settings do not match'}
            
            # Build payload
            payload = self._build_payload(event_type, approval_data, webhook_type)
            
            # Send webhook with retries
            result = self._deliver_webhook(
                webhook_url, webhook_type, payload,
                retry_count, timeout
            )
            
            # Log delivery
            cursor.execute('''
                INSERT INTO webhook_deliveries
                (webhook_id, wallet_address, event_type, approval_data, payload,
                 status_code, response, attempt, delivered)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            ''', (
                webhook_id,
                approval_data.get('wallet_address', ''),
                event_type,
                json.dumps(approval_data),
                json.dumps(payload),
                result.get('status_code'),
                result.get('response', ''),
                result.get('attempts', 1),
                result.get('success', False)
            ))
            
            conn.commit()
            
            return {
                'success': result['success'],
                'status_code': result.get('status_code'),
                'attempts': result.get('attempts', 1)
            }
        finally:
            conn.close()
    
    def test_webhook(self, webhook_id: int) -> Dict[str, Any]:
        """Test a webhook with sample data"""
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        
        try:
            cursor.execute(
                'SELECT webhook_url, webhook_type FROM webhooks WHERE id = ?',
                (webhook_id,)
            )
            
            webhook = cursor.fetchone()
            if not webhook:
                return {'success': False, 'error': 'Webhook not found'}
            
            webhook_url, webhook_type = webhook
            
            # Create test payload
            test_data = {
                'wallet_address': '0x1234...5678',
                'token_symbol': 'TEST',
                'spender': '0xabcd...ef01',
                'risk_level': 'high',
                'is_infinite': True,
                'test': True
            }
            
            payload = self._build_payload('test_alert', test_data, webhook_type)
            result = self._deliver_webhook(webhook_url, webhook_type, payload, 1, 10)
            
            # Update test status
            cursor.execute(
                'UPDATE webhooks SET last_tested = CURRENT_TIMESTAMP, test_status = ? WHERE id = ?',
                ('success' if result['success'] else 'failed', webhook_id)
            )
            conn.commit()
            
            return {
                'success': result['success'],
                'status_code': result.get('status_code'),
                'response': result.get('response', ''),
                'message': 'Test webhook sent'
            }
        finally:
            conn.close()
    
    def _build_payload(self, event_type: str, approval_data: Dict[str, Any],
                       webhook_type: str) -> Dict[str, Any]:
        """Build webhook payload based on type"""
        base_payload = {
            'event': event_type,
            'timestamp': datetime.now().isoformat(),
            'data': approval_data
        }
        
        if webhook_type == 'slack':
            return self._build_slack_payload(event_type, approval_data, base_payload)
        elif webhook_type == 'discord':
            return self._build_discord_payload(event_type, approval_data, base_payload)
        else:
            return base_payload
    
    def _build_slack_payload(self, event_type: str, approval_data: Dict[str, Any],
                            base_payload: Dict) -> Dict:
        """Build Slack message format"""
        risk_level = approval_data.get('risk_level', 'unknown')
        risk_color = {
            'critical': 'danger',
            'high': 'warning',
            'medium': '#ff9900',
            'low': 'good'
        }.get(risk_level, '#808080')
        
        is_infinite = approval_data.get('is_infinite', False)
        
        return {
            'text': f"🔐 Wallet Security Alert",
            'attachments': [{
                'color': risk_color,
                'title': f"{'🔴 CRITICAL' if risk_level == 'critical' else '🟠 HIGH RISK' if risk_level == 'high' else '⚠️ ALERT'} - New Approval Detected",
                'fields': [
                    {
                        'title': 'Token',
                        'value': approval_data.get('token_symbol', 'Unknown'),
                        'short': True
                    },
                    {
                        'title': 'Risk Level',
                        'value': risk_level.upper(),
                        'short': True
                    },
                    {
                        'title': 'Spender',
                        'value': f"`{approval_data.get('spender', 'Unknown')[:20]}...`",
                        'short': False
                    },
                    {
                        'title': 'Status',
                        'value': '🔓 UNLIMITED' if is_infinite else '📊 Limited',
                        'short': True
                    }
                ],
                'footer': 'Wallet Security Scanner',
                'ts': int(time.time())
            }]
        }
    
    def _build_discord_payload(self, event_type: str, approval_data: Dict[str, Any],
                              base_payload: Dict) -> Dict:
        """Build Discord embed format"""
        risk_level = approval_data.get('risk_level', 'unknown')
        risk_color = {
            'critical': 0xff0000,
            'high': 0xff9900,
            'medium': 0xffcc00,
            'low': 0x00ff00
        }.get(risk_level, 0x808080)
        
        is_infinite = approval_data.get('is_infinite', False)
        
        return {
            'content': '🔐 **Wallet Security Alert**',
            'embeds': [{
                'title': f"{'🔴 CRITICAL' if risk_level == 'critical' else '🟠 HIGH RISK' if risk_level == 'high' else '⚠️ ALERT'} - New Approval",
                'color': risk_color,
                'fields': [
                    {
                        'name': 'Token',
                        'value': approval_data.get('token_symbol', 'Unknown'),
                        'inline': True
                    },
                    {
                        'name': 'Risk Level',
                        'value': risk_level.upper(),
                        'inline': True
                    },
                    {
                        'name': 'Spender',
                        'value': f"`{approval_data.get('spender', 'Unknown')[:20]}...`",
                        'inline': False
                    },
                    {
                        'name': 'Status',
                        'value': '🔓 UNLIMITED' if is_infinite else '📊 Limited',
                        'inline': True
                    }
                ],
                'footer': {
                    'text': 'Wallet Security Scanner'
                },
                'timestamp': datetime.now().isoformat()
            }]
        }
    
    def _deliver_webhook(self, url: str, webhook_type: str, payload: Dict,
                        retry_count: int = 3, timeout: int = 10) -> Dict[str, Any]:
        """
        Deliver webhook with retry logic
        
        Args:
            url: Webhook URL
            webhook_type: Type of webhook
            payload: Payload to send
            retry_count: Number of retries
            timeout: Timeout in seconds
            
        Returns:
            Delivery result
        """
        headers = {'Content-Type': 'application/json'}
        
        for attempt in range(1, retry_count + 1):
            try:
                response = requests.post(
                    url,
                    json=payload,
                    headers=headers,
                    timeout=timeout
                )
                
                if response.status_code in [200, 201, 202, 204]:
                    return {
                        'success': True,
                        'status_code': response.status_code,
                        'attempts': attempt
                    }
                else:
                    if attempt == retry_count:
                        return {
                            'success': False,
                            'status_code': response.status_code,
                            'response': response.text[:200],
                            'attempts': attempt
                        }
            except requests.exceptions.RequestException as e:
                if attempt == retry_count:
                    return {
                        'success': False,
                        'error': str(e),
                        'attempts': attempt
                    }
                time.sleep(2 ** attempt)  # Exponential backoff
        
        return {
            'success': False,
            'error': 'Max retries exceeded',
            'attempts': retry_count
        }
    
    def get_delivery_logs(self, webhook_id: int, limit: int = 50) -> List[Dict[str, Any]]:
        """Get delivery logs for a webhook"""
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        
        try:
            cursor.execute('''
                SELECT id, event_type, status_code, response, attempt, delivered, created_at
                FROM webhook_deliveries
                WHERE webhook_id = ?
                ORDER BY created_at DESC
                LIMIT ?
            ''', (webhook_id, limit))
            
            logs = []
            for row in cursor.fetchall():
                logs.append({
                    'id': row[0],
                    'event_type': row[1],
                    'status_code': row[2],
                    'response': row[3][:100] if row[3] else None,
                    'attempt': row[4],
                    'delivered': bool(row[5]),
                    'created_at': row[6]
                })
            
            return logs
        finally:
            conn.close()


def get_webhook_monitor(db_path: str = 'webhooks.db') -> WebhookMonitor:
    """Factory function to get webhook monitor instance"""
    return WebhookMonitor(db_path)
