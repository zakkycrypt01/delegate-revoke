#!/usr/bin/env python3
"""
Notification System for Suspicious Approvals
Tracks approvals and alerts users about new suspicious activities
"""

import json
import sqlite3
from datetime import datetime, timedelta
from typing import Dict, List, Any, Optional
import os

class NotificationSystem:
    """Manages notifications for suspicious approvals and transactions"""
    
    def __init__(self, db_path: str = 'approval_history.db'):
        """
        Initialize notification system with database
        
        Args:
            db_path: Path to SQLite database for storing approval history
        """
        self.db_path = db_path
        self.initialize_database()
    
    def initialize_database(self):
        """Create necessary tables for approval tracking"""
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        
        # Table for tracking seen approvals
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS tracked_approvals (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                wallet_address TEXT NOT NULL,
                chain_id TEXT NOT NULL,
                token_address TEXT NOT NULL,
                spender_address TEXT NOT NULL,
                approval_hash TEXT UNIQUE NOT NULL,
                allowance TEXT,
                is_infinite BOOLEAN,
                risk_level TEXT,
                first_seen TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                last_seen TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                is_suspicious BOOLEAN DEFAULT 0,
                notification_sent BOOLEAN DEFAULT 0,
                notes TEXT
            )
        ''')
        
        # Table for notifications
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS notifications (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                wallet_address TEXT NOT NULL,
                approval_id INTEGER,
                notification_type TEXT NOT NULL,
                severity TEXT,
                title TEXT NOT NULL,
                message TEXT NOT NULL,
                details TEXT,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                is_read BOOLEAN DEFAULT 0,
                is_dismissed BOOLEAN DEFAULT 0,
                action_taken TEXT
            )
        ''')
        
        # Table for notification preferences
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS notification_preferences (
                wallet_address TEXT PRIMARY KEY,
                email TEXT,
                enable_critical BOOLEAN DEFAULT 1,
                enable_high BOOLEAN DEFAULT 1,
                enable_medium BOOLEAN DEFAULT 0,
                enable_telegram BOOLEAN DEFAULT 0,
                telegram_chat_id TEXT,
                enable_email_notifications BOOLEAN DEFAULT 0,
                last_updated TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            )
        ''')
        
        conn.commit()
        conn.close()
    
    def track_approval(self, wallet_address: str, chain_id: str, approval: Dict[str, Any]) -> Dict[str, Any]:
        """
        Track an approval and detect if it's new or suspicious
        
        Args:
            wallet_address: User's wallet address
            chain_id: Network chain ID
            approval: Approval dictionary with token, spender, allowance, risk info
            
        Returns:
            Dictionary with tracking result and any notifications triggered
        """
        token_address = approval.get('token_address', '')
        spender_address = approval.get('spender', '')
        allowance = approval.get('allowance', '0')
        is_infinite = approval.get('is_infinite', False)
        risk_level = approval.get('risk_assessment', {}).get('risk_level', 'unknown')
        
        # Create unique hash for this approval
        approval_hash = f"{wallet_address}_{chain_id}_{token_address}_{spender_address}"
        
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        
        try:
            # Check if we've seen this approval before
            cursor.execute('''
                SELECT id, is_suspicious, notification_sent, first_seen 
                FROM tracked_approvals 
                WHERE approval_hash = ?
            ''', (approval_hash,))
            
            existing = cursor.fetchone()
            
            notifications = []
            is_new = False
            
            if existing:
                # Update last seen time
                approval_id = existing[0]
                cursor.execute('''
                    UPDATE tracked_approvals 
                    SET last_seen = CURRENT_TIMESTAMP 
                    WHERE id = ?
                ''', (approval_id,))
            else:
                # New approval detected
                is_new = True
                cursor.execute('''
                    INSERT INTO tracked_approvals 
                    (wallet_address, chain_id, token_address, spender_address, 
                     approval_hash, allowance, is_infinite, risk_level, is_suspicious)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                ''', (
                    wallet_address, chain_id, token_address, spender_address,
                    approval_hash, allowance, is_infinite, risk_level,
                    risk_level in ['critical', 'high']
                ))
                approval_id = cursor.lastrowid
                
                # Generate notifications for new suspicious approvals
                if risk_level in ['critical', 'high']:
                    notifications.append(self._create_notification(
                        wallet_address, approval_id, 
                        'NEW_SUSPICIOUS_APPROVAL',
                        risk_level,
                        approval
                    ))
                elif is_infinite:
                    notifications.append(self._create_notification(
                        wallet_address, approval_id,
                        'NEW_INFINITE_APPROVAL',
                        'medium',
                        approval
                    ))
            
            conn.commit()
            
            return {
                'is_new': is_new,
                'approval_id': approval_id,
                'notifications': notifications,
                'tracking_status': 'success'
            }
            
        finally:
            conn.close()
    
    def _create_notification(self, wallet_address: str, approval_id: int, 
                            notification_type: str, severity: str, 
                            approval: Dict[str, Any]) -> Dict[str, Any]:
        """Create a notification entry"""
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        
        try:
            token_symbol = approval.get('token_symbol', 'Unknown')
            spender_addr = approval.get('spender', '')[:10]
            risk_level = approval.get('risk_assessment', {}).get('risk_level', 'unknown')
            
            if notification_type == 'NEW_SUSPICIOUS_APPROVAL':
                title = f'🚨 Suspicious Approval Detected: {token_symbol}'
                message = f'A {risk_level.upper()} risk approval for {token_symbol} was detected for spender {spender_addr}'
            elif notification_type == 'NEW_INFINITE_APPROVAL':
                title = f'⚠️ Unlimited Approval Created: {token_symbol}'
                message = f'An unlimited approval for {token_symbol} was detected. This allows unlimited token transfers.'
            else:
                title = notification_type
                message = f'Approval update detected for {token_symbol}'
            
            cursor.execute('''
                INSERT INTO notifications 
                (wallet_address, approval_id, notification_type, severity, title, message, details)
                VALUES (?, ?, ?, ?, ?, ?, ?)
            ''', (
                wallet_address, approval_id, notification_type, severity, 
                title, message, json.dumps(approval)
            ))
            
            notification_id = cursor.lastrowid
            conn.commit()
            
            return {
                'notification_id': notification_id,
                'type': notification_type,
                'severity': severity,
                'title': title,
                'message': message,
                'created_at': datetime.now().isoformat()
            }
        finally:
            conn.close()
    
    def get_pending_notifications(self, wallet_address: str) -> List[Dict[str, Any]]:
        """Get unread notifications for a wallet"""
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        
        try:
            cursor.execute('''
                SELECT id, notification_type, severity, title, message, created_at
                FROM notifications
                WHERE wallet_address = ? AND is_read = 0 AND is_dismissed = 0
                ORDER BY created_at DESC
                LIMIT 50
            ''', (wallet_address,))
            
            notifications = []
            for row in cursor.fetchall():
                notifications.append({
                    'id': row[0],
                    'type': row[1],
                    'severity': row[2],
                    'title': row[3],
                    'message': row[4],
                    'created_at': row[5]
                })
            
            return notifications
        finally:
            conn.close()
    
    def mark_notification_read(self, notification_id: int) -> bool:
        """Mark a notification as read"""
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        
        try:
            cursor.execute('''
                UPDATE notifications 
                SET is_read = 1 
                WHERE id = ?
            ''', (notification_id,))
            conn.commit()
            return True
        finally:
            conn.close()
    
    def dismiss_notification(self, notification_id: int) -> bool:
        """Dismiss a notification"""
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        
        try:
            cursor.execute('''
                UPDATE notifications 
                SET is_dismissed = 1 
                WHERE id = ?
            ''', (notification_id,))
            conn.commit()
            return True
        finally:
            conn.close()
    
    def get_approval_history(self, wallet_address: str, chain_id: Optional[str] = None) -> List[Dict[str, Any]]:
        """Get approval history for a wallet"""
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        
        try:
            if chain_id:
                cursor.execute('''
                    SELECT token_address, spender_address, allowance, is_infinite, 
                           risk_level, first_seen, last_seen, is_suspicious
                    FROM tracked_approvals
                    WHERE wallet_address = ? AND chain_id = ?
                    ORDER BY last_seen DESC
                ''', (wallet_address, chain_id))
            else:
                cursor.execute('''
                    SELECT token_address, spender_address, allowance, is_infinite, 
                           risk_level, first_seen, last_seen, is_suspicious
                    FROM tracked_approvals
                    WHERE wallet_address = ?
                    ORDER BY last_seen DESC
                ''', (wallet_address,))
            
            history = []
            for row in cursor.fetchall():
                history.append({
                    'token_address': row[0],
                    'spender_address': row[1],
                    'allowance': row[2],
                    'is_infinite': row[3],
                    'risk_level': row[4],
                    'first_seen': row[5],
                    'last_seen': row[6],
                    'is_suspicious': row[7]
                })
            
            return history
        finally:
            conn.close()
    
    def get_suspicious_approvals(self, wallet_address: str) -> List[Dict[str, Any]]:
        """Get all suspicious approvals for a wallet"""
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        
        try:
            cursor.execute('''
                SELECT id, token_address, spender_address, allowance, is_infinite,
                       risk_level, first_seen, last_seen
                FROM tracked_approvals
                WHERE wallet_address = ? AND is_suspicious = 1
                ORDER BY last_seen DESC
            ''', (wallet_address,))
            
            suspicious = []
            for row in cursor.fetchall():
                suspicious.append({
                    'id': row[0],
                    'token_address': row[1],
                    'spender_address': row[2],
                    'allowance': row[3],
                    'is_infinite': row[4],
                    'risk_level': row[5],
                    'first_seen': row[6],
                    'last_seen': row[7]
                })
            
            return suspicious
        finally:
            conn.close()
    
    def get_statistics(self, wallet_address: str) -> Dict[str, Any]:
        """Get notification and approval statistics for a wallet"""
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        
        try:
            # Count notifications by severity
            cursor.execute('''
                SELECT severity, COUNT(*) as count
                FROM notifications
                WHERE wallet_address = ? AND is_dismissed = 0
                GROUP BY severity
            ''', (wallet_address,))
            
            severity_counts = {}
            for severity, count in cursor.fetchall():
                severity_counts[severity] = count
            
            # Count approvals by risk level
            cursor.execute('''
                SELECT risk_level, COUNT(*) as count
                FROM tracked_approvals
                WHERE wallet_address = ?
                GROUP BY risk_level
            ''', (wallet_address,))
            
            risk_counts = {}
            for risk_level, count in cursor.fetchall():
                risk_counts[risk_level] = count
            
            # Count infinite approvals
            cursor.execute('''
                SELECT COUNT(*) FROM tracked_approvals
                WHERE wallet_address = ? AND is_infinite = 1
            ''', (wallet_address,))
            
            infinite_count = cursor.fetchone()[0]
            
            return {
                'notifications_by_severity': severity_counts,
                'approvals_by_risk': risk_counts,
                'infinite_approvals': infinite_count,
                'total_tracked_approvals': sum(risk_counts.values())
            }
        finally:
            conn.close()


def get_notification_system(db_path: str = 'approval_history.db') -> NotificationSystem:
    """Factory function to get notification system instance"""
    return NotificationSystem(db_path)
