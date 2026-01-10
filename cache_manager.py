#!/usr/bin/env python3
"""
Database Caching System for Wallet Scans
Caches approval data for faster repeated scans
"""

import json
import sqlite3
import hashlib
from datetime import datetime, timedelta
from typing import Dict, List, Any, Optional, Tuple

class CacheManager:
    """Manages caching of wallet scan results"""
    
    def __init__(self, db_path: str = 'cache.db'):
        """
        Initialize cache manager
        
        Args:
            db_path: Path to cache database
        """
        self.db_path = db_path
        self.initialize_database()
    
    def initialize_database(self):
        """Create cache tables"""
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        
        # Cached scans table
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS cached_scans (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                wallet_address TEXT NOT NULL,
                chain_id TEXT NOT NULL,
                scan_hash TEXT UNIQUE NOT NULL,
                approvals_count INTEGER,
                infinite_approvals_count INTEGER,
                high_risk_count INTEGER,
                critical_risk_count INTEGER,
                cache_data TEXT NOT NULL,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                last_accessed TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                hit_count INTEGER DEFAULT 1
            )
        ''')
        
        # Cached approvals for diff detection
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS cached_approvals (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                cache_id INTEGER NOT NULL,
                wallet_address TEXT NOT NULL,
                chain_id TEXT NOT NULL,
                token_address TEXT NOT NULL,
                token_symbol TEXT,
                spender_address TEXT NOT NULL,
                allowance TEXT,
                is_infinite BOOLEAN,
                risk_level TEXT,
                approval_hash TEXT UNIQUE NOT NULL,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY (cache_id) REFERENCES cached_scans(id) ON DELETE CASCADE
            )
        ''')
        
        # Cache statistics
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS cache_stats (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                hits INTEGER DEFAULT 0,
                misses INTEGER DEFAULT 0,
                avg_response_time_ms REAL DEFAULT 0,
                total_scans INTEGER DEFAULT 0,
                time_saved_ms INTEGER DEFAULT 0,
                last_updated TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            )
        ''')
        
        conn.commit()
        conn.close()
    
    def get_cache_key(self, wallet_address: str, chain_id: str) -> str:
        """Generate a cache key"""
        key = f"{wallet_address}_{chain_id}".lower()
        return hashlib.sha256(key.encode()).hexdigest()
    
    def get_cached_scan(self, wallet_address: str, chain_id: str, 
                       max_age_minutes: int = 60) -> Optional[Dict[str, Any]]:
        """
        Get cached scan if it exists and is fresh
        
        Args:
            wallet_address: Wallet to lookup
            chain_id: Chain ID
            max_age_minutes: Max age of cache in minutes
            
        Returns:
            Cached scan data or None
        """
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        
        try:
            cache_key = self.get_cache_key(wallet_address, chain_id)
            cutoff_time = (datetime.now() - timedelta(minutes=max_age_minutes)).isoformat()
            
            cursor.execute('''
                SELECT id, cache_data, created_at, hit_count
                FROM cached_scans
                WHERE wallet_address = ? AND chain_id = ? AND created_at > ?
                ORDER BY created_at DESC
                LIMIT 1
            ''', (wallet_address, chain_id, cutoff_time))
            
            result = cursor.fetchone()
            
            if result:
                cache_id, cache_data, created_at, hit_count = result
                
                # Update hit count and last accessed
                cursor.execute('''
                    UPDATE cached_scans
                    SET hit_count = hit_count + 1, last_accessed = CURRENT_TIMESTAMP
                    WHERE id = ?
                ''', (cache_id,))
                conn.commit()
                
                # Update cache stats
                self._update_cache_hit(conn)
                
                return {
                    'data': json.loads(cache_data),
                    'cached_at': created_at,
                    'hit_count': hit_count + 1,
                    'from_cache': True
                }
            else:
                self._update_cache_miss(conn)
                return None
                
        finally:
            conn.close()
    
    def cache_scan(self, wallet_address: str, chain_id: str, 
                  approvals: List[Dict[str, Any]]) -> bool:
        """
        Cache scan results
        
        Args:
            wallet_address: Wallet address
            chain_id: Chain ID
            approvals: List of approvals from scan
            
        Returns:
            Success status
        """
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        
        try:
            # Count risk levels
            high_risk = sum(1 for a in approvals 
                          if a.get('risk_assessment', {}).get('risk_level') == 'high')
            critical_risk = sum(1 for a in approvals 
                              if a.get('risk_assessment', {}).get('risk_level') == 'critical')
            infinite = sum(1 for a in approvals if a.get('is_infinite', False))
            
            # Cache the full scan data
            cache_data = {
                'approvals': approvals,
                'cached_at': datetime.now().isoformat(),
                'approval_count': len(approvals)
            }
            
            cache_key = self.get_cache_key(wallet_address, chain_id)
            
            cursor.execute('''
                INSERT OR REPLACE INTO cached_scans
                (wallet_address, chain_id, scan_hash, approvals_count,
                 infinite_approvals_count, high_risk_count, critical_risk_count, cache_data)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            ''', (
                wallet_address, chain_id, cache_key,
                len(approvals), infinite, high_risk, critical_risk,
                json.dumps(cache_data)
            ))
            
            cache_id = cursor.lastrowid
            
            # Cache individual approvals for diff detection
            for approval in approvals:
                approval_key = self._get_approval_key(approval)
                
                try:
                    cursor.execute('''
                        INSERT INTO cached_approvals
                        (cache_id, wallet_address, chain_id, token_address, token_symbol,
                         spender_address, allowance, is_infinite, risk_level, approval_hash)
                        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    ''', (
                        cache_id, wallet_address, chain_id,
                        approval.get('token_address', ''),
                        approval.get('token_symbol', ''),
                        approval.get('spender', ''),
                        approval.get('allowance', ''),
                        approval.get('is_infinite', False),
                        approval.get('risk_assessment', {}).get('risk_level', 'unknown'),
                        approval_key
                    ))
                except sqlite3.IntegrityError:
                    # Approval already cached, update if needed
                    pass
            
            conn.commit()
            return True
            
        except Exception as e:
            print(f"Error caching scan: {e}")
            return False
        finally:
            conn.close()
    
    def compare_scans(self, wallet_address: str, chain_id: str,
                     new_approvals: List[Dict[str, Any]]) -> Dict[str, Any]:
        """
        Compare new scan with cached scan to find changes
        
        Args:
            wallet_address: Wallet address
            chain_id: Chain ID
            new_approvals: New approval data from scan
            
        Returns:
            Diff information (new, removed, changed)
        """
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        
        try:
            # Get cached approvals
            cursor.execute('''
                SELECT approval_hash, token_address, token_symbol, spender_address, 
                       allowance, risk_level
                FROM cached_approvals
                WHERE wallet_address = ? AND chain_id = ?
                ORDER BY created_at DESC
            ''', (wallet_address, chain_id))
            
            cached_approvals = {}
            for row in cursor.fetchall():
                approval_hash = row[0]
                cached_approvals[approval_hash] = {
                    'token_address': row[1],
                    'token_symbol': row[2],
                    'spender_address': row[3],
                    'allowance': row[4],
                    'risk_level': row[5]
                }
            
            # Create hashes for new approvals
            new_hashes = {}
            for approval in new_approvals:
                approval_hash = self._get_approval_key(approval)
                new_hashes[approval_hash] = approval
            
            # Find differences
            new_approvals_list = []
            removed_approvals_list = []
            changed_approvals_list = []
            
            # New approvals
            for approval_hash, approval in new_hashes.items():
                if approval_hash not in cached_approvals:
                    new_approvals_list.append(approval)
            
            # Removed approvals
            for approval_hash, cached in cached_approvals.items():
                if approval_hash not in new_hashes:
                    removed_approvals_list.append(cached)
            
            # Changed risk levels
            for approval_hash, approval in new_hashes.items():
                if approval_hash in cached_approvals:
                    old_risk = cached_approvals[approval_hash].get('risk_level', 'unknown')
                    new_risk = approval.get('risk_assessment', {}).get('risk_level', 'unknown')
                    if old_risk != new_risk:
                        changed_approvals_list.append({
                            'approval': approval,
                            'old_risk': old_risk,
                            'new_risk': new_risk
                        })
            
            return {
                'has_changes': len(new_approvals_list) > 0 or len(removed_approvals_list) > 0,
                'new_approvals': new_approvals_list,
                'removed_approvals': removed_approvals_list,
                'changed_approvals': changed_approvals_list,
                'new_count': len(new_approvals_list),
                'removed_count': len(removed_approvals_list),
                'changed_count': len(changed_approvals_list)
            }
        finally:
            conn.close()
    
    def clear_cache(self, wallet_address: Optional[str] = None,
                   chain_id: Optional[str] = None) -> bool:
        """
        Clear cache for wallet/chain or all cache
        
        Args:
            wallet_address: Specific wallet to clear (or None for all)
            chain_id: Specific chain to clear (or None for all)
            
        Returns:
            Success status
        """
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        
        try:
            if wallet_address and chain_id:
                # Clear specific wallet/chain
                cursor.execute(
                    'DELETE FROM cached_scans WHERE wallet_address = ? AND chain_id = ?',
                    (wallet_address, chain_id)
                )
            elif wallet_address:
                # Clear all scans for wallet
                cursor.execute(
                    'DELETE FROM cached_scans WHERE wallet_address = ?',
                    (wallet_address,)
                )
            else:
                # Clear all cache
                cursor.execute('DELETE FROM cached_scans')
                cursor.execute('DELETE FROM cached_approvals')
            
            conn.commit()
            return True
        finally:
            conn.close()
    
    def get_cache_info(self, wallet_address: str, chain_id: str) -> Dict[str, Any]:
        """Get cache information for a wallet/chain"""
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        
        try:
            cursor.execute('''
                SELECT created_at, hit_count, approvals_count, 
                       infinite_approvals_count, high_risk_count, critical_risk_count
                FROM cached_scans
                WHERE wallet_address = ? AND chain_id = ?
                ORDER BY created_at DESC
                LIMIT 1
            ''', (wallet_address, chain_id))
            
            result = cursor.fetchone()
            
            if result:
                created_at, hits, total, infinite, high_risk, critical = result
                cache_age = datetime.now() - datetime.fromisoformat(created_at)
                
                return {
                    'has_cache': True,
                    'created_at': created_at,
                    'hits': hits,
                    'age_seconds': int(cache_age.total_seconds()),
                    'age_minutes': int(cache_age.total_seconds() / 60),
                    'approvals': {
                        'total': total,
                        'infinite': infinite,
                        'high_risk': high_risk,
                        'critical': critical
                    }
                }
            else:
                return {'has_cache': False}
        finally:
            conn.close()
    
    def get_cache_statistics(self) -> Dict[str, Any]:
        """Get overall cache statistics"""
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        
        try:
            cursor.execute('''
                SELECT 
                    COUNT(*) as total_cached_scans,
                    SUM(hit_count) as total_hits,
                    AVG(hit_count) as avg_hits_per_scan
                FROM cached_scans
            ''')
            
            result = cursor.fetchone()
            total_scans, total_hits, avg_hits = result if result else (0, 0, 0)
            
            # Get distinct wallets and chains in cache
            cursor.execute('SELECT COUNT(DISTINCT wallet_address) FROM cached_scans')
            unique_wallets = cursor.fetchone()[0]
            
            cursor.execute('SELECT COUNT(DISTINCT chain_id) FROM cached_scans')
            unique_chains = cursor.fetchone()[0]
            
            return {
                'total_cached_scans': total_scans or 0,
                'total_cache_hits': total_hits or 0,
                'avg_hits_per_scan': round(avg_hits, 2) if avg_hits else 0,
                'unique_wallets': unique_wallets or 0,
                'unique_chains': unique_chains or 0
            }
        finally:
            conn.close()
    
    def cleanup_old_cache(self, max_age_days: int = 30) -> int:
        """
        Remove old cache entries
        
        Args:
            max_age_days: Remove cache older than this many days
            
        Returns:
            Number of entries deleted
        """
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        
        try:
            cutoff_time = (datetime.now() - timedelta(days=max_age_days)).isoformat()
            
            cursor.execute(
                'DELETE FROM cached_scans WHERE created_at < ?',
                (cutoff_time,)
            )
            
            deleted = cursor.rowcount
            conn.commit()
            return deleted
        finally:
            conn.close()
    
    @staticmethod
    def _get_approval_key(approval: Dict[str, Any]) -> str:
        """Generate hash key for an approval"""
        key_parts = [
            approval.get('token_address', '').lower(),
            approval.get('spender', '').lower(),
            str(approval.get('allowance', '')),
            str(approval.get('is_infinite', False))
        ]
        key = '_'.join(key_parts)
        return hashlib.sha256(key.encode()).hexdigest()
    
    def _update_cache_hit(self, conn: sqlite3.Connection):
        """Update cache hit statistics"""
        cursor = conn.cursor()
        cursor.execute('''
            INSERT OR IGNORE INTO cache_stats (hits, misses, total_scans)
            VALUES (1, 0, 0)
        ''')
        cursor.execute('UPDATE cache_stats SET hits = hits + 1')
        conn.commit()
    
    def _update_cache_miss(self, conn: sqlite3.Connection):
        """Update cache miss statistics"""
        cursor = conn.cursor()
        cursor.execute('''
            INSERT OR IGNORE INTO cache_stats (hits, misses, total_scans)
            VALUES (0, 1, 0)
        ''')
        cursor.execute('UPDATE cache_stats SET misses = misses + 1')
        conn.commit()


def get_cache_manager(db_path: str = 'cache.db') -> CacheManager:
    """Factory function to get cache manager instance"""
    return CacheManager(db_path)
