#!/usr/bin/env python3
"""
Flask Web Server for Wallet Security Scanner
Serves the web interface for wallet connection
"""

from flask import Flask, send_from_directory, jsonify
import os

app = Flask(__name__, static_folder='static')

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

if __name__ == '__main__':
    print("🚀 Starting Wallet Security Scanner Web Interface...")
    print("📡 Server running at: http://localhost:5000")
    print("🔐 Connect your wallet to scan for dangerous approvals")
    print("\nPress Ctrl+C to stop the server\n")
    
    app.run(host='0.0.0.0', port=5000, debug=True)
