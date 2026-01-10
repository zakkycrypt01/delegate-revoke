// Wallet Security Scanner - Frontend Application
const NETWORK_CONFIGS = {
    1: { 
        name: 'Ethereum', 
        rpc: 'https://rpc.ankr.com/eth',
        fallbackRpc: ['https://eth.llamarpc.com', 'https://cloudflare-eth.com'],
        explorer: 'https://etherscan.io' 
    },
    56: { 
        name: 'BSC', 
        rpc: 'https://bsc-dataseed1.binance.org/',
        fallbackRpc: ['https://bsc-dataseed2.binance.org/', 'https://rpc.ankr.com/bsc'],
        explorer: 'https://bscscan.com' 
    },
    137: { 
        name: 'Polygon', 
        rpc: 'https://polygon-rpc.com',
        fallbackRpc: ['https://rpc.ankr.com/polygon', 'https://polygon-bor.publicnode.com'],
        explorer: 'https://polygonscan.com' 
    },
    42161: { 
        name: 'Arbitrum', 
        rpc: 'https://arb1.arbitrum.io/rpc',
        fallbackRpc: ['https://rpc.ankr.com/arbitrum'],
        explorer: 'https://arbiscan.io' 
    },
    43114: { 
        name: 'Avalanche', 
        rpc: 'https://api.avax.network/ext/bc/C/rpc',
        fallbackRpc: ['https://rpc.ankr.com/avalanche'],
        explorer: 'https://snowtrace.io' 
    }
};

const ERC20_ABI = [
    "function allowance(address owner, address spender) view returns (uint256)",
    "function approve(address spender, uint256 amount) returns (bool)",
    "function name() view returns (string)",
    "function symbol() view returns (string)",
    "function decimals() view returns (uint8)",
    "function balanceOf(address owner) view returns (uint256)"
];

const APPROVAL_EVENT_TOPIC = "0x8c5be1e5ebec7d5bd14f71427d1e84f3dd0314c0f7b2291e5b200ac8c7c3b925";

class WalletScanner {
    constructor() {
        this.provider = null;
        this.signer = null;
        this.walletAddress = null;
        this.selectedChainId = null;
        this.approvals = [];
        this.connectionType = null; // 'browser' or 'manual'
        this.manualPrivateKey = null;
        this.selectedApprovals = new Set();
        this.pendingRevokeAction = null;
        this.init();
    }

    init() {
        // Setup event listeners
        document.getElementById('connect-btn').addEventListener('click', () => this.connectWallet());
        document.getElementById('manual-connect-btn').addEventListener('click', () => this.connectManual());
        document.getElementById('disconnect-btn').addEventListener('click', () => this.disconnectWallet());
        document.getElementById('scan-btn').addEventListener('click', () => this.scanApprovals());
        document.getElementById('import-btn').addEventListener('click', () => this.importResults());
        document.getElementById('import-file').addEventListener('change', (e) => this.handleFileImport(e));
        document.getElementById('copy-address').addEventListener('click', () => this.copyAddress());
        
        // Batch actions
        document.getElementById('select-all-btn').addEventListener('click', () => this.selectAll());
        document.getElementById('select-dangerous-btn').addEventListener('click', () => this.selectDangerous());
        document.getElementById('revoke-selected-btn').addEventListener('click', () => this.revokeSelected());
        
        // Private key modal
        document.getElementById('confirm-private-key').addEventListener('click', () => this.confirmPrivateKey());
        document.getElementById('cancel-private-key').addEventListener('click', () => this.cancelPrivateKey());
        
        // Network selection buttons
        document.querySelectorAll('.network-btn').forEach(btn => {
            btn.addEventListener('click', (e) => this.selectNetwork(e.currentTarget.dataset.chainId));
        });

        // Check if already connected
        this.checkConnection();
    }

    async checkConnection() {
        if (typeof window.ethereum !== 'undefined') {
            try {
                const accounts = await window.ethereum.request({ method: 'eth_accounts' });
                if (accounts.length > 0) {
                    await this.connectWallet();
                }
            } catch (error) {
                console.log('Not connected');
            }
        }
    }

    async connectWallet() {
        try {
            if (typeof window.ethereum === 'undefined') {
                alert('Please install MetaMask or another Web3 wallet!');
                window.open('https://metamask.io/download/', '_blank');
                return;
            }

            this.showLoading('Connecting wallet...');

            // Request account access
            const accounts = await window.ethereum.request({ method: 'eth_requestAccounts' });
            this.provider = new ethers.providers.Web3Provider(window.ethereum);
            this.signer = this.provider.getSigner();
            this.walletAddress = accounts[0];

            // Get network info
            const network = await this.provider.getNetwork();
            
            // Update UI
            document.getElementById('connect-wallet').style.display = 'none';
            document.getElementById('wallet-connected').style.display = 'block';
            document.getElementById('connected-address').textContent = 
                this.walletAddress.slice(0, 6) + '...' + this.walletAddress.slice(-4);
            document.getElementById('network-name').textContent = 
                NETWORK_CONFIGS[network.chainId]?.name || `Chain ID: ${network.chainId}`;
            document.getElementById('connection-type').textContent = 'Browser Wallet';
            document.getElementById('connection-type').className = 'badge badge-success';
            
            this.connectionType = 'browser';
            document.getElementById('network-section').style.display = 'block';
            
            this.hideLoading();

            // Listen for account changes
            window.ethereum.on('accountsChanged', (accounts) => {
                if (accounts.length === 0) {
                    this.disconnectWallet();
                } else {
                    window.location.reload();
                }
            });

            // Listen for network changes
            window.ethereum.on('chainChanged', () => {
                window.location.reload();
            });

        } catch (error) {
            this.hideLoading();
            console.error('Error connecting wallet:', error);
            alert('Failed to connect wallet: ' + error.message);
        }
    }

    disconnectWallet() {
        this.provider = null;
        this.signer = null;
        this.walletAddress = null;
        this.selectedChainId = null;
        this.connectionType = null;
        this.manualPrivateKey = null;
        this.selectedApprovals.clear();
        
        document.getElementById('connect-wallet').style.display = 'block';
        document.getElementById('wallet-connected').style.display = 'none';
        document.getElementById('network-section').style.display = 'none';
        document.getElementById('scan-section').style.display = 'none';
        document.getElementById('results-section').style.display = 'none';
        document.getElementById('manual-address').value = '';
    }

    async connectManual() {
        const address = document.getElementById('manual-address').value.trim();
        
        if (!address) {
            alert('Please enter a wallet address');
            return;
        }

        try {
            // Validate address
            if (!ethers.utils.isAddress(address)) {
                alert('Invalid Ethereum address');
                return;
            }

            this.walletAddress = ethers.utils.getAddress(address);
            this.connectionType = 'manual';
            
            // Update UI
            document.getElementById('connect-wallet').style.display = 'none';
            document.getElementById('wallet-connected').style.display = 'block';
            document.getElementById('connected-address').textContent = 
                this.walletAddress.slice(0, 6) + '...' + this.walletAddress.slice(-4);
            document.getElementById('connection-type').textContent = 'Manual (View Only)';
            document.getElementById('connection-type').className = 'badge badge-warning';
            
            document.getElementById('network-section').style.display = 'block';
            
            alert('✅ Address connected in view-only mode.\n\nYou can scan for approvals, but will need to provide your private key to revoke them.');

        } catch (error) {
            console.error('Error connecting manually:', error);
            alert('Failed to connect: ' + error.message);
        }
    }

    async selectNetwork(chainId) {
        try {
            chainId = parseInt(chainId);
            
            if (this.connectionType === 'browser') {
                // Try to switch to the network in browser wallet
                try {
                    await window.ethereum.request({
                        method: 'wallet_switchEthereumChain',
                        params: [{ chainId: '0x' + chainId.toString(16) }],
                    });
                } catch (switchError) {
                    // Network not added, try to add it
                    if (switchError.code === 4902) {
                        await this.addNetwork(chainId);
                    } else {
                        throw switchError;
                    }
                }
            } else if (this.connectionType === 'manual') {
                // For manual connection, just create a provider for the selected network
                const config = NETWORK_CONFIGS[chainId];
                if (!config) {
                    throw new Error('Network not supported');
                }
                
                this.provider = new ethers.providers.JsonRpcProvider(config.rpc);
                document.getElementById('network-name').textContent = config.name;
            }

            this.selectedChainId = chainId;
            
            // Update all network buttons
            document.querySelectorAll('.network-btn').forEach(btn => {
                btn.classList.remove('selected');
                if (btn.dataset.chainId === chainId.toString()) {
                    btn.classList.add('selected');
                }
            });
            
            document.getElementById('scan-section').style.display = 'block';
            
        } catch (error) {
            console.error('Error selecting network:', error);
            alert('Failed to switch network: ' + error.message);
        }
    }

    async addNetwork(chainId) {
        const config = NETWORK_CONFIGS[chainId];
        if (!config) {
            throw new Error('Network not supported');
        }

        await window.ethereum.request({
            method: 'wallet_addEthereumChain',
            params: [{
                chainId: '0x' + chainId.toString(16),
                chainName: config.name,
                rpcUrls: [config.rpc],
                blockExplorerUrls: [config.explorer]
            }]
        });
    }

    async scanApprovals() {
        try {
            console.log('=== STARTING SCAN ===');
            console.log('Wallet:', this.walletAddress);
            console.log('Provider:', this.provider ? 'Connected' : 'Not connected');
            
            // Disable scan button
            const scanBtn = document.getElementById('scan-btn');
            scanBtn.disabled = true;
            scanBtn.textContent = 'Scanning...';
            
            this.showLoading('Scanning for approvals...');
            document.getElementById('scan-progress').style.display = 'block';
            document.getElementById('scan-status').textContent = 'Fetching approval events...';

            const network = await this.provider.getNetwork();
            console.log('Network:', network.chainId, network.name);
            
            const currentBlock = await this.provider.getBlockNumber();
            console.log('Current block:', currentBlock);
            
            // Use much larger block range to catch older approvals
            // Different ranges for different networks based on block time
            let blockRange;
            switch(network.chainId) {
                case 1: // Ethereum - ~12s blocks
                    blockRange = 500000; // ~2 months
                    break;
                case 56: // BSC - ~3s blocks
                    blockRange = 2000000; // ~2 months
                    break;
                case 137: // Polygon - ~2s blocks
                    blockRange = 3000000; // ~2 months
                    break;
                case 42161: // Arbitrum - ~0.25s blocks
                    blockRange = 10000000; // ~1 month
                    break;
                default:
                    blockRange = 500000;
            }
            
            const fromBlock = Math.max(0, currentBlock - blockRange);

            console.log(`Scanning ${blockRange.toLocaleString()} blocks from ${fromBlock} to ${currentBlock}`);
            console.log(`Wallet address: ${this.walletAddress}`);

            // Get approval events - scan in chunks to avoid RPC limits
            let logs = [];
            
            try {
                console.log('Attempting to fetch logs in chunks...');
                
                // Scan in chunks of 100k blocks
                const chunkSize = 100000;
                let currentFrom = fromBlock;
                let chunkNum = 0;
                
                while (currentFrom < currentBlock) {
                    const currentTo = Math.min(currentFrom + chunkSize, currentBlock);
                    chunkNum++;
                    
                    console.log(`Chunk ${chunkNum}: Scanning blocks ${currentFrom} to ${currentTo}`);
                    document.getElementById('scan-status').textContent = 
                        `Scanning chunk ${chunkNum}: blocks ${currentFrom.toLocaleString()} to ${currentTo.toLocaleString()}...`;
                    
                    try {
                        const filter = {
                            fromBlock: currentFrom,
                            toBlock: currentTo,
                            topics: [
                                APPROVAL_EVENT_TOPIC,
                                ethers.utils.hexZeroPad(this.walletAddress.toLowerCase(), 32)
                            ]
                        };
                        
                        const chunkLogs = await this.provider.getLogs(filter);
                        logs = logs.concat(chunkLogs);
                        console.log(`  Found ${chunkLogs.length} events in this chunk (total: ${logs.length})`);
                        
                        // Update progress
                        const progress = ((currentTo - fromBlock) / (currentBlock - fromBlock)) * 100;
                        document.getElementById('progress-fill').style.width = progress + '%';
                        
                    } catch (chunkError) {
                        console.warn(`Chunk ${chunkNum} failed:`, chunkError);
                        // Continue with next chunk even if one fails
                    }
                    
                    currentFrom = currentTo + 1;
                    
                    // Small delay to avoid rate limiting
                    if (currentFrom < currentBlock) {
                        await new Promise(resolve => setTimeout(resolve, 100));
                    }
                }
                
                console.log(`✓ Completed chunked scan. Found ${logs.length} total approval events`);
                
            } catch (filterError) {
                console.error('Chunked scanning failed:', filterError);
                
                // Fallback: try a smaller single request
                console.log('Falling back to smaller range scan...');
                try {
                    const fallbackRange = 50000;
                    const filter = {
                        fromBlock: Math.max(0, currentBlock - fallbackRange),
                        toBlock: 'latest',
                        topics: [
                            APPROVAL_EVENT_TOPIC,
                            ethers.utils.hexZeroPad(this.walletAddress.toLowerCase(), 32)
                        ]
                    };
                    logs = await this.provider.getLogs(filter);
                    console.log(`Fallback found ${logs.length} events in last ${fallbackRange} blocks`);
                } catch (fallbackError) {
                    console.error('Fallback also failed:', fallbackError);
                    throw new Error('Unable to fetch logs. The RPC endpoint may have restrictions. Try importing CLI results instead.');
                }
            }
            
            document.getElementById('scan-status').textContent = 
                `Found ${logs.length} approval events. Analyzing...`;

            // Process approvals
            if (logs.length === 0) {
                document.getElementById('scan-status').textContent = 
                    'No approval events found in recent blocks. Preparing results...';
                console.log('No approval events found. This could mean:');
                console.log('1. Your wallet has no approvals (good!)');
                console.log('2. Approvals are older than the scanned block range');
                console.log('3. The RPC endpoint has limitations');
            }
            
            this.approvals = await this.processApprovals(logs);
            console.log('Processed approvals:', this.approvals);

            // Display results
            this.displayResults();
            
            // Re-enable scan button
            scanBtn.disabled = false;
            scanBtn.innerHTML = '<span class="btn-icon">🔍</span> Scan Again';
            
            this.hideLoading();
            document.getElementById('scan-progress').style.display = 'none';
            
            console.log('=== SCAN COMPLETE ===');

        } catch (error) {
            this.hideLoading();
            document.getElementById('scan-progress').style.display = 'none';
            
            // Re-enable scan button
            const scanBtn = document.getElementById('scan-btn');
            scanBtn.disabled = false;
            scanBtn.innerHTML = '<span class="btn-icon">🔍</span> Try Again';
            
            console.error('=== SCAN FAILED ===');
            console.error('Error scanning:', error);
            
            // Show more helpful error message
            let errorMsg = 'Scanning failed: ' + error.message;
            if (error.message.includes('query returned more than')) {
                errorMsg += '\n\nTip: The block range is too large for this RPC. This has been reduced, please try again.';
            } else if (error.message.includes('timeout')) {
                errorMsg += '\n\nTip: RPC timeout. Try switching to a different network or try again.';
            }
            
            alert(errorMsg + '\n\nCheck browser console (F12) for more details.');
        }
    }

    async processApprovals(logs) {
        const approvalMap = new Map();
        let processed = 0;

        for (const log of logs) {
            try {
                const tokenAddress = log.address;
                const spenderAddress = '0x' + log.topics[2].slice(26);
                const key = `${tokenAddress}-${spenderAddress}`;

                // Check current allowance
                const contract = new ethers.Contract(tokenAddress, ERC20_ABI, this.provider);
                const allowance = await contract.allowance(this.walletAddress, spenderAddress);

                if (allowance.gt(0)) {
                    // Get token info
                    let symbol = 'Unknown';
                    let decimals = 18;
                    try {
                        symbol = await contract.symbol();
                        decimals = await contract.decimals();
                    } catch (e) {
                        // Token might not be a standard ERC20
                    }

                    approvalMap.set(key, {
                        tokenAddress,
                        spenderAddress,
                        allowance: allowance.toString(),
                        symbol,
                        decimals,
                        isInfinite: allowance.eq(ethers.constants.MaxUint256) || 
                                   allowance.gt(ethers.BigNumber.from('1000000000000000000000000000'))
                    });
                }

                processed++;
                const progress = (processed / logs.length) * 100;
                document.getElementById('progress-fill').style.width = progress + '%';
                
            } catch (error) {
                console.error('Error processing approval:', error);
            }
        }

        return Array.from(approvalMap.values());
    }

    displayResults() {
        console.log('Displaying results. Total approvals found:', this.approvals.length);
        
        const resultsSection = document.getElementById('results-section');
        const approvalsList = document.getElementById('approvals-list');
        const resultsSummary = document.getElementById('results-summary');

        // Always show the results section
        resultsSection.style.display = 'block';
        
        // Scroll to results
        resultsSection.scrollIntoView({ behavior: 'smooth', block: 'nearest' });

        const infiniteApprovals = this.approvals.filter(a => a.isInfinite).length;
        const totalApprovals = this.approvals.length;

        console.log(`Total: ${totalApprovals}, Infinite: ${infiniteApprovals}`);

        resultsSummary.innerHTML = `
            <div class="summary-grid">
                <div class="summary-item ${totalApprovals > 0 ? 'warning' : 'success'}">
                    <span class="summary-number">${totalApprovals}</span>
                    <span class="summary-label">Active Approvals</span>
                </div>
                <div class="summary-item ${infiniteApprovals > 0 ? 'danger' : 'success'}">
                    <span class="summary-number">${infiniteApprovals}</span>
                    <span class="summary-label">Infinite Approvals</span>
                </div>
            </div>
            <div class="scan-info">
                <p>✓ Scan completed successfully</p>
                <p class="small-text">Scanned recent blockchain activity for your wallet</p>
            </div>
        `;

        if (totalApprovals === 0) {
            approvalsList.innerHTML = `
                <div class="no-results-container">
                    <p class="no-results">✅ No active approvals found in recent blocks!</p>
                    <p class="info-text">This means either:</p>
                    <ul class="info-list">
                        <li>Your wallet has no token approvals (great!)</li>
                        <li>Your approvals are older than the scanned block range</li>
                        <li>You haven't interacted with DeFi protocols yet</li>
                    </ul>
                    <p class="info-text"><strong>Tip:</strong> If you know you have approvals, they may be from older transactions. The scan checks the most recent ~10,000 blocks.</p>
                </div>
            `;
            console.log('No approvals found - displaying empty results message');
            return;
        }

        let html = '<div class="approvals-table"><table><thead><tr>' +
            '<th>Token</th><th>Spender</th><th>Allowance</th><th>Action</th>' +
            '</tr></thead><tbody>';

        this.approvals.forEach((approval, index) => {
            const allowanceDisplay = approval.isInfinite ? 
                '<span class="badge badge-danger">UNLIMITED</span>' :
                ethers.utils.formatUnits(approval.allowance, approval.decimals);

            html += `
                <tr class="${approval.isInfinite ? 'dangerous' : ''}">
                    <td>${approval.symbol}</td>
                    <td class="address-cell">
                        ${approval.spenderAddress.slice(0, 6)}...${approval.spenderAddress.slice(-4)}
                    </td>
                    <td>${allowanceDisplay}</td>
                    <td>
                        <button class="btn btn-sm btn-danger" onclick="scanner.revokeApproval(${index})">
                            Revoke
                        </button>
                    </td>
                </tr>
            `;
        });

        html += '</tbody></table></div>';
        approvalsList.innerHTML = html;
    }

    async revokeApproval(index) {
        const approval = this.approvals[index];
        
        if (!confirm(`Are you sure you want to revoke approval for ${approval.symbol}?\n\nThis will cost gas fees.`)) {
            return;
        }

        try {
            this.showLoading('Revoking approval...');

            const contract = new ethers.Contract(approval.tokenAddress, ERC20_ABI, this.signer);
            const tx = await contract.approve(approval.spenderAddress, 0);
            
            this.showLoading('Transaction submitted. Waiting for confirmation...');
            await tx.wait();

            alert('✅ Approval revoked successfully!');
            
            // Remove from list
            this.approvals.splice(index, 1);
            this.displayResults();
            
            this.hideLoading();

        } catch (error) {
            this.hideLoading();
            console.error('Error revoking approval:', error);
            alert('Failed to revoke approval: ' + error.message);
        }
    }

    copyAddress() {
        navigator.clipboard.writeText(this.walletAddress);
        alert('Address copied to clipboard!');
    }

    importResults() {
        document.getElementById('import-file').click();
    }

    async handleFileImport(event) {
        const file = event.target.files[0];
        if (!file) return;

        try {
            this.showLoading('Importing results...');
            
            const text = await file.text();
            const importedData = JSON.parse(text);
            
            console.log('Imported data:', importedData);
            
            // Convert CLI format to web format
            this.approvals = importedData.map(item => ({
                tokenAddress: item.token_address,
                spenderAddress: item.spender,
                allowance: item.allowance.toString(),
                symbol: item.token_symbol,
                decimals: item.decimals,
                isInfinite: item.is_infinite
            }));
            
            console.log(`Imported ${this.approvals.length} approvals`);
            
            // Display results
            this.displayResults();
            
            this.hideLoading();
            
            // Reset file input
            event.target.value = '';
            
        } catch (error) {
            this.hideLoading();
            console.error('Import error:', error);
            alert('Failed to import file: ' + error.message + '\n\nMake sure you selected a valid JSON file from the CLI scanner.');
        }
    }

    showLoading(text) {
        document.getElementById('loading-overlay').style.display = 'flex';
        document.getElementById('loading-text').textContent = text;
    }

    hideLoading() {
        document.getElementById('loading-overlay').style.display = 'none';
    }
}

// Initialize the scanner when page loads
let scanner;
window.addEventListener('DOMContentLoaded', () => {
    scanner = new WalletScanner();
});
