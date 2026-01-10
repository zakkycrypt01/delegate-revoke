// Wallet Security Scanner - Frontend Application
const NETWORK_CONFIGS = {
    1: { 
        name: 'Ethereum', 
        rpc: 'https://rpc.ankr.com/eth',
        fallbackRpc: ['https://eth.llamarpc.com', 'https://cloudflare-eth.com'],
        explorer: 'https://etherscan.io' 
    },
    10: { 
        name: 'Optimism', 
        rpc: 'https://rpc.ankr.com/optimism',
        fallbackRpc: ['https://mainnet.optimism.io', 'https://optimism-rpc.publicnode.com', 'https://1rpc.io/op'],
        explorer: 'https://optimistic.etherscan.io' 
    },
    56: { 
        name: 'BSC', 
        rpc: 'https://rpc.ankr.com/bsc',
        fallbackRpc: ['https://bsc-dataseed1.binance.org/', 'https://bsc-dataseed2.binance.org/', 'https://bsc-rpc.publicnode.com'],
        explorer: 'https://bscscan.com' 
    },
    100: { 
        name: 'Gnosis', 
        rpc: 'https://rpc.ankr.com/gnosis',
        fallbackRpc: ['https://rpc.gnosischain.com', 'https://gnosis-rpc.publicnode.com', 'https://1rpc.io/gnosis'],
        explorer: 'https://gnosisscan.io' 
    },
    1101: { 
        name: 'Polygon zkEVM', 
        rpc: 'https://zkevm-rpc.com',
        fallbackRpc: ['https://zkevm-rpc.publicnode.com', 'https://1rpc.io/zkevm'],
        explorer: 'https://zkevm.polygonscan.com' 
    },
    5000: { 
        name: 'Mantle', 
        rpc: 'https://rpc.mantle.xyz',
        fallbackRpc: ['https://mantle-rpc.publicnode.com', 'https://1rpc.io/mantle'],
        explorer: 'https://explorer.mantle.xyz' 
    },
    81457: { 
        name: 'Blast', 
        rpc: 'https://rpc.blast.io',
        fallbackRpc: ['https://blast-rpc.publicnode.com', 'https://1rpc.io/blast'],
        explorer: 'https://blastscan.io' 
    }, 
        rpc: 'https://rpc.ankr.com/polygon',
        fallbackRpc: ['https://polygon-rpc.com', 'https://polygon-bor.publicnode.com', 'https://1rpc.io/matic'],
        explorer: 'https://polygonscan.com' 
    },
    324: { 
        name: 'zkSync Era', 
        rpc: 'https://mainnet.era.zksync.io',
        fallbackRpc: ['https://zksync-rpc.publicnode.com', 'https://1rpc.io/zksync'],
        explorer: 'https://explorer.zksync.io' 
    },
    280: { 
        name: 'zkSync Lite', 
        rpc: 'https://mainnet-api.zksync.io',
        fallbackRpc: ['https://zksync2-mainnet.zeta.web3api.com'],
        explorer: 'https://zkscan.io' 
    },
    8453: { 
        name: 'Base', 
        rpc: 'https://rpc.ankr.com/base',
        fallbackRpc: ['https://mainnet.base.org', 'https://base-rpc.publicnode.com', 'https://1rpc.io/base'],
        explorer: 'https://basescan.org' 
    },
    42161: { 
        name: 'Arbitrum', 
        rpc: 'https://rpc.ankr.com/arbitrum',
        fallbackRpc: ['https://arb1.arbitrum.io/rpc', 'https://arbitrum-rpc.publicnode.com', 'https://1rpc.io/arb'],
        explorer: 'https://arbiscan.io' 
    },
    42220: { 
        name: 'Celo', 
        rpc: 'https://rpc.ankr.com/celo',
        fallbackRpc: ['https://forno.celo.org', 'https://celo-rpc.publicnode.com', 'https://1rpc.io/celo'],
        explorer: 'https://celoscan.io' 
    },
    43114: { 
        name: 'Avalanche', 
        rpc: 'https://rpc.ankr.com/avalanche',
        fallbackRpc: ['https://api.avax.network/ext/bc/C/rpc', 'https://avalanche-rpc.publicnode.com', 'https://1rpc.io/avax/c'],
        explorer: 'https://snowtrace.io' 
    },
    59144: { 
        name: 'Linea', 
        rpc: 'https://rpc.ankr.com/linea',
        fallbackRpc: ['https://rpc.linea.build', 'https://linea-rpc.publicnode.com', 'https://1rpc.io/linea'],
        explorer: 'https://lineascan.build' 
    },
    534352: { 
        name: 'Scroll', 
        rpc: 'https://rpc.scroll.io',
        fallbackRpc: ['https://scroll-rpc.publicnode.com', 'https://1rpc.io/scroll'],
        explorer: 'https://scrollscan.com' 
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
        this.currentChainId = null;  // Track current chain for cache operations
        this.approvals = [];
        this.connectionType = null; // 'browser' or 'manual'
        this.manualPrivateKey = null;
        this.selectedApprovals = new Set();
        this.pendingRevokeAction = null;
        this.cacheInfo = null;  // Cache metadata
        this.cacheDiff = null;  // Cache diff information
        this.fromCache = false;  // Whether result came from cache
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
        
        // Settings and webhooks
        document.getElementById('settings-btn').addEventListener('click', () => this.openSettings());
        
        // Batch actions
        document.getElementById('select-all-btn').addEventListener('click', () => this.selectAll());
        document.getElementById('select-dangerous-btn').addEventListener('click', () => this.selectDangerous());
        document.getElementById('revoke-selected-btn').addEventListener('click', () => this.revokeSelected());
        document.getElementById('batch-revoke-btn').addEventListener('click', () => this.showBatchRevokeReview());
        document.getElementById('confirm-batch-revoke-btn').addEventListener('click', () => this.executeBatchRevoke());
        
        // Private key modal
        document.getElementById('confirm-private-key').addEventListener('click', () => this.confirmPrivateKey());
        document.getElementById('cancel-private-key').addEventListener('click', () => this.cancelPrivateKey());
        
        // Network selection buttons
        document.querySelectorAll('.network-btn').forEach(btn => {
            btn.addEventListener('click', (e) => this.selectNetwork(e.currentTarget.dataset.chainId));
        });
        
        // Dark mode toggle
        document.getElementById('theme-toggle').addEventListener('click', () => this.toggleDarkMode());
        
        // Load saved theme preference
        this.loadThemePreference();

        // Check if already connected
        this.checkConnection();

        // Setup notification button
        document.getElementById('notification-btn').addEventListener('click', () => {
            this.toggleNotificationsPanel();
        });
    }
    
    toggleDarkMode() {
        const isDarkMode = document.body.classList.contains('light-mode');
        if (isDarkMode) {
            document.body.classList.remove('light-mode');
            localStorage.setItem('theme', 'dark');
            document.getElementById('theme-toggle').textContent = '🌙';
        } else {
            document.body.classList.add('light-mode');
            localStorage.setItem('theme', 'light');
            document.getElementById('theme-toggle').textContent = '☀️';
        }
    }
    
    loadThemePreference() {
        const savedTheme = localStorage.getItem('theme') || 'dark';
        if (savedTheme === 'light') {
            document.body.classList.add('light-mode');
            document.getElementById('theme-toggle').textContent = '☀️';
        } else {
            document.body.classList.remove('light-mode');
            document.getElementById('theme-toggle').textContent = '🌙';
        }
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
            this.currentChainId = chainId;  // Track current chain
            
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
            document.getElementById('scan-status').textContent = 'Sending request to backend...';

            const network = await this.provider.getNetwork();
            console.log('Network:', network.chainId, network.name);
            
            // Call backend API to scan wallet
            document.getElementById('scan-status').textContent = 'Backend is scanning blockchain...';
            const response = await fetch('/api/scan', {
                method: 'POST',
                headers: {
                    'Content-Type': 'application/json'
                },
                body: JSON.stringify({
                    wallet_address: this.walletAddress,
                    chain_id: network.chainId,
                    from_block: 0
                })
            });
            
            if (!response.ok) {
                const error = await response.json();
                throw new Error(error.error || 'Scan failed');
            }
            
            const result = await response.json();
            console.log('Backend scan result:', result);
            
            // Convert backend response to frontend format
            this.approvals = result.approvals.map(item => ({
                tokenAddress: item.token_address,
                spenderAddress: item.spender,
                allowance: item.allowance.toString(),
                symbol: item.token_symbol,
                decimals: item.decimals,
                isInfinite: item.is_infinite,
                riskAssessment: item.risk_assessment || {},
                spenderCapabilities: item.spender_capabilities || {},
                mitigationStrategies: item.mitigation_strategies || []
            }));
            
            this.scanResult = result;  // Store full result for later use
            this.cacheInfo = result.cache_info || null;  // Store cache metadata
            this.cacheDiff = result.cache_diff || null;  // Store cache differences
            this.fromCache = result.from_cache || false;  // Track if result is from cache
            
            console.log('Processed approvals:', this.approvals);
            console.log('Cache info:', this.cacheInfo);
            console.log('From cache:', this.fromCache);
            
            // Display results
            this.displayResults();
            
            // Display cache status if applicable
            this.displayCacheStatus();
            
            // Load and display notifications
            this.loadNotifications();
            
            // Re-enable scan button
            scanBtn.disabled = false;
            scanBtn.innerHTML = '<span class="btn-icon">🔍</span> Scan Again';
            
            this.hideLoading();
            document.getElementById('scan-progress').style.display = 'none';
            
            console.log('=== SCAN COMPLETE ===');
            return;
            
            // OLD CLIENT-SIDE SCANNING CODE BELOW (kept as fallback)
            // ==========================================================
            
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

        // Show batch actions
        document.getElementById('batch-actions').style.display = 'block';

        let html = '<div class="approvals-table"><table><thead><tr>' +
            '<th><input type="checkbox" id="select-all-checkbox" onchange="scanner.toggleSelectAll(this)"></th>' +
            '<th>Token</th><th>Spender</th><th>Allowance</th><th>Capabilities</th><th>Action</th>' +
            '</tr></thead><tbody>';

        this.approvals.forEach((approval, index) => {
            const allowanceDisplay = approval.isInfinite ? 
                '<span class="badge badge-danger">UNLIMITED</span>' :
                ethers.utils.formatUnits(approval.allowance, approval.decimals);
            
            // Get spender capabilities risk level
            const capabilities = approval.spenderCapabilities || {};
            const riskColor = {
                'critical': '#dc3545',
                'high': '#fd7e14',
                'medium': '#ffc107',
                'low': '#28a745',
                'unknown': '#6c757d'
            };
            const riskLevel = capabilities.overall_risk || 'unknown';

            html += `
                <tr class="${approval.isInfinite ? 'dangerous' : ''}" onclick="scanner.toggleApprovalDetails(${index})">
                    <td onclick="event.stopPropagation()"><input type="checkbox" class="approval-checkbox" data-index="${index}" onchange="scanner.updateSelectedCount()"></td>
                    <td>${approval.symbol}</td>
                    <td class="address-cell">
                        ${approval.spenderAddress.slice(0, 6)}...${approval.spenderAddress.slice(-4)}
                    </td>
                    <td>${allowanceDisplay}</td>
                    <td style="text-align: center;">
                        <span class="badge" style="background-color: ${riskColor[riskLevel] || riskColor.unknown}; color: white; padding: 5px 10px; border-radius: 4px;">
                            ${riskLevel.toUpperCase()}
                        </span>
                    </td>
                    <td onclick="event.stopPropagation()">
                        <button class="btn btn-sm btn-secondary" style="margin-right: 5px;" onclick="scanner.showTransactionSimulation(${index})" title="Preview what this approval allows">
                            ⚙️ Simulate
                        </button>
                        <button class="btn btn-sm btn-danger" onclick="scanner.revokeApproval(${index})">
                            Revoke
                        </button>
                    </td>
                </tr>
                <tr class="approval-details-row" id="details-${index}" style="display: none;">
                    <td colspan="6" style="padding: 20px; background: var(--hover-color);">
                        ${this.renderApprovalDetails(approval)}
                    </td>
                </tr>
            `;
        });

        html += '</tbody></table></div>';
        approvalsList.innerHTML = html;
    }

    toggleApprovalDetails(index) {
        const detailsRow = document.getElementById(`details-${index}`);
        if (detailsRow) {
            detailsRow.style.display = detailsRow.style.display === 'none' ? 'table-row' : 'none';
        }
    }

    renderApprovalDetails(approval) {
        const capabilities = approval.spenderCapabilities || {};
        const riskAssessment = approval.riskAssessment || {};
        const strategies = approval.mitigationStrategies || [];
        
        let html = '<div class="approval-details">';
        
        // Risk Assessment
        html += '<div class="detail-section">';
        html += '<h4>🎯 Risk Assessment</h4>';
        html += `<p><strong>Risk Level:</strong> ${riskAssessment.risk_level || 'Unknown'}</p>`;
        html += `<p><strong>Reason:</strong> ${riskAssessment.reason || 'No details available'}</p>`;
        if (riskAssessment.recommendation) {
            html += `<p><strong>Recommendation:</strong> ${riskAssessment.recommendation}</p>`;
        }
        html += '</div>';
        
        // Smart Contract Capabilities
        if (capabilities && capabilities.capabilities) {
            html += '<div class="detail-section">';
            html += '<h4>⚙️ Contract Capabilities</h4>';
            html += '<p><strong>What this contract can do:</strong></p>';
            html += '<ul>';
            
            capabilities.capabilities.forEach(cap => {
                const riskEmoji = {
                    'critical': '🔴',
                    'high': '🟠',
                    'medium': '🟡',
                    'low': '🟢'
                };
                const emoji = riskEmoji[cap.risk] || '⚪';
                html += `<li>${emoji} <strong>${cap.function}:</strong> ${cap.description}</li>`;
            });
            
            html += '</ul>';
            html += `<p><em>${capabilities.warning || ''}</em></p>`;
            html += '</div>';
        }
        
        // Mitigation Strategies
        if (strategies.length > 0) {
            html += '<div class="detail-section">';
            html += '<h4>🛡️ Mitigation Strategies</h4>';
            html += '<ul>';
            strategies.forEach(strategy => {
                html += `<li>${strategy}</li>`;
            });
            html += '</ul>';
            html += '</div>';
        }
        
        html += '</div>';
        return html;
    }
    toggleSelectAll(checkbox) {
        const checkboxes = document.querySelectorAll('.approval-checkbox');
        checkboxes.forEach(cb => {
            cb.checked = checkbox.checked;
        });
        this.updateSelectedCount();
    }

    selectAll() {
        document.getElementById('select-all-checkbox').checked = true;
        this.toggleSelectAll(document.getElementById('select-all-checkbox'));
    }

    selectDangerous() {
        // Uncheck all first
        document.querySelectorAll('.approval-checkbox').forEach(cb => cb.checked = false);
        
        // Check only dangerous (infinite) ones
        this.approvals.forEach((approval, index) => {
            if (approval.isInfinite) {
                const checkbox = document.querySelector(`.approval-checkbox[data-index="${index}"]`);
                if (checkbox) checkbox.checked = true;
            }
        });
        this.updateSelectedCount();
    }

    updateSelectedCount() {
        const selectedCheckboxes = document.querySelectorAll('.approval-checkbox:checked');
        const count = selectedCheckboxes.length;
        
        document.getElementById('selected-count').textContent = count;
        document.getElementById('revoke-selected-count').textContent = count;
        document.getElementById('revoke-selected-btn').disabled = count === 0;
        document.getElementById('batch-revoke-btn').disabled = count === 0;
        
        this.selectedApprovals.clear();
        selectedCheckboxes.forEach(cb => {
            this.selectedApprovals.add(parseInt(cb.dataset.index));
        });
    }

    async showBatchRevokeReview() {
        if (this.selectedApprovals.size === 0) {
            alert('Please select approvals to revoke');
            return;
        }
        
        const selectedApprovals = Array.from(this.selectedApprovals)
            .map(idx => this.approvals[idx])
            .filter(a => a);
        
        try {
            this.showLoading('Preparing batch revocation...');
            
            const response = await fetch('/api/batch-revoke/prepare', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({
                    approvals: selectedApprovals,
                    chain_id: this.chainId,
                    wallet_address: this.walletAddress
                })
            });
            
            if (!response.ok) {
                throw new Error('Failed to prepare batch revoke');
            }
            
            const result = await response.json();
            this.hideLoading();
            
            this.displayBatchRevokePreview(result);
            document.getElementById('batch-revoke-modal').style.display = 'flex';
            
        } catch (error) {
            this.hideLoading();
            alert('Error preparing batch revoke: ' + error.message);
        }
    }

    displayBatchRevokePreview(result) {
        const content = document.getElementById('batch-preview-content');
        const simulation = result.simulation || {};
        const costEstimate = result.cost_estimate || {};
        const summary = result.batch_summary || {};
        
        let html = '';
        
        // Summary section
        html += '<div style="background: var(--hover-color); padding: 15px; border-radius: 6px; margin-bottom: 20px;">';
        html += `<p><strong>Total Approvals to Revoke:</strong> ${simulation.total_approvals || 0}</p>`;
        html += `<p><strong>Infinite Approvals:</strong> ${simulation.risk_summary?.total_infinite || 0} 🔴</p>`;
        html += `<p><strong>High Risk Approvals:</strong> ${simulation.risk_summary?.total_high_risk || 0} 🟠</p>`;
        html += `<p style="color: var(--primary-color); font-weight: 600; margin-top: 10px;">${simulation.action_recommendation || ''}</p>`;
        html += '</div>';
        
        // Gas estimates
        if (costEstimate.total_cost_eth !== undefined) {
            html += '<div style="background: var(--hover-color); padding: 15px; border-radius: 6px; margin-bottom: 20px;">';
            html += '<h4 style="margin-top: 0;">⛽ Gas Estimate</h4>';
            html += `<p><strong>Total Gas Units:</strong> ${costEstimate.total_gas_units?.toLocaleString() || 'N/A'}</p>`;
            html += `<p><strong>Gas Price:</strong> ${costEstimate.gas_price_gwei?.toFixed(2) || 'N/A'} gwei</p>`;
            html += `<p style="color: var(--primary-color); font-weight: 600;">💰 Cost: ${costEstimate.total_cost_eth?.toFixed(8) || '0'} ETH ≈ $${costEstimate.total_cost_usd?.toFixed(2) || '0'}</p>`;
            html += '</div>';
        }
        
        // Approvals being revoked
        if (simulation.approvals_to_revoke) {
            html += '<div style="background: var(--hover-color); padding: 15px; border-radius: 6px; margin-bottom: 20px;">';
            html += '<h4 style="margin-top: 0;">📋 Approvals to Revoke</h4>';
            html += '<ul style="margin: 10px 0; padding-left: 20px;">';
            
            simulation.approvals_to_revoke.forEach((app, idx) => {
                const riskEmoji = {
                    'critical': '🔴',
                    'high': '🟠',
                    'medium': '🟡',
                    'low': '🟢',
                    'trusted': '✅'
                };
                const emoji = riskEmoji[app.risk_level] || '⚪';
                const infinite = app.is_infinite ? ' (UNLIMITED)' : '';
                html += `<li>${emoji} ${app.token}${infinite}</li>`;
            });
            
            html += '</ul>';
            html += '</div>';
        }
        
        // Possible outcomes
        if (simulation.possible_outcomes) {
            html += '<div style="background: var(--hover-color); padding: 15px; border-radius: 6px; margin-bottom: 20px;">';
            html += '<h4 style="margin-top: 0;">⚠️ What These Approvals Allow</h4>';
            html += '<ul style="margin: 10px 0; padding-left: 20px; font-size: 0.9em;">';
            
            simulation.possible_outcomes.forEach(outcome => {
                const riskEmoji = {
                    'critical': '🔴',
                    'high': '🟠',
                    'medium': '🟡',
                    'low': '🟢'
                };
                const emoji = riskEmoji[outcome.risk] || '⚪';
                html += `<li>${emoji} <strong>${outcome.scenario}:</strong> ${outcome.description}</li>`;
            });
            
            html += '</ul>';
            html += '</div>';
        }
        
        content.innerHTML = html;
    }

    async revokeSelected() {
        if (this.selectedApprovals.size === 0) {
            alert('Please select approvals to revoke');
            return;
        }

        const count = this.selectedApprovals.size;
        if (!confirm(`Are you sure you want to revoke ${count} approval(s)?\n\nThis will cost gas fees for each transaction.`)) {
            return;
        }

        // Check if we need private key
        if (this.connectionType === 'manual' && !this.manualPrivateKey) {
            this.pendingRevokeAction = 'batch';
            this.showPrivateKeyModal();
            return;
        }

        await this.executeBatchRevoke();
    }

    async executeBatchRevoke() {
        const indices = Array.from(this.selectedApprovals).sort((a, b) => b - a); // Reverse order to handle splicing
        let successful = 0;
        let failed = 0;

        this.showLoading(`Revoking approvals: 0/${indices.length}`);

        for (let i = 0; i < indices.length; i++) {
            const index = indices[i];
            const approval = this.approvals[index];

            try {
                document.getElementById('loading-text').textContent = 
                    `Revoking ${approval.symbol}: ${i + 1}/${indices.length}`;

                await this.executeRevoke(approval, index);
                successful++;
            } catch (error) {
                console.error(`Failed to revoke ${approval.symbol}:`, error);
                failed++;
            }
        }

        this.hideLoading();
        alert(`Batch revoke complete!\n\n✅ Successful: ${successful}\n❌ Failed: ${failed}`);
        
        // Clear selection
        this.selectedApprovals.clear();
        this.updateSelectedCount();
    }

    async revokeApproval(index) {
        const approval = this.approvals[index];
        
        if (!confirm(`Are you sure you want to revoke approval for ${approval.symbol}?\n\nThis will cost gas fees.`)) {
            return;
        }

        // Check if we need private key
        if (this.connectionType === 'manual' && !this.manualPrivateKey) {
            this.pendingRevokeAction = { type: 'single', index };
            this.showPrivateKeyModal();
            return;
        }

        try {
            this.showLoading('Revoking approval...');
            await this.executeRevoke(approval, index);
            this.hideLoading();
            alert('✅ Approval revoked successfully!');
        } catch (error) {
            this.hideLoading();
            console.error('Error revoking approval:', error);
            alert('Failed to revoke approval: ' + error.message);
        }
    }

    async executeRevoke(approval, index) {
        let signer;
        
        if (this.connectionType === 'browser') {
            signer = this.signer;
        } else if (this.connectionType === 'manual') {
            // Create wallet from private key
            const wallet = new ethers.Wallet(this.manualPrivateKey, this.provider);
            signer = wallet;
        } else {
            throw new Error('No signer available');
        }

        const contract = new ethers.Contract(approval.tokenAddress, ERC20_ABI, signer);
        const tx = await contract.approve(approval.spenderAddress, 0);
        
        await tx.wait();

        // Remove from list
        this.approvals.splice(index, 1);
        this.displayResults();
    }

    showPrivateKeyModal() {
        document.getElementById('private-key-modal').style.display = 'flex';
        document.getElementById('private-key-input').value = '';
        document.getElementById('private-key-input').focus();
    }

    hidePrivateKeyModal() {
        document.getElementById('private-key-modal').style.display = 'none';
        this.pendingRevokeAction = null;
    }

    async confirmPrivateKey() {
        const privateKey = document.getElementById('private-key-input').value.trim();
        
        if (!privateKey) {
            alert('Please enter your private key');
            return;
        }

        try {
            // Validate private key
            let pk = privateKey;
            if (!pk.startsWith('0x')) {
                pk = '0x' + pk;
            }
            
            const wallet = new ethers.Wallet(pk);
            
            // Check if it matches the connected address
            if (wallet.address.toLowerCase() !== this.walletAddress.toLowerCase()) {
                alert(`❌ Private key mismatch!\n\nThis private key belongs to:\n${wallet.address}\n\nBut you connected:\n${this.walletAddress}\n\nPlease enter the correct private key.`);
                return;
            }
            
            this.manualPrivateKey = pk;
            this.hidePrivateKeyModal();
            
            // Execute pending action
            if (this.pendingRevokeAction) {
                if (this.pendingRevokeAction === 'batch') {
                    await this.executeBatchRevoke();
                } else if (this.pendingRevokeAction.type === 'single') {
                    const approval = this.approvals[this.pendingRevokeAction.index];
                    try {
                        this.showLoading('Revoking approval...');
                        await this.executeRevoke(approval, this.pendingRevokeAction.index);
                        this.hideLoading();
                        alert('✅ Approval revoked successfully!');
                    } catch (error) {
                        this.hideLoading();
                        alert('Failed to revoke: ' + error.message);
                    }
                }
                this.pendingRevokeAction = null;
            }
            
        } catch (error) {
            console.error('Invalid private key:', error);
            alert('Invalid private key. Please check and try again.');
        }
    }

    cancelPrivateKey() {
        this.hidePrivateKeyModal();
    }

    async revokeApproval_OLD(index) {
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

    async loadNotifications() {
        if (!this.walletAddress) return;
        
        try {
            const response = await fetch(`/api/notifications/${this.walletAddress}`);
            if (!response.ok) return;
            
            const data = await response.json();
            const notifications = data.notifications || [];
            
            this.displayNotifications(notifications);
            
            // Update notification badge
            const badge = document.getElementById('notification-badge');
            if (notifications.length > 0) {
                badge.textContent = notifications.length;
                badge.style.display = 'flex';
            } else {
                badge.style.display = 'none';
            }
        } catch (error) {
            console.error('Error loading notifications:', error);
        }
    }

    displayNotifications(notifications) {
        const notificationsList = document.getElementById('notifications-list');
        
        if (notifications.length === 0) {
            notificationsList.innerHTML = '<p style="padding: 15px; text-align: center; color: var(--text-color);">No new notifications</p>';
            return;
        }
        
        let html = '';
        notifications.forEach(notif => {
            const severityEmoji = {
                'critical': '🔴',
                'high': '🟠',
                'medium': '🟡',
                'low': '🟢'
            };
            const emoji = severityEmoji[notif.severity] || '⚪';
            
            html += `
                <div style="padding: 12px; border-bottom: 1px solid var(--border-color); display: flex; gap: 10px; cursor: pointer; hover: background var(--hover-color);">
                    <span style="font-size: 20px; flex-shrink: 0;">${emoji}</span>
                    <div style="flex: 1;">
                        <p style="margin: 0 0 5px 0; font-weight: 600; color: var(--text-color);">${notif.title}</p>
                        <p style="margin: 0; font-size: 0.9em; color: var(--secondary-text);">${notif.message}</p>
                        <p style="margin: 5px 0 0 0; font-size: 0.8em; color: var(--secondary-text);">${new Date(notif.created_at).toLocaleString()}</p>
                    </div>
                    <button onclick="scanner.dismissNotification(${notif.id})" style="background: none; border: none; cursor: pointer; font-size: 16px; color: var(--secondary-text);">✕</button>
                </div>
            `;
        });
        
        notificationsList.innerHTML = html;
    }

    async dismissNotification(notificationId) {
        try {
            const response = await fetch(`/api/notifications/${notificationId}/dismiss`, {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' }
            });
            
            if (response.ok) {
                this.loadNotifications();  // Reload notifications
            }
        } catch (error) {
            console.error('Error dismissing notification:', error);
        }
    }

    async showTransactionSimulation(approvalIndex) {
        try {
            const approval = this.approvals[approvalIndex];
            if (!approval) return;
            
            this.showLoading('Simulating transaction...');
            
            // Determine spender type from protocol name
            let spenderType = 'unknown';
            const protocol = (approval.spenderCapabilities?.protocol || '').toLowerCase();
            if (protocol.includes('uniswap') || protocol.includes('dex')) spenderType = 'dex';
            else if (protocol.includes('aave') || protocol.includes('compound') || protocol.includes('lend')) spenderType = 'lending';
            else if (protocol.includes('lido') || protocol.includes('staking')) spenderType = 'staking';
            else if (protocol.includes('bridge')) spenderType = 'bridge';
            
            const response = await fetch('/api/simulate-transaction', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({
                    approval: approval,
                    spender_type: spenderType
                })
            });
            
            if (!response.ok) {
                throw new Error('Simulation failed');
            }
            
            const result = await response.json();
            this.hideLoading();
            
            this.displayTransactionSimulation(result.simulation);
            document.getElementById('simulation-modal').style.display = 'flex';
            
        } catch (error) {
            this.hideLoading();
            alert('Error simulating transaction: ' + error.message);
        }
    }

    displayTransactionSimulation(simulation) {
        const content = document.getElementById('simulation-content');
        
        let html = '';
        
        // Token and allowance info
        html += '<div style="background: var(--hover-color); padding: 15px; border-radius: 6px; margin-bottom: 15px;">';
        html += `<p><strong>Token:</strong> ${simulation.token}</p>`;
        html += `<p><strong>Allowance Status:</strong> <span style="color: ${simulation.allowance_status === 'UNLIMITED' ? '#dc3545' : '#28a745'}; font-weight: bold;">${simulation.allowance_status}</span></p>`;
        if (simulation.allowance_amount !== 'UNLIMITED') {
            html += `<p><strong>Amount:</strong> ${simulation.allowance_amount}</p>`;
        }
        html += `<p><strong>Risk Level:</strong> ${simulation.risk_level?.toUpperCase()}</p>`;
        html += '</div>';
        
        // Possible outcomes
        if (simulation.possible_outcomes && simulation.possible_outcomes.length > 0) {
            html += '<div style="background: var(--hover-color); padding: 15px; border-radius: 6px; margin-bottom: 15px;">';
            html += '<h4 style="margin-top: 0; color: #dc3545;">⚠️ Possible Attack Scenarios</h4>';
            html += '<ul style="margin: 10px 0; padding-left: 20px;">';
            
            simulation.possible_outcomes.forEach(outcome => {
                const riskEmoji = {
                    'critical': '🔴',
                    'high': '🟠',
                    'medium': '🟡',
                    'low': '🟢'
                };
                const emoji = riskEmoji[outcome.risk] || '⚪';
                html += `<li>`;
                html += `<strong>${emoji} ${outcome.scenario}</strong><br>`;
                html += `<span style="font-size: 0.9em; color: var(--secondary-text);">${outcome.description}</span><br>`;
                html += `<span style="font-size: 0.85em; color: var(--secondary-text);">Affected: ${outcome.affected_amount}</span>`;
                html += `</li><br>`;
            });
            
            html += '</ul>';
            html += '</div>';
        }
        
        // Recommendation
        if (simulation.estimated_loss_worst_case) {
            html += '<div style="background: var(--hover-color); padding: 15px; border-radius: 6px;">';
            html += `<p><strong>💰 Worst Case Loss:</strong> ${simulation.estimated_loss_worst_case}</p>`;
            if (simulation.safe_to_keep === false) {
                html += '<p style="color: #dc3545; font-weight: bold;">❌ <strong>NOT SAFE:</strong> Consider revoking this approval immediately.</p>';
            } else {
                html += '<p style="color: #28a745; font-weight: bold;">✅ <strong>TRUSTED:</strong> This appears to be a safe, known protocol.</p>';
            }
            html += '</div>';
        }
        
        content.innerHTML = html;
    }

    toggleNotificationsPanel() {
        const panel = document.getElementById('notifications-panel');
        if (panel.style.display === 'none') {
            panel.style.display = 'block';
            this.loadNotifications();
        } else {
            panel.style.display = 'none';
        }
    }

    async openSettings() {
        if (!this.walletAddress) {
            alert('Please connect your wallet first');
            return;
        }
        
        document.getElementById('settings-modal').style.display = 'flex';
        await this.loadWebhooks();
    }

    async loadWebhooks() {
        if (!this.walletAddress) return;
        
        try {
            const response = await fetch(`/api/webhooks/${this.walletAddress}`);
            if (!response.ok) return;
            
            const data = await response.json();
            this.displayWebhooks(data.webhooks || []);
        } catch (error) {
            console.error('Error loading webhooks:', error);
        }
    }

    displayWebhooks(webhooks) {
        const list = document.getElementById('webhooks-list');
        
        if (webhooks.length === 0) {
            list.innerHTML = '<p style="color: var(--secondary-text); text-align: center; padding: 20px;">No webhooks configured yet.</p>';
            return;
        }
        
        let html = '<div style="display: grid; gap: 10px;">';
        
        webhooks.forEach(webhook => {
            const typeIcon = {
                'slack': '💬',
                'discord': '💜',
                'custom': '🔗'
            }[webhook.type] || '🔗';
            
            const statusColor = webhook.is_active ? '#28a745' : '#6c757d';
            const statusText = webhook.is_active ? 'Active' : 'Inactive';
            
            html += `
                <div style="background: var(--hover-color); padding: 12px; border-radius: 6px; border-left: 4px solid ${statusColor};">
                    <div style="display: flex; justify-content: space-between; align-items: start; margin-bottom: 8px;">
                        <div>
                            <p style="margin: 0; font-weight: 600;">${typeIcon} ${webhook.name}</p>
                            <p style="margin: 5px 0 0 0; font-size: 0.85em; color: var(--secondary-text);">${webhook.url.substring(0, 50)}...</p>
                        </div>
                        <span style="background: ${statusColor}; color: white; padding: 2px 8px; border-radius: 4px; font-size: 0.8em;">${statusText}</span>
                    </div>
                    <div style="display: flex; gap: 8px; flex-wrap: wrap; margin-top: 8px;">
                        ${webhook.alerts.critical ? '<span class="badge" style="background: #dc3545; color: white; font-size: 0.8em;">🔴 Critical</span>' : ''}
                        ${webhook.alerts.high ? '<span class="badge" style="background: #fd7e14; color: white; font-size: 0.8em;">🟠 High</span>' : ''}
                        ${webhook.alerts.infinite ? '<span class="badge" style="background: #ffc107; color: white; font-size: 0.8em;">🔓 Unlimited</span>' : ''}
                    </div>
                    <div style="display: flex; gap: 8px; margin-top: 10px; border-top: 1px solid var(--border-color); padding-top: 8px;">
                        <button onclick="scanner.testWebhook(${webhook.id})" class="btn btn-sm btn-secondary" style="flex: 1;">Test</button>
                        <button onclick="scanner.toggleWebhookActive(${webhook.id}, ${!webhook.is_active})" class="btn btn-sm btn-secondary" style="flex: 1;">${webhook.is_active ? 'Disable' : 'Enable'}</button>
                        <button onclick="scanner.removeWebhook(${webhook.id})" class="btn btn-sm btn-danger" style="flex: 1;">Delete</button>
                    </div>
                </div>
            `;
        });
        
        html += '</div>';
        list.innerHTML = html;
    }

    async addWebhook() {
        const url = document.getElementById('webhook-url').value.trim();
        const type = document.getElementById('webhook-type').value;
        const name = document.getElementById('webhook-name').value.trim();
        const alertCritical = document.getElementById('alert-critical').checked;
        const alertHigh = document.getElementById('alert-high').checked;
        const alertInfinite = document.getElementById('alert-infinite').checked;
        
        if (!url) {
            alert('Please enter a webhook URL');
            return;
        }
        
        try {
            this.showLoading('Adding webhook...');
            
            const response = await fetch('/api/webhooks', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({
                    wallet_address: this.walletAddress,
                    webhook_url: url,
                    webhook_type: type,
                    name: name || `${type}_webhook`,
                    alert_settings: {
                        critical: alertCritical,
                        high: alertHigh,
                        infinite: alertInfinite
                    }
                })
            });
            
            this.hideLoading();
            
            if (response.ok) {
                alert('✅ Webhook added successfully!');
                document.getElementById('webhook-url').value = '';
                document.getElementById('webhook-name').value = '';
                await this.loadWebhooks();
            } else {
                alert('❌ Failed to add webhook');
            }
        } catch (error) {
            this.hideLoading();
            alert('Error adding webhook: ' + error.message);
        }
    }

    async testWebhook(webhookId) {
        try {
            this.showLoading('Testing webhook...');
            
            const response = await fetch(`/api/webhooks/${webhookId}/test`, {
                method: 'POST'
            });
            
            this.hideLoading();
            
            const result = await response.json();
            
            if (result.success) {
                alert(`✅ Webhook test successful!\nStatus: ${result.status_code}`);
            } else {
                alert(`❌ Webhook test failed\nError: ${result.error || result.response || 'Unknown error'}`);
            }
        } catch (error) {
            this.hideLoading();
            alert('Error testing webhook: ' + error.message);
        }
    }

    async toggleWebhookActive(webhookId, active) {
        try {
            const response = await fetch(`/api/webhooks/${webhookId}/toggle`, {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ active })
            });
            
            if (response.ok) {
                await this.loadWebhooks();
            }
        } catch (error) {
            alert('Error updating webhook: ' + error.message);
        }
    }

    async removeWebhook(webhookId) {
        if (!confirm('Are you sure you want to delete this webhook?')) {
            return;
        }
        
        try {
            const response = await fetch(`/api/webhooks/${webhookId}`, {
                method: 'DELETE'
            });
            
            if (response.ok) {
                alert('✅ Webhook deleted');
                await this.loadWebhooks();
            }
        } catch (error) {
            alert('Error deleting webhook: ' + error.message);
        }
    }

    displayCacheStatus() {
        const cacheStatusDiv = document.getElementById('cache-status');
        const cacheDiffDiv = document.getElementById('cache-diff');
        
        // Hide both by default
        cacheStatusDiv.style.display = 'none';
        cacheDiffDiv.style.display = 'none';
        
        // Show cache status if from cache
        if (this.fromCache && this.cacheInfo) {
            cacheStatusDiv.style.display = 'block';
            
            const createdDate = new Date(this.cacheInfo.created_at);
            const ageMinutes = this.cacheInfo.age_minutes;
            
            let timeStr = '';
            if (ageMinutes < 1) {
                timeStr = 'just now';
            } else if (ageMinutes < 60) {
                timeStr = `${Math.floor(ageMinutes)} minutes ago`;
            } else {
                const hours = Math.floor(ageMinutes / 60);
                timeStr = `${hours} hour${hours > 1 ? 's' : ''} ago`;
            }
            
            document.getElementById('cache-timestamp').textContent = `Cached ${timeStr} (${this.cacheInfo.hit_count} hits)`;
            
            // Add clear cache button listener
            document.getElementById('clear-cache-btn').addEventListener('click', () => this.clearCache());
        }
        
        // Show cache diff if there were changes detected
        if (this.cacheDiff && this.cacheDiff.has_changes) {
            cacheDiffDiv.style.display = 'block';
            
            let diffSummary = '';
            if (this.cacheDiff.new_count > 0) {
                diffSummary += `<strong>${this.cacheDiff.new_count}</strong> new approval${this.cacheDiff.new_count > 1 ? 's' : ''}, `;
            }
            if (this.cacheDiff.removed_count > 0) {
                diffSummary += `<strong>${this.cacheDiff.removed_count}</strong> removed, `;
            }
            if (this.cacheDiff.changed_count > 0) {
                diffSummary += `<strong>${this.cacheDiff.changed_count}</strong> changed, `;
            }
            
            // Remove trailing comma and space
            if (diffSummary.endsWith(', ')) {
                diffSummary = diffSummary.slice(0, -2);
            }
            
            document.getElementById('cache-diff-summary').innerHTML = diffSummary;
        }
    }

    async clearCache() {
        try {
            const walletAddress = this.walletAddress;
            const chainId = this.currentChainId;
            
            if (!walletAddress || !chainId) {
                alert('Please connect wallet and select a chain first');
                return;
            }
            
            this.showLoading('Clearing cache...');
            
            const response = await fetch(`/api/cache/${walletAddress}/${chainId}`, {
                method: 'DELETE',
                headers: {
                    'Content-Type': 'application/json'
                }
            });
            
            if (!response.ok) {
                throw new Error('Failed to clear cache');
            }
            
            // Clear local cache data
            this.cacheInfo = null;
            this.cacheDiff = null;
            this.fromCache = false;
            
            // Hide cache display
            document.getElementById('cache-status').style.display = 'none';
            document.getElementById('cache-diff').style.display = 'none';
            
            this.hideLoading();
            alert('Cache cleared successfully!');
            
        } catch (error) {
            console.error('Error clearing cache:', error);
            this.hideLoading();
            alert('Failed to clear cache: ' + error.message);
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
