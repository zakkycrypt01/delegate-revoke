// Wallet Security Scanner - Frontend Application
const NETWORK_CONFIGS = {
    1: { 
        name: 'Ethereum', 
        rpc: 'https://eth.llamarpc.com',
        fallbackRpc: ['https://rpc.ankr.com/eth', 'https://cloudflare-eth.com', 'https://ethereum.publicnode.com'],
        explorer: 'https://etherscan.io' 
    },
    56: { 
        name: 'BSC', 
        rpc: 'https://bsc-dataseed1.binance.org/',
        fallbackRpc: ['https://bsc-dataseed2.binance.org/', 'https://rpc.ankr.com/bsc', 'https://bsc.publicnode.com'],
        explorer: 'https://bscscan.com' 
    },
    137: { 
        name: 'Polygon', 
        rpc: 'https://polygon-rpc.com',
        fallbackRpc: ['https://rpc.ankr.com/polygon', 'https://polygon-bor.publicnode.com', 'https://polygon.llamarpc.com'],
        explorer: 'https://polygonscan.com' 
    },
    42161: { 
        name: 'Arbitrum', 
        rpc: 'https://arb1.arbitrum.io/rpc',
        fallbackRpc: ['https://rpc.ankr.com/arbitrum', 'https://arbitrum.llamarpc.com'],
        explorer: 'https://arbiscan.io' 
    },
    43114: { 
        name: 'Avalanche', 
        rpc: 'https://api.avax.network/ext/bc/C/rpc',
        fallbackRpc: ['https://rpc.ankr.com/avalanche', 'https://avalanche.public-rpc.com'],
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

// EIP-7702 Delegation ABI (Account abstraction delegation)
const DELEGATION_ABI = [
    "function getDelegation(address delegator) view returns (address)",
    "function setDelegation(address delegate) returns (bool)",
    "function revokeDelegation() returns (bool)",
    "event DelegationSet(address indexed delegator, address indexed delegate)",
    "event DelegationRevoked(address indexed delegator)"
];

const APPROVAL_EVENT_TOPIC = "0x8c5be1e5ebec7d5bd14f71427d1e84f3dd0314c0f7b2291e5b200ac8c7c3b925";

// EIP-7702 specific constants
// EIP-7702 uses a magic prefix 0xef0100 to indicate delegated code
const EIP7702_MAGIC = "0xef0100";
const DELEGATION_DESIGNATOR_PREFIX = "0xef0100";

// AuthoritySet event from EIP-7702 (when delegation is set)
// Event signature for when authority is granted
const AUTHORITY_SET_TOPIC = "0x8c5be1e5ebec7d5bd14f71427d1e84f3dd0314c0f7b2291e5b200ac8c7c3b926";

class WalletScanner {
    constructor() {
        this.provider = null;
        this.signer = null;
        this.walletAddress = null;
        this.selectedChainId = null;
        this.approvals = [];
        this.delegations = [];
        this.connectionType = null; // 'browser' or 'manual'
        this.manualPrivateKey = null;
        this.selectedApprovals = new Set();
        this.selectedDelegations = new Set();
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
                    // Update provider after network switch
                    this.provider = new ethers.providers.Web3Provider(window.ethereum);
                    this.signer = this.provider.getSigner();
                } catch (switchError) {
                    // Network not added, try to add it
                    if (switchError.code === 4902) {
                        await this.addNetwork(chainId);
                        this.provider = new ethers.providers.Web3Provider(window.ethereum);
                        this.signer = this.provider.getSigner();
                    } else {
                        throw switchError;
                    }
                }
            } else if (this.connectionType === 'manual') {
                // For manual connection, create a provider for the selected network
                const config = NETWORK_CONFIGS[chainId];
                if (!config) {
                    throw new Error('Network not supported');
                }
                
                console.log(`Creating provider for ${config.name} with RPC: ${config.rpc}`);
                
                try {
                    this.provider = new ethers.providers.JsonRpcProvider(config.rpc);
                    
                    // Test the connection
                    const network = await this.provider.getNetwork();
                    console.log('Connected to network:', network);
                    
                    document.getElementById('network-name').textContent = config.name;
                } catch (error) {
                    console.error('Primary RPC failed, trying fallback...', error);
                    
                    // Try fallback RPCs
                    let connected = false;
                    for (const fallbackRpc of config.fallbackRpc || []) {
                        try {
                            console.log(`Trying fallback RPC: ${fallbackRpc}`);
                            this.provider = new ethers.providers.JsonRpcProvider(fallbackRpc);
                            const network = await this.provider.getNetwork();
                            console.log('Connected to network via fallback:', network);
                            connected = true;
                            break;
                        } catch (fallbackError) {
                            console.warn(`Fallback RPC ${fallbackRpc} failed:`, fallbackError);
                        }
                    }
                    
                    if (!connected) {
                        throw new Error(`Failed to connect to ${config.name}. All RPC endpoints failed.`);
                    }
                    
                    document.getElementById('network-name').textContent = config.name;
                }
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

            // Scan for delegations
            document.getElementById('scan-status').textContent = 'Scanning for delegations...';
            await this.scanDelegations(fromBlock, currentBlock);
            console.log('Processed delegations:', this.delegations);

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

    async scanDelegations(fromBlock, toBlock) {
        try {
            console.log('Scanning for EIP-7702 delegations...');
            this.delegations = [];
            
            // Method 1: Check if account code is delegated (EIP-7702)
            // In EIP-7702, EOAs can have their code set to point to another contract
            try {
                const code = await this.provider.getCode(this.walletAddress);
                console.log('Account code:', code);
                
                // Check if account has delegation code (starts with 0xef0100)
                if (code && code.length > 2 && code !== '0x') {
                    // Account has code - could be a delegation
                    if (code.startsWith('0xef0100')) {
                        // EIP-7702 delegation designator format: 0xef0100 + 20 bytes address
                        // Parse the delegate address from the code
                        const delegateAddress = '0x' + code.slice(8, 48);  // Skip ef0100 (6 chars), get next 40 chars (20 bytes)
                        
                        console.log('🚨 CRITICAL: EIP-7702 Delegation Detected!');
                        console.log('Delegate address:', delegateAddress);
                        
                        this.delegations.push({
                            delegateAddress: ethers.utils.getAddress(delegateAddress),
                            type: 'EIP-7702',
                            isDangerous: true,
                            detectedAt: 'current',
                            description: 'Full wallet control delegated via EIP-7702'
                        });
                    } else {
                        // Account has code but not EIP-7702 format
                        console.warn('Account has non-standard code:', code);
                        this.delegations.push({
                            delegateAddress: 'Unknown',
                            type: 'Contract Code',
                            isDangerous: true,
                            detectedAt: 'current',
                            description: 'Account has contract code (unusual for EOA)',
                            codeHash: ethers.utils.keccak256(code).slice(0, 10) + '...'
                        });
                    }
                }
            } catch (error) {
                console.error('Error checking account code:', error);
            }

            // Method 2: Scan for AuthoritySet events (EIP-7702 transaction logs)
            try {
                // Look for authorization list events in transactions involving this wallet
                const filter = {
                    fromBlock: fromBlock,
                    toBlock: toBlock,
                    topics: [
                        AUTHORITY_SET_TOPIC,
                        ethers.utils.hexZeroPad(this.walletAddress.toLowerCase(), 32)
                    ]
                };
                const delegationLogs = await this.provider.getLogs(filter);
                console.log(`Found ${delegationLogs.length} authority set events`);
                
                for (const log of delegationLogs) {
                    try {
                        const delegateAddress = '0x' + log.topics[2].slice(26);
                        
                        // Check if already added from code check
                        const exists = this.delegations.some(d => 
                            d.delegateAddress.toLowerCase() === delegateAddress.toLowerCase()
                        );
                        
                        if (!exists) {
                            this.delegations.push({
                                delegateAddress: ethers.utils.getAddress(delegateAddress),
                                type: 'EIP-7702 Event',
                                isDangerous: true,
                                detectedAt: log.blockNumber,
                                description: 'Delegation detected from historical event',
                                txHash: log.transactionHash
                            });
                        }
                    } catch (error) {
                        console.error('Error processing delegation event:', error);
                    }
                }
            } catch (error) {
                console.warn('Authority set event scan failed:', error);
            }

            console.log(`Total delegations found: ${this.delegations.length}`);
            
        } catch (error) {
            console.error('Error scanning delegations:', error);
            this.delegations = [];
        }
    }

    displayResults() {
        console.log('Displaying results. Total approvals found:', this.approvals.length);
        console.log('Displaying results. Total delegations found:', this.delegations.length);
        
        const resultsSection = document.getElementById('results-section');
        const approvalsList = document.getElementById('approvals-list');
        const resultsSummary = document.getElementById('results-summary');

        // Always show the results section
        resultsSection.style.display = 'block';
        
        // Scroll to results
        resultsSection.scrollIntoView({ behavior: 'smooth', block: 'nearest' });

        const infiniteApprovals = this.approvals.filter(a => a.isInfinite).length;
        const totalApprovals = this.approvals.length;
        const totalDelegations = this.delegations.length;

        console.log(`Total: ${totalApprovals}, Infinite: ${infiniteApprovals}, Delegations: ${totalDelegations}`);

        resultsSummary.innerHTML = `
            <div class="summary-grid">
                <div class="summary-item ${totalApprovals > 0 ? 'warning' : 'success'}">
                    <span class="summary-number">${totalApprovals}</span>
                    <span class="summary-label">Token Approvals</span>
                </div>
                <div class="summary-item ${infiniteApprovals > 0 ? 'danger' : 'success'}">
                    <span class="summary-number">${infiniteApprovals}</span>
                    <span class="summary-label">Infinite Approvals</span>
                </div>
                <div class="summary-item ${totalDelegations > 0 ? 'danger' : 'success'}">
                    <span class="summary-number">${totalDelegations}</span>
                    <span class="summary-label">Active Delegations</span>
                </div>
            </div>
            <div class="scan-info">
                <p>✓ Scan completed successfully</p>
                <p class="small-text">Scanned approvals and delegations for your wallet</p>
            </div>
        `;

        if (totalApprovals === 0 && totalDelegations === 0) {
            approvalsList.innerHTML = `
                <div class="no-results-container">
                    <p class="no-results">✅ No active approvals or delegations found in recent blocks!</p>
                    <p class="info-text">This means either:</p>
                    <ul class="info-list">
                        <li>Your wallet has no token approvals or delegations (great!)</li>
                        <li>Your approvals/delegations are older than the scanned block range</li>
                        <li>You haven't interacted with DeFi protocols yet</li>
                    </ul>
                    <p class="info-text"><strong>Tip:</strong> If you know you have approvals, they may be from older transactions.</p>
                </div>
            `;
            console.log('No approvals or delegations found - displaying empty results message');
            return;
        }

        // Show batch actions if we have approvals
        if (totalApprovals > 0) {
            document.getElementById('batch-actions').style.display = 'block';
        }

        let html = '';
        
        // Delegations Section (show first as they're more dangerous)
        if (totalDelegations > 0) {
            html += `
                <div class="delegation-section">
                    <h3 class="section-title">🚨 CRITICAL: Active Delegations Detected (EIP-7702)</h3>
                    <div class="critical-banner">
                        <p><strong>⚠️ EXTREME DANGER</strong></p>
                        <p>These delegations allow other addresses to execute ANY transaction on behalf of your wallet.</p>
                        <p>This includes: transferring tokens, NFTs, ETH, making contract calls, etc.</p>
                        <p><strong>REVOKE IMMEDIATELY unless you explicitly trust these addresses!</strong></p>
                    </div>
                    <div class="approvals-table">
                        <table>
                            <thead>
                                <tr>
                                    <th>Type</th>
                                    <th>Delegate Address</th>
                                    <th>Details</th>
                                    <th>Action</th>
                                </tr>
                            </thead>
                            <tbody>
            `;
            
            this.delegations.forEach((delegation, index) => {
                const explorerUrl = NETWORK_CONFIGS[this.selectedNetwork]?.blockExplorerUrl;
                const delegateLink = explorerUrl ? 
                    `<a href="${explorerUrl}/address/${delegation.delegateAddress}" target="_blank" class="address-link">${delegation.delegateAddress.slice(0, 10)}...${delegation.delegateAddress.slice(-8)}</a>` :
                    `${delegation.delegateAddress.slice(0, 10)}...${delegation.delegateAddress.slice(-8)}`;
                
                html += `
                    <tr class="critical">
                        <td>
                            <span class="badge badge-critical">${delegation.type}</span>
                        </td>
                        <td class="address-cell">
                            <span class="critical-label">🚨</span>
                            ${delegateLink}
                        </td>
                        <td class="small-text">
                            ${delegation.description}<br>
                            ${delegation.detectedAt !== 'current' ? `Block: ${delegation.detectedAt}` : '<strong>Active Now</strong>'}
                            ${delegation.txHash ? `<br>Tx: ${delegation.txHash.slice(0, 10)}...` : ''}
                            ${delegation.codeHash ? `<br>Code: ${delegation.codeHash}` : ''}
                        </td>
                        <td>
                            <button class="btn btn-sm btn-danger" onclick="scanner.revokeDelegation(${index})">
                                🔥 Revoke NOW
                            </button>
                        </td>
                    </tr>
                `;
            });
            
            html += `
                            </tbody>
                        </table>
                    </div>
                </div>
            `;
        }
        
        // Approvals Section
        if (totalApprovals > 0) {
            html += `
                <div class="approvals-section">
                    <h3 class="section-title">Token Approvals</h3>
                    <div class="approvals-table">
                        <table>
                            <thead>
                                <tr>
                                    <th><input type="checkbox" id="select-all-checkbox" onchange="scanner.toggleSelectAll(this)"></th>
                                    <th>Token</th>
                                    <th>Spender</th>
                                    <th>Allowance</th>
                                    <th>Action</th>
                                </tr>
                            </thead>
                            <tbody>
            `;

            this.approvals.forEach((approval, index) => {
                const allowanceDisplay = approval.isInfinite ? 
                    '<span class="badge badge-danger">UNLIMITED</span>' :
                    ethers.utils.formatUnits(approval.allowance, approval.decimals);

                html += `
                    <tr class="${approval.isInfinite ? 'dangerous' : ''}">
                        <td><input type="checkbox" class="approval-checkbox" data-index="${index}" onchange="scanner.updateSelectedCount()"></td>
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
            
            html += `
                            </tbody>
                        </table>
                    </div>
                </div>
            `;
        }

        approvalsList.innerHTML = html;
    }

    toggleSelectAllDelegations(checkbox) {
        const checkboxes = document.querySelectorAll('.delegation-checkbox');
        checkboxes.forEach(cb => {
            cb.checked = checkbox.checked;
        });
        this.updateSelectedDelegationsCount();
    }

    updateSelectedDelegationsCount() {
        const selectedCheckboxes = document.querySelectorAll('.delegation-checkbox:checked');
        this.selectedDelegations.clear();
        selectedCheckboxes.forEach(cb => {
            this.selectedDelegations.add(parseInt(cb.dataset.index));
        });
    }

    async revokeDelegation(index) {
        const delegation = this.delegations[index];
        
        if (!confirm(`⚠️ CRITICAL: Revoke delegation to ${delegation.delegateAddress}?\n\nThis address can currently execute transactions on behalf of your wallet!\n\nThis will cost gas fees.`)) {
            return;
        }

        alert('⚠️ Delegation revocation not yet implemented.\n\nDelegation contracts vary by implementation. Please use the contract\'s interface directly or contact the dApp that created the delegation.');
        
        // TODO: Implement delegation revocation based on specific contract
        // Different delegation registries have different revocation methods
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
        document.getElementById('revoke-selected-btn').disabled = count === 0;
        
        this.selectedApprovals.clear();
        selectedCheckboxes.forEach(cb => {
            this.selectedApprovals.add(parseInt(cb.dataset.index));
        });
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
                } else if (this.pendingRevokeAction.type === 'delegation') {
                    const delegation = this.delegations[this.pendingRevokeAction.index];
                    try {
                        this.showLoading('Revoking delegation...');
                        await this.executeRevokeDelegation(delegation, this.pendingRevokeAction.index);
                        this.hideLoading();
                        alert('✅ Delegation revoked successfully!');
                    } catch (error) {
                        this.hideLoading();
                        alert('Failed to revoke delegation: ' + error.message);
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

    async revokeDelegation(index) {
        const delegation = this.delegations[index];
        
        const confirmMsg = `🚨 CRITICAL: Revoke Delegation
        
Delegate: ${delegation.delegateAddress}
Type: ${delegation.type}

This will remove the delegation authority from your wallet.

⚠️ This requires sending a transaction to reset your account code.
This will cost gas fees.

Do you want to proceed?`;

        if (!confirm(confirmMsg)) {
            return;
        }

        // Check if we need private key
        if (this.connectionType === 'manual' && !this.manualPrivateKey) {
            this.pendingRevokeAction = { type: 'delegation', index };
            this.showPrivateKeyModal();
            return;
        }

        try {
            this.showLoading('Revoking delegation...');
            await this.executeRevokeDelegation(delegation, index);
            this.hideLoading();
            alert('✅ Delegation revoked successfully!\n\nYour wallet is now safe from this delegate.');
        } catch (error) {
            this.hideLoading();
            console.error('Error revoking delegation:', error);
            alert('Failed to revoke delegation: ' + error.message + '\n\nFor EIP-7702 delegations, you need to send a transaction with an empty authorization list.');
        }
    }

    async executeRevokeDelegation(delegation, index) {
        let signer;
        
        if (this.connectionType === 'browser') {
            signer = this.signer;
        } else if (this.connectionType === 'manual') {
            const wallet = new ethers.Wallet(this.manualPrivateKey, this.provider);
            signer = wallet;
        } else {
            throw new Error('No signer available');
        }

        // For EIP-7702, we need to send a transaction to clear the delegation
        // The proper way is to send an EIP-7702 transaction with authorization_list = []
        // Since standard ethers.js doesn't support this yet, we'll send a self-transaction
        
        try {
            console.log('Attempting to revoke delegation...');
            console.log('Delegation:', delegation);
            
            // Method 1: Send a self-transaction which may trigger code reset
            // This works because sending a transaction from a delegated account
            // should use the account's own key, not the delegate's
            
            const tx = await signer.sendTransaction({
                to: this.walletAddress,
                value: 0,
                data: '0x',
                gasLimit: 21000
            });
            
            console.log('Revocation transaction sent:', tx.hash);
            this.showLoading(`Transaction sent: ${tx.hash.slice(0, 10)}...\n\nWaiting for confirmation...`);
            
            const receipt = await tx.wait();
            console.log('Transaction confirmed:', receipt);
            
            // Verify if delegation was cleared
            const code = await this.provider.getCode(this.walletAddress);
            console.log('Account code after transaction:', code);
            
            if (code && code !== '0x') {
                // Delegation still exists
                throw new Error('Self-transaction sent successfully, but delegation code still present.\n\n' +
                              'EIP-7702 delegations require a proper authorization list transaction to revoke.\n\n' +
                              'IMMEDIATE ACTION REQUIRED:\n' +
                              '1. Transfer all assets to a new wallet NOW\n' +
                              '2. Contact your wallet provider for EIP-7702 revocation support\n' +
                              '3. Use a wallet that supports EIP-7702 transactions\n\n' +
                              `Current delegate: ${delegation.delegateAddress}\n` +
                              `Transaction: ${tx.hash}`);
            }
            
            // Remove from list if successful
            this.delegations.splice(index, 1);
            this.displayResults();
            
        } catch (error) {
            // Provide detailed error and alternatives
            console.error('Delegation revocation error:', error);
            
            let errorMsg = 'Failed to revoke delegation:\n\n' + error.message;
            
            errorMsg += '\n\n🚨 CRITICAL - ALTERNATIVE ACTIONS:\n\n';
            errorMsg += '1. URGENT: Transfer all tokens, NFTs, and ETH to a new wallet\n';
            errorMsg += '2. The delegate can drain your wallet at any time\n';
            errorMsg += '3. Consider this wallet compromised until delegation is removed\n\n';
            errorMsg += 'For proper EIP-7702 revocation:\n';
            errorMsg += '- Use a wallet with EIP-7702 support (MetaMask latest version)\n';
            errorMsg += '- Contact your wallet provider\n';
            errorMsg += '- Use the Python CLI tool with --revoke flag\n\n';
            errorMsg += `Delegate address: ${delegation.delegateAddress}`;
            
            throw new Error(errorMsg);
        }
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
