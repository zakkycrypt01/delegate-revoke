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
        this.init();
    }

    init() {
        // Setup event listeners
        document.getElementById('connect-btn').addEventListener('click', () => this.connectWallet());
        document.getElementById('disconnect-btn').addEventListener('click', () => this.disconnectWallet());
        document.getElementById('scan-btn').addEventListener('click', () => this.scanApprovals());
        document.getElementById('copy-address').addEventListener('click', () => this.copyAddress());
        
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
        
        document.getElementById('connect-wallet').style.display = 'block';
        document.getElementById('wallet-connected').style.display = 'none';
        document.getElementById('network-section').style.display = 'none';
        document.getElementById('scan-section').style.display = 'none';
        document.getElementById('results-section').style.display = 'none';
    }

    async selectNetwork(chainId) {
        try {
            chainId = parseInt(chainId);
            
            // Try to switch to the network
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
            this.showLoading('Scanning for approvals...');
            document.getElementById('scan-progress').style.display = 'block';
            document.getElementById('scan-status').textContent = 'Fetching approval events...';

            const network = await this.provider.getNetwork();
            const currentBlock = await this.provider.getBlockNumber();
            
            // Use smaller block range to avoid RPC limitations (10k blocks)
            const blockRange = 10000;
            const fromBlock = Math.max(0, currentBlock - blockRange);

            console.log(`Scanning from block ${fromBlock} to ${currentBlock}`);
            console.log(`Wallet address: ${this.walletAddress}`);

            // Get approval events - try multiple approaches
            let logs = [];
            
            try {
                // Method 1: Try with topics filter
                const filter = {
                    fromBlock: fromBlock,
                    toBlock: 'latest',
                    topics: [
                        APPROVAL_EVENT_TOPIC,
                        ethers.utils.hexZeroPad(this.walletAddress.toLowerCase(), 32)
                    ]
                };
                logs = await this.provider.getLogs(filter);
                console.log(`Found ${logs.length} approval events`);
            } catch (filterError) {
                console.warn('Topic filter failed, trying alternative method:', filterError);
                
                // Method 2: Try without address filter (less efficient but more compatible)
                try {
                    const simpleFilter = {
                        fromBlock: Math.max(0, currentBlock - 1000), // Even smaller range
                        toBlock: 'latest',
                        topics: [APPROVAL_EVENT_TOPIC]
                    };
                    const allLogs = await this.provider.getLogs(simpleFilter);
                    
                    // Filter manually for our address
                    const addressTopic = ethers.utils.hexZeroPad(this.walletAddress.toLowerCase(), 32).toLowerCase();
                    logs = allLogs.filter(log => 
                        log.topics[1] && log.topics[1].toLowerCase() === addressTopic
                    );
                    console.log(`Filtered to ${logs.length} events for our address`);
                } catch (simpleError) {
                    console.error('Simple filter also failed:', simpleError);
                    throw new Error('Unable to fetch logs from blockchain. Try a different RPC endpoint.');
                }
            }
            
            document.getElementById('scan-status').textContent = 
                `Found ${logs.length} approval events. Analyzing...`;

            // Process approvals
            if (logs.length === 0) {
                document.getElementById('scan-status').textContent = 
                    'No approval events found in recent blocks. Your wallet appears clean!';
                console.log('No approval events found. This could mean:');
                console.log('1. Your wallet has no approvals (good!)');
                console.log('2. Approvals are older than the scanned block range');
                console.log('3. The RPC endpoint has limitations');
            }
            
            this.approvals = await this.processApprovals(logs);

            // Display results
            this.displayResults();
            
            this.hideLoading();
            document.getElementById('scan-progress').style.display = 'none';

        } catch (error) {
            this.hideLoading();
            document.getElementById('scan-progress').style.display = 'none';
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
        const resultsSection = document.getElementById('results-section');
        const approvalsList = document.getElementById('approvals-list');
        const resultsSummary = document.getElementById('results-summary');

        resultsSection.style.display = 'block';

        const infiniteApprovals = this.approvals.filter(a => a.isInfinite).length;
        const totalApprovals = this.approvals.length;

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
        `;

        if (totalApprovals === 0) {
            approvalsList.innerHTML = '<p class="no-results">✅ No active approvals found. Your wallet is safe!</p>';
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
