from web3 import Web3
from eth_account import Account
from eth_account.messages import encode_defunct
import rlp
from eth_utils import keccak
import requests
import json

"""
Emergency script to reset EIP-7702 delegation when wallet is compromised
and draining funds immediately.

SOLUTION APPROACHES:
1. Flashbots bundle - Execute reset in same block as funding
2. EIP-3074 invoker (if available) - Let another account pay gas
3. Paymaster/Gas sponsor - Use a relayer service
"""

# Configuration
COMPROMISED_WALLET_KEY = "90fc68c8bb4955f47b2fde47d6c1d42d8cacdbe69d515401b4ad8095677e728b"
SAFE_WALLET_KEY = "27949b14f05df16cfabbe4de58c0e1d017b92e09d58becb3c3810b5a239c34dd"  # Private key for safe wallet (to fund the rescue)
CHAIN_ID = 1  # Ethereum mainnet
SAFE_WALLET = "0x73D43dd9Ac2C0Fd004286F7a13F51bec163efB2C"  # Where to send recovered funds

# Ethereum mainnet RPC (update with your provider)
ETH_RPC_URL = "https://eth.llamarpc.com"  # Or Infura, QuickNode, etc.

compromised_account = Account.from_key(COMPROMISED_WALLET_KEY)
safe_account = None
if SAFE_WALLET_KEY != "YOUR_SAFE_WALLET_PRIVATE_KEY_HERE":
    safe_account = Account.from_key(SAFE_WALLET_KEY)

# ============================================
# METHOD 1: FLASHBOTS BUNDLE (Recommended)
# ============================================
def create_authorization(chain_id, nonce, private_key):
    """Create authorization to clear delegation"""
    from eth_keys import keys
    
    authorization_tuple = [
        chain_id,
        "0x0000000000000000000000000000000000000000",  # Zero address
        nonce
    ]
    
    MAGIC = b'\x05'
    encoded = rlp.encode(authorization_tuple)
    message_hash = keccak(MAGIC + encoded)
    
    # Sign using eth_keys directly
    pk = keys.PrivateKey(bytes.fromhex(private_key.replace('0x', '')))
    signature = pk.sign_msg_hash(message_hash)
    
    return {
        'chainId': chain_id,
        'address': "0x0000000000000000000000000000000000000000",
        'nonce': nonce,
        'v': signature.v,
        'r': hex(signature.r),
        's': hex(signature.s)
    }

def flashbots_bundle_reset(w3, rescue_amount_eth=0.01):
    """
    Use Flashbots to atomically:
    1. Fund the compromised wallet
    2. Reset the delegation
    3. Rescue remaining funds to safe wallet
    All in one block, so the malicious contract can't intercept
    """

    if safe_account is None:
        print("❌ Safe wallet private key not configured!")
        print("Please set SAFE_WALLET_KEY in the configuration")
        return None

    # Get nonces
    compromised_nonce = w3.eth.get_transaction_count(compromised_account.address)
    safe_nonce = w3.eth.get_transaction_count(safe_account.address)

    gas_price = w3.eth.gas_price
    max_priority_fee = w3.to_wei(2, 'gwei')

    # Calculate funding amount needed
    reset_gas_cost = 100000 * gas_price
    rescue_gas_cost = 21000 * gas_price
    total_gas_needed = reset_gas_cost + rescue_gas_cost
    funding_amount = total_gas_needed + w3.to_wei(rescue_amount_eth, 'ether')

    print(f"\n💰 Transaction Bundle Calculation:")
    print(f"   Reset gas: {w3.from_wei(reset_gas_cost, 'ether'):.6f} ETH")
    print(f"   Rescue gas: {w3.from_wei(rescue_gas_cost, 'ether'):.6f} ETH")
    print(f"   Rescue amount: {rescue_amount_eth} ETH")
    print(f"   Total funding needed: {w3.from_wei(funding_amount, 'ether'):.6f} ETH")

    # Transaction 1: Fund compromised wallet from safe wallet
    print(f"\n[TX 1] Creating funding transaction...")
    funding_tx = {
        'from': safe_account.address,
        'to': compromised_account.address,
        'value': funding_amount,
        'gas': 21000,
        'maxFeePerGas': gas_price,
        'maxPriorityFeePerGas': max_priority_fee,
        'nonce': safe_nonce,
        'chainId': CHAIN_ID,
    }
    signed_funding = w3.eth.account.sign_transaction(funding_tx, SAFE_WALLET_KEY)
    print(f"✓ Funding TX: {w3.from_wei(funding_amount, 'ether'):.6f} ETH from safe wallet")
    print(f"  Hash: {signed_funding.hash.hex()}")

    # Transaction 2: Reset delegation (from compromised wallet)
    print(f"\n[TX 2] Creating delegation reset transaction...")
    auth = create_authorization(CHAIN_ID, 0, COMPROMISED_WALLET_KEY)

    reset_tx = {
        'from': compromised_account.address,
        'to': compromised_account.address,
        'value': 0,
        'gas': 100000,
        'maxFeePerGas': gas_price,
        'maxPriorityFeePerGas': max_priority_fee,
        'nonce': compromised_nonce,
        'chainId': CHAIN_ID,
        'type': '0x04',
        'authorizationList': [auth]
    }

    signed_reset = None
    try:
        signed_reset = w3.eth.account.sign_transaction(reset_tx, COMPROMISED_WALLET_KEY)
        print(f"✓ Reset TX: Clear delegation to 0x0000...0000")
        print(f"  Hash: {signed_reset.hash.hex()}")
    except Exception as e:
        print(f"❌ Could not sign reset transaction with eth-account: {e}")
        print("   This transaction uses custom fields (authorizationList) and may require manual RLP encoding and signing.")
        print("   Attempting manual RLP signing fallback...")

        # Manual RLP signing fallback for custom typed transaction (type 0x04)
        try:
            from eth_keys import keys as ethkeys

            # Build authorization RLP entries
            auth_rlp_list = []
            for a in [auth]:
                addr_bytes = bytes.fromhex(a['address'].replace('0x', ''))
                auth_rlp_list.append([
                    int(a['chainId']),
                    addr_bytes,
                    int(a['nonce']),
                    int(a['v']),
                    int(a['r'], 16),
                    int(a['s'], 16),
                ])

            # Prepare fields for custom typed tx (best-effort ordering)
            tx_fields = [
                int(CHAIN_ID),
                int(compromised_nonce),
                int(max_priority_fee),
                int(gas_price),
                int(reset_tx['gas']),
                bytes.fromhex(compromised_account.address.replace('0x', '')),
                int(reset_tx['value']),
                b'',
                auth_rlp_list,
            ]

            # RLP encode unsigned payload
            unsigned_encoded = rlp.encode(tx_fields)

            # Sign the keccak of type byte + rlp payload
            type_byte = b"\x04"
            msg_hash = keccak(type_byte + unsigned_encoded)

            pk = ethkeys.PrivateKey(bytes.fromhex(COMPROMISED_WALLET_KEY.replace('0x', '')))
            sig = pk.sign_msg_hash(msg_hash)

            # Append signature fields (v,r,s)
            tx_fields_signed = tx_fields + [int(sig.v), int(sig.r), int(sig.s)]

            signed_raw = type_byte + rlp.encode(tx_fields_signed)
            signed_reset = type('SignedTransaction', (), {'raw_transaction': signed_raw, 'hash': keccak(signed_raw)})()

            print("✓ Manual RLP signing succeeded (raw transaction prepared)")
            print(f"  Raw TX: 0x{signed_raw.hex()}" )
        except Exception as e2:
            print(f"❌ Manual signing fallback failed: {e2}")
            print("   Authorization details (include when assembling reset tx):")
            print(json.dumps(auth, indent=2))

    # Transaction 3: Rescue remaining ETH (from compromised wallet)
    print(f"\n[TX 3] Creating rescue transaction...")
    rescue_value = funding_amount - reset_gas_cost - rescue_gas_cost

    rescue_tx = {
        'from': compromised_account.address,
        'to': SAFE_WALLET,
        'value': rescue_value,
        'gas': 21000,
        'maxFeePerGas': gas_price,
        'maxPriorityFeePerGas': max_priority_fee,
        'nonce': compromised_nonce + 1,
        'chainId': CHAIN_ID,
    }

    signed_rescue = w3.eth.account.sign_transaction(rescue_tx, COMPROMISED_WALLET_KEY)
    print(f"✓ Rescue TX: {w3.from_wei(rescue_value, 'ether'):.6f} ETH to safe wallet")
    print(f"  Hash: {signed_rescue.hash.hex()}")

    # Create Flashbots bundle
    # Build bundle; if reset tx couldn't be signed, include only funding+rescue
    bundle = [
        {'signed_transaction': signed_funding.raw_transaction.hex()},
    ]
    if signed_reset is not None:
        bundle.append({'signed_transaction': signed_reset.raw_transaction.hex()})
    else:
        print("\n⚠️  Reset transaction not signed - bundle will omit reset tx. You must assemble/sign it manually and submit with funding+rescue in the same bundle.")
    bundle.append({'signed_transaction': signed_rescue.raw_transaction.hex()})

    print(f"\n📦 Flashbots Bundle Summary:")
    print(f"   Bundle contains: 3 transactions")
    print(f"   Target: Next block after {w3.eth.block_number}")
    print(f"   From safe wallet: {safe_account.address}")
    print(f"   Compromised wallet: {compromised_account.address}")

    # Send to Flashbots
    flashbots_rpc = "https://relay.flashbots.net"
    target_block = w3.eth.block_number + 1

    payload = {
        "jsonrpc": "2.0",
        "method": "eth_sendBundle",
        "params": [
            {
                "txs": [tx['signed_transaction'] for tx in bundle],
                "blockNumber": hex(target_block)
            }
        ],
        "id": 1
    }

    print(f"\n📄 Prepared signed transactions (raw hex):")
    for i, tx in enumerate(bundle, start=1):
        tx_hex = tx['signed_transaction']
        if not tx_hex.startswith('0x'):
            tx_hex = '0x' + tx_hex
        print(f"  TX{i}: {tx_hex}\n")

    # Save bundle to file for manual submission
    bundle_out = {
        'blockNumber': hex(target_block),
        'txs': [tx['signed_transaction'] for tx in bundle]
    }
    out_path = 'prepared_bundle.json'
    with open(out_path, 'w') as f:
        json.dump(bundle_out, f, indent=2)

    print(f"Saved bundle payload to {out_path}")
    print("\nTo submit to Flashbots you can use their relay with a properly signed X-Flashbots-Signature header, or use the official Flashbots libraries which handle signing for you.")
    print("Example (requires correct Flashbots signature header):")
    print("curl -H 'Content-Type: application/json' -H 'X-Flashbots-Signature: <address:signature>' -d @prepared_bundle.json https://relay.flashbots.net")

    return bundle_out

def main():
    """Main execution function"""
    print("=" * 60)
    print("EIP-7702 Delegation Reset Tool")
    print("=" * 60)

    # Initialize Web3 connection
    print(f"\n[1] Connecting to Ethereum RPC: {ETH_RPC_URL}")
    try:
        w3 = Web3(Web3.HTTPProvider(ETH_RPC_URL))
        if not w3.is_connected():
            print("❌ Failed to connect to Ethereum network")
            return
        print("✓ Connected to Ethereum network")

        # Get network info
        block_number = w3.eth.block_number
        gas_price = w3.eth.gas_price
        print(f"✓ Current block: {block_number:,}")
        print(f"✓ Gas price: {w3.from_wei(gas_price, 'gwei'):.2f} gwei")

    except Exception as e:
        print(f"❌ Connection error: {e}")
        return

    # Display compromised account info
    print(f"\n[2] Account Information")
    print(f"Compromised wallet: {compromised_account.address}")

    try:
        balance = w3.eth.get_balance(compromised_account.address)
        balance_eth = w3.from_wei(balance, 'ether')
        print(f"Balance: {balance_eth:.6f} ETH")

        if balance == 0:
            print("\n⚠️  Wallet has 0 ETH (needs funding from safe wallet)")

    except Exception as e:
        print(f"❌ Error getting balance: {e}")

    # Check safe wallet
    if safe_account:
        print(f"\nSafe wallet: {safe_account.address}")
        try:
            safe_balance = w3.eth.get_balance(safe_account.address)
            safe_balance_eth = w3.from_wei(safe_balance, 'ether')
            print(f"Balance: {safe_balance_eth:.6f} ETH")
        except Exception as e:
            print(f"❌ Error getting safe wallet balance: {e}")
    else:
        print(f"\n⚠️  Safe wallet private key not configured")
        print(f"Recovery destination: {SAFE_WALLET}")

    # Demonstrate authorization creation
    print(f"\n[3] Creating EIP-7702 Authorization (Demo)")
    try:
        auth = create_authorization(CHAIN_ID, 0, COMPROMISED_WALLET_KEY)
        print("✓ Authorization created successfully")
        print(f"  Chain ID: {auth['chainId']}")
        print(f"  Target Address: {auth['address']}")
        print(f"  Nonce: {auth['nonce']}")
        print(f"  Signature v: {auth['v']}")
        print(f"  Signature r: {auth['r'][:20]}...")
        print(f"  Signature s: {auth['s'][:20]}...")

    except Exception as e:
        print(f"❌ Error creating authorization: {e}")

    print(f"\n[4] Configuration")
    print(f"Chain ID: {CHAIN_ID}")
    print(f"Rescue amount: 0.01 ETH (configurable)")

    # Create the transaction bundle
    print("\n" + "=" * 60)
    print("[5] Creating Transaction Bundle")
    print("=" * 60)

    if safe_account is None:
        print("\n⚠️  Cannot create bundle without safe wallet private key")
        print("Please set SAFE_WALLET_KEY in the configuration to enable bundle creation")
        print("\nThe bundle would include:")
        print("  1. Funding TX: Safe wallet → Compromised wallet")
        print("  2. Reset TX: Clear EIP-7702 delegation to 0x0000...0000")
        print("  3. Rescue TX: Compromised wallet → Safe wallet")
    else:
        print("\n⚠️  EMERGENCY MODE - Creating rescue bundle...")
        print("This will prepare 3 signed transactions for Flashbots")
        print("")

        try:
            result = flashbots_bundle_reset(w3, rescue_amount_eth=0.01)

            if result:
                print("\n" + "=" * 60)
                print("✅ Bundle Created Successfully!")
                print("=" * 60)
                print("\nNext steps:")
                print("1. Monitor Flashbots for bundle inclusion")
                print("2. Check transaction status on Etherscan")
                print("3. Verify funds returned to safe wallet")
            else:
                print("\n❌ Bundle creation failed")

        except Exception as e:
            print(f"\n❌ Error creating bundle: {e}")
            import traceback
            traceback.print_exc()

    print("\n" + "=" * 60)
    print("ℹ️  Use this tool ONLY in emergency when wallet is compromised")
    print("=" * 60)

if __name__ == "__main__":
    main()
