# Lightning Onion Builder

Python and Rust implementations of the Lightning Network's onion routing protocol. This project builds cryptographically secure onion packets that enable privacy-preserving multi-hop payments across the Lightning Network.

## Overview

This implementation constructs onion-routed packets following the BOLT #4 specification for the Lightning Network. Similar to Tor's onion routing, each hop in the payment route can only decrypt its own layer of the onion, preserving privacy while forwarding the payment to the next node.

### Key Features

- **Elliptic Curve Cryptography**: Uses secp256k1 curve for key operations
- **ChaCha20 Encryption**: Stream cipher for encrypting packet layers
- **HMAC Authentication**: SHA-256 based message authentication
- **Ephemeral Key Blinding**: Progressive key transformation for forward secrecy
- **Filler Generation**: Padding to ensure constant packet size across hops

## Cryptographic Components

The implementation includes:

- **Shared Secret Derivation**: ECDH key exchange between ephemeral and node public keys
- **Key Generation**: HMAC-based key derivation for different purposes (rho, mu, um, pad)
- **Stream Encryption**: ChaCha20-based pseudo-random byte stream generation
- **Onion Packet Construction**: Layer-by-layer encryption working backwards from destination
- **HMAC Computation**: Message authentication for each hop

## Prerequisites

### Python Implementation
- Python 3.7+
- pip package manager

### Rust Implementation
- Rust 1.83.0+ and Cargo

## Installation

### Python
Install the required Python dependencies:

```bash
pip install pycryptodome ecdsa fastecdsa
```

### Rust
No additional installation needed - dependencies are managed by Cargo.

## Building

### Python
The Python implementation requires no build step - it's ready to run after installing dependencies.

### Rust
Build the Rust implementation (required after cloning or when dependencies change):

```bash
cd rust
cargo build --release
```

Or simply use `cargo run` which will automatically build if needed:

```bash
cargo run --manifest-path rust/Cargo.toml output.txt test/input.json
```

**Note**: The `rust/target/` directory containing build artifacts is excluded from version control. You'll need to build the project after cloning.

## Project Structure

```
.
├── README.md
├── python/
│   └── onion_builder.py    # Python implementation
├── rust/
│   ├── Cargo.toml          # Rust dependencies
│   ├── Cargo.lock
│   ├── src/                # Rust source code
│   └── target/             # Rust build artifacts
├── test/
│   ├── input.json          # Test input with session key and hop data
│   ├── onion_check.sh      # Test validation script
│   ├── output.txt          # Expected output for validation
│   └── onion_utils_expected_outputs.json
├── run-rust.sh             # Runner script for Rust implementation
├── run-python.sh           # Runner script for Python implementation
└── output.txt              # Program output location
```

## Usage

### Python Implementation

Run the Python onion builder with an input JSON file:

```bash
# Using the runner script
./run-python.sh output.txt test/input.json

# Or directly
python python/onion_builder.py output.txt test/input.json
```

### Rust Implementation

Run the Rust onion builder:

```bash
# Using the runner script
./run-rust.sh output.txt test/input.json

# Or directly via cargo
cargo run --manifest-path rust/Cargo.toml output.txt test/input.json
```

### Input Format

The input JSON file should contain:

- `session_key`: 32-byte ephemeral private key (hex-encoded)
- `associated_data`: Additional data for HMAC computation (hex-encoded)
- `hops`: Array of routing hops, each containing:
  - `pubkey`: Node's secp256k1 public key (compressed, hex-encoded)
  - `payload`: Per-hop routing information (hex-encoded)

Example:

```json
{
    "session_key": "4141414141414141414141414141414141414141414141414141414141414141",
    "associated_data": "4242424242424242424242424242424242424242424242424242424242424242",
    "hops": [
        {
            "pubkey": "02eec7245d6b7d2ccb30380bfbe2a3648cd7a942653f5aa340edcea1f283686619",
            "payload": "1202023a98040205dc06080000000000000001"
        }
    ]
}
```

### Output

The program generates a 1366-byte onion packet containing:

- Version byte (0x00)
- Ephemeral public key (33 bytes)
- Encrypted routing information (1300 bytes)
- HMAC (32 bytes)

The output is written as a hex-encoded string to the specified output file.

## Testing

Run the test validation script with either implementation:

### Python
```bash
./run-python.sh output.txt test/input.json
./test/onion_check.sh
```

### Rust
```bash
./run-rust.sh output.txt test/input.json
./test/onion_check.sh
```

The test script compares the generated output against the expected output in `test/output.txt`.

## Validation Against Official Specification

This implementation has been developed and verified against the **official BOLT #4 specification**. The validation methodology ensures correctness:

1. **Uses Official BOLT 4 Test Vectors**: The test input (`test/input.json`) contains the official test vectors from the BOLT #4 specification, including:
   - Session key: `4141414141414141414141414141414141414141414141414141414141414141`
   - Public keys for all 5 nodes as specified in the BOLT #4 standard
   - Per-hop payloads matching the specification

2. **Verified Output**: Both Python and Rust implementations produce output that matches the expected test output in `test/output.txt`, which corresponds to the correct BOLT #4 onion packet format.

3. **Automated Validation**: The `test/onion_check.sh` script validates that generated outputs match the specification-compliant expected output.

This comprehensive validation process confirms that both implementations correctly follow the [BOLT #4: Onion Routing Protocol](https://github.com/lightning/bolts/blob/master/04-onion-routing.md) specification.

## How It Works

1. **Shared Secret Generation**: For each hop, compute ECDH shared secret between ephemeral key and node's public key
2. **Ephemeral Key Blinding**: Generate next ephemeral key using blinding factor
3. **Filler Generation**: Create padding for maintaining constant packet size
4. **Backwards Construction**: Starting from destination, build packet layers working backwards
5. **Layer Encryption**: XOR each layer with ChaCha20 stream derived from shared secret
6. **HMAC Generation**: Compute authentication tag for each layer
7. **Final Assembly**: Combine version, ephemeral public key, encrypted payload, and HMAC

## Technical Details

### Cryptographic Primitives

- **Curve**: secp256k1 (Bitcoin's elliptic curve)
- **Hash**: SHA-256
- **HMAC**: HMAC-SHA256
- **Cipher**: ChaCha20 with 96-bit nonce (all zeros)
- **Packet Size**: 1300 bytes (fixed for all hops)

### Key Types

The implementation uses four key types for different purposes:

- `rho` (0x72686F): Stream cipher key generation
- `mu` (0x6d75): HMAC key generation
- `um` (0x756d): Unused in current implementation
- `pad` (0x706164): Padding generation

## References

- [BOLT #4: Onion Routing Protocol](https://github.com/lightning/bolts/blob/master/04-onion-routing.md)
- [Lightning Network Specification](https://github.com/lightning/bolts)

## License

This is an educational implementation for understanding Lightning Network's onion routing protocol.
