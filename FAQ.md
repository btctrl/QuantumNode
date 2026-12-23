# QuantumVault (`QXC`) — Technical FAQ & Architecture Reference

## 1. Cryptography & Quantum Resistance

### Why is QuantumVault quantum-resistant while Bitcoin and Ethereum are vulnerable?
* **The Vulnerability of Classical Blockchains:** Bitcoin (`secp256k1` ECDSA/Schnorr) and Ethereum/EVM (`secp256k1` ECDSA) rely on the Elliptic Curve Discrete Logarithm Problem. A sufficiently powerful quantum computer running **Shor's Algorithm** can derive a private key directly from a public key and steal funds.
* **The QuantumVault Solution:** QuantumVault uses **NIST ML-DSA-65** (*Module-Lattice-Based Digital Signature Algorithm*, formerly *CRYSTALS-Dilithium*, via `liboqs`). It is based on lattice cryptography (Module-LWE), for which no efficient quantum or classical attack is known.

### Which hash functions are used and why?
* **BLAKE3 (256-bit):** Used for **block headers**, **PoW sealing**, and **transaction Merkle trees**. BLAKE3 leverages SIMD/AVX2 parallelism and is significantly faster on modern CPUs than SHA-256 or SHA3.
* **SHA3-256 (NIST FIPS 202):** Used to derive **`QX...` wallet addresses** from the 1,952-byte ML-DSA-65 public key (`"QX"` + first 20 bytes of SHA3-256 in hex = 42 characters).
* **SHAKE-256 (XOF):** Used inside `QuantumWallet` as a deterministic random bit generator (`DRBG`) to derive unlimited ML-DSA-65 keypairs from a single 24-word BIP-39 mnemonic (`m/44'/9999'/index'`).

### How big are keys and signatures compared to Bitcoin/EVM?

| Component | Bitcoin / EVM (`secp256k1`) | QuantumVault (`ML-DSA-65`) |
| :--- | :--- | :--- |
| **Private Key** | 32 Bytes | **4,032 Bytes** |
| **Public Key** | 33 / 64 Bytes | **1,952 Bytes** |
| **Signature per TX** | 64–65 Bytes | **3,309 Bytes** |
| **Address Format** | `1...` / `bc1...` / `0x...` | **`QX...` (42 characters)** |

---

## 2. Consensus, Mining & Monetary Policy (`QXC`)

### How does the Proof-of-Work (PoW) work and why is it ASIC-resistant?
* **Inspired by RandomX (Monero):** ASIC miners dominate SHA-256 (Bitcoin) because hashing logic requires almost no RAM.
* **Memory-Hard Scratchpad:** For every single hash attempt (`nonce`), `QuantumNode` fills a **16 MB RAM scratchpad** per thread and executes **4,096 data-dependent memory jumps** (`idx = state % numWords`). Because every memory read depends on the result of the previous step, access patterns are completely unpredictable, forcing any hardware to rely on fast DRAM just like a general-purpose CPU.
* **Multi-Threading (`-t`):** Each worker thread starts at its own `threadId` offset and increments `nonce` by `totalThreads`, partitioning the search space without overlap.

### How does difficulty adjustment work?
* **Smooth 64-Bit Target:** Instead of coarse 16x hex-zero steps, `QuantumNode` evaluates the first 64 bits of the BLAKE3 hash against `UINT64_MAX / difficulty`.
* **60-Second Target Block Time:** After each block, the node compares the actual block time against `TARGET_BLOCK_TIME = 60s` and smoothly adjusts difficulty by **±10%**.

### What is the monetary policy (Tokenomics) of QXC?
* **100% Fair Launch:** `0 QXC` premine in the Genesis Block (`Block #0`). All coins enter circulation exclusively through Proof-of-Work mining.
* **Divisibility:** `1 QXC = 100,000,000 Quants` (8 decimal places).
* **Smooth Decay + Tail Emission:**
  * Initial block reward: **64 QXC**.
  * Instead of abrupt halving shocks, the reward decays smoothly (`remainingSupply >> 20`) toward **100,000,000 QXC**.
  * **Tail Emission:** Once the reward reaches **1 QXC/block**, it remains permanently at `1 QXC/block` to guarantee long-term miner incentives and offset lost coins.
* **Transaction Fees:** Fixed flat fee of **`0.001 QXC`** (`100,000 Quants`) per transaction as anti-spam protection. 100% of fees go directly to the block miner.

---

## 3. Comparison: Bitcoin vs. EVM (Ethereum) vs. QuantumVault

| Feature | Bitcoin (`BTC`) | Ethereum / EVM (`ETH`) | QuantumVault (`QXC`) |
| :--- | :--- | :--- | :--- |
| **Account Model** | **UTXO** (Unspent Transaction Outputs) | **Account-Based** (Balances + Nonces) | **Account-Based** (`balances` + `nonces`) |
| **Smart Contracts** | Limited (Bitcoin Script) | Turing-complete (EVM Bytecode) | Native transfer ledger (non-EVM) |
| **Quantum Resistance** | No (`ECDSA` / `Schnorr`) | No (`ECDSA`) | **Yes (`NIST ML-DSA-65`)** |
| **Consensus / Mining** | SHA-256 PoW (ASIC-dominated) | Proof-of-Stake (PoS) | **Memory-Hard BLAKE3 PoW (CPU)** |
| **Block Time** | ~10 minutes | ~12 seconds | **~60 seconds** |
| **Default Port** | `8333` | `30303` (P2P) / `8545` (RPC) | **`19947`** *(1994 Shor + 7)* |

### Can QuantumVault be imported into Rabby or MetaMask?
**No.** Rabby and MetaMask are EVM-only wallets hardcoded for `0x...` addresses, JSON-RPC (`eth_*`), and `secp256k1` ECDSA signatures. Because browser extensions cannot sign transactions with 3,309-byte ML-DSA-65 keys, QXC uses its dedicated **`QuantumWallet`**.

---

## 4. Architecture of `QuantumNode` & `QuantumWallet`

### How do nodes communicate (P2P Mesh Network)?
* **Protocol:** Lightweight HTTP/JSON mesh via `cpp-httplib` on port **`19947`**.
* **Peer Discovery (Peer-Exchange):** When a node connects via `--peer` or `--seed`, it registers via `POST /p2p/register` and queries `GET /p2p/peers` every 15 seconds to discover additional peers across the network. Discovered peers are saved persistently in **`peers.dat`**.
* **Gossip & Consensus:** New transactions (`/p2p/receive_tx`) and mined blocks (`/p2p/receive_block`) are flooded immediately to all connected peers. Every receiving node independently validates the BLAKE3 PoW hash, Merkle root, and all ML-DSA-65 signatures. Chain forks resolve automatically via the **longest valid chain** rule (`GET /p2p/chain`).
* **Does P2P traffic need encryption?** No. In public blockchains, blocks and transactions are public data whose authenticity is guaranteed by ML-DSA-65 and BLAKE3. For remote wallet RPC access over untrusted networks, use a VPN (e.g., WireGuard) or an HTTPS reverse proxy.

### Where does `QuantumNode` store its data (`--data-dir`)?
* **`chain.dat`:** Full validated blockchain (~310 bytes per empty block, ~10.8 KB per post-quantum transaction).
* **`peers.dat`:** Persistent list of known P2P peers for automatic reconnection on restart.
* **`node.log`:** Production daemon log file.

### How does `QuantumWallet` protect private keys?
* **Encrypted Vault (`keystore.dat`):** The 24-word master seed and imported keys are never written to disk in plaintext.
* **Key Derivation & Encryption:** Derives a 256-bit key from your password using **PBKDF2-HMAC-SHA256** (100,000 iterations + random salt) and encrypts the vault with **AES-256-GCM**.
* **Memory Hygiene:** Locking the wallet (`🔒`) wipes sensitive key material from RAM using **`OQS_MEM_cleanse()`**.
