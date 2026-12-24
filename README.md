# QuantumVault Node & ASIC-Resistant Miner (`QuantumNode`)

A cross-platform C++20 post-quantum blockchain node, P2P mesh network validator, and multi-threaded ASIC-resistant CPU miner for the **QXC Network**.

## Core Features & Consensus
* **Post-Quantum Signatures:** Verifies all transactions using **NIST ML-DSA-65** (*CRYSTALS-Dilithium* via `liboqs`).
* **ASIC-Resistant Multi-Core Mining:** Memory-hard Proof-of-Work utilizing a 16 MB RAM scratchpad per thread with unpredictable data-dependent memory jumps, sealed with **BLAKE3**.
* **Cryptographic Hashing:** **BLAKE3** for block headers & transaction Merkle trees; **SHA3-256** for `QX...` wallet addresses.
* **Monetary Policy & Fees (Fair Launch):**
  * **0 Premine** (100% Fair Launch from Block #1).
  * **60-Second Target Block Time** with dynamic per-block difficulty adjustment.
  * **Smooth Decay + Tail Emission:** Starts at `64 QXC` per block, smoothly decaying toward `100,000,000 QXC`, followed by a permanent `1 QXC/block` tail emission (`1 QXC = 100,000,000 Quants`).
  * **Transaction Fee:** `0.001 QXC` flat fee per transaction (100% paid to the block miner).
* **P2P Mesh Network:** Supports automatic peer discovery (`/p2p/peers` Peer-Exchange), block & transaction gossip, and longest-chain synchronization.
* **Disk Persistence:** Automatically saves and validates the entire blockchain in `chain.dat`.

---

## Building from Source

### Linux (Ubuntu / Debian)
1. Install build tools and dependencies (`liboqs` and `OpenSSL`):
   ```bash
   sudo apt update && sudo apt install -y build-essential cmake ninja-build libssl-dev git
   ```
2. Build the binary using the included `Makefile`:
   ```bash
   make
   ```

### Windows (MSYS2 UCRT64 / MinGW-w64)
```powershell
gcc -O3 -DBLAKE3_NO_SSE2 -DBLAKE3_NO_SSE41 -DBLAKE3_NO_AVX2 -DBLAKE3_NO_AVX512 -c blake3.c blake3_dispatch.c blake3_portable.c
g++ -std=c++20 -O3 main.cpp blake3.o blake3_dispatch.o blake3_portable.o -o QuantumNode.exe -loqs -lcrypto -lws2_32
```

---

## Usage & CLI Flags

Default RPC & P2P Port: **`19947`** *(1994 Shor's Algorithm + 7)*

| Flag | Description | Example |
| :--- | :--- | :--- |
| *(none)* | **Node-Only Mode:** Runs RPC & P2P validation with 0% mining CPU load. | `./QuantumNode` |
| `-m, --miner-address <QX...>` | Enables ASIC-resistant CPU mining to the specified `QX` wallet address. | `-m QX23241ba586803c1ecead62073a23b2d8d6d8111e` |
| `-t, --threads <N>` | Number of CPU mining threads to use (default: `1`). | `-t 4` |
| `-d, --data-dir <PATH>` | Directory to store `chain.dat` (default: current directory). | `-d /mnt/nvme2/quantumvault` |
| `-b, --bind <IP>` | Binds the HTTP RPC/P2P interface (default: `127.0.0.1`). Use `0.0.0.0` on servers. | `--bind 0.0.0.0` |
| `-p, --port <PORT>` | Sets a custom RPC/P2P port (default: `19947`). | `--port 19947` |
| `--peer <IP:PORT>` | Connects to a bootstrap peer node (can be passed multiple times). | `--peer 192.168.1.50:19947` |
| `--public-ip <IP:PORT>` | Announces your reachable `IP:PORT` to peers for mesh discovery. | `--public-ip 203.0.113.10:19947` |

### Examples
* **Run as a dedicated Linux RPC & P2P Node (no mining):**
  ```bash
  ./QuantumNode --bind 0.0.0.0 --data-dir /var/lib/quantumvault --public-ip YOUR_SERVER_IP:19947
  ```
* **Run as a Multi-Threaded CPU Miner with Custom Storage:**
  ```bash
  ./QuantumNode -m QX23241ba586803c1ecead62073a23b2d8d6d8111e -t 4 -d /mnt/nvme2/quantumvault --bind 0.0.0.0
  ```

---

## Running 24/7 on Linux (`systemd`)
To keep your node running continuously in the background on a Linux server:

1. Open firewall port `19947/tcp` (`sudo ufw allow 19947/tcp`).
2. Create `/etc/systemd/system/quantumnode.service`:
   ```ini
   [Unit]
   Description=QuantumVault P2P Node & Miner
   After=network.target

   [Service]
   User=root
   WorkingDirectory=/opt/QuantumNode
   ExecStart=/opt/QuantumNode/QuantumNode -m QX23241ba586803c1ecead62073a23b2d8d6d8111e -t 2 -d /mnt/nvme2/quantumvault --bind 0.0.0.0 --public-ip YOUR_SERVER_IP:19947
   Restart=always
   RestartSec=5

   [Install]
   WantedBy=multi-user.target
   ```
3. Enable and start the service:
   ```bash
   sudo systemctl daemon-reload
   sudo systemctl enable --now quantumnode
   ```

---

## Related Ecosystem Repositories
* **Post-Quantum HD Wallet (QuantumWallet):** [https://github.com/btctrl/QuantumWallet](https://github.com/btctrl/QuantumWallet) — Desktop & browser-based BIP-39 / ML-DSA-65 wallet to manage keys and broadcast transactions to this node.
* **Technical Reference:** See [FAQ.md](FAQ.md) for cryptography specs, tokenomics, and comparisons with Bitcoin/EVM.
