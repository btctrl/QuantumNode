#include "blake3.h"
#include "httplib.h"
#include <iostream>
#include <vector>
#include <string>
#include <sstream>
#include <iomanip>
#include <ctime>
#include <cstdint>
#include <atomic>
#include <thread>
#include <mutex>
#include <map>
#include <set>
#include <chrono>
#include <fstream>
#include <filesystem>
#include <csignal>
#include <algorithm>
#include <oqs/oqs.h>
#include <openssl/evp.h>

// === QUANTUMVAULT CONSENSUS CONSTANTS ===
constexpr uint16_t QUANTUMVAULT_RPC_PORT = 19947;                 // 1994 (Shor's Algorithm) + 7
constexpr uint64_t QUANTS_PER_QXC        = 100000000ULL;          // 8 decimal places
constexpr uint64_t INITIAL_SUPPLY_CAP    = 100000000ULL * QUANTS_PER_QXC; // 100M QXC
constexpr uint64_t INITIAL_REWARD        = 64ULL * QUANTS_PER_QXC;// 64 QXC initial reward
constexpr uint64_t TAIL_EMISSION         = 1ULL * QUANTS_PER_QXC;
constexpr uint64_t MIN_TX_FEE_QUANTS    = 100000ULL;             // 0.001 QXC Flat Fee // 1 QXC permanent tail emission
constexpr uint64_t TARGET_BLOCK_TIME     = 60;                    // 60s target block time
constexpr size_t   SCRATCHPAD_SIZE       = 16 * 1024 * 1024;      // 16 MB RAM scratchpad

std::string toHex(const uint8_t* data, size_t len) {
    std::stringstream ss;
    for (size_t i = 0; i < len; ++i)
        ss << std::hex << std::setw(2) << std::setfill('0') << static_cast<int>(data[i]);
    return ss.str();
}

std::vector<uint8_t> fromHex(const std::string& hex) {
    std::vector<uint8_t> bytes;
    if (hex.length() % 2 != 0) return bytes;
    for (size_t i = 0; i < hex.length(); i += 2)
        bytes.push_back(static_cast<uint8_t>(std::stoul(hex.substr(i, 2), nullptr, 16)));
    return bytes;
}

std::string escapeJson(const std::string& s) {
    std::string out;
    for (char c : s) {
        if (c == '"') out += "\\\"";
        else if (c == '\\') out += "\\\\";
        else if (c == '\n') out += "\\n";
        else out += c;
    }
    return out;
}

std::string getJsonValue(const std::string& json, const std::string& key) {
    std::string search = "\"" + key + "\":";
    size_t pos = json.find(search);
    if (pos == std::string::npos) return "";
    pos += search.length();
    while (pos < json.size() && (json[pos] == ' ' || json[pos] == '"')) pos++;
    size_t end = json.find_first_of("\",}", pos);
    return (end == std::string::npos) ? "" : json.substr(pos, end - pos);
}

std::vector<uint8_t> sha3_256_bytes(const void* data, size_t len) {
    std::vector<uint8_t> out(32);
    EVP_MD_CTX* ctx = EVP_MD_CTX_new();
    EVP_DigestInit_ex(ctx, EVP_sha3_256(), nullptr);
    EVP_DigestUpdate(ctx, data, len);
    unsigned int outLen = 0;
    EVP_DigestFinal_ex(ctx, out.data(), &outLen);
    EVP_MD_CTX_free(ctx);
    return out;
}

std::string sha3_256_hex(const std::string& input) {
    auto b = sha3_256_bytes(input.data(), input.size());
    return toHex(b.data(), b.size());
}

std::vector<uint8_t> blake3_256_bytes(const void* data, size_t len) {
    std::vector<uint8_t> out(BLAKE3_OUT_LEN); // 32 bytes (256-bit)
    blake3_hasher hasher;
    blake3_hasher_init(&hasher);
    blake3_hasher_update(&hasher, data, len);
    blake3_hasher_finalize(&hasher, out.data(), BLAKE3_OUT_LEN);
    return out;
}

std::string blake3_256_hex(const std::string& input) {
    auto b = blake3_256_bytes(input.data(), input.size());
    return toHex(b.data(), b.size());
}

uint64_t calculateBlockReward(uint64_t currentEmittedSupply) {
    if (currentEmittedSupply >= INITIAL_SUPPLY_CAP) return TAIL_EMISSION;
    uint64_t remaining = INITIAL_SUPPLY_CAP - currentEmittedSupply;
    uint64_t reward = remaining >> 20;
    if (reward > INITIAL_REWARD) reward = INITIAL_REWARD;
    return (reward < TAIL_EMISSION) ? TAIL_EMISSION : reward;
}

// Prüft ob die ersten 64 Bit des BLAKE3-Hashes unter (UINT64_MAX / difficulty) liegen
bool meetsDifficulty(const std::string& hexHash, uint64_t diff) {
    if (diff <= 1) return true;
    uint64_t hashPrefix = std::stoull(hexHash.substr(0, 16), nullptr, 16);
    uint64_t target = UINT64_MAX / diff;
    return hashPrefix <= target;
}

bool isValidQXAddress(const std::string& addr) {
    if (addr.length() != 42 || addr[0] != 'Q' || addr[1] != 'X') return false;
    for (size_t i = 2; i < addr.length(); ++i) {
        char c = addr[i];
        if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F'))) return false;
    }
    return true;
}
std::string memoryHardPoWHash(const std::string& blockHeader, uint64_t nonce) {
    std::string seedInput = blockHeader + "|" + std::to_string(nonce);
    auto seed = blake3_256_bytes(seedInput.data(), seedInput.size());

    const size_t numWords = SCRATCHPAD_SIZE / sizeof(uint64_t);
    std::vector<uint64_t> scratchpad(numWords);

    uint64_t state = 0;
    for (int i = 0; i < 8; ++i) state = (state << 8) | seed[i];

    for (size_t i = 0; i < numWords; ++i) {
        state ^= (state << 13);
        state ^= (state >> 7);
        state ^= (state << 17);
        state += 0x9E3779B97F4A7C15ULL + i;
        scratchpad[i] = state;
    }

    for (int step = 0; step < 4096; ++step) {
        size_t idx = state % numWords;
        uint64_t memVal = scratchpad[idx];
        state ^= memVal;
        state = (state << 19) | (state >> 45);
        scratchpad[idx] = state + step;
    }

    auto finalHash = blake3_256_bytes(&state, sizeof(state));
    return toHex(finalHash.data(), finalHash.size());
}

struct Transaction {
    std::string from;
    std::string to;
    uint64_t amountQuants;
    uint64_t nonce;
    std::string rawTx;
    std::string senderPublicKeyHex;
    std::string signatureHex;

    std::string getHash() const {
        return blake3_256_hex(rawTx + "|" + signatureHex);
    }

    std::string toJson() const {
        std::stringstream ss;
        ss << "{\"txHash\":\"" << getHash()
           << "\",\"from\":\"" << from << "\",\"to\":\"" << to
           << "\",\"amountQuants\":" << amountQuants
           << ",\"nonce\":" << nonce
           << ",\"raw\":\"" << escapeJson(rawTx)
           << "\",\"senderPublicKey\":\"" << senderPublicKeyHex
           << "\",\"signature\":\"" << signatureHex << "\"}";
        return ss.str();
    }
};

bool verifyPostQuantumTransaction(const Transaction& tx) {
    if (!isValidQXAddress(tx.from) || !isValidQXAddress(tx.to)) return false;
    auto pubKey = fromHex(tx.senderPublicKeyHex);
    auto sigBytes = fromHex(tx.signatureHex);

    auto pubHash = sha3_256_bytes(pubKey.data(), pubKey.size());
    if ("QX" + toHex(pubHash.data(), 20) != tx.from) return false;

    OQS_SIG* sig = OQS_SIG_new(OQS_SIG_alg_ml_dsa_65);
    if (!sig || pubKey.size() != sig->length_public_key) {
        if (sig) OQS_SIG_free(sig);
        return false;
    }

    OQS_STATUS status = OQS_SIG_verify(
        sig, reinterpret_cast<const uint8_t*>(tx.rawTx.data()), tx.rawTx.size(),
        sigBytes.data(), sigBytes.size(), pubKey.data()
    );
    OQS_SIG_free(sig);
    return status == OQS_SUCCESS;
}

std::string computeMerkleRoot(const std::vector<Transaction>& txs) {
    if (txs.empty()) {
        return blake3_256_hex("EMPTY_MERKLE_TREE");
    }
    std::vector<std::string> layer;
    for (const auto& tx : txs) {
        layer.push_back(tx.getHash());
    }
    while (layer.size() > 1) {
        if (layer.size() % 2 != 0) {
            layer.push_back(layer.back()); // Duplicate last hash if odd count
        }
        std::vector<std::string> nextLayer;
        for (size_t i = 0; i < layer.size(); i += 2) {
            nextLayer.push_back(blake3_256_hex(layer[i] + layer[i + 1]));
        }
        layer = std::move(nextLayer);
    }
    return layer[0];
}

struct Block {
    uint64_t height;
    uint64_t timestamp;
    std::string prevHash;
    std::string minerAddress;
    uint64_t rewardQuants;
    uint64_t difficulty;
    uint64_t nonce;
    std::string hash;
    std::vector<Transaction> transactions;

    std::string buildHeader() const {
        return std::to_string(height) + "|" + prevHash + "|" + minerAddress + "|" + computeMerkleRoot(transactions);
    }


    std::string toJson() const {
        std::stringstream ss;
        ss << "{\"height\":" << height
           << ",\"timestamp\":" << timestamp
           << ",\"prevHash\":\"" << prevHash
           << "\",\"minerAddress\":\"" << minerAddress
           << "\",\"rewardQuants\":" << rewardQuants
           << ",\"difficulty\":" << difficulty
           << ",\"nonce\":" << nonce
           << ",\"hash\":\"" << hash
           << "\",\"transactions\":[";
        for (size_t i = 0; i < transactions.size(); ++i) {
            ss << transactions[i].toJson() << (i + 1 < transactions.size() ? "," : "");
        }
        ss << "]}";
        return ss.str();
    }
};

// Direkt unter struct Block { ... }; einfügen:
Block parseBlockJson(const std::string& json);
bool validateBlock(const Block& b, const Block& prevBlock, uint64_t priorEmittedSupply = 0);

// === PRODUCTION LOGGER & PEER PERSISTENCE ===
enum class LogLevel { DEBUG = 0, INFO = 1, WARN = 2, ERR = 3 };
LogLevel CURRENT_LOG_LEVEL = LogLevel::INFO;
std::string LOG_FILE_PATH = "node.log";
std::string PEERS_DB_PATH = "peers.dat";
std::mutex logMtx;
std::atomic<bool> nodeRunning{true};

void logMsg(LogLevel level, const std::string& tag, const std::string& msg) {
    if (level < CURRENT_LOG_LEVEL) return;
    std::lock_guard<std::mutex> lock(logMtx);

    std::time_t now = std::time(nullptr);
    char timeBuf[32];
    std::strftime(timeBuf, sizeof(timeBuf), "%Y-%m-%d %H:%M:%S", std::localtime(&now));

    const char* lvlStr = (level == LogLevel::DEBUG) ? "DEBUG" :
                         (level == LogLevel::INFO)  ? "INFO " :
                         (level == LogLevel::WARN)  ? "WARN " : "ERROR";

    std::string formatted = "[" + std::string(timeBuf) + "] [" + lvlStr + "] [" + tag + "] " + msg;
    if (level == LogLevel::ERR) std::cerr << formatted << "\n";
    else std::cout << formatted << "\n";

    std::ofstream logOut(LOG_FILE_PATH, std::ios::app);
    if (logOut) logOut << formatted << "\n";
}

struct BlockchainState {
    std::mutex mtx;
    std::vector<Block> chain;
    std::vector<Transaction> mempool;
    std::map<std::string, uint64_t> balances;
    std::map<std::string, uint64_t> nonces;
    std::set<std::string> peers; // Format: "ip:port"
    std::string selfEndpoint;
    uint64_t totalEmittedSupply = 0;
    uint64_t currentDifficulty = 15000;
    std::string minerRewardAddress;
    std::atomic<bool> miningActive{false};
    std::atomic<uint64_t> hashrate{0};
} node;

void initGenesisBlock() {
    Block genesis;
    genesis.height = 0;
    genesis.timestamp = 1767225600ULL; // Fixed deterministic genesis timestamp
    genesis.prevHash = "0000000000000000000000000000000000000000000000000000000000000000";
    genesis.minerAddress = "QUANTUMVAULT_FAIR_LAUNCH_GENESIS";
    genesis.rewardQuants = 0;
    genesis.difficulty = 15000;
    genesis.nonce = 0;
    genesis.hash = blake3_256_hex("QUANTUMVAULT_GENESIS_BLOCK_2026");
    node.chain.push_back(genesis);
}

// Recomputes all balances & nonces cleanly from Block #0 to tip (used after chain sync)
void rebuildStateFromChain() {
    node.balances.clear();
    node.nonces.clear();
    node.totalEmittedSupply = 0;

    for (size_t i = 1; i < node.chain.size(); ++i) {
        const Block& b = node.chain[i];
        for (const auto& tx : b.transactions) {
            uint64_t totalCost = tx.amountQuants + MIN_TX_FEE_QUANTS;
            if (node.balances[tx.from] >= totalCost) {
                node.balances[tx.from] -= totalCost;
                node.balances[tx.to] += tx.amountQuants;
                node.balances[b.minerAddress] += MIN_TX_FEE_QUANTS;
                node.nonces[tx.from] = tx.nonce + 1;
            }
        }
        node.balances[b.minerAddress] += b.rewardQuants;
        node.totalEmittedSupply += b.rewardQuants;
    }
    node.currentDifficulty = node.chain.back().difficulty;
}

std::string CHAIN_DB_PATH = "chain.dat";


void saveChainToDisk() {
    std::ofstream out(CHAIN_DB_PATH, std::ios::binary | std::ios::trunc);
    if (!out) return;
    for (const auto& b : node.chain) {
        out << b.toJson() << "\n";
    }
}

void savePeersToDisk() {
    std::ofstream out(PEERS_DB_PATH, std::ios::trunc);
    if (!out) return;
    for (const auto& p : node.peers) {
        if (!p.empty() && p != node.selfEndpoint) out << p << "\n";
    }
}

void loadPeersFromDisk() {
    std::ifstream in(PEERS_DB_PATH);
    if (!in) return;
    std::string line;
    size_t count = 0;
    while (std::getline(in, line)) {
        if (!line.empty() && line.back() == '\r') line.pop_back();
        if (!line.empty() && line != node.selfEndpoint) {
            if (node.peers.insert(line).second) count++;
        }
    }
    if (count > 0) {
        logMsg(LogLevel::INFO, "P2P", "Loaded " + std::to_string(count) + " known peer(s) from " + PEERS_DB_PATH);
    }
}

bool loadChainFromDisk() {
    std::ifstream in(CHAIN_DB_PATH);
    if (!in) return false;

    std::vector<Block> loadedChain;
    std::string line;
    while (std::getline(in, line)) {
        if (!line.empty()) {
            loadedChain.push_back(parseBlockJson(line));
        }
    }

    if (loadedChain.empty()) return false;

    for (size_t i = 1; i < loadedChain.size(); ++i) {
        if (!validateBlock(loadedChain[i], loadedChain[i - 1])) {
            std::cerr << "[ERROR] Corrupted Block #" << i << " in " << CHAIN_DB_PATH << "!\n";
            return false;
        }
    }

    node.chain = std::move(loadedChain);
    rebuildStateFromChain();
    return true;
}



// Parses a serialized Block JSON object
Block parseBlockJson(const std::string& json) {
    Block b;
    b.height = std::stoull(getJsonValue(json, "height"));
    b.timestamp = std::stoull(getJsonValue(json, "timestamp"));
    b.prevHash = getJsonValue(json, "prevHash");
    b.minerAddress = getJsonValue(json, "minerAddress");
    b.rewardQuants = std::stoull(getJsonValue(json, "rewardQuants"));
    b.difficulty = std::stoul(getJsonValue(json, "difficulty"));
    b.nonce = std::stoull(getJsonValue(json, "nonce"));
    b.hash = getJsonValue(json, "hash");

    size_t txArrPos = json.find("\"transactions\":[");
    if (txArrPos != std::string::npos) {
        size_t cur = txArrPos + 16;
        while (cur < json.size() && json[cur] != ']') {
            size_t objStart = json.find('{', cur);
            if (objStart == std::string::npos) break;
            size_t objEnd = json.find('}', objStart);
            if (objEnd == std::string::npos) break;
            std::string txStr = json.substr(objStart, objEnd - objStart + 1);

            Transaction tx;
            tx.from = getJsonValue(txStr, "from");
            tx.to = getJsonValue(txStr, "to");
            tx.amountQuants = std::stoull(getJsonValue(txStr, "amountQuants"));
            tx.nonce = std::stoull(getJsonValue(txStr, "nonce"));
            tx.rawTx = getJsonValue(txStr, "raw");
            tx.senderPublicKeyHex = getJsonValue(txStr, "senderPublicKey");
            tx.signatureHex = getJsonValue(txStr, "signature");
            b.transactions.push_back(tx);
            cur = objEnd + 1;
        }
    }
    return b;
}

// Validates PoW hash, link to previous block, and ML-DSA-65 signatures
bool validateBlock(const Block& b, const Block& prevBlock, uint64_t priorEmittedSupply = 0) {
    if (b.height != prevBlock.height + 1) return false;
    if (b.prevHash != prevBlock.hash) return false;

    // Zeitstempel-Schutz: Nicht älter als Vorgänger und max. 120s in der Zukunft
    uint64_t nowTs = static_cast<uint64_t>(std::time(nullptr));
    if (b.timestamp < prevBlock.timestamp || b.timestamp > nowTs + 120) return false;

    // Block-Reward-Schutz: Darf den maximal erlaubten Emissions-Reward nicht überschreiten
    if (priorEmittedSupply > 0) {
        uint64_t maxAllowedReward = calculateBlockReward(priorEmittedSupply);
        if (b.rewardQuants > maxAllowedReward) return false;
    }

    if (!meetsDifficulty(b.hash, b.difficulty)) return false;
    if (memoryHardPoWHash(b.buildHeader(), b.nonce) != b.hash) return false;

    std::set<std::string> seenTxs;
    for (const auto& tx : b.transactions) {
        if (!seenTxs.insert(tx.getHash()).second) return false; // Keine doppelte TX im selben Block
        if (!verifyPostQuantumTransaction(tx)) return false;
    }
    return true;
}

// Broadcasts a JSON payload to all known peers asynchronously
void broadcastToPeers(const std::string& path, const std::string& payload) {
    std::set<std::string> peersCopy;
    {
        std::lock_guard<std::mutex> lock(node.mtx);
        peersCopy = node.peers;
    }
    for (const auto& peer : peersCopy) {
        std::thread([peer, path, payload]() {
            size_t colon = peer.find(':');
            if (colon == std::string::npos) return;
            std::string host = peer.substr(0, colon);
            int port = std::stoi(peer.substr(colon + 1));
            httplib::Client cli(host, port);
            cli.set_connection_timeout(2);
            cli.Post(path, payload, "application/json");
        }).detach();
    }
}

void syncWithPeers() {
    std::set<std::string> peersCopy;
    {
        std::lock_guard<std::mutex> lock(node.mtx);
        peersCopy = node.peers;
    }

    for (const auto& peer : peersCopy) {
        if (peer == node.selfEndpoint) continue;
        size_t colon = peer.find(':');
        if (colon == std::string::npos) continue;
        std::string host = peer.substr(0, colon);
        int port = std::stoi(peer.substr(colon + 1));

        httplib::Client cli(host, port);
        cli.set_connection_timeout(2);

        // 1. Register ourselves with the peer
        if (!node.selfEndpoint.empty()) {
            cli.Post("/p2p/register", "{\"peer\":\"" + node.selfEndpoint + "\"}", "application/json");
        }

        // 2. Peer-Exchange: Discover new peers known by this neighbor
        auto peersRes = cli.Get("/p2p/peers");
        if (peersRes && peersRes->status == 200) {
            size_t pos = 0;
            while ((pos = peersRes->body.find('"', pos)) != std::string::npos) {
                size_t end = peersRes->body.find('"', pos + 1);
                if (end == std::string::npos) break;
                std::string discovered = peersRes->body.substr(pos + 1, end - (pos + 1));
                pos = end + 1;

                if (!discovered.empty() && discovered != node.selfEndpoint && discovered.find(':') != std::string::npos) {
                    std::lock_guard<std::mutex> lock(node.mtx);
                    if (node.peers.insert(discovered).second) {
                        savePeersToDisk();
                        std::cout << "[P2P MESH] Discovered new peer via Peer-Exchange: " << discovered << "\n";
                    }
                }
            }
        }

        // 3. Longest-Chain Sync
        auto res = cli.Get("/p2p/chain");
        if (!res || res->status != 200) continue;

        std::vector<Block> candidateChain;
        size_t pos = res->body.find('[');
        if (pos == std::string::npos) continue;
        pos++;

        while (pos < res->body.size()) {
            size_t bStart = res->body.find("{\"height\":", pos);
            if (bStart == std::string::npos) break;
            size_t txClose = res->body.find("]}", bStart);
            if (txClose == std::string::npos) break;
            std::string blockJson = res->body.substr(bStart, txClose - bStart + 2);
            candidateChain.push_back(parseBlockJson(blockJson));
            pos = txClose + 2;
        }

        std::lock_guard<std::mutex> lock(node.mtx);
        if (candidateChain.size() > node.chain.size() && candidateChain[0].hash == node.chain[0].hash) {
            bool allValid = true;
            for (size_t i = 1; i < candidateChain.size(); ++i) {
                if (!validateBlock(candidateChain[i], candidateChain[i - 1])) {
                    allValid = false;
                    break;
                }
            }
            if (allValid) {
                node.chain = std::move(candidateChain);
                rebuildStateFromChain();
                saveChainToDisk();
                std::cout << "[P2P SYNC] Synchronized longer chain from " << peer
                          << " -> New Height: #" << node.chain.back().height << "\n";
            }
        }
    }
}


std::atomic<uint64_t> globalHashCounter{0};

void minerWorker(uint32_t threadId, uint32_t totalThreads) {
    uint64_t nonce = threadId; // Jeder Thread startet bei seiner eigenen ID

        while (node.miningActive.load()) {
        Block candidate;
        size_t initialMempoolSize = 0;
        {
            std::lock_guard<std::mutex> lock(node.mtx);
            const Block& tip = node.chain.back();
            candidate.height = tip.height + 1;
            candidate.prevHash = tip.hash;
            candidate.minerAddress = node.minerRewardAddress;
            candidate.difficulty = node.currentDifficulty;
            candidate.transactions = node.mempool;
            initialMempoolSize = node.mempool.size();
            candidate.rewardQuants = calculateBlockReward(node.totalEmittedSupply);
        }

        std::string header = candidate.buildHeader();

        // Innere Such-Schleife: Bricht sofort ab, falls ein neuer Block oder eine neue TX eintrifft!
        while (node.miningActive.load()) {
            // Prüfen, ob eine neue TX im Mempool liegt oder ein Peer schon einen Block gefunden hat
            if (node.mempool.size() != initialMempoolSize || node.chain.back().height + 1 != candidate.height) {
                break; 
            }

            std::string powHash = memoryHardPoWHash(header, nonce);
            globalHashCounter++;

            if (meetsDifficulty(powHash, candidate.difficulty)) {
                bool broadcast = false;
                std::string blockJson;

                {
                    std::lock_guard<std::mutex> lock(node.mtx);
                    if (node.chain.back().height + 1 == candidate.height) {
                        candidate.timestamp = static_cast<uint64_t>(std::time(nullptr));
                        candidate.nonce = nonce;
                        candidate.hash = powHash;

                        node.chain.push_back(candidate);
                        node.mempool.clear();
                        rebuildStateFromChain();

                        if (node.chain.size() >= 2) {
                            uint64_t actualTime = node.chain.back().timestamp - node.chain[node.chain.size() - 2].timestamp;
                            if (actualTime < TARGET_BLOCK_TIME) {
                                uint64_t step = std::max<uint64_t>(1, node.currentDifficulty / 10);
                                node.currentDifficulty += step; // +10% schwerer
                            } else if (actualTime > TARGET_BLOCK_TIME && node.currentDifficulty > 100) {
                                uint64_t step = std::max<uint64_t>(1, node.currentDifficulty / 10);
                                node.currentDifficulty -= step; // -10% leichter
                            }
                        }
                        saveChainToDisk();

                        blockJson = candidate.toJson();
                        broadcast = true;

                        std::cout << "[BLOCK #" << candidate.height << "] Mined by Thread #" << threadId
                                  << "! TXs: " << candidate.transactions.size()
                                  << " | Reward: +" << std::fixed << std::setprecision(2)
                                  << (candidate.rewardQuants / (double)QUANTS_PER_QXC)
                                  << " QXC | Hash: " << powHash.substr(0, 16)
                                  << "... | Diff: " << candidate.difficulty << "\n";
                    }
                }

                if (broadcast) {
                    broadcastToPeers("/p2p/receive_block", blockJson);
                }
                nonce = threadId;
                break;
            } else {
                nonce += totalThreads;
            }
        }
    }
}

void printUsage(const char* progName) {
    std::cout << "Usage: " << progName << " [OPTIONS]\n\n"
              << "Modes:\n"
              << "  (default)                     Run in Node-Only mode (RPC & P2P validator, 0% mining CPU)\n"
              << "  -m, --miner-address <QX...>   Enable ASIC-resistant CPU mining to the specified QX address\n"
              << "  -t, --threads <N>             Number of CPU mining threads (default: 1)\n\n"
              << "Network, P2P & Storage Options:\n"
              << "  -b, --bind <IP>               Bind RPC/P2P interface (default: 127.0.0.1, use 0.0.0.0 for LAN/WAN)\n"
              << "  -p, --port <PORT>             Set RPC/P2P port (default: " << QUANTUMVAULT_RPC_PORT << ")\n"
              << "  -d, --data-dir <PATH>         Directory to store chain.dat, peers.dat & node.log\n"
              << "      --peer <IP:PORT>          Connect to an existing peer node (can be used multiple times)\n"
              << "      --seed <IP:PORT>          Alias for --peer (saved permanently to peers.dat)\n"
              << "      --public-ip <IP:PORT>     Announce your reachable IP:PORT to peers\n"
              << "      --log-level <LEVEL>       Set log verbosity: debug, info, warn, error (default: info)\n"
              << "  -h, --help                    Show this help message\n";
}

int main(int argc, char* argv[]) {
    uint16_t rpcPort = QUANTUMVAULT_RPC_PORT;
    std::string bindHost = "127.0.0.1";
    std::string dataDir = ".";
    uint32_t minerThreads = 1; 
    bool minerFlagProvided = false;

    for (int i = 1; i < argc; ++i) {
        std::string arg = argv[i];
        if (arg == "-h" || arg == "--help") {
            printUsage(argv[0]);
            return 0;
        } else if (arg == "-m" || arg == "--miner-address") {
            if (i + 1 >= argc) { std::cerr << "[ERROR] Missing wallet address after " << arg << "\n"; return 1; }
            node.minerRewardAddress = argv[++i];
            minerFlagProvided = true;
        } else if (arg == "-b" || arg == "--bind") {
            if (i + 1 >= argc) { std::cerr << "[ERROR] Missing IP after " << arg << "\n"; return 1; }
            bindHost = argv[++i];
        } else if (arg == "-t" || arg == "--threads") {
            if (i + 1 >= argc) { std::cerr << "[ERROR] Missing thread count after " << arg << "\n"; return 1; }
            int t = std::stoi(argv[++i]);
            unsigned int maxHw = std::thread::hardware_concurrency();
            if (t < 1) t = 1;
            if (maxHw > 0 && (unsigned int)t > maxHw) t = maxHw;
            minerThreads = static_cast<uint32_t>(t);
         // =====================================================================
        // STELLE 2: IN DER FOR-SCHLEIFE (Flag -d / --data-dir abfangen)
        // =====================================================================
        } else if (arg == "-d" || arg == "--data-dir") {
            if (i + 1 >= argc) { std::cerr << "[ERROR] Missing directory path after " << arg << "\n"; return 1; }
            dataDir = argv[++i];
        // ==================================
        } else if (arg == "-p" || arg == "--port") {
            if (i + 1 >= argc) { std::cerr << "[ERROR] Missing port after " << arg << "\n"; return 1; }
            rpcPort = static_cast<uint16_t>(std::stoi(argv[++i]));
                } else if (arg == "--seed") {
            if (i + 1 >= argc) { std::cerr << "[ERROR] Missing IP:PORT after --seed\n"; return 1; }
            node.peers.insert(argv[++i]);
        } else if (arg == "--log-level") {
            if (i + 1 >= argc) { std::cerr << "[ERROR] Missing level after --log-level\n"; return 1; }
            std::string lvl = argv[++i];
            if (lvl == "debug") CURRENT_LOG_LEVEL = LogLevel::DEBUG;
            else if (lvl == "info") CURRENT_LOG_LEVEL = LogLevel::INFO;
            else if (lvl == "warn") CURRENT_LOG_LEVEL = LogLevel::WARN;
            else if (lvl == "error") CURRENT_LOG_LEVEL = LogLevel::ERR;
        } else if (arg == "--peer") {
            if (i + 1 >= argc) { std::cerr << "[ERROR] Missing IP:PORT after --peer\n"; return 1; }
            node.peers.insert(argv[++i]);
        } else if (arg == "--public-ip") {
            if (i + 1 >= argc) { std::cerr << "[ERROR] Missing IP:PORT after --public-ip\n"; return 1; }
            node.selfEndpoint = argv[++i];
        } else {
            std::cerr << "[ERROR] Unknown flag: " << arg << "\n";
            printUsage(argv[0]);
            return 1;
        }
    }

    if (minerFlagProvided && !isValidQXAddress(node.minerRewardAddress)) {
        std::cerr << "[ERROR] Invalid QX wallet address syntax: '" << node.minerRewardAddress << "'\n";
        return 1;
    }

    std::filesystem::path dirPath(dataDir);
    if (!std::filesystem::exists(dirPath)) {
        std::filesystem::create_directories(dirPath);
    }
        CHAIN_DB_PATH = (dirPath / "chain.dat").string();
    LOG_FILE_PATH = (dirPath / "node.log").string();
    PEERS_DB_PATH = (dirPath / "peers.dat").string();
    loadPeersFromDisk();
    if (!node.peers.empty()) savePeersToDisk();

    OQS_init();

  if (loadChainFromDisk()) {
    std::cout << "[STORAGE] Loaded blockchain (" << node.chain.size() << " blocks from " << CHAIN_DB_PATH << ")\n";
} else {
    initGenesisBlock();
    saveChainToDisk();
    std::cout << "[STORAGE] Created new genesis block and saved to " << CHAIN_DB_PATH << "\n";
}


    std::cout << "==============================================================\n";
    std::cout << "   QUANTUMVAULT P2P NODE & ASIC-RESISTANT MINER (QXC NETWORK) \n";
    std::cout << "==============================================================\n";
    std::cout << "Mode      : " << (minerFlagProvided ? "FULL NODE + CPU MINER" : "NODE-ONLY (RPC & P2P VALIDATOR)") << "\n";
    std::cout << "Consensus : Memory-Hard PoW | 60s Target | Smooth Decay + Tail\n";
    std::cout << "Signatures: NIST ML-DSA-65 (Post-Quantum) | BLAKE3 | SHA3-256          \n";
    std::cout << "--------------------------------------------------------------\n";

    httplib::Server rpc;

    rpc.set_default_headers({
        {"Access-Control-Allow-Origin", "*"},
        {"Access-Control-Allow-Methods", "GET, POST, OPTIONS"},
        {"Access-Control-Allow-Headers", "Content-Type"}
    });
    rpc.Options(".*", [](const httplib::Request&, httplib::Response& res) { res.status = 204; });

        // === EMBEDDED WEB BLOCK EXPLORER (http://<node-ip>:19947/) ===
    rpc.Get("/", [](const httplib::Request&, httplib::Response& res) {
        const std::string html = R"HTML(<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>QuantumVault Explorer — QXC Network</title>
  <style>
    * { box-sizing: border-box; margin: 0; padding: 0; font-family: 'Segoe UI', system-ui, sans-serif; }
    body { background: #09090b; color: #f4f4f5; padding: 24px; max-width: 1100px; margin: 0 auto; }
    header { display: flex; justify-content: space-between; align-items: center; padding-bottom: 20px; border-bottom: 1px solid #27272a; margin-bottom: 24px; flex-wrap: wrap; gap: 12px; }
    .brand { font-size: 20px; font-weight: 700; display: flex; align-items: center; gap: 10px; }
    .dot { width: 10px; height: 10px; border-radius: 50%; background: #34d399; box-shadow: 0 0 10px #34d399; }
    .badge { font-size: 11px; padding: 4px 10px; border-radius: 999px; background: rgba(99,102,241,0.18); color: #a5b4fc; border: 1px solid rgba(99,102,241,0.35); font-family: monospace; }
    .search-bar { display: flex; gap: 8px; margin-bottom: 24px; }
    input { flex: 1; padding: 12px 14px; border-radius: 12px; background: #18181b; border: 1px solid #27272a; color: #fff; font-family: monospace; font-size: 13px; outline: none; }
    input:focus { border-color: #6366f1; }
    button { padding: 12px 20px; border-radius: 12px; border: none; background: #4f46e5; color: #fff; font-weight: 600; cursor: pointer; }
    button:hover { background: #6366f1; }
    .stats-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(170px, 1fr)); gap: 12px; margin-bottom: 24px; }
    .stat-card { background: #18181b; border: 1px solid #27272a; border-radius: 16px; padding: 16px; }
    .stat-label { font-size: 11px; color: #a1a1aa; text-transform: uppercase; letter-spacing: 0.05em; margin-bottom: 6px; }
    .stat-val { font-size: 22px; font-weight: 700; font-family: monospace; color: #e4e4e7; }
    .search-result { background: rgba(79,70,229,0.12); border: 1px solid rgba(99,102,241,0.35); border-radius: 16px; padding: 16px; margin-bottom: 24px; display: none; }
    h2 { font-size: 15px; color: #a1a1aa; text-transform: uppercase; letter-spacing: 0.05em; margin-bottom: 12px; }
    .block-card { background: #18181b; border: 1px solid #27272a; border-radius: 16px; padding: 16px; margin-bottom: 12px; }
    .block-top { display: flex; justify-content: space-between; align-items: center; margin-bottom: 10px; flex-wrap: wrap; gap: 8px; }
    .block-height { font-size: 16px; font-weight: 700; color: #818cf8; font-family: monospace; }
    .meta-row { font-size: 12px; color: #a1a1aa; font-family: monospace; margin-bottom: 4px; word-break: break-all; }
    .tx-box { margin-top: 10px; padding-top: 10px; border-top: 1px solid #27272a; }
    .tx-pill { background: #09090b; border: 1px solid #27272a; border-radius: 10px; padding: 10px; margin-top: 6px; font-family: monospace; font-size: 11px; word-break: break-all; }
  </style>
</head>
<body>
  <header>
    <div class="brand"><span class="dot"></span>QUANTUM<span style="color:#818cf8;">VAULT</span> EXPLORER</div>
    <div style="display:flex;gap:8px;flex-wrap:wrap;">
      <span class="badge">ML-DSA-65</span>
      <span class="badge">BLAKE3 PoW</span>
      <span class="badge" id="netMode">Syncing...</span>
    </div>
  </header>

  <div class="search-bar">
    <input id="addrInput" type="text" placeholder="Search QX... address OR 64-char BLAKE3 TX Hash...">
    <button onclick="lookupAddress()">Search</button>
  </div>

  <div id="addrResult" class="search-result"></div>

  <div class="stats-grid">
    <div class="stat-card"><div class="stat-label">Block Height</div><div class="stat-val" id="stHeight">-</div></div>
    <div class="stat-card"><div class="stat-label">Total Supply</div><div class="stat-val" id="stSupply">-</div></div>
    <div class="stat-card"><div class="stat-label">Hashrate</div><div class="stat-val" id="stRate">-</div></div>
    <div class="stat-card"><div class="stat-label">Difficulty</div><div class="stat-val" id="stDiff">-</div></div>
    <div class="stat-card"><div class="stat-label">P2P Peers</div><div class="stat-val" id="stPeers">-</div></div>
    <div class="stat-card"><div class="stat-label">Mempool TXs</div><div class="stat-val" id="stMempool">-</div></div>
  </div>

    <div style="display:grid;grid-template-columns:repeat(auto-fit,minmax(280px,1fr));gap:12px;margin-bottom:24px;">
    <div class="stat-card">
      <div class="stat-label">Emission &amp; Block Reward</div>
      <div style="font-size:15px;font-weight:700;font-family:monospace;color:#34d399;margin-bottom:6px;" id="stReward">Next Reward: - QXC</div>
      <div style="background:#09090b;border-radius:999px;height:8px;overflow:hidden;border:1px solid #27272a;margin-bottom:6px;">
        <div id="supplyBar" style="background:linear-gradient(90deg,#6366f1,#34d399);height:100%;width:0%;"></div>
      </div>
      <div style="font-size:11px;color:#a1a1aa;font-family:monospace;" id="stSupplyPct">0.0000% of 100,000,000 QXC Cap</div>
    </div>
    <div class="stat-card">
      <div class="stat-label">Top Holders (Rich List)</div>
      <div id="richListBox" style="font-family:monospace;font-size:11px;color:#d4d4d8;line-height:1.7;">Loading...</div>
    </div>
  </div>

  <h2>Latest Blocks (Newest First)</h2>
  <div id="blocksList">Loading blockchain...</div>

  <script>
    async function lookupAddress() {
      const q = document.getElementById('addrInput').value.trim();
      const box = document.getElementById('addrResult');
      box.style.display = 'block';

      if (q.startsWith('QX') && q.length === 42) {
        const res = await fetch('/rpc/address_details?address=' + encodeURIComponent(q));
        const data = await res.json();
        const evHtml = data.events && data.events.length > 0
          ? `<div style="margin-top:12px;border-top:1px solid rgba(255,255,255,0.1);padding-top:10px;"><div style="font-size:11px;color:#a5b4fc;margin-bottom:6px;">RECENT ON-CHAIN ACTIVITY (${data.events.length})</div>` +
            data.events.map(ev => {
              const col = ev.type === 'out' ? '#fb7185' : '#34d399';
              const pre = ev.type === 'out' ? '-' : '+';
              return `<div class="tx-pill"><strong style="color:${col};">${pre}${Number(ev.amountQXC).toFixed(4)} QXC</strong> • Block #${ev.block} • ${ev.counterparty}<br><span style="color:#818cf8;">Hash: ${ev.hash}</span></div>`;
            }).join('') + `</div>`
          : '<div style="margin-top:8px;font-size:11px;color:#a1a1aa;">No transactions or mined blocks found for this address yet.</div>';

        box.innerHTML = `
          <div style="font-size:12px;color:#a5b4fc;margin-bottom:4px;">ADDRESS OVERVIEW</div>
          <div style="font-family:monospace;font-size:13px;word-break:break-all;margin-bottom:8px;">${data.address}</div>
          <div style="font-size:18px;font-weight:700;font-family:monospace;color:#34d399;">Balance: ${Number(data.balanceQXC).toFixed(4)} QXC <span style="color:#a1a1aa;font-size:13px;">(Next Nonce: #${data.nonce})</span></div>
          ${evHtml}
        `;
      } else if (q.length === 64) {
        const res = await fetch('/rpc/tx?hash=' + encodeURIComponent(q));
        const data = await res.json();
        if (!res.ok || !data.found) {
          box.innerHTML = '<span style="color:#fb7185;">Transaction hash not found on chain or mempool.</span>';
          return;
        }
        const tx = data.tx;
        const badge = data.blockHeight !== null ? `Confirmed in Block #${data.blockHeight}` : 'Pending in Mempool';
        box.innerHTML = `
          <div style="font-size:12px;color:#34d399;font-weight:700;margin-bottom:6px;">TRANSACTION DETAILS • ${badge}</div>
          <div style="font-family:monospace;font-size:11px;word-break:break-all;color:#e4e4e7;line-height:1.6;">
            <strong>TX Hash:</strong> ${tx.txHash}<br>
            <strong>From:</strong> &nbsp;&nbsp;&nbsp;${tx.from}<br>
            <strong>To:</strong> &nbsp;&nbsp;&nbsp;&nbsp;&nbsp;${tx.to}<br>
            <strong>Amount:</strong> &nbsp;<span style="color:#34d399;">${(tx.amountQuants / 100000000).toFixed(4)} QXC</span> (+ 0.001 QXC Fee) | Nonce #${tx.nonce}
          </div>
        `;
      } else {
        box.innerHTML = '<span style="color:#fb7185;">Enter a valid 42-char QX address OR a 64-char BLAKE3 TX hash.</span>';
      }
    }

    async function loadExplorer() {
      try {
        const [stRes, chRes, rlRes] = await Promise.all([fetch('/rpc/status'), fetch('/p2p/chain'), fetch('/rpc/richlist')]);
        const st = await stRes.json();
        const chain = await chRes.json();
        const rl = await rlRes.json();

        document.getElementById('stReward').innerText = `Next Reward: ${Number(rl.nextRewardQXC).toFixed(4)} QXC`;
        document.getElementById('supplyBar').style.width = `${Math.min(100, Math.max(0.5, rl.supplyProgressPct))}%`;
        document.getElementById('stSupplyPct').innerText = `${Number(rl.supplyProgressPct).toFixed(5)}% of 100,000,000 QXC Cap`;
        document.getElementById('richListBox').innerHTML = rl.holders.length > 0
          ? rl.holders.map((h, idx) => `<div style="display:flex;justify-content:space-between;gap:8px;"><span style="cursor:pointer;color:#a5b4fc;" onclick="document.getElementById('addrInput').value='${h.address}';lookupAddress();">#${idx+1} ${h.address.slice(0,12)}...${h.address.slice(-8)}</span><strong style="color:#34d399;">${Number(h.balanceQXC).toFixed(2)} QXC</strong></div>`).join('')
          : 'No balances yet.';

        document.getElementById('netMode').innerText = `${st.network} (${st.mode})`;
        document.getElementById('stHeight').innerText = `#${st.height}`;
        document.getElementById('stSupply').innerText = `${Number(st.totalSupplyQXC).toFixed(0)} QXC`;
        document.getElementById('stRate').innerText = `${st.hashrate} H/s`;
        document.getElementById('stDiff').innerText = st.difficulty;
        document.getElementById('stPeers').innerText = st.peers;
        document.getElementById('stMempool').innerText = st.mempoolSize;

        const recent = chain.slice().reverse().slice(0, 25);
        document.getElementById('blocksList').innerHTML = recent.map(b => {
          const dateStr = new Date(b.timestamp * 1000).toLocaleString();
          const rewardQxc = (b.rewardQuants / 100000000).toFixed(2);
          const txsHtml = b.transactions && b.transactions.length > 0
            ? `<div class="tx-box"><div style="font-size:11px;color:#34d399;font-weight:600;">${b.transactions.length} Verified Post-Quantum Transaction(s)</div>` +
              b.transactions.map(tx => `<div class="tx-pill"><span style="color:#818cf8;">TX Hash: ${tx.txHash}</span><br>From: ${tx.from}<br>To: &nbsp;&nbsp;${tx.to}<br>Amount: <strong>${(tx.amountQuants / 100000000).toFixed(4)} QXC</strong> (+ 0.001 QXC Fee) | Nonce #${tx.nonce}</div>`).join('') +
              `</div>`
            : '';

          return `
            <div class="block-card">
              <div class="block-top">
                <span class="block-height">Block #${b.height}</span>
                <span style="font-size:12px;color:#a1a1aa;">${dateStr} • Reward: <strong style="color:#34d399;">+${rewardQxc} QXC</strong> • Diff: ${b.difficulty}</span>
              </div>
              <div class="meta-row">BLAKE3 Hash: <span style="color:#e4e4e7;">${b.hash}</span></div>
              <div class="meta-row">Prev Hash: &nbsp;&nbsp;${b.prevHash}</div>
              <div class="meta-row">Miner: &nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;${b.minerAddress}</div>
              ${txsHtml}
            </div>
          `;
        }).join('');
      } catch (e) {
        document.getElementById('netMode').innerText = 'Offline';
      }
    }

    loadExplorer();
    setInterval(loadExplorer, 5000);
  </script>
</body>
</html>)HTML";
        res.set_content(html, "text/html");
    });

    // === WALLET RPC ENDPOINTS ===
    rpc.Get("/rpc/status", [rpcPort](const httplib::Request&, httplib::Response& res) {
        std::lock_guard<std::mutex> lock(node.mtx);
        std::stringstream ss;
        ss << "{\"network\":\"QuantumVault Mainnet\""
           << ",\"mode\":\"" << (node.miningActive.load() ? "miner" : "node-only") << "\""
           << ",\"rpcPort\":" << rpcPort
           << ",\"peers\":" << node.peers.size()
           << ",\"height\":" << node.chain.back().height
           << ",\"difficulty\":" << node.currentDifficulty
           << ",\"hashrate\":" << node.hashrate.load()
           << ",\"mempoolSize\":" << node.mempool.size()
           << ",\"totalSupplyQXC\":" << std::fixed << std::setprecision(2)
           << (node.totalEmittedSupply / (double)QUANTS_PER_QXC) << "}";
        res.set_content(ss.str(), "application/json");
    });

        rpc.Get("/rpc/tx", [](const httplib::Request& req, httplib::Response& res) {
        std::string qHash = req.has_param("hash") ? req.get_param_value("hash") : "";
        std::lock_guard<std::mutex> lock(node.mtx);

        // Mempool durchsuchen
        for (const auto& tx : node.mempool) {
            if (tx.getHash() == qHash) {
                res.set_content("{\"found\":true,\"status\":\"Pending (Mempool)\",\"blockHeight\":null,\"tx\":" + tx.toJson() + "}", "application/json");
                return;
            }
        }
        // Bestätigte Blöcke durchsuchen
        for (const auto& b : node.chain) {
            for (const auto& tx : b.transactions) {
                if (tx.getHash() == qHash) {
                    res.set_content("{\"found\":true,\"status\":\"Confirmed\",\"blockHeight\":" + std::to_string(b.height) + ",\"tx\":" + tx.toJson() + "}", "application/json");
                    return;
                }
            }
        }
        res.status = 404;
        res.set_content("{\"found\":false,\"error\":\"Transaction hash not found.\"}", "application/json");
    });

        rpc.Get("/rpc/richlist", [](const httplib::Request&, httplib::Response& res) {
        std::lock_guard<std::mutex> lock(node.mtx);
        std::vector<std::pair<std::string, uint64_t>> list;
        for (const auto& kv : node.balances) {
            if (kv.second > 0 && isValidQXAddress(kv.first)) list.push_back(kv);
        }
        std::sort(list.begin(), list.end(), [](const auto& a, const auto& b) { return a.second > b.second; });

        uint64_t nextReward = calculateBlockReward(node.totalEmittedSupply);
        double supplyPct = (node.totalEmittedSupply / (double)INITIAL_SUPPLY_CAP) * 100.0;

        std::stringstream ss;
        ss << "{\"nextRewardQXC\":" << std::fixed << std::setprecision(4) << (nextReward / (double)QUANTS_PER_QXC)
           << ",\"supplyProgressPct\":" << std::fixed << std::setprecision(4) << supplyPct
           << ",\"holders\":[";
        size_t limit = std::min<size_t>(10, list.size());
        for (size_t i = 0; i < limit; ++i) {
            ss << "{\"address\":\"" << list[i].first << "\",\"balanceQXC\":"
               << std::fixed << std::setprecision(4) << (list[i].second / (double)QUANTS_PER_QXC) << "}"
               << (i + 1 < limit ? "," : "");
        }
        ss << "]}";
        res.set_content(ss.str(), "application/json");
    });

    rpc.Get("/rpc/address_details", [](const httplib::Request& req, httplib::Response& res) {
        std::string addr = req.has_param("address") ? req.get_param_value("address") : "";
        std::lock_guard<std::mutex> lock(node.mtx);
        uint64_t balQuants = node.balances[addr];
        uint64_t nextNonce = node.nonces.count(addr) ? node.nonces[addr] : 1;

        std::stringstream ss;
        ss << "{\"address\":\"" << addr << "\""
           << ",\"balanceQXC\":" << std::fixed << std::setprecision(4) << (balQuants / (double)QUANTS_PER_QXC)
           << ",\"nonce\":" << nextNonce
           << ",\"events\":[";

        bool first = true;
        size_t count = 0;
        for (size_t i = node.chain.size(); i > 1 && count < 40; --i) {
            const Block& b = node.chain[i - 1];
            for (const auto& tx : b.transactions) {
                if (tx.from == addr || tx.to == addr) {
                    if (!first) ss << ",";
                    first = false; count++;
                    ss << "{\"type\":\"" << (tx.from == addr ? "out" : "in") << "\""
                       << ",\"amountQXC\":" << std::fixed << std::setprecision(4) << (tx.amountQuants / (double)QUANTS_PER_QXC)
                       << ",\"counterparty\":\"" << (tx.from == addr ? tx.to : tx.from) << "\""
                       << ",\"hash\":\"" << tx.getHash() << "\",\"block\":" << b.height << "}";
                }
            }
            if (b.minerAddress == addr && b.rewardQuants > 0 && count < 40) {
                if (!first) ss << ",";
                first = false; count++;
                ss << "{\"type\":\"mine\",\"amountQXC\":" << std::fixed << std::setprecision(4) << (b.rewardQuants / (double)QUANTS_PER_QXC)
                   << ",\"counterparty\":\"Block #" << b.height << " Reward\",\"hash\":\"" << b.hash << "\",\"block\":" << b.height << "}";
            }
        }
        ss << "]}";
        res.set_content(ss.str(), "application/json");
    });

    rpc.Get("/rpc/balance", [](const httplib::Request& req, httplib::Response& res) {
        std::string addr = req.has_param("address") ? req.get_param_value("address") : "";
        std::lock_guard<std::mutex> lock(node.mtx);
        uint64_t balQuants = node.balances[addr];
        uint64_t nextNonce = node.nonces.count(addr) ? node.nonces[addr] : 1;

        std::stringstream ss;
        ss << "{\"address\":\"" << addr << "\""
           << ",\"balanceQXC\":" << std::fixed << std::setprecision(4) << (balQuants / (double)QUANTS_PER_QXC)
           << ",\"nonce\":" << nextNonce << "}";
        res.set_content(ss.str(), "application/json");
    });

    rpc.Post("/rpc/send_tx", [](const httplib::Request& req, httplib::Response& res) {
        Transaction tx;
        tx.senderPublicKeyHex = getJsonValue(req.body, "senderPublicKey");
        tx.rawTx = getJsonValue(req.body, "raw");
        tx.signatureHex = getJsonValue(req.body, "signature");
        tx.to = getJsonValue(req.body, "to");
        std::string amtStr = getJsonValue(req.body, "amount");

        size_t fPos = tx.rawTx.find("FROM:");
        size_t tPos = tx.rawTx.find("|TO:");
        size_t nPos = tx.rawTx.find("|NONCE:");
        size_t tsPos = tx.rawTx.find("|TS:");
        if (fPos == std::string::npos || tPos == std::string::npos || nPos == std::string::npos) {
            res.status = 400;
            res.set_content("{\"error\":\"Invalid transaction format.\"}", "application/json");
            return;
        }

        tx.from = tx.rawTx.substr(fPos + 5, tPos - (fPos + 5));
        tx.nonce = std::stoull(tx.rawTx.substr(nPos + 7, tsPos - (nPos + 7)));
        double amtDouble = amtStr.empty() ? 0.0 : std::stod(amtStr);
        tx.amountQuants = static_cast<uint64_t>(amtDouble * QUANTS_PER_QXC);

        if (!verifyPostQuantumTransaction(tx)) {
            res.status = 401;
            res.set_content("{\"error\":\"ML-DSA-65 signature INVALID.\"}", "application/json");
            return;
        }

        {
            std::lock_guard<std::mutex> lock(node.mtx);
            uint64_t expectedNonce = node.nonces.count(tx.from) ? node.nonces[tx.from] : 1;
            for (const auto& m : node.mempool) {
                if (m.from == tx.from && m.nonce >= expectedNonce) expectedNonce = m.nonce + 1;
                if (m.getHash() == tx.getHash()) {
                    res.status = 400;
                    res.set_content("{\"error\":\"Duplicate transaction already in mempool.\"}", "application/json");
                    return;
                }
            }
            if (tx.nonce != expectedNonce) {
                res.status = 400;
                res.set_content("{\"error\":\"Invalid nonce (expected #" + std::to_string(expectedNonce) + ").\"}", "application/json");
                return;
            }
            if (node.balances[tx.from] < (tx.amountQuants + MIN_TX_FEE_QUANTS)) {
                res.status = 400;
                res.set_content("{\"error\":\"Insufficient QXC balance.\"}", "application/json");
                return;
            }
            node.mempool.push_back(tx);
        }

        std::cout << "[MEMPOOL] Verified TX accepted: " << amtDouble << " QXC -> Broadcasting to peers...\n";
        broadcastToPeers("/p2p/receive_tx", tx.toJson());
        res.set_content("{\"ok\":true}", "application/json");
    });
    // === P2P NETWORK ENDPOINTS ===
    rpc.Post("/p2p/register", [](const httplib::Request& req, httplib::Response& res) {
        std::string peer = getJsonValue(req.body, "peer");
        if (!peer.empty()) {
            std::lock_guard<std::mutex> lock(node.mtx);
            if (node.peers.insert(peer).second) {
                savePeersToDisk();
                std::cout << "[P2P] New peer connected: " << peer << "\n";
            }
        }
        res.set_content("{\"ok\":true}", "application/json");
    });

    // P2P Peer-Exchange: Share known peers across the mesh network
    rpc.Get("/p2p/peers", [](const httplib::Request&, httplib::Response& res) {
        std::lock_guard<std::mutex> lock(node.mtx);
        std::stringstream ss;
        ss << "[";
        size_t idx = 0;
        for (const auto& p : node.peers) {
            ss << "\"" << escapeJson(p) << "\"" << (++idx < node.peers.size() ? "," : "");
        }
        ss << "]";
        res.set_content(ss.str(), "application/json");
    });

    rpc.Get("/p2p/chain", [](const httplib::Request&, httplib::Response& res) {
        std::lock_guard<std::mutex> lock(node.mtx);
        std::stringstream ss;
        ss << "[";
        for (size_t i = 0; i < node.chain.size(); ++i) {
            ss << node.chain[i].toJson() << (i + 1 < node.chain.size() ? "," : "");
        }
        ss << "]";
        res.set_content(ss.str(), "application/json");
    });

    rpc.Post("/p2p/receive_tx", [](const httplib::Request& req, httplib::Response& res) {
        Transaction tx;
        tx.from = getJsonValue(req.body, "from");
        tx.to = getJsonValue(req.body, "to");
        tx.amountQuants = std::stoull(getJsonValue(req.body, "amountQuants"));
        tx.nonce = std::stoull(getJsonValue(req.body, "nonce"));
        tx.rawTx = getJsonValue(req.body, "raw");
        tx.senderPublicKeyHex = getJsonValue(req.body, "senderPublicKey");
        tx.signatureHex = getJsonValue(req.body, "signature");

        if (!verifyPostQuantumTransaction(tx)) {
            res.status = 400;
            return;
        }

        std::lock_guard<std::mutex> lock(node.mtx);
        for (const auto& existing : node.mempool) {
            if (existing.signatureHex == tx.signatureHex) {
        res.set_content("{\"ok\":true}", "application/json");
                return;
            }
        }
        if (node.balances[tx.from] >= (tx.amountQuants + MIN_TX_FEE_QUANTS)) {
            node.mempool.push_back(tx);
            std::cout << "[P2P MEMPOOL] Received valid TX from peer: " << tx.from.substr(0, 10) << "...\n";
        }
        res.set_content("{\"ok\":true}", "application/json");
    });

    rpc.Post("/p2p/receive_block", [](const httplib::Request& req, httplib::Response& res) {
        Block incoming = parseBlockJson(req.body);
        bool accepted = false;
        bool needFullSync = false;

        {
            std::lock_guard<std::mutex> lock(node.mtx);
            const Block& tip = node.chain.back();
            if (incoming.height == tip.height + 1 && validateBlock(incoming, tip, node.totalEmittedSupply)) {
                node.chain.push_back(incoming);
                node.mempool.clear();
                rebuildStateFromChain();
                accepted = true;
                std::cout << "[P2P BLOCK #" << incoming.height << "] Accepted from peer! Hash: "
                          << incoming.hash.substr(0, 16) << "...\n";
            } else if (incoming.height > tip.height + 1) {
                needFullSync = true;
            }
        }

        if (accepted) {
            broadcastToPeers("/p2p/receive_block", req.body);
        } else if (needFullSync) {
            std::thread(syncWithPeers).detach();
        }
        res.set_content("{\"ok\":true}", "application/json");
    });

    // Initial P2P Chain Sync on startup + periodic background sync
    if (!node.peers.empty()) {
        std::cout << "[P2P] Syncing with " << node.peers.size() << " peer(s)...\n";
        syncWithPeers();
        std::thread([]() {
            while (true) {
                std::this_thread::sleep_for(std::chrono::seconds(15));
                syncWithPeers();
            }
        }).detach();
    }

    std::cout << "[RPC/P2P] Listening on http://" << bindHost << ":" << rpcPort << "\n";

    if (minerFlagProvided) {
        node.miningActive = true;

        // Hintergrund-Thread berechnet jede Sekunde die Gesamt-Hashrate aller Kerne
        std::thread([]() {
            while (node.miningActive.load()) {
                std::this_thread::sleep_for(std::chrono::seconds(1));
                node.hashrate = globalHashCounter.exchange(0);
            }
        }).detach();

        for (uint32_t t = 0; t < minerThreads; ++t) {
            std::thread(minerWorker, t, minerThreads).detach();
        }
        std::cout << "[MINER] CPU Miner ACTIVE (" << minerThreads << " thread(s)) -> Rewards to: "
                  << node.minerRewardAddress << "\n\n";
    } else {
        std::cout << "[MINER] Disabled (Node-Only mode). Pass -m <QX...> to mine.\n\n";
    }

        std::signal(SIGINT, [](int) {
        logMsg(LogLevel::WARN, "SYSTEM", "Shutdown signal (SIGINT) received. Saving state...");
        node.miningActive = false;
        nodeRunning = false;
        std::lock_guard<std::mutex> lock(node.mtx);
        saveChainToDisk();
        savePeersToDisk();
        logMsg(LogLevel::INFO, "SYSTEM", "Clean shutdown complete.");
        std::exit(0);
    });
    std::signal(SIGTERM, [](int) {
        logMsg(LogLevel::WARN, "SYSTEM", "Termination signal (SIGTERM) received. Saving state...");
        node.miningActive = false;
        nodeRunning = false;
        std::lock_guard<std::mutex> lock(node.mtx);
        saveChainToDisk();
        savePeersToDisk();
        logMsg(LogLevel::INFO, "SYSTEM", "Clean shutdown complete.");
        std::exit(0);
    });

    logMsg(LogLevel::INFO, "RPC/P2P", "Node daemon started on http://" + bindHost + ":" + std::to_string(rpcPort) + " (Log: " + LOG_FILE_PATH + ")");
    rpc.listen(bindHost, rpcPort);

    OQS_destroy();
    return 0;
}











