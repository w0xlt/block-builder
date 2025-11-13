#pragma once
#include <array>
#include <cstdint>
#include <vector>
#include <string>
#include <stdexcept>
#include <algorithm>

#include <nlohmann/json.hpp>
#include <sha256mini/sha256.h>  // from consolidated_sha.txt

namespace blk {

using Bytes = std::vector<uint8_t>;
using Hash32 = std::array<uint8_t, 32>; // little-endian internal order

// --- tiny hex helpers ---
static inline int hexval(unsigned char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return 10 + (c - 'a');
    if (c >= 'A' && c <= 'F') return 10 + (c - 'A');
    return -1;
}

static inline Bytes ParseHex(const std::string& s) {
    if (s.size() % 2) throw std::invalid_argument("hex length must be even");
    Bytes out; out.reserve(s.size()/2);
    for (size_t i = 0; i < s.size(); i += 2) {
        int hi = hexval((unsigned char)s[i]);
        int lo = hexval((unsigned char)s[i+1]);
        if (hi < 0 || lo < 0) throw std::invalid_argument("invalid hex");
        out.push_back(uint8_t((hi << 4) | lo));
    }
    return out;
}

static inline Hash32 ToArray32LE(const Bytes& v) {
    if (v.size() != 32) throw std::invalid_argument("expected 32 bytes");
    Hash32 h{};
    std::copy(v.begin(), v.end(), h.begin());
    return h;
}

static inline Hash32 ReverseBEHexToLE(const std::string& be_hex32) {
    Bytes be = ParseHex(be_hex32);
    if (be.size() != 32) throw std::invalid_argument("hash hex not 32 bytes");
    std::reverse(be.begin(), be.end()); // convert RPC big-endian display -> internal little-endian
    return ToArray32LE(be);
}

// --- double-SHA256 using consolidated_sha.txt (sha256mini) ---
static inline void Sha256Once(const uint8_t* data, size_t len, uint8_t out[32]) {
    sha256mini::SHA256 s; s.Update(data, len); s.Final(out);
}
static inline void Sha256d(const uint8_t* data, size_t len, uint8_t out[32]) {
    uint8_t tmp[32];
    Sha256Once(data, len, tmp);
    Sha256Once(tmp, 32, out);
}

// Compute txid (little-endian) from raw serialized tx bytes
static inline Hash32 TxidFromRaw(const Bytes& raw_tx) {
    Hash32 h{};
    Sha256d(raw_tx.data(), raw_tx.size(), h.data());
    return h; // already little-endian bytes
}

// Merkle over little-endian leaf hashes. Duplicate last if odd. Parent = SHA256d(left||right).
static inline Hash32 ComputeMerkleRoot(std::vector<Hash32> leaves) {
    if (leaves.empty()) throw std::runtime_error("no leaves for merkle");
    while (leaves.size() > 1) {
        if (leaves.size() & 1) leaves.push_back(leaves.back());
        std::vector<Hash32> next;
        next.reserve(leaves.size() / 2);
        for (size_t i = 0; i < leaves.size(); i += 2) {
            uint8_t buf[64];
            std::memcpy(buf,      leaves[i].data(),     32);
            std::memcpy(buf + 32, leaves[i+1].data(),   32);
            Hash32 parent{};
            Sha256d(buf, 64, parent.data());
            next.push_back(parent);
        }
        leaves.swap(next);
    }
    return leaves[0]; // little-endian
}

// Build header merkle root: coinbase (raw) + txids from GBT (non-witness txid field!)
static inline Hash32 ComputeHeaderMerkleRoot(const Bytes& coinbase_raw, const nlohmann::json& gbt) {
    std::vector<Hash32> leaves;
    leaves.reserve(1 + (gbt.contains("transactions") ? gbt["transactions"].size() : 0));
    // leaf[0] = txid(coinbase)
    leaves.push_back(TxidFromRaw(coinbase_raw));
    // then all template txids, in the order given
    if (gbt.contains("transactions")) {
        for (const auto& tx : gbt["transactions"]) {
            const std::string txid_hex = tx.at("txid").get<std::string>(); // NOT "hash" (wtxid)!
            leaves.push_back(ReverseBEHexToLE(txid_hex));
        }
    }
    return ComputeMerkleRoot(std::move(leaves));
}

} // namespace blk
