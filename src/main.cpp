#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <iostream>
#include <sstream>
#include <string>
#include <vector>
#include <array>
#include <optional>
#include <algorithm>

#include <cpr/cpr.h>
#include <nlohmann/json.hpp>

// Local SHA256 mini (same include path you used)
#include "sha256mini/sha256.h"  // from external/sha256mini/include

using json = nlohmann::json;
using u8  = uint8_t;
using u32 = uint32_t;
using u64 = uint64_t;

/* ---------- Hex & little-endian helpers ---------- */

static std::string hex_encode(const std::vector<u8>& v) {
    static const char* k = "0123456789abcdef";
    std::string s; s.reserve(v.size()*2);
    for (u8 b : v) { s.push_back(k[b>>4]); s.push_back(k[b&0xF]); }
    return s;
}
static std::vector<u8> hex_decode(const std::string& h) {
    auto nyb = [](char c)->int{
        if (c>='0'&&c<='9') return c-'0';
        if (c>='a'&&c<='f') return c-'a'+10;
        if (c>='A'&&c<='F') return c-'A'+10;
        return -1;
    };
    if (h.size()%2) throw std::runtime_error("hex odd length");
    std::vector<u8> out; out.reserve(h.size()/2);
    for (size_t i=0;i<h.size();i+=2) {
        int hi=nyb(h[i]), lo=nyb(h[i+1]);
        if (hi<0||lo<0) throw std::runtime_error("hex invalid");
        out.push_back(u8((hi<<4)|lo));
    }
    return out;
}
static std::string hex_rev(const std::array<u8,32>& h_le) {
    // print in RPC style: big-endian hex of a little-endian 32B
    static const char* k = "0123456789abcdef";
    std::string s; s.reserve(64);
    for (int i=31;i>=0;--i) { u8 b=h_le[i]; s.push_back(k[b>>4]); s.push_back(k[b&0xF]); }
    return s;
}
static std::array<u8,32> be_to_le32(const std::array<u8,32>& in_be) {
    std::array<u8,32> out{}; for (int i=0;i<32;++i) out[i]=in_be[31-i]; return out;
}
static std::array<u8,32> hex256_le(const std::string& hex_be) {
    // RPC 32-byte hex -> internal little-endian 32B
    auto v = hex_decode(hex_be);
    if (v.size()!=32) throw std::runtime_error("hex256_le expects 32 bytes");
    std::array<u8,32> a{}; for (int i=0;i<32;++i) a[i]=v[31-i]; return a;
}

/* ---------- I/O primitives ---------- */

static void write_u32_le(std::vector<u8>& out, u32 v) {
    out.push_back(u8(v)); out.push_back(u8(v>>8)); out.push_back(u8(v>>16)); out.push_back(u8(v>>24));
}
static void write_u64_le(std::vector<u8>& out, u64 v) {
    for (int i=0;i<8;++i) out.push_back(u8(v>>(8*i)));
}
static void write_varint(std::vector<u8>& out, uint64_t v) {
    if (v < 0xFD) { out.push_back(u8(v)); }
    else if (v <= 0xFFFF) { out.push_back(0xFD); out.push_back(u8(v)); out.push_back(u8(v>>8)); }
    else if (v <= 0xFFFFFFFFULL) { out.push_back(0xFE); write_u32_le(out, u32(v)); }
    else { out.push_back(0xFF); write_u64_le(out, v); }
}
static void append_data(std::vector<u8>& out, const std::vector<u8>& data) { out.insert(out.end(), data.begin(), data.end()); }

static u32 parse_bits_u32(const std::string& bits_hex_be) {
    auto v = hex_decode(bits_hex_be);
    if (v.size()!=4) throw std::runtime_error("bits must be 4 bytes");
    u32 x = (u32)v[0] | (u32(v[1])<<8) | (u32(v[2])<<16) | (u32(v[3])<<24); // store canonical value
    return x; // will be written back as LE bytes in header
}

/* ---------- SHA256d ---------- */

static std::array<u8,32> sha256d(const std::vector<u8>& data) {
    auto h1 = sha256mini::SHA256::Hash(data.data(), data.size());
    auto h2 = sha256mini::SHA256::Hash(h1.data(), h1.size());
    return h2; // "hash bytes" order (BE-oriented digest bytes)
}
static std::array<u8,32> sha256d(const u8* p, size_t n) {
    auto h1 = sha256mini::SHA256::Hash(p, n);
    auto h2 = sha256mini::SHA256::Hash(h1.data(), h1.size());
    return h2;
}

/* ---------- Script helpers ---------- */

static std::vector<u8> script_push_data(const std::vector<u8>& data) {
    std::vector<u8> s; size_t n = data.size();
    if (n == 0) { s.push_back(0x00); }                       // OP_0
    else if (n < 0x4c) { s.push_back(u8(n)); append_data(s, data); }
    else if (n <= 0xff) { s.push_back(0x4c); s.push_back(u8(n)); append_data(s, data); }
    else if (n <= 0xffff) { s.push_back(0x4d); s.push_back(u8(n)); s.push_back(u8(n>>8)); append_data(s, data); }
    else { s.push_back(0x4e); s.push_back(u8(n)); s.push_back(u8(n>>8)); s.push_back(u8(n>>16)); s.push_back(u8(n>>24)); append_data(s, data); }
    return s;
}
// Minimal positive CScriptNum encoding
static std::vector<u8> encode_scriptnum(int64_t v) {
    if (v == 0) return {}; // encoded as OP_0 by caller
    std::vector<u8> r; bool neg = v < 0; uint64_t av = neg ? uint64_t(-v) : uint64_t(v);
    while (av) { r.push_back(u8(av & 0xff)); av >>= 8; }
    if (r.back() & 0x80) r.push_back(neg ? 0x80 : 0x00);
    else if (neg) r.back() |= 0x80;
    return r;
}

/* ---------- Simple varint/reader for stripping witness ---------- */

static u32 read_u32_le(const std::vector<u8>& v, size_t& p) {
    if (p+4 > v.size()) throw std::runtime_error("read_u32_le OOB");
    u32 x = (u32)v[p] | (u32(v[p+1])<<8) | (u32(v[p+2])<<16) | (u32(v[p+3])<<24);
    p += 4; return x;
}
static u64 read_u64_le(const std::vector<u8>& v, size_t& p) {
    if (p+8 > v.size()) throw std::runtime_error("read_u64_le OOB");
    u64 x = 0; for (int i=0;i<8;++i) x |= (u64)v[p+i] << (8*i); p += 8; return x;
}
static uint64_t read_varint(const std::vector<u8>& v, size_t& p) {
    if (p >= v.size()) throw std::runtime_error("read_varint OOB");
    u8 ch = v[p++];
    if (ch < 0xFD) return ch;
    if (ch == 0xFD) {
        if (p+2 > v.size()) throw std::runtime_error("varint 0xFD OOB");
        uint64_t x = (uint64_t)v[p] | ((uint64_t)v[p+1] << 8); p += 2; return x;
    } else if (ch == 0xFE) {
        if (p+4 > v.size()) throw std::runtime_error("varint 0xFE OOB");
        uint64_t x = (uint64_t)v[p] | ((uint64_t)v[p+1] << 8) | ((uint64_t)v[p+2] << 16) | ((uint64_t)v[p+3] << 24); p += 4; return x;
    } else {
        return read_u64_le(v, p);
    }
}

/* Strip witness from a raw tx serialization and return the no-witness bytes. */
static std::vector<u8> strip_witness_bytes(const std::vector<u8>& tx) {
    size_t p = 0;
    if (tx.size() < 4) throw std::runtime_error("tx too short");
    // version
    u32 version = read_u32_le(tx, p);

    bool has_witness = false;
    if (p+2 <= tx.size() && tx[p] == 0x00 && tx[p+1] == 0x01) { has_witness = true; p += 2; }

    std::vector<u8> out;
    write_u32_le(out, version);

    // vin
    uint64_t vin_cnt = read_varint(tx, p);
    write_varint(out, vin_cnt);
    for (uint64_t i=0; i<vin_cnt; ++i) {
        if (p+32+4 > tx.size()) throw std::runtime_error("vin prevout OOB");
        out.insert(out.end(), tx.begin()+p, tx.begin()+p+32+4); // prevhash (32) + index (4)
        p += 36;
        uint64_t script_len = read_varint(tx, p);
        write_varint(out, script_len);
        if (p+script_len > tx.size()) throw std::runtime_error("vin script OOB");
        out.insert(out.end(), tx.begin()+p, tx.begin()+p+script_len); p += script_len;
        if (p+4 > tx.size()) throw std::runtime_error("vin sequence OOB");
        out.insert(out.end(), tx.begin()+p, tx.begin()+p+4); p += 4;
    }

    // vout
    uint64_t vout_cnt = read_varint(tx, p);
    write_varint(out, vout_cnt);
    for (uint64_t i=0; i<vout_cnt; ++i) {
        if (p+8 > tx.size()) throw std::runtime_error("vout value OOB");
        out.insert(out.end(), tx.begin()+p, tx.begin()+p+8); p += 8;
        uint64_t pk_len = read_varint(tx, p);
        write_varint(out, pk_len);
        if (p+pk_len > tx.size()) throw std::runtime_error("vout script OOB");
        out.insert(out.end(), tx.begin()+p, tx.begin()+p+pk_len); p += pk_len;
    }

    // witnesses (skip)
    if (has_witness) {
        for (uint64_t i=0; i<vin_cnt; ++i) {
            uint64_t n_items = read_varint(tx, p);
            for (uint64_t j=0; j<n_items; ++j) {
                uint64_t sz = read_varint(tx, p);
                if (p+sz > tx.size()) throw std::runtime_error("witness item OOB");
                p += sz; // skip
            }
        }
    }

    // locktime
    if (p+4 != tx.size() && p+4 <= tx.size()) {
        // tolerate trailing padding only if exactly 4 remain afterwards
    }
    if (p+4 > tx.size()) throw std::runtime_error("locktime OOB");
    out.insert(out.end(), tx.begin()+p, tx.begin()+p+4); p += 4;

    if (p != tx.size()) throw std::runtime_error("unexpected trailing bytes in tx");
    return out;
}

/* ---------- TX, coinbase, merkle ---------- */

struct WitnessItem { std::vector<u8> data; };
struct TxIn {
    std::array<u8,32> prev_hash{}; u32 prev_index{0xffffffff}; std::vector<u8> scriptSig; u32 sequence{0xffffffff};
};
struct TxOut {
    int64_t value{0}; std::vector<u8> scriptPubKey;
};
struct Tx {
    int32_t version{2};
    std::vector<TxIn> vin;
    std::vector<TxOut> vout;
    std::vector<std::vector<WitnessItem>> witness; // size == vin.size()
    u32 lock_time{0};

    bool has_witness() const { for (const auto& w : witness) if (!w.empty()) return true; return false; }

    std::vector<u8> serialize(bool with_witness) const {
        std::vector<u8> out;
        write_u32_le(out, u32(version));
        bool ww = with_witness && has_witness();
        if (ww) { out.push_back(0x00); out.push_back(0x01); }
        // vin
        write_varint(out, vin.size());
        for (const auto& in : vin) {
            out.insert(out.end(), in.prev_hash.begin(), in.prev_hash.end());
            write_u32_le(out, in.prev_index);
            write_varint(out, in.scriptSig.size());
            append_data(out, in.scriptSig);
            write_u32_le(out, in.sequence);
        }
        // vout
        write_varint(out, vout.size());
        for (const auto& o : vout) {
            for (int i=0;i<8;++i) out.push_back(u8((uint64_t)o.value >> (8*i)));
            write_varint(out, o.scriptPubKey.size());
            append_data(out, o.scriptPubKey);
        }
        // witness
        if (ww) {
            for (const auto& w : witness) {
                write_varint(out, w.size());
                for (const auto& item : w) {
                    write_varint(out, item.data.size());
                    append_data(out, item.data);
                }
            }
        }
        write_u32_le(out, lock_time);
        return out;
    }
};

static Tx build_coinbase(const json& tpl, const std::vector<u8>& payout_script, bool want_segwit_commitment) {
    int64_t coinbase_value = tpl.at("coinbasevalue").get<int64_t>();
    int32_t height = tpl.at("height").get<int32_t>();

    Tx cb; cb.version = 1; cb.vin.resize(1);
    cb.vin[0].prev_hash.fill(0); cb.vin[0].prev_index = 0xffffffffu; cb.vin[0].sequence = 0xffffffffu;

    // scriptSig = [CScriptNum(height)] [coinbaseaux flags?] [extranonce 8 zero bytes]
    std::vector<u8> ss;
    auto hbytes = encode_scriptnum(height);
    auto hpush  = script_push_data(hbytes);
    ss.insert(ss.end(), hpush.begin(), hpush.end());
    if (tpl.contains("coinbaseaux") && tpl["coinbaseaux"].contains("flags")) {
        auto flags = hex_decode(tpl["coinbaseaux"]["flags"].get<std::string>());
        auto fpush = script_push_data(flags);
        ss.insert(ss.end(), fpush.begin(), fpush.end());
    }
    std::vector<u8> extranonce(8, 0);
    auto epush = script_push_data(extranonce); ss.insert(ss.end(), epush.begin(), epush.end());
    cb.vin[0].scriptSig = std::move(ss);

    // outputs
    cb.vout.clear();
    cb.vout.push_back(TxOut{coinbase_value, payout_script});
    if (want_segwit_commitment) {
        std::vector<u8> commit_script;
        if (tpl.contains("default_witness_commitment")) {
            commit_script = hex_decode(tpl["default_witness_commitment"].get<std::string>());
        }
        cb.vout.push_back(TxOut{0, commit_script});
        cb.witness.resize(1);
        cb.witness[0].push_back(WitnessItem{std::vector<u8>(32, 0)}); // reserved nonce
    }
    return cb;
}

/* LE-in/LE-out merkle, same convention used for other fields here. */
static std::array<u8,32> merkle_root_le(std::vector<std::array<u8,32>> hashes_le) {
    if (hashes_le.empty()) { std::array<u8,32> z{}; z.fill(0); return z; }
    while (hashes_le.size() > 1) {
        std::vector<std::array<u8,32>> next;
        next.reserve((hashes_le.size()+1)/2);
        for (size_t i=0;i<hashes_le.size(); i+=2) {
            const auto& L = hashes_le[i];
            const auto& R = (i+1 < hashes_le.size()) ? hashes_le[i+1] : hashes_le[i];
            std::vector<u8> cat; cat.reserve(64);
            cat.insert(cat.end(), L.begin(), L.end());
            cat.insert(cat.end(), R.begin(), R.end());
            auto d = sha256d(cat);
            std::array<u8,32> le{}; for (int k=0;k<32;++k) le[k] = d[31-k];
            next.push_back(le);
        }
        hashes_le.swap(next);
    }
    return hashes_le[0];
}

/* ---------- Block container ---------- */

struct Block {
    int32_t version{0};
    std::array<u8,32> prev{};   // LE
    std::array<u8,32> merkle{}; // LE
    u32 time{0};
    u32 bits{0};
    u32 nonce{0};
    std::vector<std::vector<u8>> txs;

    std::vector<u8> serialize() const {
        std::vector<u8> out;
        write_u32_le(out, u32(version));
        out.insert(out.end(), prev.begin(), prev.end());
        out.insert(out.end(), merkle.begin(), merkle.end());
        write_u32_le(out, time);
        write_u32_le(out, bits);
        write_u32_le(out, nonce);
        write_varint(out, txs.size());
        for (const auto& t : txs) append_data(out, t);
        return out;
    }
};

/* ---------- RPC ---------- */

struct Rpc {
    std::string url, user, pass;
    json call(const std::string& method, const json& params) {
        json req = { {"jsonrpc","1.0"}, {"id","blkprop"}, {"method",method}, {"params",params} };
        auto res = cpr::Post(cpr::Url{url},
                             cpr::Authentication{user, pass, cpr::AuthMode::BASIC},
                             cpr::Body{req.dump()},
                             cpr::Header{{"Content-Type","text/plain"}});
        if (res.error) { std::ostringstream oss; oss << "RPC HTTP error: " << res.error.message; throw std::runtime_error(oss.str()); }
        if (res.status_code != 200) { std::ostringstream oss; oss << "RPC status " << res.status_code << ": " << res.text; throw std::runtime_error(oss.str()); }
        json resp = json::parse(res.text);
        if (!resp["error"].is_null()) { std::ostringstream oss; oss << "RPC error: " << resp["error"].dump(); throw std::runtime_error(oss.str()); }
        return resp["result"];
    }
};

static std::string read_cookie(const std::string& datadir) {
    std::string path = datadir + "/.cookie";
    std::ifstream f(path);
    if (!f) throw std::runtime_error("Cannot open cookie: " + path);
    std::string s; std::getline(f, s);
    if (s.empty()) throw std::runtime_error("Empty cookie file");
    return s;
}
static bool contains_rule(const json& tpl, const std::string& rule) {
    if (!tpl.contains("rules")) return false;
    for (const auto& r : tpl["rules"]) if (r.get<std::string>() == rule) return true;
    return false;
}

/* ---------- UI / CLI ---------- */

static std::string usage() {
    return
R"(Usage: blk_proposal [--rpc URL] [--datadir PATH] [--payout-script HEX]

Connects to Bitcoin Core via cookie auth and:
  1) fetches getblocktemplate (template mode),
  2) assembles a block (coinbase+witness commitment if segwit),
  3) validates it using getblocktemplate (proposal mode).

Options:
  --rpc URL            RPC endpoint (default http://127.0.0.1:8332)
  --datadir PATH       Bitcoin datadir for .cookie (default ~/.bitcoin)
  --payout-script HEX  scriptPubKey (hex) to receive the coinbase (default OP_TRUE).
)";
}

/* ---------- Main ---------- */

int main(int argc, char** argv) {
    try {
        std::string rpc_url = "http://127.0.0.1:8332";
        std::string datadir;
#ifdef _WIN32
        char* appdata = std::getenv("APPDATA");
        datadir = appdata ? std::string(appdata) + "\\Bitcoin" : ".";
#else
        char* home = std::getenv("HOME");
        datadir = home ? std::string(home) + "/.bitcoin" : ".";
#endif
        std::vector<u8> payout_script = {0x51}; // OP_TRUE by default

        for (int i=1;i<argc;++i) {
            std::string arg = argv[i];
            if (arg == "--help" || arg == "-h") { std::cout << usage(); return 0; }
            else if (arg == "--rpc" && i+1<argc) { rpc_url = argv[++i]; }
            else if (arg == "--datadir" && i+1<argc) { datadir = argv[++i]; }
            else if (arg == "--payout-script" && i+1<argc) { payout_script = hex_decode(argv[++i]); }
            else { std::cerr << "Unknown or incomplete option: " << arg << "\n" << usage(); return 1; }
        }

        // Cookie auth (same approach as your file) :contentReference[oaicite:2]{index=2}
        std::string cookie = read_cookie(datadir);
        auto pos = cookie.find(':');
        if (pos == std::string::npos) throw std::runtime_error("bad cookie content");
        std::string user = cookie.substr(0, pos);
        std::string pass = cookie.substr(pos+1);

        Rpc rpc{rpc_url, user, pass};

        // 1) getblocktemplate (template mode with segwit rule) :contentReference[oaicite:3]{index=3}
        json gbt = rpc.call("getblocktemplate", json::array({ json::object({ {"rules", json::array({"segwit"})} }) }));

        // 2) Build coinbase
        bool segwit_active = contains_rule(gbt, "segwit") || gbt.contains("default_witness_commitment");
        Tx coinbase = build_coinbase(gbt, payout_script, segwit_active);  // :contentReference[oaicite:4]{index=4}

        // Collect non-coinbase tx bytes (in template order)
        std::vector<std::vector<u8>> non_cb_txs;
        non_cb_txs.reserve(gbt["transactions"].size());
        for (const auto& t : gbt["transactions"]) {
            non_cb_txs.push_back(hex_decode(t.at("data").get<std::string>())); // bytes we will actually include
        }

        /* --- Compute witness commitment (robust): wtxids from GBT "hash" if present, else from bytes --- */
        std::vector<std::array<u8,32>> wtxids_le;
        if (segwit_active) {
            wtxids_le.reserve(1 + non_cb_txs.size());
            std::array<u8,32> z{}; z.fill(0); wtxids_le.push_back(z); // coinbase wtxid = 0^32
            size_t i = 0;
            for (const auto& t : gbt["transactions"]) {
                if (t.contains("hash")) {
                    wtxids_le.push_back(hex256_le(t.at("hash").get<std::string>())); // wtxid from GBT (BE -> LE)
                } else {
                    // fallback: hash the bytes we include; if tx has no witness, this equals txid
                    auto d = sha256d(non_cb_txs[i]);
                    wtxids_le.push_back(be_to_le32(d));
                }
                ++i;
            }
            auto wmr_le = merkle_root_le(wtxids_le);
            std::vector<u8> nonce32(32, 0);
            // BIP141 commitment = dSHA256( wmr (LE bytes) || nonce32 ) -> OP_RETURN 0xaa21a9ed <32B>
            std::vector<u8> buf; buf.reserve(64);
            buf.insert(buf.end(), wmr_le.begin(), wmr_le.end());
            buf.insert(buf.end(), nonce32.begin(), nonce32.end());
            auto com = sha256d(buf);
            std::vector<u8> commit_script;
            commit_script.reserve(38); commit_script.push_back(0x6a); commit_script.push_back(0x24);
            commit_script.insert(commit_script.end(), {0xaa,0x21,0xa9,0xed});
            commit_script.insert(commit_script.end(), com.begin(), com.end());
            if (coinbase.vout.size() >= 2) coinbase.vout[1].scriptPubKey = commit_script;
            else coinbase.vout.push_back(TxOut{0, commit_script});
            if (coinbase.witness.size() != 1 || coinbase.witness[0].empty())
                coinbase.witness = { { WitnessItem{nonce32} } };
        }

        // 2b) Build tx list to serialize: coinbase (with witness) + template txs
        std::vector<std::vector<u8>> txs_bytes;
        txs_bytes.reserve(1 + non_cb_txs.size());
        auto cb_ser_with   = coinbase.serialize(true);
        txs_bytes.push_back(cb_ser_with);
        for (const auto& txb : non_cb_txs) txs_bytes.push_back(txb);

        /* --- FIX BY CONSTRUCTION: compute txids (LE) from the actual bytes we will serialize --- */
        std::vector<std::array<u8,32>> txids_from_bytes_le; txids_from_bytes_le.reserve(txs_bytes.size());
        for (size_t i=0;i<txs_bytes.size();++i) {
            const auto& raw = txs_bytes[i];
            auto base = strip_witness_bytes(raw);                 // remove marker/flag + witnesses if present
            auto d = sha256d(base);                               // double SHA256
            txids_from_bytes_le.push_back(be_to_le32(d));         // internal LE
        }

        /* --- (Checklist) Also compute txids (LE) using the GBT "txid" field for comparison --- */
        std::vector<std::array<u8,32>> txids_from_gbt_le; txids_from_gbt_le.reserve(txs_bytes.size());
        // coinbase (we don't have a GBT-provided txid) -> use our computed coinbase
        txids_from_gbt_le.push_back(txids_from_bytes_le[0]);
        for (const auto& t : gbt["transactions"]) {
            if (!t.contains("txid")) { std::cerr << "GBT missing 'txid' for a transaction; skipping comparison.\n"; break; }
            txids_from_gbt_le.push_back(hex256_le(t.at("txid").get<std::string>()));
        }

        /* --- Merkle roots (LE) both ways --- */
        auto mroot_from_bytes_le = merkle_root_le(txids_from_bytes_le);
        auto mroot_from_gbt_le   = merkle_root_le(txids_from_gbt_le);

        /* --- Minimal checklist diagnostics (all prints go to stderr) --- */
        std::cerr << "[dbg] coinbase txid = " << hex_rev(txids_from_bytes_le[0]) << "\n";
        // Per-tx comparison: GBT txid vs computed-from-bytes
        for (size_t i=1; i<txids_from_bytes_le.size(); ++i) {
            std::string gbt_hex = (i-1 < gbt["transactions"].size() && gbt["transactions"][i-1].contains("txid"))
                                    ? gbt["transactions"][i-1]["txid"].get<std::string>() : "<n/a>";
            std::cerr << "[dbg] tx["<< (i-1) << "] gbt.txid=" << gbt_hex
                      << "  computed=" << hex_rev(txids_from_bytes_le[i]) << "\n";
        }
        std::cerr << "[dbg] mroot(from-bytes) = " << hex_rev(mroot_from_bytes_le) << "\n";
        std::cerr << "[dbg] mroot(from-gbt  ) = " << hex_rev(mroot_from_gbt_le)   << "\n";

        // 3) Build header using the root computed from the bytes (the authoritative one)
        Block blk;
        blk.version = gbt.at("version").get<int32_t>();
        blk.prev    = hex256_le(gbt.at("previousblockhash").get<std::string>()); // LE for header
        blk.merkle  = mroot_from_bytes_le;                                       // LE for header
        blk.time    = gbt.at("curtime").get<uint32_t>();
        blk.bits    = parse_bits_u32(gbt.at("bits").get<std::string>());
        blk.nonce   = 0;
        blk.txs     = txs_bytes;

        std::cerr << "[dbg] header prev="   << hex_rev(blk.prev)
                  << " merkle="             << hex_rev(blk.merkle)
                  << " time="               << blk.time
                  << " bits=0x"             << std::hex << blk.bits << std::dec
                  << " nonce="              << blk.nonce
                  << " txs="                << blk.txs.size() << "\n";

        // Serialize full block and propose
        auto blk_bytes = blk.serialize();
        std::string blk_hex = hex_encode(blk_bytes);

        json proposal = json::object({ {"mode","proposal"}, {"data", blk_hex} });
        json res = rpc.call("getblocktemplate", json::array({ proposal }));
        if (res.is_null()) {
            std::cout << "Block proposal: ACCEPTED (null result)\n";
        } else {
            std::cout << "Block proposal returned: " << res.dump() << "\n";
        }
        return 0;
    } catch (const std::exception& e) {
        std::cerr << "Fatal: " << e.what() << "\n";
        return 1;
    }
}
