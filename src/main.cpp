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

// Local SHA256 (from consolidated_sha)
#include "sha256mini/sha256.h"

#include "merkle.hpp"

using json = nlohmann::json;

using u8  = uint8_t;
using u32 = uint32_t;
using u64 = uint64_t;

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
static void append_hex(std::vector<u8>& out, const std::string& hex) { auto v = hex_decode(hex); append_data(out, v); }

static std::vector<u8> script_push_data(const std::vector<u8>& data) {
    std::vector<u8> s;
    size_t n = data.size();
    if (n == 0) {
        s.push_back(0x00); // OP_0
    } else if (n < 0x4c) {
        s.push_back(u8(n));
        s.insert(s.end(), data.begin(), data.end());
    } else if (n <= 0xff) {
        s.push_back(0x4c); // OP_PUSHDATA1
        s.push_back(u8(n));
        s.insert(s.end(), data.begin(), data.end());
    } else if (n <= 0xffff) {
        s.push_back(0x4d); // OP_PUSHDATA2
        s.push_back(u8(n));
        s.push_back(u8(n>>8));
        s.insert(s.end(), data.begin(), data.end());
    } else {
        s.push_back(0x4e); // OP_PUSHDATA4
        s.push_back(u8(n));
        s.push_back(u8(n>>8));
        s.push_back(u8(n>>16));
        s.push_back(u8(n>>24));
        s.insert(s.end(), data.begin(), data.end());
    }
    return s;
}

// Minimal positive CScriptNum encoding (little-endian, minimal, no sign for positives)
static std::vector<u8> encode_scriptnum(int64_t v) {
    if (v == 0) return {}; // encoded as OP_0 by caller
    std::vector<u8> r;
    bool neg = v < 0;
    uint64_t av = neg ? uint64_t(-v) : uint64_t(v);
    while (av) {
        r.push_back(u8(av & 0xff));
        av >>= 8;
    }
    if (r.back() & 0x80) r.push_back(neg ? 0x80 : 0x00);
    else if (neg) r.back() |= 0x80;
    return r;
}

static std::array<u8,32> sha256d(const std::vector<u8>& data) {
    auto h1 = sha256mini::SHA256::Hash(data.data(), data.size());
    auto h2 = sha256mini::SHA256::Hash(h1.data(), h1.size());
    return h2;
}
static std::array<u8,32> sha256d(const u8* p, size_t n) {
    auto h1 = sha256mini::SHA256::Hash(p, n);
    auto h2 = sha256mini::SHA256::Hash(h1.data(), h1.size());
    return h2;
}
static std::string hex_rev(const std::array<u8,32>& h) {
    std::string s; s.reserve(64);
    static const char* k = "0123456789abcdef";
    for (int i=31;i>=0;--i) { u8 b=h[i]; s.push_back(k[b>>4]); s.push_back(k[b&0xF]); }
    return s;
}

struct TxIn {
    std::array<u8,32> prev_hash{}; // all zeros for coinbase
    u32 prev_index{0xffffffff};
    std::vector<u8> scriptSig;
    u32 sequence{0xffffffff};
};
struct TxOut {
    int64_t value{0};
    std::vector<u8> scriptPubKey;
};

struct WitnessItem { std::vector<u8> data; };
struct Tx {
    int32_t version{2};
    std::vector<TxIn> vin;
    std::vector<TxOut> vout;
    std::vector<std::vector<WitnessItem>> witness; // size == vin.size(); empty if no witness
    u32 lock_time{0};

    bool has_witness() const {
        for (const auto& w : witness) if (!w.empty()) return true;
        return false;
    }
    std::vector<u8> serialize(bool with_witness) const {
        std::vector<u8> out;
        write_u32_le(out, u32(version));
        bool ww = with_witness && has_witness();
        if (ww) { out.push_back(0x00); out.push_back(0x01); }
        write_varint(out, vin.size());
        for (const auto& in : vin) {
            out.insert(out.end(), in.prev_hash.begin(), in.prev_hash.end());
            write_u32_le(out, in.prev_index);
            write_varint(out, in.scriptSig.size());
            append_data(out, in.scriptSig);
            write_u32_le(out, in.sequence);
        }
        write_varint(out, vout.size());
        for (const auto& o : vout) {
            int64_t v = o.value;
            for (int i=0;i<8;++i) out.push_back(u8((uint64_t)v >> (8*i)));
            write_varint(out, o.scriptPubKey.size());
            append_data(out, o.scriptPubKey);
        }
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
    std::array<u8,32> txid() const {
        auto no_wit = serialize(false);
        auto d = sha256d(no_wit);
        // internal little-endian (Core's uint256 convention)
        std::array<u8,32> out{};
        for (int i=0;i<32;++i) out[i] = d[31-i];
        return out;
    }
    std::array<u8,32> wtxid() const {
        if (vin.size() == 1 &&
            std::all_of(vin[0].prev_hash.begin(), vin[0].prev_hash.end(), [](u8 b){return b==0;})) {
            std::array<u8,32> z{}; z.fill(0); return z; // coinbase wtxid = 0^32
        }
        auto with_wit = serialize(true);
        auto d = sha256d(with_wit);
        std::array<u8,32> out{};
        for (int i=0;i<32;++i) out[i] = d[31-i];
        return out;
    }
};

static std::array<u8,32> merkle_root(std::vector<std::array<u8,32>> hashes) {
    if (hashes.empty()) { std::array<u8,32> z{}; z.fill(0); return z; }
    while (hashes.size() > 1) {
        std::vector<std::array<u8,32>> next;
        for (size_t i=0;i<hashes.size(); i+=2) {
            std::vector<u8> cat; cat.reserve(64);
            if (i+1 < hashes.size()) {
                cat.insert(cat.end(), hashes[i].begin(), hashes[i].end());
                cat.insert(cat.end(), hashes[i+1].begin(), hashes[i+1].end());
            } else {
                cat.insert(cat.end(), hashes[i].begin(), hashes[i].end());
                cat.insert(cat.end(), hashes[i].begin(), hashes[i].end());
            }
            auto d = sha256d(cat);
            std::array<u8,32> le{}; for (int k=0;k<32;++k) le[k] = d[31-k];
            next.push_back(le);
        }
        hashes.swap(next);
    }
    return hashes[0];
}

struct Block {
    int32_t version{0};
    std::array<u8,32> prev{};
    std::array<u8,32> merkle{};
    u32 time{0};
    u32 bits{0};
    u32 nonce{0};
    std::vector<std::vector<u8>> txs; // raw serialized transactions as bytes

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

static std::array<u8,32> hex256(const std::string& hex_be) {
    auto v = hex_decode(hex_be);
    if (v.size() != 32) throw std::runtime_error("expect 32 bytes");
    std::array<u8,32> a{};
    for (int i=0;i<32;++i) a[i] = v[31 - i]; // big-endian hex -> little-end internal
    return a;
}
static u32 parse_bits(const std::string& bits_hex_be) {
    auto v = hex_decode(bits_hex_be);
    if (v.size()!=4) throw std::runtime_error("bits must be 4 bytes");
    u32 x = (u32)v[0] | (u32(v[1])<<8) | (u32(v[2])<<16) | (u32(v[3])<<24);
    return x;
}

struct Rpc {
    std::string url;
    std::string user;
    std::string pass;

    json call(const std::string& method, const json& params) {
        json req = {
            {"jsonrpc", "1.0"},
            {"id", "blkprop"},
            {"method", method},
            {"params", params}
        };
        auto res = cpr::Post(cpr::Url{url},
                             cpr::Authentication{user, pass, cpr::AuthMode::BASIC},
                             cpr::Body{req.dump()},
                             cpr::Header{{"Content-Type","text/plain"}});
        if (res.error) {
            std::ostringstream oss; oss << "RPC HTTP error: " << res.error.message;
            throw std::runtime_error(oss.str());
        }
        if (res.status_code != 200) {
            std::ostringstream oss; oss << "RPC status " << res.status_code << ": " << res.text;
            throw std::runtime_error(oss.str());
        }
        json resp = json::parse(res.text);
        if (!resp["error"].is_null()) {
            std::ostringstream oss; oss << "RPC error: " << resp["error"].dump();
            throw std::runtime_error(oss.str());
        }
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

static Tx build_coinbase(const json& tpl, const std::vector<u8>& payout_script, bool want_segwit_commitment) {
    int64_t coinbase_value = tpl.at("coinbasevalue").get<int64_t>();
    int32_t height = tpl.at("height").get<int32_t>();

    Tx cb;
    cb.version = 1;
    cb.vin.resize(1);
    cb.vin[0].prev_hash.fill(0);
    cb.vin[0].prev_index = 0xffffffffu;

    // scriptSig = [CScriptNum(height)] [coinbaseaux flags] [extra_nonce 8 zero bytes]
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
    auto epush = script_push_data(extranonce);
    ss.insert(ss.end(), epush.begin(), epush.end());
    cb.vin[0].scriptSig = std::move(ss);
    cb.vin[0].sequence = 0xffffffffu;

    cb.vout.clear();
    cb.vout.push_back(TxOut{coinbase_value, payout_script});

    if (want_segwit_commitment) {
        std::vector<u8> commit_script;
        if (tpl.contains("default_witness_commitment")) {
            commit_script = hex_decode(tpl["default_witness_commitment"].get<std::string>());
        }
        cb.vout.push_back(TxOut{0, commit_script});
        cb.witness.resize(1);
        cb.witness[0].push_back(WitnessItem{std::vector<u8>(32, 0)}); // 32-byte reserved nonce
    }
    return cb;
}

static std::vector<u8> build_commitment_script_from_root_and_nonce(const std::array<u8,32>& witness_root,
                                                                   const std::vector<u8>& nonce32) {
    std::vector<u8> buf; buf.reserve(64);
    buf.insert(buf.end(), witness_root.begin(), witness_root.end());
    buf.insert(buf.end(), nonce32.begin(), nonce32.end());
    auto com = sha256d(buf);
    std::vector<u8> scr;
    scr.push_back(0x6a); // OP_RETURN
    scr.push_back(0x24); // push 36 bytes
    scr.push_back(0xaa); scr.push_back(0x21); scr.push_back(0xa9); scr.push_back(0xed);
    scr.insert(scr.end(), com.begin(), com.end());
    return scr;
}

static std::array<u8,32> parse_commitment_from_script(const std::vector<u8>& script) {
    if (script.size() == 38 && script[0]==0x6a && script[1]==0x24 &&
        script[2]==0xaa && script[3]==0x21 && script[4]==0xa9 && script[5]==0xed) {
        std::array<u8,32> c{};
        std::copy(script.begin()+6, script.end(), c.begin());
        return c;
    }
    std::array<u8,32> z{}; z.fill(0); return z;
}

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
            if (arg == "--help" || arg == "-h") {
                std::cout << usage();
                return 0;
            } else if (arg == "--rpc" && i+1<argc) {
                rpc_url = argv[++i];
            } else if (arg == "--datadir" && i+1<argc) {
                datadir = argv[++i];
            } else if (arg == "--payout-script" && i+1<argc) {
                payout_script = hex_decode(argv[++i]);
            } else {
                std::cerr << "Unknown or incomplete option: " << arg << "\n";
                std::cerr << usage();
                return 1;
            }
        }

        std::string cookie = read_cookie(datadir);
        auto pos = cookie.find(':');
        if (pos == std::string::npos) throw std::runtime_error("bad cookie content");
        std::string user = cookie.substr(0, pos);
        std::string pass = cookie.substr(pos+1);

        Rpc rpc{rpc_url, user, pass};

        // 1) Get block template (template mode)
        json gbt = rpc.call("getblocktemplate", json::array({ json::object({ {"rules", json::array({"segwit"})} }) }));
        // 2) Build coinbase
        bool segwit_active = contains_rule(gbt, "segwit") || gbt.contains("default_witness_commitment");
        Tx coinbase = build_coinbase(gbt, payout_script, segwit_active);

        // 2b) Build list of tx bytes to include in the block (coinbase + template txs)
        std::vector<std::vector<u8>> txs_bytes;
        std::vector<std::array<u8,32>> txids; txids.reserve(1 + gbt["transactions"].size());
        std::vector<std::array<u8,32>> wtxids; wtxids.reserve(1 + gbt["transactions"].size());

        std::vector<std::vector<u8>> non_cb_txs; non_cb_txs.reserve(gbt["transactions"].size());
        for (const auto& t : gbt["transactions"]) {
            auto data_hex = t.at("data").get<std::string>();
            non_cb_txs.push_back(hex_decode(data_hex));
        }

        // Compute witness root if needed and set commitment output
        if (segwit_active) {
            std::array<u8,32> z{}; z.fill(0);
            std::vector<std::array<u8,32>> w;
            w.reserve(1 + non_cb_txs.size());
            w.push_back(z);
            for (const auto& txb : non_cb_txs) {
                auto d = sha256d(txb.data(), txb.size());
                std::array<u8,32> le{}; for (int i=0;i<32;++i) le[i]=d[31-i];
                w.push_back(le);
            }
            auto wmr = merkle_root(w);
            std::vector<u8> nonce32(32, 0);
            auto commit_script = build_commitment_script_from_root_and_nonce(wmr, nonce32);

            // Use provided default_witness_commitment if present; otherwise set ours.
            if (coinbase.vout.size() >= 2 && !coinbase.vout[1].scriptPubKey.empty()) {
                // Replace to ensure it matches our computed value (safer).
                coinbase.vout[1].scriptPubKey = commit_script;
            } else {
                if (coinbase.vout.size()==1) coinbase.vout.push_back(TxOut{0, commit_script});
                else coinbase.vout[1] = TxOut{0, commit_script};
            }
            if (coinbase.witness.size() != 1 || coinbase.witness[0].empty())
                coinbase.witness = { { WitnessItem{nonce32} } };
        }

        // Serialize coinbase and compute ids
        auto cb_ser_with = coinbase.serialize(true);
        auto cb_ser_no_wit = coinbase.serialize(false);
        auto cb_txid  = [&]{
            auto d=sha256d(cb_ser_no_wit);
            std::array<u8,32> le{}; for (int i=0;i<32;++i) le[i]=d[31-i]; return le;
        }();
        auto cb_wtxid = std::array<u8,32>{}; cb_wtxid.fill(0);

        txids.push_back(cb_txid);
        wtxids.push_back(cb_wtxid);
        txs_bytes.push_back(cb_ser_with);
        for (const auto& txb : non_cb_txs) txs_bytes.push_back(txb);

        // txids for non-coinbase: use provided txid from template
        if (gbt["transactions"].size() > 0 && gbt["transactions"][0].contains("txid")) {
            for (const auto& t : gbt["transactions"]) {
                auto txid_hex = t.at("txid").get<std::string>();
                txids.push_back(hex256(txid_hex));
            }
        } else {
            // Bitcoin Core provides txid in GBT; if not, we'd need to strip witnesses to compute it.
            throw std::runtime_error("GBT missing 'txid' fields; cannot compute legacy txids safely.");
        }

        auto mroot = merkle_root(txids);

        // Build block header
        struct Block { int32_t version; std::array<u8,32> prev, merkle; u32 time,bits,nonce; std::vector<std::vector<u8>> txs;
            std::vector<u8> serialize() const {
                std::vector<u8> out; write_u32_le(out, u32(version));
                out.insert(out.end(), prev.begin(), prev.end());
                out.insert(out.end(), merkle.begin(), merkle.end());
                write_u32_le(out, time); write_u32_le(out, bits); write_u32_le(out, nonce);
                write_varint(out, txs.size()); for (auto& t:txs) append_data(out, t); return out; } } blk;

        blk.version = gbt.at("version").get<int32_t>();
        blk.prev    = hex256(gbt.at("previousblockhash").get<std::string>());
        blk.merkle  = mroot;
        blk.time    = gbt.at("curtime").get<uint32_t>();
        blk.bits    = parse_bits(gbt.at("bits").get<std::string>());
        blk.nonce   = 0;
        blk.txs     = txs_bytes;

        auto blk_bytes = blk.serialize();
        std::string blk_hex = hex_encode(blk_bytes);

        // 3) Validate via proposal mode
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
