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
#include "sha256mini/sha256.h"

using json = nlohmann::json;
using u8  = uint8_t;
using u32 = uint32_t;
using u64 = uint64_t;

/* -------------------- Hex & helpers -------------------- */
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
// Print a 32-byte little-endian hash in user-facing big-endian hex (RPC style)
static std::string hex_rev(const std::array<u8,32>& h_le) {
    static const char* k = "0123456789abcdef";
    std::string s; s.reserve(64);
    for (int i=31;i>=0;--i) { u8 b=h_le[i]; s.push_back(k[b>>4]); s.push_back(k[b&0xF]); }
    return s;
}
static std::array<u8,32> reverse32(const std::array<u8,32>& a) {
    std::array<u8,32> r{}; for (int i=0;i<32;++i) r[i] = a[31-i]; return r;
}
static std::array<u8,32> hex256_le(const std::string& hex_be) {
    // RPC 32-byte hex -> internal LITTLE-ENDIAN bytes
    auto v = hex_decode(hex_be);
    if (v.size()!=32) throw std::runtime_error("hex256_le expects 32 bytes");
    std::array<u8,32> a{}; for (int i=0;i<32;++i) a[i]=v[31-i]; return a;
}
static void write_u32_le(std::vector<u8>& out, u32 v) {
    out.push_back(u8(v)); out.push_back(u8(v>>8)); out.push_back(u8(v>>16)); out.push_back(u8(v>>24));
}
static void write_u64_le(std::vector<u8>& out, u64 v) { for (int i=0;i<8;++i) out.push_back(u8(v>>(8*i))); }
static void write_varint(std::vector<u8>& out, uint64_t v) {
    if (v < 0xFD) out.push_back(u8(v));
    else if (v <= 0xFFFF) { out.push_back(0xFD); out.push_back(u8(v)); out.push_back(u8(v>>8)); }
    else if (v <= 0xFFFFFFFFULL) { out.push_back(0xFE); write_u32_le(out, u32(v)); }
    else { out.push_back(0xFF); write_u64_le(out, v); }
}
static void append_data(std::vector<u8>& out, const std::vector<u8>& data) { out.insert(out.end(), data.begin(), data.end()); }
static u32 parse_bits_be_to_u32(const std::string& bits_hex_be) {
    auto v = hex_decode(bits_hex_be);
    if (v.size()!=4) throw std::runtime_error("bits must be 4 bytes");
    return (u32(v[0])<<24)|(u32(v[1])<<16)|(u32(v[2])<<8)|u32(v[3]); // write LE later
}

/* -------------------- SHA256d -------------------- */
static std::array<u8,32> sha256d_raw(const u8* p, size_t n) {
    auto h1 = sha256mini::SHA256::Hash(p, n);
    auto h2 = sha256mini::SHA256::Hash(h1.data(), h1.size());
    return h2; // library-defined byte order (we'll calibrate)
}
static std::array<u8,32> sha256d_raw(const std::vector<u8>& v) { return sha256d_raw(v.data(), v.size()); }

/* We will auto-calibrate whether sha256mini returns BE or LE bytes. */
static bool g_hash_needs_reverse = false; // if true, reverse to get LITTLE-ENDIAN
static inline std::array<u8,32> sha256d_LE(const std::vector<u8>& v) {
    auto r = sha256d_raw(v);
    return g_hash_needs_reverse ? reverse32(r) : r; // ensure returned bytes are LITTLE-ENDIAN
}
static inline std::array<u8,32> sha256d_LE(const u8* p, size_t n) {
    auto r = sha256d_raw(p, n);
    return g_hash_needs_reverse ? reverse32(r) : r; // ensure LITTLE-ENDIAN
}

/* -------------------- Basic readers -------------------- */
static u32 read_u32_le(const std::vector<u8>& v, size_t& p) {
    if (p+4>v.size()) throw std::runtime_error("read_u32_le OOB");
    u32 x = (u32)v[p] | (u32(v[p+1])<<8) | (u32(v[p+2])<<16) | (u32(v[p+3])<<24); p+=4; return x;
}
static u64 read_u64_le(const std::vector<u8>& v, size_t& p) {
    if (p+8>v.size()) throw std::runtime_error("read_u64_le OOB");
    u64 x=0; for (int i=0;i<8;++i) x|=u64(v[p+i])<<(8*i); p+=8; return x;
}
static uint64_t read_varint_adv(const std::vector<u8>& v, size_t& p) {
    if (p>=v.size()) throw std::runtime_error("read_varint OOB");
    u8 ch = v[p++];
    if (ch < 0xFD) return ch;
    if (ch == 0xFD) { if (p+2>v.size()) throw; uint64_t x=v[p]|(uint64_t(v[p+1])<<8); p+=2; return x; }
    if (ch == 0xFE) { if (p+4>v.size()) throw; uint64_t x=v[p]|(uint64_t(v[p+1])<<8)|(uint64_t(v[p+2])<<16)|(uint64_t(v[p+3])<<24); p+=4; return x; }
    return read_u64_le(v,p);
}
static void append_bytes(std::vector<u8>& out, const std::vector<u8>& src, size_t a, size_t b) {
    if (b>src.size()||a>b) throw std::runtime_error("append_bytes OOB"); out.insert(out.end(), src.begin()+a, src.begin()+b);
}

/* -------------------- Strip witness (base serialization) -------------------- */
static std::vector<u8> strip_witness(const std::vector<u8>& tx) {
    size_t p=0;
    if (tx.size()<10) throw std::runtime_error("tx too short");
    std::vector<u8> base;
    append_bytes(base, tx, p, p+4); p+=4; // version
    bool has_wit=false;
    if (p+2<=tx.size() && tx[p]==0x00 && tx[p+1]!=0x00) { has_wit=true; p+=2; }
    size_t vin_start=p; uint64_t vin_cnt=read_varint_adv(tx,p); append_bytes(base,tx,vin_start,p);
    for (uint64_t i=0;i<vin_cnt;++i) {
        if (p+36>tx.size()) throw std::runtime_error("vin OOB");
        append_bytes(base,tx,p,p+36); p+=36;
        size_t sls=p; uint64_t sl=read_varint_adv(tx,p); append_bytes(base,tx,sls,p);
        if (p+sl>tx.size()) throw std::runtime_error("script OOB");
        append_bytes(base,tx,p,p+sl); p+=sl;
        if (p+4>tx.size()) throw std::runtime_error("seq OOB");
        append_bytes(base,tx,p,p+4); p+=4;
    }
    size_t vout_start=p; uint64_t vout_cnt=read_varint_adv(tx,p); append_bytes(base,tx,vout_start,p);
    for (uint64_t i=0;i<vout_cnt;++i) {
        if (p+8>tx.size()) throw std::runtime_error("value OOB");
        append_bytes(base,tx,p,p+8); p+=8;
        size_t pls=p; uint64_t pl=read_varint_adv(tx,p); append_bytes(base,tx,pls,p);
        if (p+pl>tx.size()) throw std::runtime_error("pk OOB");
        append_bytes(base,tx,p,p+pl); p+=pl;
    }
    if (has_wit) {
        for (uint64_t i=0;i<vin_cnt;++i) {
            uint64_t n = read_varint_adv(tx,p);
            for (uint64_t j=0;j<n;++j) {
                uint64_t sz = read_varint_adv(tx,p);
                if (p+sz>tx.size()) throw std::runtime_error("wit OOB");
                p += sz;
            }
        }
    }
    if (p+4>tx.size()) throw std::runtime_error("lock OOB");
    append_bytes(base,tx,p,p+4); p+=4;
    if (p!=tx.size()) throw std::runtime_error("trailing bytes in tx");
    return base;
}

/* -------------------- Script helpers -------------------- */
static std::vector<u8> script_push_data(const std::vector<u8>& data) {
    std::vector<u8> s; size_t n=data.size();
    if (n==0) { s.push_back(0x00); }
    else if (n<0x4c) { s.push_back(u8(n)); append_data(s,data); }
    else if (n<=0xff) { s.push_back(0x4c); s.push_back(u8(n)); append_data(s,data); }
    else if (n<=0xffff) { s.push_back(0x4d); s.push_back(u8(n)); s.push_back(u8(n>>8)); append_data(s,data); }
    else { s.push_back(0x4e); s.push_back(u8(n)); s.push_back(u8(n>>8)); s.push_back(u8(n>>16)); s.push_back(u8(n>>24)); append_data(s,data); }
    return s;
}
static std::vector<u8> encode_scriptnum(int64_t v) {
    if (v==0) return {};
    std::vector<u8> r; bool neg=v<0; uint64_t av=neg?uint64_t(-v):uint64_t(v);
    while (av) { r.push_back(u8(av&0xff)); av>>=8; }
    if (r.back()&0x80) r.push_back(neg?0x80:0x00);
    else if (neg) r.back()|=0x80;
    return r;
}

/* -------------------- TX model -------------------- */
struct WitnessItem { std::vector<u8> data; };
struct TxIn { std::array<u8,32> prev_hash{}; u32 prev_index{0xffffffff}; std::vector<u8> scriptSig; u32 sequence{0xffffffff}; };
struct TxOut { int64_t value{0}; std::vector<u8> scriptPubKey; };
struct Tx {
    int32_t version{2};
    std::vector<TxIn> vin;
    std::vector<TxOut> vout;
    std::vector<std::vector<WitnessItem>> witness;
    u32 lock_time{0};
    bool has_witness() const { for (const auto& w : witness) if (!w.empty()) return true; return false; }
    std::vector<u8> serialize(bool with_witness) const {
        std::vector<u8> out;
        write_u32_le(out, u32(version));
        bool ww = with_witness && has_witness(); if (ww) { out.push_back(0x00); out.push_back(0x01); }
        write_varint(out, vin.size());
        for (const auto& in : vin) {
            out.insert(out.end(), in.prev_hash.begin(), in.prev_hash.end());
            write_u32_le(out, in.prev_index);
            write_varint(out, in.scriptSig.size()); append_data(out, in.scriptSig);
            write_u32_le(out, in.sequence);
        }
        write_varint(out, vout.size());
        for (const auto& o : vout) {
            for (int i=0;i<8;++i) out.push_back(u8((uint64_t)o.value>>(8*i)));
            write_varint(out, o.scriptPubKey.size()); append_data(out, o.scriptPubKey);
        }
        if (ww) {
            for (const auto& w : witness) {
                write_varint(out, w.size());
                for (const auto& it : w) { write_varint(out, it.data.size()); append_data(out, it.data); }
            }
        }
        write_u32_le(out, lock_time);
        return out;
    }
};

/* -------------------- Merkle (using LITTLE-ENDIAN leaves & nodes) -------------------- */
static std::array<u8,32> merkle_root(std::vector<std::array<u8,32>> hashes_le) {
    if (hashes_le.empty()) { std::array<u8,32> z{}; z.fill(0); return z; }
    while (hashes_le.size()>1) {
        std::vector<std::array<u8,32>> next; next.reserve((hashes_le.size()+1)/2);
        for (size_t i=0;i<hashes_le.size(); i+=2) {
            const auto& L = hashes_le[i];
            const auto& R = (i+1<hashes_le.size()) ? hashes_le[i+1] : hashes_le[i];
            std::vector<u8> cat; cat.reserve(64);
            cat.insert(cat.end(), L.begin(), L.end()); // concat LITTLE-ENDIAN bytes
            cat.insert(cat.end(), R.begin(), R.end());
            auto d_le = sha256d_LE(cat);              // normalize to LITTLE-ENDIAN
            next.push_back(d_le);
        }
        hashes_le.swap(next);
    }
    return hashes_le[0];
}

/* -------------------- Block -------------------- */
struct Block {
    int32_t version{0};
    std::array<u8,32> prev{}, merkle{};
    u32 time{0}, bits{0}, nonce{0};
    std::vector<std::vector<u8>> txs;
    std::vector<u8> serialize() const {
        std::vector<u8> out;
        write_u32_le(out, u32(version));
        out.insert(out.end(), prev.begin(), prev.end());
        out.insert(out.end(), merkle.begin(), merkle.end());
        write_u32_le(out, time); write_u32_le(out, bits); write_u32_le(out, nonce);
        write_varint(out, txs.size()); for (const auto& t : txs) append_data(out, t);
        return out;
    }
};

/* -------------------- RPC -------------------- */
struct Rpc {
    std::string url, user, pass;
    json call(const std::string& method, const json& params) {
        json req = { {"jsonrpc","1.0"},{"id","blkprop"},{"method",method},{"params",params} };
        auto res = cpr::Post(cpr::Url{url},
                             cpr::Authentication{user, pass, cpr::AuthMode::BASIC},
                             cpr::Body{req.dump()},
                             cpr::Header{{"Content-Type","text/plain"}});
        if (res.error) { std::ostringstream oss; oss<<"RPC HTTP error: "<<res.error.message; throw std::runtime_error(oss.str()); }
        if (res.status_code!=200) { std::ostringstream oss; oss<<"RPC status "<<res.status_code<<": "<<res.text; throw std::runtime_error(oss.str()); }
        json resp = json::parse(res.text);
        if (!resp["error"].is_null()) { std::ostringstream oss; oss<<"RPC error: "<<resp["error"].dump(); throw std::runtime_error(oss.str()); }
        return resp["result"];
    }
};
static std::string read_cookie(const std::string& datadir) {
    std::ifstream f(datadir + "/.cookie");
    if (!f) throw std::runtime_error("Cannot open cookie");
    std::string s; std::getline(f, s); if (s.empty()) throw std::runtime_error("Empty cookie");
    return s;
}
static bool contains_rule(const json& tpl, const std::string& rule) {
    if (!tpl.contains("rules")) return false;
    for (const auto& r : tpl["rules"]) if (r.get<std::string>()==rule) return true;
    return false;
}

/* -------------------- Coinbase & commitment -------------------- */
static Tx build_coinbase(const json& tpl, const std::vector<u8>& payout_script, bool want_commitment) {
    int64_t coinbase_value = tpl.at("coinbasevalue").get<int64_t>();
    int32_t height = tpl.at("height").get<int32_t>();
    Tx cb; cb.version = 1; cb.vin.resize(1);
    cb.vin[0].prev_hash.fill(0); cb.vin[0].prev_index = 0xffffffffu; cb.vin[0].sequence = 0xffffffffu;

    std::vector<u8> ss;
    auto hpush = script_push_data(encode_scriptnum(height)); ss.insert(ss.end(), hpush.begin(), hpush.end());
    if (tpl.contains("coinbaseaux") && tpl["coinbaseaux"].contains("flags")) {
        auto flags = hex_decode(tpl["coinbaseaux"]["flags"].get<std::string>());
        auto fpush = script_push_data(flags); ss.insert(ss.end(), fpush.begin(), fpush.end());
    }
    std::vector<u8> extranonce(8,0); auto epush = script_push_data(extranonce); ss.insert(ss.end(), epush.begin(), epush.end());
    cb.vin[0].scriptSig = std::move(ss);

    cb.vout.push_back(TxOut{coinbase_value, payout_script});
    if (want_commitment) {
        cb.vout.push_back(TxOut{0, {}});              // placeholder
        cb.witness.resize(1); cb.witness[0].push_back(WitnessItem{std::vector<u8>(32,0)}); // reserved
    }
    return cb;
}
static std::vector<u8> build_commitment_script(const std::array<u8,32>& wmr_le, const std::vector<u8>& nonce32) {
    std::vector<u8> buf; buf.reserve(64);
    buf.insert(buf.end(), wmr_le.begin(), wmr_le.end());
    buf.insert(buf.end(), nonce32.begin(), nonce32.end());
    auto com_le = sha256d_LE(buf); // normalized to 32 bytes (no endian swap when placing in script)
    std::vector<u8> scr;
    scr.push_back(0x6a); scr.push_back(0x24); // OP_RETURN + push 36
    scr.insert(scr.end(), {0xaa,0x21,0xa9,0xed});
    scr.insert(scr.end(), com_le.begin(), com_le.end()); // raw 32 bytes
    return scr;
}

/* -------------------- CLI -------------------- */
static std::string usage() {
    return
R"(Usage: blk_proposal [--rpc URL] [--datadir PATH] [--payout-script HEX]

Connects to Bitcoin Core via cookie auth and:
  1) fetches getblocktemplate (template mode),
  2) assembles a block (coinbase + witness commitment if segwit),
  3) validates it using getblocktemplate (proposal mode).

Options:
  --rpc URL            RPC endpoint (default http://127.0.0.1:8332)
  --datadir PATH       Bitcoin datadir for .cookie (default ~/.bitcoin)
  --payout-script HEX  scriptPubKey (hex) to receive the coinbase (default OP_TRUE).
)";
}

/* -------------------- main -------------------- */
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
        std::vector<u8> payout_script = {0x51}; // OP_TRUE default

        for (int i=1;i<argc;++i) {
            std::string arg = argv[i];
            if (arg=="--help"||arg=="-h") { std::cout<<usage(); return 0; }
            else if (arg=="--rpc" && i+1<argc) rpc_url = argv[++i];
            else if (arg=="--datadir" && i+1<argc) datadir = argv[++i];
            else if (arg=="--payout-script" && i+1<argc) payout_script = hex_decode(argv[++i]);
            else { std::cerr<<"Unknown/incomplete option: "<<arg<<"\n"<<usage(); return 1; }
        }

        std::string cookie = read_cookie(datadir);
        auto pos = cookie.find(':'); if (pos==std::string::npos) throw std::runtime_error("bad cookie");
        Rpc rpc{rpc_url, cookie.substr(0,pos), cookie.substr(pos+1)};

        // Template
        json gbt = rpc.call("getblocktemplate", json::array({ json::object({ {"rules", json::array({"segwit"})} }) }));

        // Coinbase
        bool segwit_active = contains_rule(gbt,"segwit") || gbt.contains("default_witness_commitment");
        Tx coinbase = build_coinbase(gbt, payout_script, segwit_active);

        // Non-coinbase tx bytes
        std::vector<std::vector<u8>> non_cb_txs; non_cb_txs.reserve(gbt["transactions"].size());
        for (const auto& t : gbt["transactions"]) non_cb_txs.push_back(hex_decode(t.at("data").get<std::string>()));

        // ---- Endianness calibration (CRITICAL) ----
        if (!non_cb_txs.empty() && gbt["transactions"][0].contains("txid")) {
            auto base0 = strip_witness(non_cb_txs[0]);
            auto raw0  = sha256d_raw(base0);                 // library's native order
            auto want_le = hex256_le(gbt["transactions"][0]["txid"].get<std::string>());
            g_hash_needs_reverse = (raw0 != want_le && reverse32(raw0) == want_le);
            std::cerr << "[dbg] sha256 calibration: needs_reverse=" << (g_hash_needs_reverse ? "true" : "false") << "\n";
        } else {
            g_hash_needs_reverse = false;
        }

        // Witness commitment
        if (segwit_active) {
            std::array<u8,32> z{}; z.fill(0);
            std::vector<std::array<u8,32>> wtxids_le; wtxids_le.reserve(1+non_cb_txs.size());
            wtxids_le.push_back(z); // coinbase wtxid = 0^32
            for (const auto& txb : non_cb_txs) wtxids_le.push_back(sha256d_LE(txb));
            auto wmr_le = merkle_root(wtxids_le);
            std::vector<u8> nonce32(32,0);
            auto commit_script = build_commitment_script(wmr_le, nonce32);
            if (coinbase.vout.size()>=2) coinbase.vout[1] = TxOut{0, commit_script};
            else coinbase.vout.push_back(TxOut{0, commit_script});
            coinbase.witness = { { WitnessItem{nonce32} } };
        }

        // Serialize & IDs
        auto cb_ser_with   = coinbase.serialize(true);
        auto cb_ser_no_wit = coinbase.serialize(false);
        auto cb_txid_le    = sha256d_LE(cb_ser_no_wit); // LITTLE-ENDIAN bytes

        std::vector<std::vector<u8>> txs_bytes; txs_bytes.reserve(1+non_cb_txs.size());
        txs_bytes.push_back(cb_ser_with); for (const auto& b : non_cb_txs) txs_bytes.push_back(b);

        std::vector<std::array<u8,32>> txids_from_bytes_le; txids_from_bytes_le.reserve(txs_bytes.size());
        txids_from_bytes_le.push_back(cb_txid_le);
        for (const auto& txb : non_cb_txs) {
            auto base = strip_witness(txb);
            txids_from_bytes_le.push_back(sha256d_LE(base));  // LITTLE-ENDIAN
        }

        // Minimal checklist
        std::cerr << "[dbg] coinbase txid = " << hex_rev(cb_txid_le) << "\n";
        for (size_t i=0; i<std::min<size_t>(3, non_cb_txs.size()); ++i) {
            auto gbt_txid_be = gbt["transactions"][i].value("txid", std::string{});
            std::cerr << "[dbg] tx["<<i<<"] gbt.txid=" << (gbt_txid_be.empty()?"<n/a>":gbt_txid_be)
                      << "  computed=" << hex_rev(txids_from_bytes_le[i+1]) << "\n";
        }

        // Merkle roots
        auto mroot_from_bytes_le = merkle_root(txids_from_bytes_le);

        // Also compute from GBT for comparison (should match now)
        std::vector<std::array<u8,32>> txids_from_gbt_le; txids_from_gbt_le.reserve(txs_bytes.size());
        txids_from_gbt_le.push_back(cb_txid_le);
        for (const auto& t : gbt["transactions"]) txids_from_gbt_le.push_back(hex256_le(t.at("txid").get<std::string>()));
        auto mroot_from_gbt_le = merkle_root(txids_from_gbt_le);

        std::cerr << "[dbg] mroot(from-bytes) = " << hex_rev(mroot_from_bytes_le) << "\n";
        std::cerr << "[dbg] mroot(from-gbt  ) = " << hex_rev(mroot_from_gbt_le)   << "\n";

        // Header
        Block blk;
        blk.version = gbt.at("version").get<int32_t>();
        blk.prev    = hex256_le(gbt.at("previousblockhash").get<std::string>());
        blk.merkle  = mroot_from_bytes_le;
        blk.time    = gbt.at("curtime").get<uint32_t>();
        blk.bits    = parse_bits_be_to_u32(gbt.at("bits").get<std::string>());
        blk.nonce   = 0;
        blk.txs     = txs_bytes;

        std::cerr << "[dbg] header prev="<<hex_rev(blk.prev)
                  << " merkle="<<hex_rev(blk.merkle)
                  << " time="<<blk.time
                  << " bits=0x"<< std::hex << blk.bits << std::dec
                  << " nonce="<<blk.nonce
                  << " txs="<<blk.txs.size() << "\n";

        // Proposal
        auto blk_hex = hex_encode(blk.serialize());
        json proposal = json::object({ {"mode","proposal"}, {"data", blk_hex} });
        json res = rpc.call("getblocktemplate", json::array({ proposal }));
        if (res.is_null()) std::cout << "Block proposal: ACCEPTED (null result)\n";
        else std::cout << "Block proposal returned: " << res.dump() << "\n";

        return 0;
    } catch (const std::exception& e) {
        std::cerr << "Fatal: " << e.what() << "\n";
        return 1;
    }
}
