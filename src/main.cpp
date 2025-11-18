#include <cstdint>
#include <cstdlib>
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
#include "block_assembly.h"

#include <kernel/bitcoinkernel.h>

using json = nlohmann::json;
using u8  = uint8_t;
using u32 = uint32_t;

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
static std::array<u8,32> hex256_le(const std::string& hex_be) {
    auto v = hex_decode(hex_be);
    if (v.size()!=32) throw std::runtime_error("hex256_le expects 32 bytes");
    std::array<u8,32> a{}; for (int i=0;i<32;++i) a[i]=v[31-i]; return a;
}
static u32 parse_bits_be_to_u32(const std::string& bits_hex_be) {
    auto v = hex_decode(bits_hex_be);
    if (v.size()!=4) throw std::runtime_error("bits must be 4 bytes");
    return (u32(v[0])<<24)|(u32(v[1])<<16)|(u32(v[2])<<8)|u32(v[3]); // write LE later
}

// Map RPC URL port to a chain type (best-effort; only used for context-free checks).
static btck_ChainType guess_chain_from_url(const std::string& url) {
    if (url.find(":18443") != std::string::npos) return btck_ChainType_REGTEST;
    if (url.find(":18332") != std::string::npos) return btck_ChainType_TESTNET;
    if (url.find(":38332") != std::string::npos) return btck_ChainType_SIGNET;
    return btck_ChainType_MAINNET;
}

static const char* reason_to_cstr(uint32_t r) {
    switch (r) {
        case btck_BlockValidationResult_UNSET: return "UNSET";
        case btck_BlockValidationResult_CONSENSUS: return "CONSENSUS";
        case btck_BlockValidationResult_CACHED_INVALID: return "CACHED_INVALID";
        case btck_BlockValidationResult_INVALID_HEADER: return "INVALID_HEADER";
        case btck_BlockValidationResult_MUTATED: return "MUTATED";
        case btck_BlockValidationResult_MISSING_PREV: return "MISSING_PREV";
        case btck_BlockValidationResult_INVALID_PREV: return "INVALID_PREV";
        case btck_BlockValidationResult_TIME_FUTURE: return "TIME_FUTURE";
        case btck_BlockValidationResult_HEADER_LOW_WORK: return "HEADER_LOW_WORK";
    }
    return "(unknown)";
}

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

        // Extract inputs for block assembly
        bool segwit_active = contains_rule(gbt,"segwit") || gbt.contains("default_witness_commitment");

        std::vector<std::vector<u8>> non_cb_txs; non_cb_txs.reserve(gbt["transactions"].size());
        for (const auto& t : gbt["transactions"]) non_cb_txs.push_back(hex_decode(t.at("data").get<std::string>()));

        std::optional<std::array<u8,32>> txid0_le;
        if (!non_cb_txs.empty() && gbt["transactions"][0].contains("txid")) {
            txid0_le = hex256_le(gbt["transactions"][0]["txid"].get<std::string>());
        }

        blkasm::GbtBlockTemplateData in;
        in.version      = gbt.at("version").get<int32_t>();
        in.prev_hash_le = hex256_le(gbt.at("previousblockhash").get<std::string>());
        in.curtime      = gbt.at("curtime").get<uint32_t>();
        in.bits_u32     = parse_bits_be_to_u32(gbt.at("bits").get<std::string>());
        in.coinbase_value = gbt.at("coinbasevalue").get<int64_t>();
        in.height       = gbt.at("height").get<int32_t>();
        if (gbt.contains("coinbaseaux") && gbt["coinbaseaux"].contains("flags")) {
            in.coinbase_flags = hex_decode(gbt["coinbaseaux"]["flags"].get<std::string>());
        }
        in.segwit_active = segwit_active;
        in.non_cb_tx_bytes = non_cb_txs;
        in.first_non_cb_expected_txid_le = txid0_le;

        // Assemble full block (no network/RPC dependencies here)
        auto result = blkasm::assemble_block_proposal(in, payout_script);

        // ---- Debug info equal to original behavior ----
        std::cerr << "[dbg] coinbase txid = " << hex_rev(result.coinbase_txid_le) << "\n";
        for (size_t i=0; i<std::min<size_t>(3, non_cb_txs.size()); ++i) {
            auto gbt_txid_be = gbt["transactions"][i].value("txid", std::string{});
            std::cerr << "[dbg] tx["<<i<<"] gbt.txid=" << (gbt_txid_be.empty()?"<n/a>":gbt_txid_be)
                      << "  computed=" << hex_rev(result.txids_from_bytes_le[i+1]) << "\n";
        }

        // Merkle roots: from-bytes (authoritative) vs from GBT txids (comparison)
        auto mroot_from_bytes_le = result.merkle_root_le;
        std::vector<std::array<u8,32>> txids_from_gbt_le; txids_from_gbt_le.reserve(1+non_cb_txs.size());
        txids_from_gbt_le.push_back(result.coinbase_txid_le);
        for (const auto& t : gbt["transactions"]) txids_from_gbt_le.push_back(hex256_le(t.at("txid").get<std::string>()));
        auto mroot_from_gbt_le = blkasm::merkle_root(txids_from_gbt_le);

        std::cerr << "[dbg] mroot(from-bytes) = " << hex_rev(mroot_from_bytes_le) << "\n";
        std::cerr << "[dbg] mroot(from-gbt  ) = " << hex_rev(mroot_from_gbt_le)   << "\n";

        // Header debug
        std::cerr << "[dbg] header prev="<<hex_rev(in.prev_hash_le)
                  << " merkle="<<hex_rev(mroot_from_bytes_le)
                  << " time="<<in.curtime
                  << " bits=0x"<< std::hex << in.bits_u32 << std::dec
                  << " nonce="<<0
                  << " txs="<<(1 + non_cb_txs.size()) << "\n";

        // Proposal
        auto blk_hex = hex_encode(result.block_bytes);

        // Kernel (context-free) validation: CheckBlock with merkle verification (no PoW).
        {
            btck_ChainParameters* chp = btck_chain_parameters_create(guess_chain_from_url(rpc_url));
            btck_ContextOptions* opts = btck_context_options_create();
            btck_context_options_set_chainparams(opts, chp);
            btck_Context* kctx = btck_context_create(opts);
            btck_chain_parameters_destroy(chp);
            btck_context_options_destroy(opts);

            btck_Block* kblk = btck_block_create(result.block_bytes.data(), result.block_bytes.size());
            if (!kctx || !kblk) {
                std::cerr << "[dbg] Kernel CheckBlock: setup failure" << "\n";
            } else {
                uint8_t mode = 0; uint32_t reason = 0;
                // Use merklestructure checks; POW is not required for block proposal validation.
                int rc = btck_check_block_context_free(kctx, kblk, BTCK_SANITY_CHECK_MERKLE, &mode, &reason);
                if (rc < 0) {
                    std::cerr << "[dbg] Kernel CheckBlock: internal error" << "\n";
                } else if (mode == btck_ValidationMode_VALID) {
                    std::cout << "Kernel CheckBlock: VALID (context-free)" << "\n";
                } else if (mode == btck_ValidationMode_INVALID) {
                    std::cout << "Kernel CheckBlock: INVALID (" << reason_to_cstr(reason) << ")" << "\n";
                } else {
                    std::cout << "Kernel CheckBlock: ERROR (mode=" << int(mode) << ", reason=" << reason << ")" << "\n";
                }
            }
            if (kblk) btck_block_destroy(kblk);
            if (kctx) btck_context_destroy(kctx);
        }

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
