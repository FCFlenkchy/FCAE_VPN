#pragma once

#include <cstdint>
#include <cstring>
#include <cctype>
#include <algorithm>
#include <cfloat>
#include <cmath>
#include <cstdio>
#include <cstdarg>
#include <vector>
#include <deque>
#include <string>
#include <atomic>
#include <mutex>
#include <thread>
#include <chrono>

#include "imgui.h"

extern "C" {
#include "fcae.h"
}

/// The protocol list is the built-in transports followed by one entry per saved
/// core config, so a saved config is pickable everywhere a built-in transport
/// is (main protocol and chain hop alike).
static constexpr int kCoreTransportBase = FCAE_CORE_TRANSPORT_BASE;

// ---------------------------------------------------------------------------
// Test results and test batches, as the two front ends share them.
//
// The engine owns the result cache and the exclusive test lease
// (fcae_core_test_*): a batch takes the lease when it is submitted and the
// engine releases it at the batch's end report, and every row's number is
// stored there the moment the row answers. What lives here is the thin adapter
// over that: the result shapes, the cache calls, and the one way to start a
// batch. A press fires straight into start(); while a batch runs, a second
// press is refused by the engine and nothing is queued behind it.
void ui_request_redraw();
namespace fcae_core_test {
struct Config { int backend; std::string text; };
struct Result { int64_t ms = -1; std::string error; };
inline bool busy() { return fcae_core_test_busy(); }
inline bool try_begin() { return fcae_core_test_try_begin(); }
inline void finish() { fcae_core_test_finish(); }
inline bool put(const Config& c, const Result& r) {
    return fcae_core_test_result_put(c.backend,c.text.c_str(),r.ms,r.error.c_str());
}
inline bool get(const Config& c, Result& out) {
    char message[2048]={}; int64_t ms=-1;
    if (!fcae_core_test_result_get(c.backend,c.text.c_str(),&ms,message,sizeof(message))) return false;
    out.ms=ms; out.error=message; return true;
}
/// Every report just asks for a frame: the engine has already stored the
/// number, and at the end report it has released the batch's lease.
inline void on_result(uint32_t, uint32_t, const char*, void*) noexcept { ui_request_redraw(); }
/// `workers` is how many of the batch's profiles are tested at once (0 = one
/// per profile, capped by the library). The batch runs on Rust's own pool.
inline bool start(const std::vector<Config>& jobs, uint32_t workers) {
    if (jobs.empty() || jobs.size()>10000) return false;
    try {
        std::vector<FcaeCoreTestRequest> requests; requests.reserve(jobs.size());
        for (const auto& job: jobs) requests.push_back({job.text.c_str(),job.backend});
        return fcae_core_test_profiles_async(requests.data(),(uint32_t)requests.size(),workers,on_result,nullptr)==FCAE_OK;
    } catch (...) { return false; }
}
} // namespace fcae_core_test

// The protocol list Home shows, and the choice behind it. Declared here -- and
// defined in ui_render.cpp -- because the RmlUi page draws the same list: the
// two layers must name a session the same way, so they read one list, not two.
/// One entry in the log ring: the level the producer asked for, the text
/// exactly as pushed (prefixes and all), and the wall-clock time it arrived.
/// Producers supply neither a timestamp nor a source, so both are derived
/// later: the time from `ts_ms`, the source only when the text itself carries
/// a `[tag]` prefix.
struct LogLine {
    int level = 0;
    std::string text;
    uint64_t ts_ms = 0; // milliseconds since the Unix epoch, captured in add_log()
};

struct TransportLabels
{
    std::vector<std::string> names;
    std::vector<const char*> pointers;
};
void transport_labels(TransportLabels& labels, bool visual_order = true);
/// The same list, memoised until a saved config changes. Read-only callers
/// (the RmlUi page) should use this: building the list costs allocations and
/// RTL shaping, and the page asks for it several times a frame.
const TransportLabels& transport_labels_cached(bool visual_order = true);
bool transport_is_core(int transport);
int current_transport();
void apply_transport(int transport);

/// Largest saved-configs document the engine accepts, mirroring fcae-runtime's
/// library limit. The document is what crosses the ABI, so it is bounded as a
/// whole and not only per config.
static constexpr size_t kMaxCoreDocument = 512 * 1024;

/// Append `text` to `out` as the body of a JSON string (without the quotes).
static inline void core_json_escape_into(std::string& out, const std::string& text) {
    for (unsigned char c : text) {
        switch (c) {
            case '"':
                out.push_back('\\');
                out.push_back('"');
                break;
            case '\\':
                out.push_back('\\');
                out.push_back('\\');
                break;
            case '\n':
                out.push_back('\\');
                out.push_back('n');
                break;
            case '\r':
                out.push_back('\\');
                out.push_back('r');
                break;
            case '\t':
                out.push_back('\\');
                out.push_back('t');
                break;
            default:
                if (c < 0x20) {
                    char escaped[7];
                    std::snprintf(escaped, sizeof(escaped), "\\u%04x", static_cast<unsigned>(c));
                    out += escaped;
                } else {
                    out.push_back(static_cast<char>(c));
                }
                break;
        }
    }
}

#if defined(FCAE_IOS) || defined(__IPHONE_OS_VERSION_MIN_REQUIRED)
inline ImTextureID app_routing_icon(const std::string&) {return ImTextureID{};}
#else
ImTextureID app_routing_icon(const std::string& executable);
#endif

struct AppState {
    // "mountain", "none", or "image": the picture named by background_image.
    char background_mode[16] = "mountain";
    // The pictures the user added, as file names inside data_dir()/backgrounds,
    // oldest first, and the one of them that is drawn.
    std::vector<std::string> background_images;
    std::string background_image;
    // How far the artwork is pushed down towards the interface's own black, 0
    // (as drawn) to 100 (almost black). One number, read by both render layers:
    // the Dear ImGui layer tints the picture, the RmlUi layer sizes the scrim
    // over it, so the two interfaces darken by the same amount.
    int background_dim = 62;
    // Opacity of black UI surfaces, independent of the wallpaper dimmer.
    int ui_background_opacity = 72;
    // How many tests the app's own Test buttons run at once, 0 to 32. Zero
    // lets every job of a batch run on a worker of its own; two by default,
    // which overlaps a slow route with the next one without starting a core
    // per saved config.
    int test_workers = 2;
    bool dns_firewall = true;
    std::atomic<bool> running{true};
    std::atomic<int>  ffi_state{FCAE_STATE_DISCONNECTED};
    std::atomic<bool> ffi_connected{false};
    std::atomic<bool> start_busy{false};
    /// Set by the platform layer (resize, DPI change, focus/activate, expose) to
    /// force exactly one repaint even when nothing else changed. It is only
    /// cleared once a frame has really been painted, so the request survives a
    /// minimized/occluded period. Starts true so the first frame always draws.
    std::atomic<bool> redraw_requested{true};

    // Auto is a main-route choice, not a transport or chain index.
    bool auto_route = false;
    int  protocol        = 0;
    int64_t builtin_ping_ms[kCoreTransportBase] = { -2,-2,-2,-2,-2,-2,-2,-2,-2,-2,-2,-2 };
    // 0 = Aether, 1 = Psiphon, 2 = Firefox (FcaeBackend).
    int  backend         = 0;
    int firefox_log = 0, urnetwork_log = 0;
    // Ordered additional exits as protocol-list positions (see
    // transport_labels()); >= kCoreTransportBase names a saved core config.
    std::vector<int> chain_transports;
    std::vector<FcaeChainHop> chain_hops_built;
    // A saved core config: what the "Core configs" editor writes and what the
    // engine reads back through FcaeCore::library.
    struct CoreConfigEntry {
        std::string name;
        // 0 = Xray, 1 = sing-box, 2 = Mihomo.
        int backend = 0;
        // Share link or the core's native profile text, verbatim.
        std::string text;
        // Bitwise FCAE_CORE_LISTENER_*: what this config can answer on. Cached
        // because reading it parses the document and the UI asks for it on
        // every frame; refreshed when the entry changes.
        uint32_t kinds = FCAE_CORE_LISTENER_SOCKS | FCAE_CORE_LISTENER_HTTP;
        // The ports the config itself names for those listeners, 0 when it names
        // none. A config that pins a port is not overruled by the app default.
        uint16_t pinned_socks_port = 0;
        uint16_t pinned_http_port = 0;
        // Position in core_groups of the subscription this config was imported
        // from, or -1 for one the user added by hand. The engine never sees it:
        // a group only decides what a refresh replaces and how the lists read.
        int group = -1;
        // -2 means never tested; -1 is the latest failed check.
        int64_t last_test_ms = -2;
    };
    std::vector<CoreConfigEntry> core_configs;
    // A subscription: the URL a set of saved configs came from, kept so the set
    // can be refreshed from it or removed as one.
    struct CoreGroupEntry {
        std::string name;
        std::string url;
        // The core its configs are stored under: 0 = Xray, 1 = sing-box, 2 = Mihomo.
        int backend = 0;
        // When its configs were last fetched, in seconds since the epoch.
        int64_t updated = 0;
    };
    std::vector<CoreGroupEntry> core_groups;
    // Position in core_configs the main protocol runs; -1 when it runs none.
    int core_selected = -1;
    // Built by to_config(): the library document, the main entry's reference,
    // and one reference per saved-config chain hop. FcaeConfig points into
    // these, so they have to outlive the call.
    std::string core_library_built;
    std::string core_library_error;
    std::string core_ref_built;
    std::vector<std::string> chain_core_refs_built;
    // Position in core_library_built for each entry of core_configs, or -1 when
    // the entry is not used by this route. References are document positions,
    // not positions in the full saved library.
    std::vector<int> core_config_doc_index;
    // 0 = Proxy, 1 = TUN. TUN is the product default on every desktop
    // platform (and Android): full-system tunneling out of the box. The
    // device itself is still only raised AFTER the backend reports a live
    // SOCKS endpoint (fcae-runtime session supervisor), never before.
    int  mode            = 1;
    // TUN data-plane engine: 0 = tun2socks (default), 1 = zeptun,
    // 2 = hev-socks5-tunnel
    // (FCAE_TUN_ENGINE_*). Only consumed in TUN mode; the core rejects
    // engines that cannot run on this platform at connect time.
    int  tun_engine      = 0;
    // Desktop captured-flow policy. Android keeps its existing package policy.
    int desktop_app_mode = 0;
    std::vector<std::string> desktop_app_paths;
    std::string desktop_app_platform;
    std::string desktop_app_provider = "captured_flow";
    // iOS UI drafts only: never passed to desktop or packet-tunnel enforcement.
    int ios_app_draft_mode = 0;
    std::vector<std::string> ios_app_draft_ids;
    bool lan_sharing     = false;
    // Which rendering layer draws the interface: 0 = the Dear ImGui pages in
    // this file, 1 = the RmlUi documents in fcae_ui/rml. Read once at startup
    // (the host picks its loop from it) and changed from either interface.
    int  ui_layer        = 0;
    int  scan_mode       = 0;
    int  ip_version      = 4;
    bool quick_reconnect = false;
    char noize_profile[32] = "balanced";
    bool fragment_enabled = false;
    int  frag_min_size   = 16;
    int  frag_max_size   = 32;
    int  frag_min_delay  = 2;
    int  frag_max_delay  = 10;
    uint16_t socks_port  = 1819;
    uint16_t http_port   = 1820;
    static constexpr uint16_t kFirefoxDefaultSocksPort = 1825;
    static constexpr uint16_t kFirefoxDefaultHttpPort = 1826;
    uint16_t firefox_socks_port = kFirefoxDefaultSocksPort;
    uint16_t firefox_http_port  = kFirefoxDefaultHttpPort;
    uint16_t ur_socks_port = 1833, ur_http_port = 1834;
    bool ur_socks_enabled = true, ur_http_enabled = false;
    // The cores get their own pairs. Aether (1819/1820), Tor (1821/1822),
    // Psiphon (1823/1824) and Firefox (1825/1826) already hold theirs, and the
    // engine refuses a listener that would clash with one of them.
    static constexpr uint16_t kXrayDefaultSocksPort   = 1827;
    static constexpr uint16_t kXrayDefaultHttpPort    = 1828;
    static constexpr uint16_t kSingBoxDefaultSocksPort = 1829;
    static constexpr uint16_t kSingBoxDefaultHttpPort  = 1830;
    static constexpr uint16_t kMihomoDefaultSocksPort = 1831;
    static constexpr uint16_t kMihomoDefaultHttpPort = 1832;
    uint16_t mihomo_socks_port = kMihomoDefaultSocksPort;
    uint16_t mihomo_http_port = kMihomoDefaultHttpPort;
    bool mihomo_socks_enabled = true;
    bool mihomo_http_enabled = false;
    uint16_t xray_socks_port    = kXrayDefaultSocksPort;
    uint16_t xray_http_port     = kXrayDefaultHttpPort;
    uint16_t singbox_socks_port = kSingBoxDefaultSocksPort;
    uint16_t singbox_http_port  = kSingBoxDefaultHttpPort;
    bool socks_enabled   = true;
    bool http_enabled    = false;
    bool xray_socks_enabled    = true;
    bool xray_http_enabled     = false;
    bool singbox_socks_enabled = true;
    bool singbox_http_enabled  = false;
    bool firefox_socks_enabled = true;
    bool firefox_http_enabled = false;
    bool psiphon_socks_enabled = true;
    bool psiphon_http_enabled = true;
    bool tor_socks_enabled = true;
    bool tor_http_enabled = false;
    uint16_t tor_http_port = 1822;
    char force_peer[128] = {};
    // Outbound proxy every carrier dials through (http/socks5 URL).
    char upstream_proxy[512] = {};
    // Engine identity file (Cloudflare device certs). Not the UI settings file.
    char config_path[256] = "aether.toml";
    bool h2_enabled      = true;
    bool ech_enabled     = true;

    // MASQUE SNI (empty = Aether's v2.4 default www.cloudflare.com).
    char sni[128] = {};
    // Aether engine options (FcaeAether); empty strings take the engine default.
    char ech_dns[256] = {};
    char ech_domain[128] = {};
    char gool_inner[64] = {};
    char tls_ciphers[512] = {};
    char api_address[128] = {};
    char api_host[128] = {};
    char api_sni[128] = {};
    char exit_loc[128] = {};
    char tls_groups[256] = {};
    char tls13_ciphers[512] = {};
    char tls_key_shares[256] = {};
    char tls_sigalgs[512] = {};
    char tls_cert_compression[64] = {};
    char tls_alps[8] = {};
    char tls_trust_anchors[512] = {};
    char tls_server_padding[8] = {};
    bool tls_verify = false;
    bool disable_grease = false;
    bool fragment_sni = false;
    bool enable_grease_sigalgs = false;
    bool enable_ech_grease = false;
    bool disable_ocsp_stapling = false;
    bool disable_sct = false;
    bool disable_session_ticket = false;
    bool disable_extension_permutation = false;
    // aether v2.5.0. Where the outer handshake is dialled from: a two-letter
    // psiphon region ("DE"), or a proxy URL the HTTP/3 handshake is handed to.
    // Empty = straight out.
    char handshake_via[128] = {};
    // NAT64 selection: "auto", "off", countries ("GB,US") or IPv6 /96 prefixes.
    char nat64[128] = {};
    // Folder for the engine's per-run temporary state. Empty = the app's data
    // folder, which is what native Android builds used to be given anyway.
    char engine_config_dir[256] = {};
    // Engine skips certificate and web verification. Off unless asked for.
    bool aether_insecure = false;
    char tun_mtu[8] = "1500";
    char tun_tcp_sndbuf[32] = "256000";
    char tun_tcp_rcvbuf[32] = "256000";
    // Auto-tuning grows the receive buffer up to the kernel cap; on
    // high-latency, lossy links it tends to overshoot and add queueing
    // delay. OFF by default on every platform, opt-in here and on Android.
    bool tun_tcp_auto_tuning = false;
    // TUN DNS servers (comma separated per family). The bridge applies them
    // to the OS when the tunnel comes up and restores on down; defaults
    // mirror the Android VpnService hardcode.
    char tun_dns4[96]  = "1.1.1.1,1.0.0.1";
    char tun_dns6[112] = "2606:4700:4700::1111,2606:4700:4700::1001";
    // Keep RFC1918 and carrier-grade NAT on the physical interface, so a
    // printer, a NAS or the router's admin page keeps answering while the
    // tunnel is up. ON by default; the tunnel is for public traffic.
    bool tun_exclude_private = true;
    // Windows: while the tunnel is up, other apps cannot reach the internet
    // through a real adapter, so a socket bound to one (WebRTC binds one to
    // each) cannot leave beside the tunnel. ON by default.
    bool tun_leak_guard = true;
    // Zero Trust (Cloudflare Teams)
    char team_name[128] = {};
    char access_token[4096] = {};
    char access_client_id[128] = {};
    char access_client_secret[128] = {};
    char access_email[128] = {};
    // Inline routing rules (comma- or newline-separated)
    char routes_inline[2048] = {};
    int destination_mode = 2;
    // Rows are kind|protocol|ports|target, with no control characters.
    char destination_rows[65536] = {};
    std::string destination_envelope;
    bool destination_has_rules() const {
        for (const char* p=destination_rows; *p; ++p) if (*p!='\n' && *p!='\r') return true;
        return false;
    }
    std::string destination_policy_json() const {
        const int policy_mode=destination_mode;
        std::string out="{\"schema\":1,\"mode\":"+std::to_string(policy_mode)+",\"rules\":[";
        std::string rows=destination_rows; size_t start=0; bool first=true;
        while(start<rows.size()) {
            size_t end=rows.find('\n',start); if(end==std::string::npos)end=rows.size();
            auto row=rows.substr(start,end-start); start=end+1; if(row.empty())continue;
            size_t a=row.find('|'), b=a==std::string::npos?a:row.find('|',a+1), c=b==std::string::npos?b:row.find('|',b+1);
            if(c==std::string::npos) return "{}";
            if(!first)out+=",";
            first=false;
            auto field=[&](const char* key,const std::string& value){out+="\"";out+=key;out+="\":\"";core_json_escape_into(out,value);out+="\"";};
            out+="{";field("kind",row.substr(0,a));out+=",";field("protocol",row.substr(a+1,b-a-1));out+=",";field("ports",row.substr(b+1,c-b-1));out+=",";field("target",row.substr(c+1));out+="}";
        }
        return out+"]}";
    }
    const char* routing_document() {
        if(mode!=1 || destination_mode==0 || (destination_mode==2 && !destination_has_rules()))return routes_inline[0]?routes_inline:nullptr;
        destination_envelope="FCAE-DESTINATIONS/1\n{\"destinations\":"+destination_policy_json()+",\"legacy\":\"";
        core_json_escape_into(destination_envelope,routes_inline);destination_envelope+="\"}";
        return destination_envelope.c_str();
    }
    int sys_profile       = 0;   // 0=Auto, 1=Low, 2=Medium, 3=High

    // Verbosity of the aether ENGINE (FcaeEngineLog). 3 = info = default.
    // The FFI's own log callback level is fixed at info and not exposed.
    int  engine_log  = 3;

    // Route-core verbosity (FcaeEngineLog; Xray, sing-box, Mihomo).
    // 0 = silent by default; independent of the app's own FFI log level.
    int  core_log    = 0;

    // Verbosity of the tun2socks data plane (FcaeT2sLog): 1 = silent ..
    // 5 = debug. The netstack logs a line per connection when verbose,
    // which is noise for daily use; silent still lets error lines through.
    int  t2s_log     = 1;

    // The aether engine's default Tor SOCKS port (config.rs
    // DEFAULT_TOR_SOCKS_PORT). Shown in the field, but an untouched field
    // defers to the engine (to_config() sends 0) instead of pinning the
    // literal, so bumping the engine default re-tunes every saved config.
    static constexpr int kEngineDefaultTorSocksPort = 1821;
    // Tor's own SOCKS listener. Must differ from socks_port/http_port: in
    // Chain mode tor and the engine are both listening.
    uint16_t tor_socks_port = kEngineDefaultTorSocksPort;

    // Psiphon. Config JSON is built automatically (no paste field).
    char psiphon_region[8]    = {0};   // ISO code, "" = auto
    // Learned egress regions (CSV). Persists in the cfg so the region combo
    // starts populated even before this session's first Psiphon handshake;
    // refreshed by the engine poll whenever a non-empty list arrives.
    char psiphon_region_list[1024] = {0};
    int  psiphon_transport = 0;        // index into kPsiphonTransports, 0 = auto
    char psiphon_data_dir[512] = {0};
    int  psiphon_socks_port = 1823;    // config.rs DEFAULT_PSIPHON_SOCKS_PORT
    int  psiphon_http_port  = 1824;    // config.rs DEFAULT_PSIPHON_HTTP_PORT
    // Server-entry sources. tunnel-core has exactly three ways to learn its
    // first server entries; with none of them the controller sits on
    // "CandidateServers: count 0" forever and the tunnel never establishes.
    // At least one must be configured.
    // Built by to_config(): the default config JSON with the server-entry
    // fields merged in. to_config() returns a FcaeConfig pointing INTO this
    // string, and the connect worker immediately snapshots it — same
    // process-lifetime pattern as the other char[] fields.
    std::string psiphon_config_json_built;
    // Joined "v4,v6" built by to_config() for FcaeDnsConfig.server.
    char dns_server_built[224] = {0};

    // Firefox IP Protection. Secrets and pending FxA session state are never
    // persisted in the UI configuration file.
    char firefox_account_id[33] = {};
    char firefox_location[128] = {};
    char firefox_server[256] = {};
    int  firefox_transport = 0; // 0=auto, 1=h2, 2=h1, 3=h3
    char firefox_email[256] = {};
    char firefox_password[1024] = {};
    char firefox_code[256] = {};
    char firefox_pending_id[128] = {};
    char firefox_status[256] = {};
    uint64_t firefox_job = 0;
    uint64_t firefox_captcha_id = 0;
    char firefox_captcha_answer[257] = {};
    char firefox_operation[24] = {};
    bool firefox_totp = false;
    bool firefox_remove_in_flight = false;

    // Tor egress (inside the Aether engine, not a separate backend). Tor is a
    // chain hop, so only its bridges and its own ports live here.
    int  tor_bridges = 0;        // FcaeTorBridges
    char tor_bridge_lines[2048] = {};

    FcaeTelemetry telem = {};
    double last_telem_t = 0.0;

    mutable std::mutex logs_mutex;
    std::deque<LogLine> logs;
    int  max_logs    = 200;
    bool auto_scroll = true;
    bool purple_wash = true; // the violet aurora wash along the page edges
    bool portal_bloom = true; // the radial bloom around the connect portal (design: portal-glow)
    bool high_contrast = false; // stronger hairlines and dimmed text (design: high-contrast outlines)
    uint64_t logs_revision = 0; // guarded by logs_mutex, including ring eviction
    size_t logs_bytes = 0;
    std::atomic<bool> logging_enabled{true};
    /// UI text scale in percent, applied every frame as style.FontScaleMain on
    /// top of the host's per-monitor DPI factor. Rows size themselves from the
    /// resulting font height, so buttons and spacing grow with the text instead
    /// of clipping it. 100 = as designed; 75..250 is the accepted range, and
    /// the fallback for a display whose scaling the window does not inherit.
    int  ui_scale_percent = 100;
    bool auto_update_check  = true;
    // Show the device's public address on the Home card only while fully
    // disconnected. Connected sessions always use their active tunnel route.
    bool show_disconnected_real_ip = true;
    // Update channel: off = stable slot only; on = pre-releases also compete
    // (engine picks the higher of the two). Default off. Toggling the Logs-tab
    // checkbox re-runs the check immediately with the new value; the saved
    // config is what the startup auto-check uses.
    bool check_prereleases  = false;
    char save_status[128] = {};
    /// What the Logs page last copied. It is said once and then fades, so a
    /// copy leaves a word in the toolbar for as long as it takes to read it
    /// and no longer; `copy_status_at` is when it was written, which is what
    /// both frontends measure that fade from.
    char copy_status[64] = {};
    std::chrono::steady_clock::time_point copy_status_at{};

    /// Records what was just copied and starts its fade from the top.
    void note_copy(const char* fmt, ...) {
        std::va_list args;
        va_start(args, fmt);
        std::vsnprintf(copy_status, sizeof(copy_status), fmt, args);
        va_end(args);
        copy_status_at = std::chrono::steady_clock::now();
    }
    /// How visible the status is this frame: full while it is read, then a
    /// short fade, at the end of which the text itself is dropped. Both
    /// frontends ask once a frame, so the two pages fade identically.
    float copy_status_alpha() {
        if (!copy_status[0])
            return 0.0f;
        const float age = std::chrono::duration<float>(
            std::chrono::steady_clock::now() - copy_status_at).count();
        constexpr float hold = 1.6f, fade = 0.7f;
        if (age >= hold + fade) {
            copy_status[0] = '\0';
            return 0.0f;
        }
        return age <= hold ? 1.0f : 1.0f - (age - hold) / fade;
    }

    // Thread-safe: called from Rust FFI callback thread.
    void add_log(int level, const char* msg) {
        if (!msg) return;
        std::string s(msg);
        if (s.rfind("[psiphon] {", 0) != 0 && s.size() > 256) s.resize(256);
        const uint64_t ts_ms = static_cast<uint64_t>(
            std::chrono::duration_cast<std::chrono::milliseconds>(
                std::chrono::system_clock::now().time_since_epoch()).count());
        std::lock_guard<std::mutex> lock(logs_mutex);
        logs_bytes += s.size();
        logs.push_back(LogLine{level, std::move(s), ts_ms});
        ++logs_revision;
        while ((int)logs.size() > max_logs || (logs_bytes > 2 * 1024 * 1024 && logs.size() > 1)) {
            logs_bytes -= logs.front().text.size();
            logs.pop_front();
        }
    }

    std::string logs_as_text() const {
        std::lock_guard<std::mutex> lock(logs_mutex);
        std::string out;
        out.reserve(logs.size() * 64);
        for (const auto& e : logs) {
            out += e.text;
            out.push_back('\n');
        }
        return out;
    }

    void clear_logs() {
        std::lock_guard<std::mutex> lock(logs_mutex);
        logs.clear();
        logs_bytes = 0;
        ++logs_revision;
    }

    // Capture content and revision together, including same-size replacements.
    /// Refresh `out` only when the log changed since `revision`.
    /// The pair shape is kept for callers that predate LogLine (the Dear ImGui
    /// page and its tests): they see exactly the same level and text as before.
    void sync_logs(uint64_t& revision, std::vector<std::pair<int, std::string>>& out) const {
        std::lock_guard<std::mutex> lock(logs_mutex);
        if (revision == logs_revision) return;
        revision = logs_revision;
        out.clear();
        out.reserve(logs.size());
        for (const auto& e : logs)
            out.emplace_back(e.level, e.text);
    }

    /// The same snapshot with the arrival time kept, for the RmlUi log page.
    void sync_log_lines(uint64_t& revision, std::vector<LogLine>& out) const {
        std::lock_guard<std::mutex> lock(logs_mutex);
        if (revision == logs_revision) return;
        revision = logs_revision;
        out.assign(logs.begin(), logs.end());
    }

    /// Build a session config.
    ///
    /// Always starts from fcae_config_default() so struct_size/abi_version are
    /// stamped correctly and any field the UI does not yet expose gets a sane
    /// default instead of a zero.
    uint32_t parsed_tun_mtu() const {
        unsigned mtu = 0;
        bool mtu_valid = tun_mtu[0] != '\0';
        for (const char* p = tun_mtu; *p; ++p) {
            if (*p < '0' || *p > '9') { mtu_valid = false; break; }
            if (mtu > 9000) { mtu_valid = false; break; }
            mtu = mtu * 10 + static_cast<unsigned>(*p - '0');
        }
        return mtu_valid && mtu >= 1280 && mtu <= 9000 ? mtu : 0xffffffffu;
    }

    bool final_listener_is_urnetwork() const {
        return chain_transports.empty() ? backend == FCAE_BACKEND_URNETWORK : chain_transports.back() == 11;
    }

    bool final_listener_is_firefox() const {
        if (!chain_transports.empty()) return chain_transports.back() == 10;
        return backend == 2;
    }

    /// A saved core config by protocol-list position, or nullptr.
    const CoreConfigEntry* core_config_at(int transport) const {
        if (transport < kCoreTransportBase) return nullptr;
        const size_t index = (size_t)(transport - kCoreTransportBase);
        return index < core_configs.size() ? &core_configs[index] : nullptr;
    }

    static int core_backend_id(int selection) { return selection == 2 ? FCAE_BACKEND_MIHOMO : selection == 1 ? FCAE_BACKEND_SINGBOX : FCAE_BACKEND_XRAY; }
    static const char* core_backend_name(int selection) { return selection == 2 ? "Mihomo" : selection == 1 ? "sing-box" : "Xray"; }
    /// Where the entry at `transport` ends up in the serialised library, or -1
    /// when nothing is sent for it. Valid only after `build_core_library()`.
    int core_doc_index(int transport) const {
        if (transport < kCoreTransportBase) return -1;
        const size_t index = (size_t)(transport - kCoreTransportBase);
        return index < core_config_doc_index.size() ? core_config_doc_index[(size_t)index] : -1;
    }

    /// Send only the configs the route uses. Never omit an invalid selected
    /// profile: the runtime must report its validation error, not run another
    /// transport. Unrelated drafts and large libraries cannot displace it.
    void build_core_library() {
        core_library_built.clear();
        core_library_error.clear();
        core_config_doc_index.assign(core_configs.size(), -1);
        std::vector<size_t> selected;
        const auto include = [&](int transport) {
            if (!core_config_at(transport)) return;
            const size_t index = (size_t)(transport - kCoreTransportBase);
            if (std::find(selected.begin(), selected.end(), index) == selected.end())
                selected.push_back(index);
        };
        if ((backend >= 3 && backend <= 5)) include(kCoreTransportBase + core_selected);
        for (int transport : chain_transports) include(transport);
        if (selected.empty()) return;
        core_library_built += '[';
        int written = 0;
        for (size_t index : selected) {
            const CoreConfigEntry& entry = core_configs[index];
            if (written) core_library_built += ',';
            core_library_built += "{\"name\":\"";
            core_json_escape_into(core_library_built, entry.name);
            core_library_built += "\",\"backend\":\"";
            core_library_built += entry.backend == 2 ? "mihomo" : entry.backend == 1 ? "sing-box" : "xray";
            core_library_built += "\",\"config\":\"";
            core_json_escape_into(core_library_built, entry.text);
            core_library_built += "\"}";
            if (core_library_built.size() + 1 > kMaxCoreDocument) {
                // Keep the Android parcel bounded, but make the runtime refuse
                // the entire route rather than silently omit one of its hops.
                core_library_error = "selected saved configs exceed the 512 KiB session document limit";
                core_library_built.clear();
                std::fill(core_config_doc_index.begin(), core_config_doc_index.end(), -1);
                return;
            }
            core_config_doc_index[index] = written++;
        }
        core_library_built += ']';
    }

    /// An absent config is a dangling reference, never a built-in transport.
    /// Both desktop and Android hand it to the runtime for fail-closed validation.
    int core_session_index(int transport) const {
        const int doc = core_doc_index(transport);
        return doc >= 0 ? doc : (int)core_configs.size();
    }

    /// The core the session's final listener belongs to: 3 = Xray, 4 =
    /// sing-box, 5 = Mihomo, 0 for every other backend. A chain's last exit decides, and
    /// without a chain the main protocol does.
    int final_listener_core() const {
        int core = 0;
        if (!chain_transports.empty()) {
            const int transport = chain_transports.back();
            if (transport < kCoreTransportBase) return 0;
            const CoreConfigEntry* entry = core_config_at(transport);
            if (!entry) return 0;
            core = core_backend_id(entry->backend);
        } else if ((backend >= 3 && backend <= 5)) {
            const CoreConfigEntry* entry = final_core_config();
            core = entry ? core_backend_id(entry->backend) : backend;
        } else {
            return 0;
        }
        // Listener availability does not change which core the user selected.
        return core;
    }

    bool final_listener_is_core() const { return final_listener_core() >= 3; }

    /// The saved config the final hop runs, or nullptr for a built-in transport.
    const CoreConfigEntry* final_core_config() const {
        if (!chain_transports.empty()) return core_config_at(chain_transports.back());
        return core_config_at(kCoreTransportBase + core_selected);
    }

    /// Read one config's capabilities out of the engine and cache them on it.
    static void refresh_core_listeners(CoreConfigEntry& entry) {
        uint32_t socks_port = 0;
        uint32_t http_port = 0;
        entry.kinds = fcae_core_listeners(
            entry.text.c_str(),
            core_backend_id(entry.backend),
            &socks_port, &http_port);
        entry.pinned_socks_port = (uint16_t)socks_port;
        entry.pinned_http_port = (uint16_t)http_port;
    }

    /// Recompute every entry: after a load, an edit, an add or a removal.
    void refresh_core_listeners() {
        for (CoreConfigEntry& entry : core_configs) refresh_core_listeners(entry);
    }

    /// What the session's final listener can be answered on.
    uint32_t final_listener_kinds() const {
        const CoreConfigEntry* entry = final_listener_is_core() ? final_core_config() : nullptr;
        return entry ? entry->kinds
                     : FCAE_CORE_LISTENER_SOCKS | FCAE_CORE_LISTENER_HTTP;
    }

    uint16_t default_listener_socks_port() const {
        switch (final_listener_core()) {
            case 3: return kXrayDefaultSocksPort;
            case 4: return kSingBoxDefaultSocksPort;
            case 5: return kMihomoDefaultSocksPort;
            default: return final_listener_is_firefox() ? kFirefoxDefaultSocksPort : final_listener_is_urnetwork() ? 1833 : 1819;
        }
    }

    /// A port the config pins outranks the app default, and only the default:
    /// the engine rewrites a native config's listener to whatever the session
    /// asks for, so a value of the user's own is never overruled.
    uint16_t pinned_or(uint16_t configured, uint16_t fallback, bool socks) const {
        const CoreConfigEntry* entry = final_core_config();
        const uint16_t pinned = entry ? (socks ? entry->pinned_socks_port : entry->pinned_http_port) : 0;
        return (configured == fallback && pinned) ? pinned : configured;
    }

    uint16_t listener_socks_port() const {
        switch (final_listener_core()) {
            case 3: return pinned_or(xray_socks_port, kXrayDefaultSocksPort, true);
            case 4: return pinned_or(singbox_socks_port, kSingBoxDefaultSocksPort, true);
            case 5: return pinned_or(mihomo_socks_port, kMihomoDefaultSocksPort, true);
            default: return final_listener_is_firefox() ? firefox_socks_port : final_listener_is_urnetwork() ? ur_socks_port : socks_port;
        }
    }

    uint16_t listener_http_port() const {
        switch (final_listener_core()) {
            case 3: return pinned_or(xray_http_port, kXrayDefaultHttpPort, false);
            case 4: return pinned_or(singbox_http_port, kSingBoxDefaultHttpPort, false);
            case 5: return pinned_or(mihomo_http_port, kMihomoDefaultHttpPort, false);
            default: return final_listener_is_firefox() ? firefox_http_port : final_listener_is_urnetwork() ? ur_http_port : http_port;
        }
    }

    bool listener_socks_requested() const {
        switch (final_listener_core()) {
            case 3: return xray_socks_enabled;
            case 4: return singbox_socks_enabled;
            case 5: return mihomo_socks_enabled;
            default: return final_listener_is_firefox() ? firefox_socks_enabled : final_listener_is_urnetwork() ? ur_socks_enabled : socks_enabled;
        }
    }

    bool listener_http_requested() const {
        switch (final_listener_core()) {
            case 3: return xray_http_enabled;
            case 4: return singbox_http_enabled;
            case 5: return mihomo_http_enabled;
            default: return final_listener_is_firefox() ? firefox_http_enabled : final_listener_is_urnetwork() ? ur_http_enabled : http_enabled;
        }
    }

    /// A core config that declares no inbound of a type cannot answer on it, so
    /// the switch does not open a listener nothing serves.
    bool listener_socks_enabled() const {
        return listener_socks_requested()
            && (final_listener_kinds() & FCAE_CORE_LISTENER_SOCKS) != 0;
    }

    bool listener_http_enabled() const {
        return listener_http_requested()
            && (final_listener_kinds() & FCAE_CORE_LISTENER_HTTP) != 0;
    }

    FcaeConfig to_config() {
        FcaeConfig c;
        fcae_config_default(&c);

        // The saved core configs, as the one document the engine validates.
        // Positions are fixed for the whole call, which is what the "#N"
        // references below rely on.
        build_core_library();
        c.core.library    = core_library_built.empty() ? nullptr : core_library_built.c_str();
        c.core.log_level  = (core_log >= 0 && core_log <= 5) ? (FcaeEngineLog)core_log
                                                             : FCAE_ENGINE_LOG_OFF;
        const int main_doc = (backend >= 3 && backend <= 5)
            ? core_session_index(kCoreTransportBase + core_selected) : -1;
        core_ref_built.clear();
        if (main_doc >= 0 || !core_library_error.empty()) {
            core_ref_built = core_library_error.empty() ? "#" + std::to_string(main_doc) : core_library_error;
            c.core.config_ref = core_ref_built.c_str();
        }
        const CoreConfigEntry* main_entry = (backend >= 3 && backend <= 5)
            ? core_config_at(kCoreTransportBase + core_selected) : nullptr;
        c.backend = main_entry ? (FcaeBackend)core_backend_id(main_entry->backend)
                               : (FcaeBackend)backend;

        // Preserve every hop, including missing references. Validation resolves
        // the whole route before starting a carrier; shortening it is unsafe.
        chain_core_refs_built.clear();
        for (int transport : chain_transports) {
            if (transport >= kCoreTransportBase)
                chain_core_refs_built.push_back("#" + std::to_string(core_session_index(transport)));
        }
        size_t core_ref = 0;
        chain_hops_built.clear();
        chain_hops_built.reserve(chain_transports.size());
        for (int transport : chain_transports) {
            if (transport >= kCoreTransportBase) {
                FcaeChainHop core_hop{};
                // The referenced entry decides the backend and the profile, so
                // the fallback here stays neutral instead of claiming a core.
                core_hop.backend = FCAE_BACKEND_AETHER;
                core_hop.protocol = FCAE_PROTOCOL_AUTO;
                core_hop.config_ref = chain_core_refs_built[core_ref++].c_str();
                chain_hops_built.push_back(core_hop);
                continue;
            }
            FcaeChainHop hop{};
            hop.backend = transport == 5 ? FCAE_BACKEND_PSIPHON : transport == 10 ? FCAE_BACKEND_FIREFOX : transport == 11 ? FCAE_BACKEND_URNETWORK : FCAE_BACKEND_AETHER;
            hop.h2_enabled = transport == 1 || transport == 7 || transport == 9;
            switch (transport) {
                case 0: case 1: hop.protocol = FCAE_PROTOCOL_MASQUE; break;
                case 2: hop.protocol = FCAE_PROTOCOL_WIREGUARD; break;
                case 4: hop.protocol = FCAE_PROTOCOL_TOR; break;
                case 5: case 10: case 11: hop.protocol = FCAE_PROTOCOL_AUTO; break;
                case 6: case 7: hop.protocol = FCAE_PROTOCOL_MASQUE_IN_MASQUE; break;
                case 8: case 9: hop.protocol = FCAE_PROTOCOL_WARP_IN_MASQUE; break;
                default: hop.protocol = FCAE_PROTOCOL_GOOL; break;
            }
            chain_hops_built.push_back(hop);
        }
        c.chain.hops = chain_hops_built.data();
        c.chain.hop_count = (uint32_t)chain_hops_built.size();
        // A saved config has no transport dimension of its own: the profile
        // carries it, and a stale protocol id must not be layered on top.
        c.protocol         = (main_doc >= 0 || (backend >= 3 && backend <= 5)) ? FCAE_PROTOCOL_AUTO
                           : (protocol >= 0 && protocol <= 6) ? (FcaeProtocol)protocol : FCAE_PROTOCOL_MASQUE;
        // Mode is shared by every protocol/backend: once the UI selects TUN,
        // never let a Psiphon/Tor mapping silently turn it back into Proxy.
        c.mode             = mode == 1 ? FCAE_MODE_TUN : FCAE_MODE_PROXY;
        c.scan_mode        = (scan_mode >= 0 && scan_mode <= 4) ? (FcaeScanMode)scan_mode : FCAE_SCAN_BALANCED;
        c.ip_version       = (ip_version == 4 || ip_version == 6 || ip_version == 10) ? (FcaeIpVersion)ip_version : FCAE_IP_V4;
        c.sys_profile      = (sys_profile >= 0 && sys_profile <= 3) ? (FcaeSysProfile)sys_profile : FCAE_PROFILE_AUTO;
        c.lan_sharing      = lan_sharing;
        c.quick_reconnect  = quick_reconnect;
        c.tun_mtu = mode == 1 ? parsed_tun_mtu() : 1500;
        const uint32_t snd = mode == 1 && tun_engine == 0 ? fcae_parse_tcp_buffer_size(tun_tcp_sndbuf) : 256000;
        const uint32_t rcv = mode == 1 && tun_engine == 0 ? fcae_parse_tcp_buffer_size(tun_tcp_rcvbuf) : 256000;
        // Never turn malformed UI input into the ABI's zero/default sentinel.
        c.tun_tcp_sndbuf = snd ? snd : 0xffffffffu;
        c.tun_tcp_rcvbuf = rcv ? rcv : 0xffffffffu;
        c.tun_tcp_auto_tuning = mode == 1 && tun_engine == 0 && tun_tcp_auto_tuning ? 1 : 2;
        c.tun2socks_log_level = (uint64_t)t2s_log;
        c.tun_engine     = (tun_engine > 0 && tun_engine < (int)fcae_tun_engine_count())
                               ? (uint64_t)tun_engine
                               : FCAE_TUN_ENGINE_TUN2SOCKS;
        c.socks_port       = listener_socks_enabled() ? listener_socks_port() : 0;
        c.http_port        = listener_http_enabled() ? listener_http_port() : 0;
        c.tor_http_port    = tor_http_enabled ? tor_http_port : 0;
        c.force_peer       = force_peer[0] ? force_peer : nullptr;
        c.upstream_proxy   = upstream_proxy[0] ? upstream_proxy : nullptr;
        c.config_path      = config_path;

        c.obfuscation.noize_profile    = noize_profile;
        c.obfuscation.fragment_enabled = fragment_enabled;
        c.obfuscation.frag_min_size    = (uint32_t)frag_min_size;
        c.obfuscation.frag_max_size    = (uint32_t)frag_max_size;
        c.obfuscation.frag_min_delay_ms = (uint32_t)frag_min_delay;
        c.obfuscation.frag_max_delay_ms = (uint32_t)frag_max_delay;
        c.obfuscation.h2_enabled       = h2_enabled;
        c.obfuscation.ech_enabled      = ech_enabled;
        c.aether.ech_dns        = ech_dns[0] ? ech_dns : nullptr;
        c.aether.ech_domain     = ech_domain[0] ? ech_domain : nullptr;
        c.aether.gool_inner     = gool_inner[0] ? gool_inner : nullptr;
        c.aether.tls_ciphers    = tls_ciphers[0] ? tls_ciphers : nullptr;
        c.aether.api_address    = api_address[0] ? api_address : nullptr;
        c.aether.api_host       = api_host[0] ? api_host : nullptr;
        c.aether.api_sni        = api_sni[0] ? api_sni : nullptr;
        c.aether.exit_loc       = exit_loc[0] ? exit_loc : nullptr;
        c.dns.tls_groups         = tls_groups[0] ? tls_groups : nullptr;
        c.aether.tls13_ciphers   = tls13_ciphers[0] ? tls13_ciphers : nullptr;
        c.aether.tls_key_shares  = tls_key_shares[0] ? tls_key_shares : nullptr;
        c.aether.tls_sigalgs     = tls_sigalgs[0] ? tls_sigalgs : nullptr;
        c.aether.tls_cert_compression = tls_cert_compression[0] ? tls_cert_compression : nullptr;
        c.aether.tls_alps        = tls_alps[0] ? tls_alps : nullptr;
        c.aether.tls_trust_anchors = tls_trust_anchors[0] ? tls_trust_anchors : nullptr;
        c.aether.tls_server_padding = tls_server_padding[0] ? tls_server_padding : nullptr;
        c.aether.tls_verify     = tls_verify;
        c.aether.disable_grease = disable_grease;
        c.aether.fragment_sni   = fragment_sni;
        c.aether.enable_grease_sigalgs = enable_grease_sigalgs;
        c.aether.enable_ech_grease = enable_ech_grease;
        c.aether.disable_ocsp_stapling = disable_ocsp_stapling;
        c.aether.disable_sct = disable_sct;
        c.aether.disable_session_ticket = disable_session_ticket;
        c.aether.disable_extension_permutation = disable_extension_permutation;
        // ABI v27 -- aether v2.5.0 engine options. The worker that starts the
        // session resolves config_dir to an absolute, existing folder; every
        // other consumer (Android session JSON, route tests) reads these
        // straight from the shared config.
        c.aether.handshake_via = handshake_via[0] ? handshake_via : nullptr;
        c.aether.nat64         = nat64[0] ? nat64 : nullptr;
        c.aether.config_dir    = engine_config_dir[0] ? engine_config_dir : nullptr;
        c.aether.insecure      = aether_insecure;

        // Where does this session's traffic end. Psiphon exits are IPv4-only,
        // and an exit is whatever the last hop runs.
        const int final_backend = !chain_hops_built.empty() ? (int)chain_hops_built.back().backend : backend;
        const bool psiphon_exit = (final_backend == FCAE_BACKEND_PSIPHON);

        c.dns.sni = sni[0] ? sni : nullptr;
        // Desktop uses default IPv4 resolvers when this override is empty.
        // Configured DNS is applied on `up` and restored on `down`.
        // In a psiphon_exit session the override carries the v4 servers
        // ONLY: a v6 entry would point the host resolver at an address the
        // v4-only exit cannot reach -- and on a host with native IPv6 the
        // query would LEAVE the tunnel entirely.
        std::snprintf(dns_server_built, sizeof(dns_server_built), "%s%s%s",
                      tun_dns4,
                      (tun_dns4[0] && tun_dns6[0] && !psiphon_exit) ? "," : "",
                      psiphon_exit ? "" : tun_dns6);
        c.dns.server = dns_server_built[0] ? dns_server_built : nullptr;

        c.routing.rules_file   = nullptr;
        c.routing.rules_inline = routing_document();

        c.zero_trust.team_name    = team_name[0] ? team_name : nullptr;
        c.zero_trust.access_token = access_token[0] ? access_token : nullptr;
        c.zero_trust.access_email = access_email[0] ? access_email : nullptr;

        c.engine_log       = (engine_log >= 0 && engine_log <= 5) ? (FcaeEngineLog)engine_log : FCAE_ENGINE_LOG_INFO;

        // Tor's own mode is not a setting any more: a Tor hop is a chain hop,
        // and the runtime gives it its own mode. Only the bridges and the ports
        // travel from here.
        c.tor.mode         = FCAE_TOR_OFF;
        c.tor.bridges      = (tor_bridges >= 0 && tor_bridges <= 3) ? (FcaeTorBridges)tor_bridges : FCAE_TOR_BRIDGES_NONE;
        c.tor.bridge_lines = tor_bridge_lines[0] ? tor_bridge_lines : nullptr;
        // Field == engine default -> send 0 (defer); explicit edit -> verbatim.
        c.tor.socks_port   = (uint16_t)(tor_socks_port == kEngineDefaultTorSocksPort
                                        ? 0 : tor_socks_port);

        if (mode == 1 && listener_http_enabled()) c._reserved[0] |= FCAE_CONFIG_TUN_HTTP;
        // The bit means "route private ranges in"; the default leaves it clear.
        if (mode == 1 && !tun_exclude_private) c._reserved[0] |= FCAE_CONFIG_TUN_ROUTE_PRIVATE;
        // The bit means "leave the other adapters open"; the default leaves it clear.
        if (mode == 1 && !tun_leak_guard) c._reserved[0] |= FCAE_CONFIG_TUN_NO_LEAK_GUARD;

        // Built in-process. Process-lifetime pointer is safe for fcae_start.
        static const char kDefaultPsiphonConfig[] =
            "{\"PropagationChannelId\":\"FFFFFFFFFFFFFFFF\","
            "\"SponsorId\":\"FFFFFFFFFFFFFFFF\","
            "\"ClientVersion\":\"1\","
            "\"TunnelPoolSize\":1,"
            "\"DisableLocalSocksAuth\":true,"
            "\"EmitDiagnosticNotices\":true,"
            "\"UseIndistinguishableTLS\":true}";
        // Splice the server-entry sources into the config object. tunnel-core
        // bootstraps from the embedded list OR RemoteServerListUrl
        // (+RemoteServerListSignaturePublicKey); the all-F sponsor IDs ship
        // no entries by themselves, so without one of these fields Psiphon
        // can never leave CandidateServers count 0.
        std::string json = kDefaultPsiphonConfig;
        // Server-entry sources are no longer user-configurable here: the
        // core falls back to its built-in legacy remote list (+ embedded
        // entries auto-loaded from <data folder>/psiphon_servers.txt by the
        // start worker, and the legacy-list injection in the psiphon
        // bridge). Only the transport choice needs splicing in.
        if (!psiphon_socks_enabled) json.insert(json.size() - 1, ",\"DisableLocalSocksProxy\":true");
        if (!psiphon_http_enabled) json.insert(json.size() - 1, ",\"DisableLocalHTTPProxy\":true");
        // Every backend's switches, because a hop in a chain is dialled through
        // its own listener too: a core that only appears in the middle of a
        // route still opens the SOCKS5 and HTTP listeners the user configured.
        // Their ports travel with them for the same reason: a hop is one
        // instance of one core, so it listens where the user pointed that core
        // instead of on a number nobody can configure against.
        const auto port = [](uint16_t value) { return std::to_string((unsigned)value); };
        json.insert(json.size() - 1,
            std::string(",\"FCAEListeners\":{\"aetherSocks\":") + (socks_enabled ? "true" : "false") +
            ",\"aetherHttp\":" + (http_enabled ? "true" : "false") +
            ",\"aetherSocksPort\":" + port(socks_port) +
            ",\"aetherHttpPort\":" + port(http_port) +
            ",\"urnetworkSocks\":" + (ur_socks_enabled ? "true" : "false") +
            ",\"urnetworkHttp\":" + (ur_http_enabled ? "true" : "false") +
            ",\"urnetworkSocksPort\":" + port(ur_socks_port) +
            ",\"urnetworkHttpPort\":" + port(ur_http_port) +
            ",\"firefoxSocks\":" + (firefox_socks_enabled ? "true" : "false") +
            ",\"firefoxHttp\":" + (firefox_http_enabled ? "true" : "false") +
            ",\"firefoxSocksPort\":" + port(firefox_socks_port) +
            ",\"firefoxHttpPort\":" + port(firefox_http_port) +
            ",\"torSocks\":" + (tor_socks_enabled ? "true" : "false") +
            ",\"torHttp\":" + (tor_http_enabled ? "true" : "false") +
            ",\"xraySocks\":" + (xray_socks_enabled ? "true" : "false") +
            ",\"xrayHttp\":" + (xray_http_enabled ? "true" : "false") +
            ",\"xraySocksPort\":" + port(xray_socks_port) +
            ",\"xrayHttpPort\":" + port(xray_http_port) +
            ",\"singboxSocks\":" + (singbox_socks_enabled ? "true" : "false") +
            ",\"singboxHttp\":" + (singbox_http_enabled ? "true" : "false") +
            ",\"singboxSocksPort\":" + port(singbox_socks_port) +
            ",\"singboxHttpPort\":" + port(singbox_http_port) +
            ",\"mihomoSocks\":" + (mihomo_socks_enabled ? "true" : "false") +
            ",\"mihomoHttp\":" + (mihomo_http_enabled ? "true" : "false") +
            ",\"mihomoSocksPort\":" + port(mihomo_socks_port) +
            ",\"mihomoHttpPort\":" + port(mihomo_http_port) + "}");
        json = merge_psiphon_transport(json, psiphon_transport);
        psiphon_config_json_built = json;
        c.psiphon.config_json   = psiphon_config_json_built.c_str();
        c.psiphon.egress_region = psiphon_region[0] ? psiphon_region : nullptr;
        c.psiphon.data_root_dir = psiphon_data_dir[0] ? psiphon_data_dir : nullptr;
        c.psiphon.socks_port    = (uint16_t)std::clamp(psiphon_socks_port, 1, 65535);
        c.psiphon.http_port     = (uint16_t)std::clamp(psiphon_http_port, 1, 65535);
        c.firefox.account_id = firefox_account_id[0] ? firefox_account_id : nullptr;
        c.firefox.location = firefox_location[0] ? firefox_location : nullptr;
        c.firefox.server = firefox_server[0] ? firefox_server : nullptr;
        static const char* const kFirefoxTransports[] = {"auto", "h2", "h1", "h3"};
        c.firefox.transport = kFirefoxTransports[(firefox_transport >= 0 && firefox_transport <= 3) ? firefox_transport : 0];

        return c;
    }

    /// Splice "LimitTunnelProtocols" for the selected transport.
    /// 0 = Auto: omit the field entirely so tunnel-core uses its full
    /// default protocol set. Every other entry is exactly one protocol,
    /// named with the verbatim constant from tunnel-core's protocol.go
    /// SupportedTunnelProtocols — an unsupported name (or the
    /// client-disabled TAPDANCE-OSSH) fails config validation and the whole
    /// start. Index order is stable across versions so saved configs never
    /// remap; new protocols append. Keep in step with the combo labels in
    /// ui_render.cpp and with PsiphonTunnelService.TRANSPORT_PROTOCOLS.
    static std::string merge_psiphon_transport(const std::string& json, int selection) {
        static const char* const kProtocols[] = {
            nullptr,                                                   // 0: Auto
            "SSH", "OSSH", "TLS-OSSH", "SHADOWSOCKS-OSSH", "QUIC-OSSH",
            "UNFRONTED-MEEK-OSSH", "UNFRONTED-MEEK-HTTPS-OSSH",
            "UNFRONTED-MEEK-SESSION-TICKET-OSSH",
            "FRONTED-MEEK-OSSH", "FRONTED-MEEK-HTTP-OSSH",
            "FRONTED-MEEK-QUIC-OSSH", "CONJURE-OSSH",
            "INPROXY-WEBRTC-SSH", "INPROXY-WEBRTC-OSSH",
            "INPROXY-WEBRTC-TLS-OSSH", "INPROXY-WEBRTC-SHADOWSOCKS-OSSH",
            "INPROXY-WEBRTC-QUIC-OSSH",
            "INPROXY-WEBRTC-UNFRONTED-MEEK-OSSH",
            "INPROXY-WEBRTC-UNFRONTED-MEEK-HTTPS-OSSH",
            "INPROXY-WEBRTC-UNFRONTED-MEEK-SESSION-TICKET-OSSH",
            "INPROXY-WEBRTC-FRONTED-MEEK-OSSH",
            "INPROXY-WEBRTC-FRONTED-MEEK-HTTP-OSSH",
            "INPROXY-WEBRTC-FRONTED-MEEK-QUIC-OSSH",
        };
        if (selection <= 0 || selection >= (int)(sizeof(kProtocols) / sizeof(kProtocols[0])))
            return json;
        if (json.find("\"LimitTunnelProtocols\"") != std::string::npos) return json;
        size_t close = json.find_last_of('}');
        if (close == std::string::npos) return json;
        std::string out = json.substr(0, close);
        while (!out.empty() && (out.back() == ' ' || out.back() == '\n' ||
                                out.back() == '\r' || out.back() == '\t')) out.pop_back();
        if (!out.empty() && out.back() == ',') out.pop_back();
        return out + ",\"LimitTunnelProtocols\":[\"" + kProtocols[selection] + "\"]}";
    }

    /// Splice "key": "value" into a flat Psiphon config JSON object.
    ///
    /// Textual like the Rust side's injectors (this TU deliberately has no
    /// JSON dependency), so the value is JSON-string-escaped first. A field
    /// the caller already set is left alone.
    static std::string merge_psiphon_string_field(
            const std::string& json, const char* key, const char* raw_value) {
        if (!raw_value || !raw_value[0]) return json;
        std::string value;
        value.reserve(strlen(raw_value) + 2);
        for (const char* p = raw_value; *p; ++p) {
            switch (*p) {
                case '"':  value += "\\\""; break;
                case '\\': value += "\\\\"; break;
                case '\n': value += "\\n";  break;
                case '\r': value += "\\r";  break;
                case '\t': value += "\\t";  break;
                default:   value += *p;     break;
            }
        }
        const std::string pair = std::string("\"") + key + "\":\"" + value + "\"";
        if (json.find("\"" + std::string(key) + "\"") != std::string::npos) {
            return json; // already present; do not duplicate
        }
        size_t close = json.find_last_of('}');
        if (close == std::string::npos) return json;
        std::string out = json.substr(0, close);
        // Trim whitespace and a dangling comma before appending.
        while (!out.empty() && (out.back() == ' ' || out.back() == '\n' ||
                                out.back() == '\r' || out.back() == '\t')) out.pop_back();
        if (!out.empty() && out.back() == ',') out.pop_back();
        return out + "," + pair + "}";
    }
};

extern AppState g_app;

void ui_init();
#ifdef _WIN32
// Queue actions for the UI/window thread; they are handled while hidden too.
// action: 1 connect, 2 disconnect, 3 clear error.
void ui_request_tray_toggle(int action);
void ui_request_tray_tun_control(bool resume);
bool ui_tray_action_pending();
#endif
void ui_frame();
void ui_shutdown();
#if defined(ANDROID)
void ui_release_view();
#endif
void render_ui();
void log_callback(FcaeLogLevel level, const char* message, void* user_data);

// A frame is painted only when its content fingerprint changed, on input, or
// while something animates (spinner, animated sponsor card, caret). Platform
// main loops call ui_should_render() before each frame and wait for
// ui_sleep_ms() in between.

/// Should the platform paint a frame now?
/// Polls telemetry and sponsor state when due and returns true when the
/// painted content would differ, for a pending redraw request, a running
/// connect spinner, or while `interacting` is true.
// Connection errors are observed once per distinct error episode on the UI
// thread. The pending notice survives page / renderer changes until dismissed.
void ui_observe_connection_error(const FcaeTelemetry& telemetry);
// Safe for a worker thread reporting an immediate connection-start failure.
void ui_post_connection_error(const char* message);
bool ui_connection_error_pending();
const char* ui_connection_error_message();
void ui_dismiss_connection_error();
bool ui_should_render(bool interacting);
void ui_autosave_tick();

// Stores the interface layer choice now. The value itself lives in g_app.ui_layer;
// this exists because save_config() is private to ui_render.cpp but the RmlUi
// layer writes the same setting from its own page.
void ui_save_config();
void ui_update_channel_changed();
/// Start an update check through the platform's best path: Android fetches
/// version.json on its Java network stack, every other host uses the runtime.
void ui_update_check_async(bool include_prereleases);
/// Read the update state, including Android host-fetched results and a
/// channel refresh waiting for an in-flight check. Both frontends use this
/// instead of calling fcae_poll_update() directly.
void ui_poll_update(FcaeStatus& status, FcaeUpdateInfo& info);
#if defined(ANDROID)
/// Report an Android host fetch to the shared update state. `generation`
/// identifies the check that started the fetch; stale callbacks are ignored.
void ui_update_android_manifest(const char* json, bool include_prereleases, uint64_t generation);
void ui_update_android_failed(const char* message, uint32_t error_kind, uint64_t generation);
#endif

/// Open the release page of the update the last check found. Returns false when
/// the last check did not find one, or its URL is not one of this app's
/// releases, in which case the caller should start a check instead. The RmlUi
/// layer has no update dialog, so its header pill is the whole control: a press
/// on "UPDATE!" has to lead to the build the pill is announcing.
bool ui_open_update_download();
// Shared saved-config operations for non-ImGui frontends; UI thread only.
bool ui_core_save(int row, const std::string& name, int backend, const std::string& text, std::string& error);
bool ui_core_remove(int row);
void ui_core_import_text(const char* text);
void ui_core_import_tick();
std::string ui_core_import_status();
void ui_apply_backend_log_level(int backend, int level);
// Snapshot and test exactly the configs belonging to one subscription group.
bool ui_core_test_group(int group);
bool ui_core_group_busy();
bool ui_core_group_fetch(int group, const std::string& url, const std::string& name, std::string& error);
bool ui_core_group_save(int group, const std::string& url, const std::string& name, std::string& error);
bool ui_core_group_remove(int group, std::string& error);


// Implemented by each desktop renderer (OpenGL or DX11).
// Shared backend texture slots: sponsor foreground/background, CAPTCHA,
// backdrop, the shared About, refresh and sound glyphs, and the blurred copy of
// the backdrop the ImGui glass panels sample. Hosts release all slots.
constexpr int kUiSoundOnIconSlot = 6;
constexpr int kUiSoundOffIconSlot = 7;
constexpr int kUiBlurredBackdropSlot = 8;
constexpr int kUiTextureSlotCount = 9;
constexpr int kUiAboutIconSlot = 4;
constexpr int kUiRefreshIconSlot = 5;
ImTextureID sponsor_texture_update(const uint8_t* rgba, int width, int height, uint64_t generation, int slot);

/// The app's own mark, uploaded once and drawn in the header beside the name,
/// in both render layers, from the same bytes -- so the two headers cannot
/// disagree about what the logo looks like. Returns a null texture if the
/// backend has not created its device yet.
ImTextureID ui_logo_texture();

/// Drop the mark's texture. A host must call this wherever it drops the other
/// UI textures (device lost, GL context recreated, window destroyed): a handle
/// kept across a device loss names nothing, and the next texture the driver
/// creates can land on the same handle, which would put somebody else's
/// picture -- a sponsor frame, an app icon -- in the header slot.
void ui_logo_texture_release();

/// Mark the item that was just submitted as one a sideways drag belongs to.
///
/// A touch screen has no hover and no mouse button: the hosts turn a finger
/// into a click only once it has come up, so that a swipe scrolls instead of
/// pressing whatever it started on. A slider is the exception -- a finger that
/// goes down on one and slides sideways is dragging the slider, not the page.
/// Calling this right after the item is submitted tells the host's touch
/// adapter to forward such a drag as a press and a drag. Hosts without touch
/// input implement it as nothing.
void ui_touch_horizontal_drag_item();

/// How long (ms) the platform waits before calling ui_should_render() again:
/// one 30 FPS frame while animating, longer when idle or unfocused.
unsigned ui_sleep_ms();

/// Request one extra repaint (call from window event handlers).
void ui_request_redraw();

/// Connect or disconnect, whichever the current state calls for. Both render
/// layers call this, so the two interfaces perform the same action.
void ui_toggle_connection(double now);

/// The tunnel half of the session control, as one state source for both render
/// layers.
///
/// `ui_tun_paused()` is what the control shows: what the engine reports, or --
/// while a pause/resume this UI asked for has not been answered yet -- what was
/// asked for. A detached worker (or, on Android, the service) can take a moment
/// to answer, and a control that is read straight from the engine flips back to
/// the old word for that moment.
///
/// `ui_tun_set_paused(true)` stops the tunnel of the running session and
/// `false` starts it again; both layers call this one function, so the two
/// interfaces cannot perform different actions for the same press.
///
/// `ui_tun_control_visible()` is whether the control belongs on screen at all:
/// a TUN session that is up or coming up, or one whose tunnel is paused and
/// can only be started from here. With nothing running there is nothing to
/// stop, and the control is not drawn.
bool ui_tun_paused();
void ui_tun_set_paused(bool paused);
bool ui_tun_control_visible();

/// Refresh the shared telemetry snapshot now (same throttle as
/// ui_should_render()). The RmlUi host calls this once per frame so the
/// shared predicates it asks -- ui_tun_control_visible(), session live/mode --
/// read the same fresh snapshot the ImGui frame reads. Call only after runtime
/// init has published Ready (the RmlUi host gates it on ui_runtime_ready()).
void ui_poll_telemetry_now();

/// The age of the current session in seconds: the engine's own count when it
/// reports one, otherwise how long this process has been showing the session.
/// Both render layers format from this, so their counters cannot disagree.
unsigned long long telemetry_uptime_seconds(unsigned long long reported);

/// A session's age, formatted for display: "42s", "30m 47s", "1h 04m",
/// "3d 06h", "1y 005d" (365-day years). One formatter for both widget layers, so the two pages cannot
/// print a different string for the same second.
// Shared IEC-scaled display for transfer totals and rates (up to EB).
void telemetry_format_quantity(char* buf, size_t len, uint64_t value, bool rate);
void telemetry_format_duration(unsigned long long seconds, char* out, size_t cap);
/// Register the platform window a redraw request must wake (nullptr clears it).
void ui_set_window_handle(void* window);
/// Act on a pending elevation hand-off; called by the frame loop.
void ui_handoff_tick();
bool ui_runtime_ready();
bool ui_runtime_finished();
void ui_show_settings();

/// Bookkeeping after a frame was actually painted. Called by ui_frame().
void ui_note_frame_drawn();

/// Tell the sponsor audio layer whether the native desktop window is visible.
/// Minimized/hidden windows must not keep media audio alive.
void ui_set_window_visible(bool visible);

/// Whether the native window has keyboard focus; unfocused windows poll less.
void ui_set_window_focused(bool focused);

/// Monotonic clock in seconds, shared by the telemetry poll and the render gate.
double ui_now_seconds();

// ---- The background picker, for both widget layers ------------------------
//
// Round B asked for the same background control on both layers, and it is the
// same setting: two drawings of one list. These calls are the whole contract --
// the Dear ImGui page uses them for nothing (it draws the list itself), and the
// RmlUi page uses them to build its markup. Nothing here touches the window.

/// 0 = the built-in picture, 1 = none, 2 = one the user added.
// Decoded custom artwork shared by both renderers. The pointer is borrowed
// until the next background selection; generation changes on each new image.
bool ui_background_custom_pixels(const uint8_t*& rgba, int& width, int& height, uint64_t& generation);
int ui_background_mode();
/// How many pictures the user has added.
int ui_background_image_count();
/// The file name of the picture at `index`, or "" when there is none.
const char* ui_background_image_name(int index);
/// Whether `index` is the picture being drawn.
bool ui_background_image_active(int index);
/// Choose the built-in picture (0) or none (1).
void ui_background_choose_preset(int preset);
/// Draw the added picture at `index`.
void ui_background_choose_image(int index);
/// Forget the added picture at `index`, deleting its file.
void ui_background_remove_image(int index);
/// Open the system's file picker; the answer arrives through
/// ui_background_image_picked(), exactly as it does for the Dear ImGui page.
void ui_background_add_image();
/// The one line the picker has to say (a failure, usually), or "".
const char* ui_background_note();

/// What the system's file picker answered to "+ Add image...": the UTF-8 path
/// of the file the user chose. Safe to call from any thread. An empty path says
/// that no picker could be opened; a cancelled one answers nothing.
void ui_background_image_picked(const char* path);
// Drain asynchronous picker results on the active UI's main thread.
void ui_process_background_selection();
#if defined(__APPLE__) && !defined(FCAE_IOS)
/// Implemented by the macOS host: opens the system's open panel for one image
/// and answers through ui_background_image_picked().
void mac_pick_background_image();
#endif

// Live listener records for UI layers.
uint32_t fcae_ui_live_listeners(char* out, uint32_t capacity);

// Borrowed on the UI thread; frame pointers remain valid until the next poll.
struct UiSponsorSnapshot {
    FcaeSponsorInfo info;
    const uint8_t* foreground;
    const uint8_t* background;
    size_t foreground_size;
    size_t background_size;
    uint64_t foreground_generation;
    uint64_t background_generation;
};
UiSponsorSnapshot ui_sponsor_snapshot();
float ui_sponsor_card_height(unsigned message_scale);
void ui_open_sponsor_link(bool policy);

// Build identity shared by both interface layers.
const char* fcae_display_version();
bool build_is_prerelease();

// Firefox relay override shares the account backend's persisted store.
bool ui_firefox_relay_get(std::string& value);
bool ui_firefox_relay_set(const std::string& value);

// Renderer-neutral access to the existing URnetwork account job state.
// Auto followed by cached/discovered Psiphon region IDs; preserves custom selection.
std::vector<std::string> ui_psiphon_regions();
struct UiUrAccount { std::string id, email, usage; };
struct UiUrSnapshot {
    bool busy=false, verify=false, signed_in=false;
    std::string status, selected, region;
    int transport=0;
    std::vector<UiUrAccount> accounts;
    std::vector<std::pair<std::string,std::string>> regions;
};
void ui_ur_tick();
UiUrSnapshot ui_ur_snapshot();
bool ui_ur_command(const std::string& action, const std::string& first={}, const std::string& second={});
void ui_ur_feedback(const char* text);
struct UiFirefoxAccount { std::string id, email, usage; };
struct UiFirefoxSnapshot {
    bool busy=false, verification=false, unblock=false, email_link=false, totp=false, completed=false;
    uint64_t captcha=0;
    std::string status, selected, location;
    std::vector<UiFirefoxAccount> accounts;
    std::vector<std::pair<std::string,std::string>> locations;
};
void ui_firefox_tick();
UiFirefoxSnapshot ui_firefox_snapshot();
bool ui_firefox_command(const std::string& action, const std::string& first={}, const std::string& second={});
bool ui_firefox_captcha_pixels(const uint8_t*& rgba, int& width, int& height, uint64_t& generation);
struct UiAppRoutingEntry { std::string id, label, search; bool selected=false; };
struct UiAppRoutingSnapshot { bool loaded=false, editable=false, loading=false, draft_only=false, android_controls=false, tile=false, widgets=false; int mode=0; std::string message; std::vector<UiAppRoutingEntry> apps; };
void ui_app_routing_open();
UiAppRoutingSnapshot ui_app_routing_snapshot();
bool ui_app_routing_mode(int mode);
bool ui_app_routing_toggle(const std::string& id);
bool ui_app_routing_add(const std::string& id);

bool ui_app_routing_android_control(bool tile, bool enabled);
void ui_firefox_feedback(const char* text);
void ui_open_account_signup(bool firefox);

// Publish completed saved-profile measurements to persistent config on the UI thread.
void ui_sync_core_test_results();

// Start real temporary-route checks; called on the UI thread.
bool ui_test_protocol(int transport);
bool ui_test_all_protocols();
bool ui_protocol_test_result(int transport, int64_t& ms);
