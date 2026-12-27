// FCAE VPN -- the settings table behind the RmlUi pages.
//
// The Dear ImGui settings panel is 631 lines of explicit calls, one per control.
// Repeating that for RmlUi would be a second copy of the same knowledge, and the
// two would drift the first time a setting was added. So the documents declare
// *intent* ("this is a switch for `dns_firewall`") and this file is the single
// table that resolves that name against g_app.
//
// Every entry is a pointer to the field the Dear ImGui panel also edits, so a
// change made on either page is a change to the same value. Nothing here keeps
// its own copy of a setting.
//
// Adding a setting is one row. Adding a *kind* of control is one new Kind plus
// the RmlUi event binding in fcae_rmlui_main.cpp.
#pragma once

#include "ui_render.h"

#include <atomic>
#include <climits>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>

namespace fcae_settings {

// ---------------------------------------------------------------------------
// The kinds of value a stored setting can have. They decide how a control in
// the document turns into a number or a string, and how the current value is
// written back into the document.
// ---------------------------------------------------------------------------
enum class Kind {
    Bool,   // a switch; stored 0/1
    Int,    // a combo or segmented control; stored as an integer
    Text,   // a text field; the buffer is `char[N]`
    Port,   // a uint16_t, edited as text
    // AppState keeps a few flags in std::atomic<bool> (they are read from worker
    // threads). They need their own kind rather than a cast, because
    // `bool*` and `std::atomic<bool>*` are not interchangeable.
    AtomicBool,
};

struct Entry {
    const char* field; // the name the document uses, e.g. "dns_firewall"
    Kind kind;
    void* ptr;         // the field in g_app
    size_t size;       // Text/Port only: buffer capacity
};

// The table. One row per setting the documents can edit; the field names are
// the ones the Dear ImGui panel writes, so the config file stays compatible.
inline const Entry kEntries[] = {
    // -- App settings ------------------------------------------------------
    { "auto_update",            Kind::Bool, &g_app.auto_update_check, 0 },
    { "show_disconnected_real_ip", Kind::Bool, &g_app.show_disconnected_real_ip, 0 },
    { "prereleases",            Kind::Bool, &g_app.check_prereleases, 0 },
    { "lan_sharing",            Kind::Bool, &g_app.lan_sharing, 0 },
    { "logging",                Kind::AtomicBool, &g_app.logging_enabled, 0 },
    { "ip_version",             Kind::Int,  &g_app.ip_version, 0 },
    { "ui_layer",               Kind::Int,  &g_app.ui_layer, 0 },
    { "background_dim",         Kind::Int,  &g_app.background_dim, 0 },
    { "ui_background_opacity", Kind::Int,  &g_app.ui_background_opacity, 0 },
    { "purple_wash",           Kind::Bool, &g_app.purple_wash, 0 },
    { "portal_bloom",          Kind::Bool, &g_app.portal_bloom, 0 },
    { "high_contrast",         Kind::Bool, &g_app.high_contrast, 0 },
    { "test_workers",           Kind::Int,  &g_app.test_workers, 0 },
    { "upstream_proxy",         Kind::Text, g_app.upstream_proxy, sizeof(g_app.upstream_proxy) },

    // -- TUN ---------------------------------------------------------------
    { "tun_engine",             Kind::Int,  &g_app.tun_engine, 0 },
    { "tun_mtu",                Kind::Text, g_app.tun_mtu, sizeof(g_app.tun_mtu) },
    { "tun_dns4",               Kind::Text, g_app.tun_dns4, sizeof(g_app.tun_dns4) },
    { "tun_dns6",               Kind::Text, g_app.tun_dns6, sizeof(g_app.tun_dns6) },
    { "tun_exclude_private",    Kind::Bool, &g_app.tun_exclude_private, 0 },
    { "dns_firewall",           Kind::Bool, &g_app.dns_firewall, 0 },
    { "tun_leak_guard",         Kind::Bool, &g_app.tun_leak_guard, 0 },
    { "tun_tcp_sndbuf",         Kind::Text, g_app.tun_tcp_sndbuf, sizeof(g_app.tun_tcp_sndbuf) },
    { "tun_tcp_rcvbuf",         Kind::Text, g_app.tun_tcp_rcvbuf, sizeof(g_app.tun_tcp_rcvbuf) },
    { "tun_tcp_auto_tuning",    Kind::Bool, &g_app.tun_tcp_auto_tuning, 0 },
    { "t2s_log",                Kind::Int,  &g_app.t2s_log, 0 },

    // -- Aether: listeners -------------------------------------------------
    { "socks_enabled",          Kind::Bool, &g_app.socks_enabled, 0 },
    { "socks_port",             Kind::Port, &g_app.socks_port, 0 },
    { "http_enabled",           Kind::Bool, &g_app.http_enabled, 0 },
    { "http_port",              Kind::Port, &g_app.http_port, 0 },
    { "ech_enabled",            Kind::Bool, &g_app.ech_enabled, 0 },
    { "ech_dns",                Kind::Text, g_app.ech_dns, sizeof(g_app.ech_dns) },
    { "ech_domain",             Kind::Text, g_app.ech_domain, sizeof(g_app.ech_domain) },
    { "quick_reconnect",        Kind::Bool, &g_app.quick_reconnect, 0 },
    { "force_peer",             Kind::Text, g_app.force_peer, sizeof(g_app.force_peer) },
    { "gool_inner",             Kind::Text, g_app.gool_inner, sizeof(g_app.gool_inner) },
    { "sys_profile",            Kind::Int,  &g_app.sys_profile, 0 },
    { "engine_log",             Kind::Int,  &g_app.engine_log, 0 },

    // -- Aether: TLS -------------------------------------------------------
    { "tls_verify",             Kind::Bool, &g_app.tls_verify, 0 },
    { "sni",                    Kind::Text, g_app.sni, sizeof(g_app.sni) },
    { "tls_ciphers",            Kind::Text, g_app.tls_ciphers, sizeof(g_app.tls_ciphers) },
    { "tls13_ciphers",          Kind::Text, g_app.tls13_ciphers, sizeof(g_app.tls13_ciphers) },
    { "tls_groups",             Kind::Text, g_app.tls_groups, sizeof(g_app.tls_groups) },
    { "tls_key_shares",         Kind::Text, g_app.tls_key_shares, sizeof(g_app.tls_key_shares) },
    { "tls_sigalgs",            Kind::Text, g_app.tls_sigalgs, sizeof(g_app.tls_sigalgs) },
    { "tls_cert_compression",   Kind::Text, g_app.tls_cert_compression, sizeof(g_app.tls_cert_compression) },
    { "tls_alps",               Kind::Text, g_app.tls_alps, sizeof(g_app.tls_alps) },
    { "tls_server_padding",     Kind::Text, g_app.tls_server_padding, sizeof(g_app.tls_server_padding) },
    { "disable_grease",         Kind::Bool, &g_app.disable_grease, 0 },
    { "enable_grease_sigalgs",  Kind::Bool, &g_app.enable_grease_sigalgs, 0 },
    { "enable_ech_grease",      Kind::Bool, &g_app.enable_ech_grease, 0 },
    { "disable_ocsp_stapling",  Kind::Bool, &g_app.disable_ocsp_stapling, 0 },
    { "disable_sct",            Kind::Bool, &g_app.disable_sct, 0 },
    { "disable_session_ticket", Kind::Bool, &g_app.disable_session_ticket, 0 },
    { "disable_extension_permutation", Kind::Bool, &g_app.disable_extension_permutation, 0 },
    { "handshake_via",          Kind::Text, g_app.handshake_via, sizeof(g_app.handshake_via) },
    { "nat64",                  Kind::Text, g_app.nat64, sizeof(g_app.nat64) },
    { "engine_config_dir",      Kind::Text, g_app.engine_config_dir, sizeof(g_app.engine_config_dir) },
    { "aether_insecure",        Kind::Bool, &g_app.aether_insecure, 0 },

    // -- Aether: fragmentation and noize -----------------------------------
    { "fragment_enabled",       Kind::Bool, &g_app.fragment_enabled, 0 },
    { "fragment_sni",           Kind::Bool, &g_app.fragment_sni, 0 },
    { "frag_min_size",          Kind::Int,  &g_app.frag_min_size, 0 },
    { "frag_max_size",          Kind::Int,  &g_app.frag_max_size, 0 },
    { "frag_min_delay",         Kind::Int,  &g_app.frag_min_delay, 0 },
    { "frag_max_delay",         Kind::Int,  &g_app.frag_max_delay, 0 },
    { "noize_profile",          Kind::Text, g_app.noize_profile, sizeof(g_app.noize_profile) },

    // -- Psiphon, Tor ------------------------------------------------------
    { "psiphon_region",         Kind::Text, g_app.psiphon_region, sizeof(g_app.psiphon_region) },
    { "psiphon_transport",      Kind::Int,  &g_app.psiphon_transport, 0 },
    { "psiphon_socks_enabled",  Kind::Bool, &g_app.psiphon_socks_enabled, 0 },
    { "psiphon_http_enabled",   Kind::Bool, &g_app.psiphon_http_enabled, 0 },
    { "tor_socks_enabled",      Kind::Bool, &g_app.tor_socks_enabled, 0 },
    { "tor_http_enabled",       Kind::Bool, &g_app.tor_http_enabled, 0 },
    { "tor_socks_port",         Kind::Port, &g_app.tor_socks_port, 0 },
    { "tor_http_port",          Kind::Port, &g_app.tor_http_port, 0 },
    { "tor_bridges",            Kind::Int,  &g_app.tor_bridges, 0 },

    { "firefox_server", Kind::Text, g_app.firefox_server, sizeof(g_app.firefox_server) },
    { "firefox_transport", Kind::Int, &g_app.firefox_transport, 0 },

    // -- The other protocol cores -----------------------------------------
    { "ur_socks_enabled",       Kind::Bool, &g_app.ur_socks_enabled, 0 },
    { "ur_http_enabled",        Kind::Bool, &g_app.ur_http_enabled, 0 },
    { "ur_socks_port",          Kind::Port, &g_app.ur_socks_port, 0 },
    { "ur_http_port",           Kind::Port, &g_app.ur_http_port, 0 },
    { "core_log",               Kind::Int,  &g_app.core_log, 0 },
    { "firefox_log",            Kind::Int,  &g_app.firefox_log, 0 },
    { "urnetwork_log",          Kind::Int,  &g_app.urnetwork_log, 0 },
    { "xray_socks_enabled",     Kind::Bool, &g_app.xray_socks_enabled, 0 },
    { "xray_http_enabled",      Kind::Bool, &g_app.xray_http_enabled, 0 },
    { "xray_socks_port",        Kind::Port, &g_app.xray_socks_port, 0 },
    { "xray_http_port",         Kind::Port, &g_app.xray_http_port, 0 },
    { "singbox_socks_enabled",  Kind::Bool, &g_app.singbox_socks_enabled, 0 },
    { "singbox_http_enabled",   Kind::Bool, &g_app.singbox_http_enabled, 0 },
    { "singbox_socks_port",     Kind::Port, &g_app.singbox_socks_port, 0 },
    { "singbox_http_port",      Kind::Port, &g_app.singbox_http_port, 0 },
    { "mihomo_socks_enabled",   Kind::Bool, &g_app.mihomo_socks_enabled, 0 },
    { "mihomo_http_enabled",    Kind::Bool, &g_app.mihomo_http_enabled, 0 },
    { "mihomo_socks_port",      Kind::Port, &g_app.mihomo_socks_port, 0 },
    { "mihomo_http_port",       Kind::Port, &g_app.mihomo_http_port, 0 },
    { "firefox_socks_enabled",  Kind::Bool, &g_app.firefox_socks_enabled, 0 },
    { "firefox_http_enabled",   Kind::Bool, &g_app.firefox_http_enabled, 0 },
    { "firefox_socks_port",     Kind::Port, &g_app.firefox_socks_port, 0 },
    { "firefox_http_port",      Kind::Port, &g_app.firefox_http_port, 0 },

    { "psiphon_socks_port", Kind::Int, &g_app.psiphon_socks_port, 0 },
    { "psiphon_http_port", Kind::Int, &g_app.psiphon_http_port, 0 },
    { "tor_bridge_lines", Kind::Text, g_app.tor_bridge_lines, sizeof(g_app.tor_bridge_lines) },
    { "routes_inline", Kind::Text, g_app.routes_inline, sizeof(g_app.routes_inline) },
    { "access_email", Kind::Text, g_app.access_email, sizeof(g_app.access_email) },
    { "tls_trust_anchors", Kind::Text, g_app.tls_trust_anchors, sizeof(g_app.tls_trust_anchors) },
    { "scan_mode", Kind::Int, &g_app.scan_mode, 0 },
    { "api_address", Kind::Text, g_app.api_address, sizeof(g_app.api_address) },
    { "api_host", Kind::Text, g_app.api_host, sizeof(g_app.api_host) },
    { "api_sni", Kind::Text, g_app.api_sni, sizeof(g_app.api_sni) },
    { "exit_loc", Kind::Text, g_app.exit_loc, sizeof(g_app.exit_loc) },

    // -- Cloudflare Zero Trust ---------------------------------------------
    { "team_name",              Kind::Text, g_app.team_name, sizeof(g_app.team_name) },
    { "access_token",           Kind::Text, g_app.access_token, sizeof(g_app.access_token) },
    { "access_client_id",       Kind::Text, g_app.access_client_id, sizeof(g_app.access_client_id) },
    { "access_client_secret",   Kind::Text, g_app.access_client_secret, sizeof(g_app.access_client_secret) },
};

inline const Entry* Find(const char* field) {
    if (!field) return nullptr;
    for (const Entry& entry : kEntries)
        if (std::strcmp(entry.field, field) == 0) return &entry;
    return nullptr;
}

// ---------------------------------------------------------------------------
// Reading and writing. Everything goes through the entry, so the documents
// never learn a field's C++ type.
// ---------------------------------------------------------------------------
inline std::string Read(const Entry& entry) {
    char buffer[32];
    switch (entry.kind) {
    case Kind::Bool: return *(bool*)entry.ptr ? "1" : "0";
    case Kind::AtomicBool: return ((std::atomic<bool>*)entry.ptr)->load() ? "1" : "0";
    case Kind::Int:  std::snprintf(buffer, sizeof(buffer), "%d", *(int*)entry.ptr); return buffer;
    case Kind::Port: std::snprintf(buffer, sizeof(buffer), "%u", (unsigned)*(uint16_t*)entry.ptr); return buffer;
    case Kind::Text: return (const char*)entry.ptr;
    }
    return {};
}

// Returns false when the text is not a value that field can hold, so a typo in a
// port is rejected instead of silently becoming 0.
inline bool Write(const Entry& entry, const std::string& text) {
    switch (entry.kind) {
    case Kind::Bool:
        *(bool*)entry.ptr = (text == "1" || text == "true" || text == "on");
        return true;
    case Kind::AtomicBool:
        ((std::atomic<bool>*)entry.ptr)->store(text == "1" || text == "true" || text == "on");
        return true;
    case Kind::Int: {
        if (text.empty()) return false;
        char* end = nullptr;
        const long value = std::strtol(text.c_str(), &end, 10);
        if (*end || value < INT_MIN || value > INT_MAX) return false;
        *(int*)entry.ptr = static_cast<int>(value);
        return true;
    }
    case Kind::Port: {
        if (text.empty()) return false;
        char* end = nullptr;
        const long value = std::strtol(text.c_str(), &end, 10);
        if (*end || value < 0 || value > 65535) return false;
        *(uint16_t*)entry.ptr = static_cast<uint16_t>(value);
        return true;
    }
    case Kind::Text: {
        // The buffer belongs to AppState and has a fixed capacity; a longer
        // string is truncated rather than overrunning it.
        std::snprintf((char*)entry.ptr, entry.size, "%s", text.c_str());
        return true;
    }
    }
    return false;
}

inline Kind KindOf(const char* field, Kind fallback = Kind::Text) {
    const Entry* entry = Find(field);
    return entry ? entry->kind : fallback;
}

} // namespace fcae_settings
