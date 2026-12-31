/*
 * fcae.h — FCAE VPN public C ABI
 *
 * Generated from core/fcae-ffi/abi/src/lib.rs. Regenerate with:
 *     cargo install cbindgen
 *     cbindgen --lang c --crate fcae-abi --output core/fcae-ffi/include/fcae.h
 * (the build script does this automatically when cbindgen is installed;
 *  CI verifies the fingerprint at the bottom of this file).
 *
 * Usage sketch:
 *
 *     FcaeInitOptions opt = {0};
 *     opt.struct_size   = sizeof opt;
 *     opt.abi_version   = FCAE_ABI_VERSION;
 *     opt.log_cb        = on_log;
 *     opt.max_log_level = FCAE_LOG_INFO;
 *     fcae_init(&opt);
 *
 *     FcaeConfig cfg;
 *     fcae_config_default(&cfg);      // always start here
 *     cfg.mode       = FCAE_MODE_TUN;
 *     cfg.socks_port = 1819;
 *     if (fcae_start(&cfg) != FCAE_OK)
 *         fprintf(stderr, "%s\n", fcae_last_error());
 *
 *     FcaeTelemetry t = {0};
 *     t.struct_size = sizeof t;
 *     t.abi_version = FCAE_ABI_VERSION;
 *     fcae_get_telemetry(&t);
 *
 *     fcae_stop();
 *     fcae_shutdown();
 */

#ifndef FCAE_H
#define FCAE_H

#include <stdint.h>
#include <stdbool.h>
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Bumped on ANY layout change. Compare with fcae_abi_version() at runtime. */
#define FCAE_ABI_VERSION 27

/* Query states for fcae_poll_exit_ip (not FcaeState values). */
#define FCAE_EXIT_IP_DISCONNECTED 0u
#define FCAE_EXIT_IP_LOADING     1u
#define FCAE_EXIT_IP_READY       2u
#define FCAE_EXIT_IP_FAILED      3u

/* Protocol-list positions at and above this index name a saved Xray, sing-box
 * or Mihomo config (its position in FcaeCore::library) instead of one of the
 * built-in transports. Shared by the desktop and Android UIs, so a saved config
 * is pickable everywhere a built-in transport is: as the main protocol and as
 * a chained exit. Below it, positions follow the built-in transport order. */
#define FCAE_CORE_TRANSPORT_BASE 12

/* fcae_core_listeners() bits: the listener types a saved core config can
 * serve. A share link serves both; a native config only serves the inbound
 * types it declares (a `mixed` inbound counts as SOCKS5). */
#define FCAE_CORE_LISTENER_SOCKS 1u
#define FCAE_CORE_LISTENER_HTTP 2u
/* Maximum UTF-8 body accepted by the subscription fetcher/importer. */
#define FCAE_SUBSCRIPTION_MAX_BODY (2u * 1024u * 1024u)

/* Opt in to an HTTP listener in TUN mode when http_port is nonzero. */
#define FCAE_CONFIG_TUN_HTTP (UINT64_C(1) << 63)
/* Route RFC1918 and carrier-grade NAT ranges into the tunnel. Unset (the
 * default) keeps them on the physical interface: the device carries public
 * traffic only. */
#define FCAE_CONFIG_TUN_ROUTE_PRIVATE (UINT64_C(1) << 62)
/* Windows: leave the other interfaces open to other programs while the TUN
 * device is up. Unset (the default) they are refused the internet through any
 * other interface: a socket bound to a real adapter (WebRTC binds one to each)
 * otherwise leaves beside the tunnel. Other platforms ignore it. */
#define FCAE_CONFIG_TUN_NO_LEAK_GUARD (UINT64_C(1) << 61)

/* `FcaeConfig::tun_engine` values: which in-process TUN engine converts the
 * backend's SOCKS endpoint into a TUN device. */
#define FCAE_TUN_ENGINE_TUN2SOCKS 0
#define FCAE_TUN_ENGINE_ZEPTUN 1
#define FCAE_TUN_ENGINE_HEV 2
#define FCAE_TUN_ENGINE_SINGBOX 3
#define FCAE_TUN_ENGINE_XRAY 4
#define FCAE_TUN_ENGINE_MIHOMO 5
#define FCAE_TUN_ENGINE_METACUBEX_SING_TUN 6

/* Enumerations */

typedef enum {
    FCAE_STATE_DISCONNECTED = 0,
    FCAE_STATE_PROVISIONING = 1,
    FCAE_STATE_SCANNING     = 2,
    FCAE_STATE_CONNECTING   = 3,
    FCAE_STATE_CONNECTED    = 4,
    FCAE_STATE_ERROR        = 5,
    FCAE_STATE_RECONNECTING = 6
} FcaeState;

typedef enum {
    FCAE_BACKEND_AETHER  = 0,
    FCAE_BACKEND_PSIPHON = 1,
    FCAE_BACKEND_FIREFOX = 2,
    FCAE_BACKEND_XRAY    = 3,  /* Xray-core, built in                   */
    FCAE_BACKEND_SINGBOX = 4,  /* sing-box, built in                    */
    FCAE_BACKEND_MIHOMO  = 5,  /* Mihomo, built in               */
    FCAE_BACKEND_URNETWORK = 6
} FcaeBackend;

/* What a backend supports, so the UI can describe it rather than hardcoding
 * per-backend behaviour.
 *
 * fcae_available_backends() returns bare ids, which cannot express "compiled
 * in but a stub" (Psiphon without psiphon-live) or "ignores scan modes".
 * Iterate fcae_backend_count() and fill one of these per index. */
typedef struct {
    uint32_t        struct_size;
    uint32_t        abi_version;

    FcaeBackend     backend;
    char            id[32];                  /* "aether", "psiphon"        */
    char            display_name[64];        /* for a menu entry           */

    bool            available;               /* registered AND can start   */
    char            unavailable_reason[192]; /* empty when available       */

    bool            supports_socks;
    bool            supports_http_proxy;
    bool            supports_gateway_scanning; /* false for Psiphon        */
    bool            supports_routing_rules;
    bool            requires_privileges;

    uint64_t        _reserved[4];
} FcaeBackendInfo;

/* What a TUN engine supports, so the UI can offer the selector without
 * hardcoding which engines a build carries. Same motivation as
 * FcaeBackendInfo: zeptun may be absent from the build or replaced by a stub.
 * Iterate fcae_tun_engine_count() and fill one of these per index. */
typedef struct {
    uint32_t        struct_size;
    uint32_t        abi_version;

    uint64_t        engine;                /* FCAE_TUN_ENGINE_*            */
    char            id[32];                /* "tun2socks", "zeptun"        */
    char            display_name[64];      /* for a menu entry             */

    bool            available;             /* compiled in AND can start    */
    char            unavailable_reason[192]; /* empty when available       */

    uint64_t        _reserved[4];
} FcaeTunEngineInfo;

typedef enum {
    FCAE_PROTOCOL_MASQUE    = 0,
    FCAE_PROTOCOL_WIREGUARD = 1,
    FCAE_PROTOCOL_GOOL      = 2,   /* WARP-in-WARP (classic gool)     */
    FCAE_PROTOCOL_AUTO      = 3,
    /* Tor alone, no WARP underneath. Sugar for tor.mode = FCAE_TOR_ONLY:
     * from the user's point of view it is a peer of MASQUE/WireGuard, while
     * Chain and Reverse remain modifiers on FcaeTor.mode.               */
    FCAE_PROTOCOL_TOR       = 4,
    FCAE_PROTOCOL_MASQUE_IN_MASQUE = 5,
    FCAE_PROTOCOL_WARP_IN_MASQUE   = 6   /* WireGuard WARP inside MASQUE   */
} FcaeProtocol;

typedef enum {
    FCAE_MODE_PROXY = 0,
    FCAE_MODE_TUN   = 1
} FcaeMode;

/* Verbosity of the AETHER ENGINE's own logging (AETHER_LOG_LEVEL).
 *
 * Distinct from FcaeLogLevel, which filters what the FFI hands to the host
 * log callback. The FFI itself needs no knob (it always reports at info);
 * the engine is chatty, so its level is exposed. */
typedef enum {
    FCAE_ENGINE_LOG_OFF   = 0,
    FCAE_ENGINE_LOG_ERROR = 1,
    FCAE_ENGINE_LOG_WARN  = 2,
    FCAE_ENGINE_LOG_INFO  = 3,   /* default                                */
    FCAE_ENGINE_LOG_DEBUG = 4,
    FCAE_ENGINE_LOG_TRACE = 5
} FcaeEngineLog;

/* Independent verbosity for the selected TUN data plane. This is separate
 * from proxy-core/protocol logging. Historical T2S names are retained for ABI
 * and source compatibility; the FCAE_TUN_LOG_* aliases name the shared scale. */
typedef enum {
    FCAE_T2S_LOG_DEFAULT = 0,  /* default (silent)                         */
    FCAE_T2S_LOG_SILENT  = 1,
    FCAE_T2S_LOG_ERROR   = 2,
    FCAE_T2S_LOG_WARN    = 3,
    FCAE_T2S_LOG_INFO    = 4,
    FCAE_T2S_LOG_DEBUG   = 5
} FcaeT2sLog;
typedef FcaeT2sLog FcaeTunLog;
#define FCAE_TUN_LOG_DEFAULT FCAE_T2S_LOG_DEFAULT
#define FCAE_TUN_LOG_SILENT  FCAE_T2S_LOG_SILENT
#define FCAE_TUN_LOG_ERROR   FCAE_T2S_LOG_ERROR
#define FCAE_TUN_LOG_WARN    FCAE_T2S_LOG_WARN
#define FCAE_TUN_LOG_INFO    FCAE_T2S_LOG_INFO
#define FCAE_TUN_LOG_DEBUG   FCAE_T2S_LOG_DEBUG

/* Tor egress, mirroring the engine's own AETHER_TOR modes. Tor lives INSIDE
 * the Aether engine -- it is not a separate backend. */
typedef enum {
    FCAE_TOR_OFF     = 0,
    FCAE_TOR_CHAIN   = 1,  /* tunnel -> tor -> internet                     */
    FCAE_TOR_REVERSE = 2,  /* tor -> tunnel -> internet (MASQUE only)       */
    FCAE_TOR_ONLY    = 3   /* tor alone, no WARP tunnel                     */
} FcaeTorMode;

typedef enum {
    FCAE_TOR_BRIDGES_NONE      = 0,
    FCAE_TOR_BRIDGES_OBFS4     = 1,  /* built-in set; bridge_lines override */
    FCAE_TOR_BRIDGES_SNOWFLAKE = 2,  /* built-in set; bridge_lines override */
    FCAE_TOR_BRIDGES_CUSTOM    = 3   /* use FcaeTor.bridge_lines            */
} FcaeTorBridges;

typedef enum {
    FCAE_SCAN_TURBO     = 0,
    FCAE_SCAN_BALANCED  = 1,
    FCAE_SCAN_THOROUGH  = 2,
    FCAE_SCAN_STEALTH   = 3,
    FCAE_SCAN_IRONCLAD  = 4
} FcaeScanMode;

typedef enum {
    FCAE_IP_V4   = 4,
    FCAE_IP_V6   = 6,
    FCAE_IP_DUAL = 10
} FcaeIpVersion;

typedef enum {
    FCAE_DNS_UDP = 0,
    FCAE_DNS_DOH = 1
} FcaeDnsMode;

typedef enum {
    FCAE_PROFILE_AUTO   = 0,
    FCAE_PROFILE_LOW    = 1,
    FCAE_PROFILE_MEDIUM = 2,
    FCAE_PROFILE_HIGH   = 3
} FcaeSysProfile;

typedef enum {
    FCAE_LOG_ERROR = 1,
    FCAE_LOG_WARN  = 2,
    FCAE_LOG_INFO  = 3,
    FCAE_LOG_DEBUG = 4
} FcaeLogLevel;

/* Return code for every fallible call. Detail via fcae_last_error(). */
typedef enum {
    FCAE_OK                   = 0,
    FCAE_NOT_INITIALIZED      = 1,
    FCAE_ALREADY_RUNNING      = 2,
    FCAE_NULL_ARGUMENT        = 3,
    FCAE_ABI_MISMATCH         = 4,
    FCAE_INVALID_CONFIG       = 5,
    FCAE_BACKEND_UNAVAILABLE  = 6,
    FCAE_PERMISSION_DENIED    = 7,
    FCAE_START_FAILED         = 8,
    FCAE_TIMEOUT              = 9,
    FCAE_INTERNAL             = 10
} FcaeStatus;

/* Configuration */

typedef struct {
    const char *noize_profile;   /* "off"|"light"|"balanced"|"aggressive"  */
    bool        fragment_enabled;
    uint32_t    frag_min_size;
    uint32_t    frag_max_size;
    uint32_t    frag_min_delay_ms;
    uint32_t    frag_max_delay_ms;
    bool        h2_enabled;      /* MASQUE over HTTP/2                     */
    bool        ech_enabled;     /* Encrypted Client Hello                 */
} FcaeObfuscation;

typedef struct {
    const char    *server;       /* "1.1.1.1:53"; NULL = default           */
    FcaeDnsMode    mode;
    const char    *doh_url;      /* required when mode == FCAE_DNS_DOH     */
    FcaeIpVersion  ip_prefer;
    const char    *tls_groups;   /* "P-256:X25519:P-384"                   */
    const char    *sni;
} FcaeDnsConfig;

typedef struct {
    const char *rules_file;
    const char *rules_inline;    /* "[direct]a,b [block]c"                 */
} FcaeRouting;

typedef struct {
    const char *team_name;
    const char *access_token;
    const char *access_email;
} FcaeZeroTrust;

/* Psiphon backend inputs; ignored by other backends.
 *
 * `config_json` also carries the "FCAEListeners" object the UI fills in, which
 * is how a backend that appears only as an intermediate chain hop learns the
 * listener switches and ports the user configured for it:
 *
 *   {"aetherSocks":bool,"aetherHttp":bool,"aetherSocksPort":n,"aetherHttpPort":n,
 *    "firefoxSocks":…,"firefoxHttp":…,"firefoxSocksPort":n,"firefoxHttpPort":n,
 *    "xraySocks":…,"xrayHttp":…,"xraySocksPort":n,"xrayHttpPort":n,
 *    "singboxSocks":…,"singboxHttp":…,"singboxSocksPort":n,"singboxHttpPort":n,
 *    "torSocks":bool,"torHttp":bool}
 *
 * A port is the number that backend's own listener would use for the session's
 * exit; 0, absent or out of range means "not pinned" and the hop takes an
 * internal one. A hop never takes a port the exit itself is using. */
typedef struct {
    const char *config_json;
    const char *embedded_server_list;
    /* ISO country code, or NULL/"" for automatic. The available regions are
     * only known after the first successful connect -- read them back with
     * fcae_psiphon_regions(). */
    const char *egress_region;
    const char *data_root_dir;
    /* Psiphon's OWN proxy ports, separate from the session's socks_port so
     * both can listen when Psiphon is chained behind another backend.
     * 0 = let Psiphon choose a free port. */
    uint16_t    socks_port;
    uint16_t    http_port;
} FcaePsiphon;

/* Tor egress configuration. Consumed by the Aether backend only. */
typedef struct {
    FcaeTorMode     mode;
    FcaeTorBridges  bridges;
    const char     *bind;          /* NULL = 127.0.0.1:<socks_port>        */
    uint16_t        socks_port;    /* tor's own SOCKS5 port; 0 = 1821      */
    const char     *state_dir;     /* NULL = under data_dir                */
    const char     *bridge_lines;  /* newline-separated; CUSTOM, or override for OBFS4/SNOWFLAKE */
    const char     *pt_path;       /* pluggable transport binary, or NULL  */
} FcaeTor;

/* Aether engine options; NULL/"" strings take the engine default.
 *
 * The four ABI v27 members mirror aether v2.5.0's own settings one for one:
 *   handshake_via   AETHER_HANDSHAKE_VIA  "DE" (run the outer handshake through
 *                   psiphon in that region), or a proxy URL the handshake is
 *                   handed over to. NULL/"" = straight out.
 *                   Needs HTTP/3 (MASQUE, gool or mim) and no upstream_proxy.
 *   nat64           AETHER_NAT64         "auto" | "off" | "GB,US" (NAT64 in
 *                   those countries) | one or more IPv6 /96 prefixes.
 *                   NULL/"" = auto.
 *   insecure        AETHER_INSECURE      engine ignores certificate and web
 *                   verification. Off by default; the UI warns.
 *   config_dir      AETHER_CONFIG_DIR    where the engine may write its
 *                   temporary per-run state. NULL/"" = the system temp dir.
 */
typedef struct {
    const char *ech_dns;         /* udp://ip[:port] | tcp://ip[:port] | https:// DoH */
    const char *ech_domain;      /* domain whose HTTPS record holds the key */
    const char *gool_inner;      /* WARP-in-MASQUE inner WireGuard ip:port */
    const char *tls_ciphers;     /* TLS 1.2 cipher list                    */
    const char *api_address;     /* WARP API address, optional :port       */
    const char *api_host;        /* WARP API HTTP host                     */
    const char *api_sni;         /* WARP API TLS server name               */
    const char *exit_loc;        /* "DE,SE" accept only; "!IR,RU" refuse   */
    const char *tls13_ciphers;   /* TLS 1.3 cipher list                    */
    const char *tls_key_shares;  /* TLS key-share groups                   */
    const char *tls_sigalgs;     /* TLS signature algorithms                */
    const char *tls_cert_compression; /* zlib:brotli:zstd                */
    const char *tls_alps;        /* new | old                              */
    const char *tls_trust_anchors; /* dotted OID list                       */
    const char *tls_server_padding; /* 0..65535                             */
    bool        tls_verify;
    bool        disable_grease;
    bool        fragment_sni;    /* split the ClientHello inside the SNI   */
    bool        enable_grease_sigalgs;
    bool        enable_ech_grease;
    bool        disable_ocsp_stapling;
    bool        disable_sct;
    bool        disable_session_ticket;
    bool        disable_extension_permutation;
    /* ABI v27 -- aether v2.5.0 */
    const char *handshake_via;
    const char *nat64;
    const char *config_dir;
    bool        insecure;
} FcaeAether;

/* Firefox IP Protection selection. Credentials are entered through the
 * asynchronous native account API and never cross FcaeConfig. */
typedef struct {
    const char *account_id;      /* stable ID returned by the account API  */
    const char *location;        /* NULL/empty = recommended location      */
    const char *server;          /* optional proxy host[:port] override    */
    const char *transport;       /* auto | h2 | h1 | h3 (h3 reserved)     */
} FcaeFirefox;

/* Options for the built-in proxy cores (FCAE_BACKEND_XRAY,
 * FCAE_BACKEND_SINGBOX, FCAE_BACKEND_MIHOMO). They are compiled into the app
 * and started in-process: the app supplies only the outbound profile, the
 * bridge generates the core's config and drives the core it links. There is no
 * executable to ship or point at. `profile` is NULL only when no core is in
 * the route. ABI v24; `library` and `config_ref` are ABI v25.
 *
 * `library` is the user's saved configs, a JSON array of
 *   {"name": "...", "backend": "xray" | "sing-box" | "mihomo", "config": ...}
 * where "config" is a share link string or the core's native profile text. The
 * UI owns that document; positions in it are what `config_ref` points at. */
typedef struct {
    const char     *profile;      /* share link or native profile text      */
    FcaeEngineLog   log_level;    /* the core's own log verbosity; 0=silent */
    const char     *library;      /* saved configs JSON array, or NULL      */
    const char     *config_ref;   /* "#<index>" or a saved config's name    */
} FcaeCore;

/* One dynamic exit, including the transport used by an Aether hop.
 * `config_ref` names a saved config in FcaeCore::library ("#<index>" or its
 * name); when set it decides the hop's backend and profile. ABI v25. */
typedef struct {
    FcaeBackend  backend;
    FcaeProtocol protocol;
    bool         h2_enabled;
    const char  *config_ref;
} FcaeChainHop;

/* Additional exits in carrier-to-final-exit order. hops/hop_count accepts any
 * number of exits and takes precedence over the legacy three-slot exits array. */
typedef struct {
    FcaeBackend         exits[3];
    uint32_t            count;
    const FcaeChainHop *hops;
    uint32_t            hop_count;
} FcaeChain;

typedef struct {
    uint32_t        struct_size;   /* = sizeof(FcaeConfig)                 */
    uint32_t        abi_version;   /* = FCAE_ABI_VERSION                   */

    FcaeBackend     backend;
    FcaeProtocol    protocol;
    FcaeMode        mode;
    FcaeScanMode    scan_mode;
    FcaeIpVersion   ip_version;
    FcaeSysProfile  sys_profile;

    bool            lan_sharing;
    bool            quick_reconnect;
    uint16_t        socks_port;    /* 0 disables (TUN forces an internal)  */
    uint16_t        http_port;     /* 0 disables; must differ from socks   */
    const char     *force_peer;    /* "ip:port" or NULL to scan            */
    const char     *config_path;
    const char     *data_dir;
    uint32_t        udp_buf_kb;    /* 64..8192, or 0 for default           */
    FcaeEngineLog   engine_log;   /* engine verbosity; default INFO       */

    FcaeObfuscation obfuscation;
    FcaeDnsConfig   dns;
    FcaeRouting     routing;
    FcaeZeroTrust   zero_trust;
    FcaePsiphon     psiphon;
    FcaeTor         tor;

    const char     *tun_name;      /* NULL = "FCAE_VPN"                    */
    uint32_t        tun_mtu;       /* 1280..9000, or 0 for 1500             */
    int32_t         tun_fd;        /* Android VpnService fd, else -1       */

    uint64_t        _reserved[1]; /* legacy Psiphon chain flag; OR FCAE_CONFIG_TUN_HTTP to opt in,
                                   * OR FCAE_CONFIG_TUN_ROUTE_PRIVATE to tunnel private ranges,
                                   * OR FCAE_CONFIG_TUN_NO_LEAK_GUARD to turn the Windows leak guard off */
    uint32_t        tun_tcp_sndbuf; /* bytes; 0 = 256000; 4096..4194304 bytes */
    uint32_t        tun_tcp_rcvbuf; /* bytes; 0 = 256000; 4096..4194304 bytes */
    uint64_t        tun_tcp_auto_tuning; /* 0=default(off), 1=on, 2=off */
    uint64_t        tor_http_port; /* 0 disables; 1..65535; formerly reserved[3] */
    uint64_t        tun2socks_log_level; /* Legacy name; FcaeTunLog scale, independent of core logs */
    uint64_t        tun_engine;      /* FCAE_TUN_ENGINE_*; TUN mode only; ABI v8 */
    FcaeAether      aether;          /* ABI v21 */
    const char     *upstream_proxy;  /* http|socks5|socks5h://[user:pass@]host:port[@user:pass]; NULL = direct; ABI v20 */
    FcaeFirefox    firefox;         /* Firefox IP Protection; ABI v22      */
    FcaeChain      chain;           /* ordered additional exits; ABI v23   */
    FcaeCore       core;            /* Xray-core / sing-box options; ABI v24 */
} FcaeConfig;

/* Telemetry */

typedef struct {
    uint32_t    struct_size;
    uint32_t    abi_version;

    FcaeState   state;
    FcaeBackend backend;
    FcaeMode    active_mode;
    bool        lan_enabled;

    uint32_t    rtt_ms; /* ms; 0 = not measured yet; UINT32_MAX = tried, nothing came back */
    uint64_t    rx_bytes_sec;
    uint64_t    tx_bytes_sec;
    uint64_t    total_rx;
    uint64_t    total_tx;
    uint64_t    uptime_secs;
    uint32_t    reconnect_count;

    char        connected_peer[64];
    char        lan_ip[64];
    char        status_message[128];
    char        last_error[256];

    uint64_t    _reserved[4];
} FcaeTelemetry;

/* Why the last update check failed. ABI v9. */
typedef enum {
    FCAE_UPDATE_ERROR_NONE    = 0,
    FCAE_UPDATE_ERROR_NETWORK = 1,   /* manifest could not be fetched        */
    FCAE_UPDATE_ERROR_HTTP    = 2,   /* server answered, not with success    */
    FCAE_UPDATE_ERROR_DECODE  = 3,   /* body is not the manifest; see raw_body */
    FCAE_UPDATE_ERROR_INVALID = 4    /* decoded, but fails validation        */
} FcaeUpdateError;

typedef struct {
    uint32_t struct_size;
    uint32_t abi_version;
    bool     update_available;
    bool     check_in_progress;
    bool     check_done;
    bool     is_prerelease;
    uint32_t error_kind;             /* FcaeUpdateError; ABI v9              */
    char     latest_version[32];
    char     release_date[32];
    char     release_notes[1024];
    char     download_url[512];
    char     status_message[256];
    char     raw_body[4096];         /* server body on DECODE, else ""; ABI v9 */
} FcaeUpdateInfo;

typedef struct {
    uint32_t struct_size;
    uint32_t abi_version;
    bool     available;
    uint32_t width;
    uint32_t height;
    uint32_t rgba_size;
    uint32_t campaign_count;
    bool     animated;
    uint64_t generation;
    char     id[65];
    char     title[97];
    char     message[257];
    char     destination_url[512];
    uint32_t background_width;
    uint32_t background_height;
    uint32_t background_rgba_size;
    uint32_t text_color; /* legacy combined text color; use title/message colors */
    uint32_t card_color; /* packed ARGB */
    uint8_t  text_x;      /* legacy combined X position */
    uint8_t  text_y;      /* legacy combined Y position */
    uint8_t  image_fit;   /* 0=contain, 1=cover */
    uint32_t image_scale; /* legacy combined scale slot */
    uint32_t title_color; /* packed ARGB */
    uint32_t message_color; /* packed ARGB */
    uint8_t  title_x;     /* percentage of available card width, 0..100 */
    uint8_t  title_y;     /* percentage of available card height, 0..100 */
    uint8_t  message_x;   /* percentage of available card width, 0..100 */
    uint8_t  message_y;   /* percentage of available card height, 0..100 */
    uint32_t icon_scale;   /* percentage, 50..160 */
    uint32_t background_scale; /* percentage, 50..160 */
    uint32_t title_scale;  /* percentage, 50..200, default 100 */
    uint32_t message_scale; /* percentage, 50..200, default 100 */
    uint8_t  icon_x; /* foreground icon center X percentage, 0..100 */
    uint8_t  icon_y; /* foreground icon center Y percentage, 0..100 */
    uint32_t duration_seconds; /* campaign duration, 1..3600 seconds */
    uint8_t  icon_opacity;            /* foreground icon opacity, 0..100    */
    uint8_t  background_opacity;      /* background media opacity, 0..100   */
    uint8_t  background_color_opacity; /* extra card-color opacity, 0..100  */
    uint8_t  title_opacity;           /* extra title-color opacity, 0..100  */
    uint8_t  message_opacity;         /* extra message-color opacity, 0..100 */
} FcaeSponsorInfo;

/* Callbacks */

/* Invoked from arbitrary threads; `message` is only valid for the call. */
typedef void (*FcaeLogCallback)(FcaeLogLevel level, const char *message, void *user_data);

/* Invoked on every state transition, from arbitrary threads. */
typedef void (*FcaeStateCallback)(FcaeState state, void *user_data);

typedef struct {
    uint32_t          struct_size;
    uint32_t          abi_version;
    FcaeLogCallback   log_cb;
    FcaeStateCallback state_cb;       /* optional; NULL to poll instead    */
    void             *user_data;      /* must outlive the library          */
    FcaeLogLevel      max_log_level;
    const char       *native_lib_dir; /* Android; optional                 */
    uint64_t          _reserved[4];
} FcaeInitOptions;

/* API */

/* Fill `out` with defaults and the correct struct_size/abi_version.
 * Always use this instead of zeroing a FcaeConfig yourself. */
FcaeStatus fcae_config_default(FcaeConfig *out);

/* Initialise the library. Idempotent. */
FcaeStatus fcae_init(const FcaeInitOptions *options);

/* Start a session. Returns once the worker is spawned; poll telemetry
 * (or use state_cb) for progress. */
FcaeStatus fcae_start(const FcaeConfig *config);

/* Cancel and abort owned TUN descriptors without waiting for full native/OS
 * cleanup. A background reaper gates reconnect until the worker exits. */
FcaeStatus fcae_stop(void);

/* Cancel and abort owned TUN descriptors without joining. The host must close
 * its own VPN descriptor too. Follow with fcae_stop() to arrange reaping.
 * Native joins and routes/DNS restoration run off the caller. Idempotent. */
FcaeStatus fcae_stop_begin(void);

/* Bring the TUN data plane down without cancelling the session or backend.
 * The host should close its VpnService descriptor. Re-enable with
 * fcae_set_tun_fd() then fcae_resume_tun(). */
FcaeStatus fcae_pause_tun(void);

/* Re-raise TUN on a live paused session. Publish a fresh descriptor first
 * (fcae_set_tun_fd or the fd provider). */
FcaeStatus fcae_resume_tun(void);

/* True while a session is alive and its TUN data plane is paused. */
bool       fcae_tun_paused(void);

bool       fcae_is_running(void);

/* `out->struct_size` and `out->abi_version` must be set before calling. */
FcaeStatus fcae_get_telemetry(FcaeTelemetry *out);

/* The listener a live session can be exercised through, if one is up.
 *
 * A route test behind a live tunnel sends its one request through this listener
 * instead of starting an engine and raising a TUN of its own, so testing cannot
 * disturb the tunnel the user is on. Writes "ip:port" into out (cap bytes,
 * NUL-terminated) and returns true when a connected session publishes one.
 * *socks is FCAE-true for a SOCKS5 listener, false for HTTP CONNECT.
 *
 * There are two ways to return false, and they are not the same answer:
 *   *starting = false -- nothing is attached. A test may start its own core on
 *                        a port of its own to time a route that is not up.
 *   *starting = true  -- a session is attached but has not published a listener
 *                        yet. A test must not start anything: refuse the press
 *                        and tell the user the tunnel is coming up.
 * `starting` may be NULL when the caller does not care. */
bool fcae_session_listener(char *out, uint32_t cap, bool *socks, bool *starting);

/* Detect the local IPv4 address selected by the default route. The UDP
 * connect used by the implementation sends no packet. */
FcaeStatus fcae_detect_lan_ip(char *out, uint32_t capacity);

/* Fetch the public exit addresses (IPv4 and IPv6) and ISO country code for
 * the Home IP card. The lookup lives in the Rust core; the UI only consumes
 * the result. Blocking for up to five seconds -- call it from a worker
 * thread, never from the render thread. On FCAE_OK every written buffer is
 * NUL-terminated; a family the network cannot reach is written as "". */
FcaeStatus fcae_fetch_exit_ip(char *out_ip, uint32_t ip_cap,
                              char *out_ip6, uint32_t ip6_cap,
                              char *out_cc, uint32_t cc_cap);

/* Nonblocking shared snapshot for both UI layers. `show_real` permits a direct
 * lookup only while fully disconnected; a connected lookup always uses the
 * active final SOCKS5/HTTP listener. Address/country buffers may contain the
 * last successful answer for the same route during LOADING or FAILED; route
 * changes and privacy-hidden disconnected states return empty buffers. All
 * output pointers are required. */
FcaeStatus fcae_poll_exit_ip(uint64_t *generation, uint32_t *state, bool show_real,
                             char *out_ip, uint32_t ip_cap,
                             char *out_ip6, uint32_t ip6_cap,
                             char *out_cc, uint32_t cc_cap);

/* Request a fresh lookup on the next fcae_poll_exit_ip call. */
FcaeStatus fcae_refresh_exit_ip(void);

/* Android: hand over the VpnService descriptor. The library dups it and
 * closes only its own copy, so ParcelFileDescriptor stays the owner. */
FcaeStatus fcae_set_tun_fd(int32_t fd);
/* Pure size parser: decimal whole byte counts only.
 * Returns 0 for invalid/out-of-range/non-integral sizes. NULL also returns 0. */
uint32_t fcae_parse_tcp_buffer_size(const char *text);
/* Parses an upstream proxy (NULL/empty is valid: no proxy). Returns true and
 * writes its canonical URL ("" for none) into `out`, or returns false and
 * writes the reason (truncated to `cap`). */
bool fcae_normalize_upstream_proxy(const char *text, char *out, uint32_t cap);

/* Validates one saved core config (a share link or the core's own native config)
 * for the given backend (Xray, sing-box or Mihomo). Returns true and writes
 * "" into `out`, or false and writes the reason there. */
bool fcae_core_check_profile(const char *config, int32_t backend, char *out, uint32_t cap);
/* Blocking; call off the UI thread. UINT32_MAX indicates no response. */
FcaeStatus fcae_core_test_profile(const char *config, int32_t backend, uint32_t *out_ms);

/* Saved-profile worker pool owned by Rust. The request array and strings are
 * copied before return. Up to `workers` profiles are tested at once (0 = one
 * per profile, capped at 32). callback runs on a pool thread, never the UI
 * thread; index UINT32_MAX is the final completion notification. For a result,
 * ms is UINT32_MAX on failure and error is borrowed only until callback
 * returns. After successful submission the caller must keep user_data and the
 * callback valid until completion; callback must not throw or unwind across
 * this ABI. */
typedef struct FcaeCoreTestRequest { const char *config; int32_t backend; } FcaeCoreTestRequest;
typedef void (*FcaeCoreTestCallback)(uint32_t index, uint32_t ms, const char *error, void *user_data);
FcaeStatus fcae_core_test_profiles_async(const FcaeCoreTestRequest *jobs, uint32_t count,
                                         uint32_t workers,
                                         FcaeCoreTestCallback callback, void *user_data);
/* Process-local saved-profile result cache and a shared exclusive test lease.
 * get copies a result/error into caller-owned buffers; false means no result.
 * No disk persistence is implied. A successful try_begin must be paired with
 * finish; async submission acquires/releases the same lease internally. */
bool fcae_core_test_try_begin(void);
void fcae_core_test_finish(void);
bool fcae_core_test_busy(void);
void fcae_core_test_results_clear(void);
bool fcae_core_test_result_put(int32_t backend, const char *config, int64_t ms, const char *error);
bool fcae_core_test_result_get(int32_t backend, const char *config, int64_t *ms, char *error, uint32_t capacity);
/* In-memory built-in route results, keyed by transport. */
bool fcae_route_test_result_put(int32_t route, int64_t ms);
bool fcae_route_test_result_get(int32_t route, int64_t *ms);


/* Probe an already-running IPv4 loopback SOCKS5 endpoint using an HTTP 204
 * request through the proxy. Blocking: call on a worker. This does not start,
 * stop, or select a route. UINT32_MAX means the check did not succeed. */
FcaeStatus fcae_probe_loopback_socks(uint16_t port, uint32_t *out_ms);
/* Experimental temporary full-route test. Blocking: use a worker thread and
 * keep config/string storage alive for the call. Requires the process session
 * and its engines to be idle. Starts the requested carrier and chain in proxy
 * mode, waits for it to connect, sends one generate-204 request through its
 * final loopback SOCKS5 or HTTP proxy and waits for the answer with a timeout,
 * then drains the session. The result is the round trip itself, never the time
 * the route took to connect. Returns UINT32_MAX for a check that did not
 * answer. It does not select Auto. */
FcaeStatus fcae_test_route(const FcaeConfig *config, uint32_t *out_ms);
/* prepare copies the complete config; run consumes the handle on all results.
 * Discard unused handles. These are experimental and require an idle session. */
/* Consume a prepared snapshot, test the real session, retain it on success. */
FcaeStatus fcae_auto_route_run(void *handle, const char *routing, uint32_t *out_ms);
FcaeStatus fcae_test_route_prepare(const FcaeConfig *config, void **out_handle);
FcaeStatus fcae_test_route_run(void *handle, uint32_t *out_ms);
void fcae_test_route_discard(void *handle);

/* The app's own route tests, on a worker pool owned by Rust. Each route starts
 * its core, waits for it to connect, then sends one generate-204 request
 * through its SOCKS5 or HTTP proxy and waits for the answer with a timeout.
 * Up to `workers` routes run at once (0 = one per route, capped at 32); routes
 * that share an engine take turns, routes on different engines run side by
 * side.
 *
 * The caller must already hold the test lease (fcae_core_test_try_begin): the
 * batch releases it in the completion callback. On FCAE_OK the batch owns every
 * route in the array and callback runs once per route -- ms is UINT32_MAX with
 * error set when the route failed, and error is borrowed only until callback
 * returns -- then once with index UINT32_MAX. On any other status nothing was
 * taken from the caller. callback runs on a pool thread (on the calling thread
 * only when the pool cannot be started), never the UI thread; it must not throw
 * or unwind across this ABI, and user_data must stay valid until the final
 * callback.
 *
 * A press is accepted whether or not the app is connected: the batch waits for
 * a running session to stop (bounded) instead of refusing the press, and a
 * route whose core config cannot be parsed reports that as its own result.
 * `text`/`backend` are only read for a saved share-link; the batch copies them.
 */
typedef void (*FcaeRouteTestCallback)(uint32_t index, uint32_t ms, const char *error, void *user_data);

/* One route a batch will test: the session config the press described (copied
 * by the batch, including its string fields), and -- for a config from the
 * core library -- the saved share-link `text` and `backend` of the core it
 * runs, which the batch parses on its own worker. Pass text NULL for a route
 * that already carries its profile. */
typedef struct FcaeRouteJob {
    FcaeConfig config;
    const char *text;
    int32_t backend;
} FcaeRouteJob;

FcaeStatus fcae_test_routes_async(const FcaeRouteJob *routes, uint32_t count, uint32_t workers,
                                  FcaeRouteTestCallback callback, void *user_data);

/* Fetch an HTTPS subscription as UTF-8 text. All platforms use this same
 * implementation. Call from a worker thread: it blocks up to 25 seconds.
 * `cap` must exceed FCAE_SUBSCRIPTION_MAX_BODY by at least one byte. Returns
 * true and writes the response body to `out`; on failure, writes an error. */
bool fcae_fetch_subscription(const char *url, char *out, uint32_t cap);

/* fcae_fetch_subscription(), which also writes the names the server gives the
 * feed: its `profile-title` response header, decoded, into `title`, and the
 * file name it sends the document under (`Content-Disposition`, without
 * directory and extension) into `file_name`, or the explicit URL #fragment
 * when no usable filename exists. Each receives "" when unavailable or when
 * the fetch failed, and each may be NULL. */
bool fcae_fetch_subscription_titled(const char *url, char *out, uint32_t cap,
                                    char *title, uint32_t title_cap,
                                    char *file_name, uint32_t file_name_cap);

/* The name a saved core config gives itself: a share link's #fragment, or the
 * name in its payload where it has no fragment (VMess `ps`, SSR `remarks`), or
 * the label a native config carries. Returns true and writes it into `out`, or
 * returns false and writes "" when the config names nothing. Does not validate
 * the config. */
bool fcae_core_profile_name(const char *config, int32_t backend, char *out, uint32_t cap);

/* What a saved core config lets a session serve, bitwise (FCAE_CORE_LISTENER_*),
 * and the ports it pins for those listeners. `socks_port`/`http_port` receive 0
 * when the config names no port; either pointer may be NULL. Returns 0 for a
 * config the core cannot read or one tagged for a backend that is not Xray or
 * sing-box. */
uint32_t fcae_core_listeners(const char *config, int32_t backend,
                             uint32_t *socks_port, uint32_t *http_port);

/* True if the process can create a TUN device (admin/root). */
bool       fcae_is_privileged(void);

/* In-app userspace routing policy. Output buffers need at least 4096 bytes. */
/* Host callback is registered once before sessions and stays alive until shutdown. */
typedef bool (*FcaeMacosAppRoutingControl)(const char*, char*, uint32_t, void*);
void fcae_app_routing_register_macos_ne(FcaeMacosAppRoutingControl, void*);
bool fcae_app_routing_macos_ne_available(void);
bool fcae_app_routing_flow_available(void);
bool fcae_destination_routing_available(void);
FcaeStatus fcae_destination_rules_validate(const char* text, char* output, uint32_t capacity);
/* Immutable per-session desktop policy snapshot. NULL uses the current draft. */
FcaeStatus fcae_start_with_app_routing(const FcaeConfig *config, const char *routing);
FcaeStatus fcae_app_routing_request(const char *request, char *out,
                                    uint32_t capacity, bool *active);

/* Message for the last failing call. Owned by the library; valid until
 * the next failing call. Never NULL. */
const char *fcae_last_error(void);

/* Safely copy the last error message into caller-provided buffer.
 * Returns the number of bytes copied (including terminating NUL byte)
 * or 0 if empty / invalid. */
size_t      fcae_last_error_copy(char *buf, size_t buf_len);

/* Unix epoch milliseconds of the log record being delivered to the host log
 * callback on the calling thread, or 0 outside a callback. The core's log
 * file carries the same instant. Lock-free; call from inside the callback. */
uint64_t    fcae_log_event_timestamp_ms(void);

/* Copy the core's current log file path (NUL-terminated) into buf and return
 * the bytes written excluding the terminator, or 0 when no log file exists on
 * this platform or the buffer is too small. */
size_t      fcae_log_file_path(char *buf, size_t buf_len);

/* ABI version this binary was built with. */
uint32_t   fcae_abi_version(void);

/* Writes up to `max` compiled-in backend ids into `out`; returns the
 * total count. Pass NULL/0 to query the count only. */
uint32_t   fcae_available_backends(FcaeBackend *out, uint32_t max);

/* Describe backend `index` (0 .. fcae_backend_count()-1). Call after
 * fcae_init(): backends register during init. Returns FCAE_INVALID_CONFIG if
 * the index is out of range. */
FcaeStatus fcae_backend_info(uint32_t index, FcaeBackendInfo *out);

/* How many backends fcae_backend_info() can describe. */
uint32_t   fcae_backend_count(void);

/* How many TUN engines fcae_tun_engine_info() can describe. Constant (7):
 * unavailable engines are reported, not hidden, so the UI can say why. */
uint32_t   fcae_tun_engine_count(void);

/* Detail of TUN engine `index` (0 = tun2socks, 1 = zeptun, matching
 * FCAE_TUN_ENGINE_*). Does not require fcae_init(): engine availability is a
 * compile-/platform-time property. FcaeConfig.tun_engine takes the info's
 * `engine` value. */
FcaeStatus fcae_tun_engine_info(uint32_t index, FcaeTunEngineInfo *out);

/* Psiphon egress regions discovered so far, as a comma-separated list of ISO
 * country codes ("GB,DE,US"), written into `out`. Empty until the first
 * successful Psiphon connect. Returns the length that would be written,
 * excluding the NUL, so truncation is detectable. */
uint32_t   fcae_psiphon_regions(char *out, uint32_t cap);
/* Bound desktop proxy ports; zero if unavailable. Android uses service broadcasts. */
uint16_t   fcae_psiphon_socks_port(void);
uint16_t   fcae_psiphon_http_port(void);
uint32_t   fcae_psiphon_attach_request(char *out, uint32_t cap);
/* socks=0 reports failure/disconnection for this request ID. */
void       fcae_psiphon_attach_complete(uint64_t id, uint16_t socks, uint16_t http);

/* Install Android's VpnService.protect(fd) for Psiphon's own sockets; the
 * callback returns 1 on success, 0 on failure. Without it Psiphon's
 * connections are captured by our own TUN. NULL clears. Desktop does not
 * need this. */
FcaeStatus fcae_set_psiphon_protect(int (*protect)(int fd));

/* Firefox carrier sockets use the same Android VpnService.protect(fd) hook. */
FcaeStatus fcae_set_firefox_protect(int (*protect)(int fd));

/* Native, bounded visual CAPTCHA exchange. Hosts poll the oldest request ID,
 * fetch its immutable data URL once with the two-call image API, then submit
 * only the human answer. Request ID 0 means no challenge is pending. */
uint64_t   fcae_firefox_captcha_pending(void);
uint32_t   fcae_firefox_captcha_image(uint64_t id, char *out, uint32_t cap);
uint32_t   fcae_firefox_captcha_rgba(uint64_t id, uint8_t *out, uint32_t cap, uint32_t *width, uint32_t *height);
uint32_t   fcae_decode_png_rgba(const uint8_t *png, uint32_t png_len, uint8_t *out, uint32_t cap, uint32_t *width, uint32_t *height);
/* A PNG, JPEG, WebP, GIF or BMP file as RGBA for the background picture: upright (EXIF) and at most
 * max_side on its longer side. Same contract as fcae_decode_png_rgba; with out == NULL only the header is read. */
uint32_t   fcae_decode_image_rgba(const uint8_t *data, uint32_t len, uint32_t max_side, uint8_t *out, uint32_t cap, uint32_t *width, uint32_t *height);
bool       fcae_firefox_captcha_answer(uint64_t id, const char *answer);

/* Submit a native Rust Firefox account operation JSON request. Passwords and
 * codes are consumed by the account worker and are absent from job snapshots.
 * Returns an opaque job ID, or 0 when the request cannot be queued. */
/* The relay URL may contain a secret. get returns UINT32_MAX on failure. */
bool       fcae_firefox_relay_set(const char *data_dir, const char *url);
uint32_t   fcae_firefox_relay_get(const char *data_dir, char *out, uint32_t cap);
uint64_t   fcae_firefox_account_submit(const char *request);
uint64_t   fcae_urnetwork_account_submit(const char *request);
/* Poll returns the required JSON byte count excluding NUL. Use a second call
 * with a buffer of required+1 bytes. Zero means the job no longer exists. */
uint32_t   fcae_firefox_job_poll(uint64_t id, char *out, uint32_t cap);
uint32_t   fcae_urnetwork_job_poll(uint64_t id, char *out, uint32_t cap);
/* Release discards the snapshot. Read-only listing/location work may be
 * cancelled; account-changing and token operations may still finish. */
void       fcae_firefox_job_release(uint64_t id);
void       fcae_urnetwork_job_release(uint64_t id);
/* Optional host CAPTCHA solver. Receives an image data URL and writes at most
 * 256 answer bytes plus NUL. Returns the answer length, or <=0 to decline. */
FcaeStatus fcae_firefox_set_captcha_callback(
    int (*callback)(const char *image_data_url, uint32_t image_len,
                    char *answer, uint32_t answer_cap, void *user_data),
    void *user_data);

/* Install the host's view of the underlying network for Psiphon.
 *
 *   dns          -> comma-delimited resolver list ("8.8.8.8,1.1.1.1")
 *   connectivity -> 1 when a usable network exists, 0 otherwise
 *   network_id   -> identity of the active network, e.g. "WIFI-<bssid>"
 *
 * Returned strings must be malloc/strdup allocated; ownership passes to the
 * library, which frees them.
 *
 * dns is REQUIRED on Android: with the protect hook installed, Psiphon stops
 * using the platform resolver, so this is its only source of DNS servers.
 * Pass NULL for any callback to clear it. */
FcaeStatus fcae_set_psiphon_network_callbacks(char *(*dns)(void),
                                              int   (*connectivity)(void),
                                              char *(*network_id)(void));

/* Install a callback that creates the TUN device on demand.
 *
 * Without it the host must publish a descriptor up front, which forces
 * VpnService.Builder.establish() to run before the backend has connected: the
 * system routes go live while the tunnel is still dialling. With a provider
 * the interface is created only once a backend reports a live SOCKS endpoint.
 *
 * The callback returns a file descriptor, or a negative value if the
 * interface could not be established. The host keeps ownership; the library
 * dups what it needs. NULL clears. */
FcaeStatus fcae_set_tun_fd_provider(int (*provider)(void));

/* Release everything. fcae_init() must be called again afterwards. */
FcaeStatus fcae_shutdown(void);

/* Update checking */

/* Start an async check; poll with fcae_poll_update(). No-op if one is
 * already running. */
FcaeStatus fcae_check_update_async(const char *current_version,
                                   bool include_prereleases);

/* Evaluate a manifest the host fetched itself (Android does its HTTP in
 * Kotlin, where DNS is reliable). */
FcaeStatus fcae_check_update_from_json(const char *current_version,
                                       const char *json,
                                       bool include_prereleases);

/* FCAE_OK once a check has finished (successfully or not);
 * FCAE_TIMEOUT while one is still in flight.
 * `out->struct_size` and `out->abi_version` must be set before calling. */
FcaeStatus fcae_poll_update(FcaeUpdateInfo *out);

/* Privacy-preserving sponsors */

/* Fetch the manifest and media asynchronously through the connected
 * session's local proxy endpoint. No sponsor request is made while the
 * session is disconnected or has no tunnel proxy. */
void fcae_sponsor_load_cache(void);
void fcae_sponsor_refresh_manifest_async(void);
/* Explicit user refresh; automatic checks still observe the 12-hour interval. */
void fcae_sponsor_refresh_manifest_now_async(void);
bool fcae_sponsor_manifest_due(void);
uint64_t fcae_sponsor_manifest_refresh_remaining_secs(void);
void fcae_sponsor_manifest_check_started(void);
FcaeStatus fcae_sponsor_set_manifest_json(const char *json);
void fcae_sponsor_set_connected(bool connected);
void fcae_sponsor_set_audio_enabled(bool enabled);
bool fcae_sponsor_audio_enabled(void);
void fcae_sponsor_next(void);
void fcae_sponsor_release_media(void);
FcaeStatus fcae_sponsor_set_cache_dir(const char *path);

/* Poll current locally rotating card. FCAE_OK with available=false means hidden. */
FcaeStatus fcae_sponsor_poll(FcaeSponsorInfo *out);
/* Copy the RGBA frame reported by the latest poll. */
FcaeStatus fcae_sponsor_copy_rgba(uint8_t *out, size_t capacity);
FcaeStatus fcae_sponsor_copy_background_rgba(uint8_t *out, size_t capacity);

#ifdef __cplusplus
} /* extern "C" */
#endif

#endif /* FCAE_H */

/* fcae-abi-fingerprint: 0xcc1eadba76fbb321 */
