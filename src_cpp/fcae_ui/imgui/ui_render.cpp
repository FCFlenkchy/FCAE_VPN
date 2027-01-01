#include "fcae_ui/shared/fullscreen_modal.h"
#include "ui_text_input.h"
#include "ui_media_fit.h"
#include "ui_render.h"
#include "ui_frame_pacing.h"
#include "fcae_ui/shared/update_status.h"
#include "fcae_ui/shared/fcae_icons.h"
#include "fcae_ui/fcae_widgets_extra.h" // fcae::Switch: a switch, on any widget layer
#include "fcae_ui/fcae_paint.h"          // the theme's colours, for the child scrollbars
#include "account_request_status.h"
#if !defined(ANDROID)
#include "platform_app_routing_ui.h"
#endif
#if defined(FCAE_IOS)
#include "Platform.h"
#define fcae_start ios_start
#define fcae_stop ios_stop
#define fcae_stop_begin ios_stop
#define fcae_get_telemetry ios_telemetry
#define fcae_live_listeners ios_live_listeners
#define fcae_psiphon_regions ios_regions
#define fcae_tun_paused ios_tun_paused
#define fcae_pause_tun ios_tun_control
#define fcae_resume_tun ios_tun_control
#endif
#if !defined(ANDROID) && !defined(__IPHONE_OS_VERSION_MIN_REQUIRED) && !defined(FCAE_IOS)
#include "imgui_horizontal_drag.h"
#endif
#if defined(ANDROID)
#include "android_ui.h"
#include "imgui_internal.h"
#endif
#include <fstream>
#include <sstream>
#include <vector>
#include <memory>
#include <unordered_map>
#include <map>
#include <algorithm>
#include <iterator>
#include <cctype>
#include <cmath>
#include <new>
#include <cerrno>
#include <cstring>
#include <cstdarg>
#include <cstdlib>
#include <ctime>
#include <cwchar>
#include <utility>
#if defined(_WIN32)
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <shellapi.h>
#include <commdlg.h>
#include "windows_privilege.h"
#elif defined(__APPLE__)
#include <mach-o/dyld.h>
#include <pwd.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>
#else
#include <fcntl.h>
#include <pwd.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>
#endif

// The Linux host blocks in glfwWaitEventsTimeout(), so a change reported from a
// worker thread can only end that wait early if it can post a GLFW event --
// otherwise it appears after the idle timeout, as a late repaint the user sees
// as a flicker. This is a separate branch on purpose: adding it as another
// `#elif` above would have ended the platform chain and silently dropped every
// POSIX header on Linux.
#if defined(__linux__) && !defined(ANDROID)
#include <GLFW/glfw3.h>
#endif

// UI-lifetime audio gate is an embedding hook rather than a public ABI field.
extern "C" void fcae_sponsor_set_ui_active(bool active);
extern "C" void fcae_ui_diagnostic(uint32_t event, uint32_t value);
extern "C" void fcae_backend_set_log_level(uint32_t backend, uint32_t level);
// A `fcae-ffi` export rather than part of the `fcae-abi` header: what the live
// cores are listening on, as `core|position|name|protocol|port|scope` records.
extern "C" uint32_t fcae_live_listeners(char* out, uint32_t capacity);



static std::string join_chain_transports(const std::vector<int>& transports) {
    std::string out;
    for (int transport : transports) {
        if (!out.empty()) out += ',';
        out += std::to_string(transport);
    }
    return out;
}

static std::vector<int> parse_chain_transports(const std::string& value) {
    std::vector<int> out;
    size_t start = 0;
    while (start < value.size()) {
        size_t end = value.find(',', start);
        if (end == std::string::npos) end = value.size();
        if (end > start) out.push_back(atoi(value.substr(start, end - start).c_str()));
        start = end + 1;
    }
    return out;
}

AppState g_app;

// Set when the user changes the interface layer. The picker itself lives in
// App Settings, so the note has to outlive the frame that set it.
static uint64_t s_save_status_revision = 0;
static uint64_t s_save_status_painted_revision = 0;
static void set_save_status_error(const char* format, ...) {
    va_list args;
    va_start(args, format);
    vsnprintf(g_app.save_status, sizeof(g_app.save_status), format, args);
    va_end(args);
    ++s_save_status_revision;
    ui_request_redraw();
}
static bool s_loaded_chain_transports = false;
static int s_loaded_transport_base = 11;
static bool s_loaded_socks_port = false;
static bool s_loaded_http_port = false;
static bool s_loaded_firefox_socks_port = false;
static bool s_loaded_firefox_http_port = false;
static bool s_loaded_firefox_socks_enabled = false;
static bool s_loaded_firefox_http_enabled = false;
static bool s_loaded_aether_http_enabled = false;
static bool s_loaded_unified_aether_http = false;
static bool s_loaded_unified_firefox_http = false;
static bool s_legacy_tun_http = false;
static bool s_legacy_firefox_tun_http = false;
static bool s_loaded_legacy_firefox_tun_http = false;
static int s_loaded_legacy_chain_count = -1;
static int s_loaded_legacy_chain_exits[3] = {};
// The routing mode Tor and Psiphon used to have. It is read only to turn an old
// file into the chain that describes the same route, and is never written back:
// the mode is not a setting any more, the route is.
static int s_loaded_tor_mode = 0;

// The UI fingerprint lets platform loops skip frames whose pixels would not change.

// Keep update state outside render_ui() so the fingerprint observes live panel changes.
static bool s_update_checked = false;
static bool s_update_available = false;
static char s_update_status[256] = {};
static uint32_t s_update_error_kind = FCAE_UPDATE_ERROR_NONE;
static char s_update_raw_body[4096] = {};
static bool s_update_decode_popup_open = false;
static bool s_update_error_popup_open = false;
static char s_update_latest[32] = {};
static char s_update_notes[1024] = {};
static char s_update_dl_url[512] = {};
static bool s_update_popup_open = false;
static bool s_about_popup_open = false;
static bool s_connection_info_popup_open = false;
static char s_update_date[32] = {};
static std::chrono::steady_clock::time_point s_check_start_time = std::chrono::steady_clock::now();
// Whether the last poll saw a check running. Only a poll writes it, so it
// survives the frames that return before the UI is drawn: it is what tells the
// pill's clock a check that is still running from one it has just seen start.
// (Clearing it once per frame, as ui_frame() used to, made every frame look
// like a new check, so the clock restarted on each one and its fifteen-second
// override could never arrive.)
static bool s_update_in_progress = false;
// Set when a person asks for a check (the pill, or Retry in the error dialog),
// cleared by the first answer that check gives. Available and Failed results
// open their dialog once per completed check; Latest is always pill-only.
static bool s_update_check_requested = false;
// Identity of the last completed result observed by the pill. Clearing it when
// a check starts lets an identical answer from a new check open once more,
// while ordinary frames cannot reopen a dialog the user just dismissed.
static std::string s_update_result_signature;

// Set when the pre-release preference changes while a check is already in
// flight. The worker cannot be replaced, so the current result must be ignored
// and a fresh check started the moment it finishes.
static bool s_update_channel_refresh_pending = false;

#if defined(ANDROID)
// Android does its update HTTP in Kotlin (native-thread DNS is unreliable), so
// the UI reports that fetch as in flight here until the manifest, or a fetch
// failure, comes back through JNI. `generation` rejects a late callback from a
// check the user has already replaced.
enum class HostUpdatePhase { None, Fetching, Failed };
static std::mutex s_host_update_mu;
static HostUpdatePhase s_host_update_phase = HostUpdatePhase::None;
static uint32_t s_host_update_error_kind = FCAE_UPDATE_ERROR_NONE;
static std::string s_host_update_error;
static uint64_t s_host_update_generation = 0;
#endif

// Fill a poll result from the Android host fetch when it owns the current
// state. Returns false to fall through to fcae_poll_update().
static bool fill_host_update(FcaeStatus& status, FcaeUpdateInfo& info) {
#if defined(ANDROID)
    HostUpdatePhase phase;
    uint32_t error_kind;
    std::string error;
    {
        std::lock_guard<std::mutex> lock(s_host_update_mu);
        phase = s_host_update_phase;
        error_kind = s_host_update_error_kind;
        error = s_host_update_error;
    }
    if (phase == HostUpdatePhase::Fetching) {
        info.check_in_progress = true;
        info.check_done = false;
        std::snprintf(info.status_message, sizeof(info.status_message),
                      "Checking for updates\xe2\x80\xa6");
        status = FCAE_TIMEOUT;
        return true;
    }
    if (phase == HostUpdatePhase::Failed) {
        info.check_in_progress = false;
        info.check_done = true;
        info.error_kind = error_kind;
        std::snprintf(info.status_message, sizeof(info.status_message), "%s",
                      error.empty() ? "Update check failed" : error.c_str());
        status = FCAE_OK;
        return true;
    }
#else
    (void)status;
    (void)info;
#endif
    return false;
}

static void poll_update_state(FcaeStatus& status, FcaeUpdateInfo& info) {
    info = {};
    info.struct_size = sizeof(info);
    info.abi_version = FCAE_ABI_VERSION;
    if (fill_host_update(status, info)) return;
    status = fcae_poll_update(&info);
}

void ui_update_check_async(bool include_prereleases) {
#if defined(ANDROID)
    uint64_t generation;
    {
        std::lock_guard<std::mutex> lock(s_host_update_mu);
        generation = ++s_host_update_generation;
        s_host_update_phase = HostUpdatePhase::Fetching;
        s_host_update_error_kind = FCAE_UPDATE_ERROR_NONE;
        s_host_update_error.clear();
    }
    // The payload carries both the requested channel and this check's
    // generation, which the Kotlin worker returns with its result.
    android_ui_command("updateCheck",
        std::string(include_prereleases ? "1:" : "0:") + std::to_string(generation));
#else
    fcae_check_update_async(FCAE_VERSION, include_prereleases);
#endif
}

#if defined(ANDROID)
void ui_update_android_manifest(const char* json, bool include_prereleases, uint64_t generation) {
    {
        std::lock_guard<std::mutex> lock(s_host_update_mu);
        if (generation != s_host_update_generation) return;
    }
    fcae_check_update_from_json(FCAE_VERSION, json ? json : "", include_prereleases);
    {
        std::lock_guard<std::mutex> lock(s_host_update_mu);
        if (generation == s_host_update_generation) {
            s_host_update_phase = HostUpdatePhase::None;
            s_host_update_error_kind = FCAE_UPDATE_ERROR_NONE;
            s_host_update_error.clear();
        }
    }
    ui_request_redraw();
}

void ui_update_android_failed(const char* message, uint32_t error_kind, uint64_t generation) {
    {
        std::lock_guard<std::mutex> lock(s_host_update_mu);
        if (generation != s_host_update_generation) return;
        s_host_update_phase = HostUpdatePhase::Failed;
        s_host_update_error_kind =
            error_kind == FCAE_UPDATE_ERROR_HTTP ? FCAE_UPDATE_ERROR_HTTP
                                                 : FCAE_UPDATE_ERROR_NETWORK;
        s_host_update_error = message && message[0] ? message : "Update check failed";
    }
    ui_request_redraw();
}
#endif

// Both frontends must discard the old channel result and trigger the same
// refresh when the pre-release preference changes.
void ui_update_channel_changed() {
    FcaeUpdateInfo info = {};
    FcaeStatus status = FCAE_OK;
    poll_update_state(status, info);
    (void)status;
    // Do not launch a competing channel change or clear the result observation
    // while a check is in flight; remember the toggle and let the poll helper
    // below start the replacement once that check has answered.
    if (info.check_in_progress) {
        s_update_channel_refresh_pending = true;
        return;
    }
    s_update_channel_refresh_pending = false;
    ui_update_check_async(g_app.check_prereleases);
    s_update_checked = false;
    s_update_available = false;
    s_check_start_time = std::chrono::steady_clock::now();
    s_update_result_signature.clear();
    ui_request_redraw();
}

static bool update_poll_follow_up(FcaeStatus& status, FcaeUpdateInfo& info) {
    if (!s_update_channel_refresh_pending || info.check_in_progress) return false;
    s_update_channel_refresh_pending = false;
    ui_update_check_async(g_app.check_prereleases);
    s_update_checked = false;
    s_update_available = false;
    s_check_start_time = std::chrono::steady_clock::now();
    s_update_result_signature.clear();
    // The snapshot this frame polled still holds the previous channel's
    // answer. Present the check that has just started instead, so that
    // answer is neither painted nor opened as a dialog.
    info = {};
    info.struct_size = sizeof(info);
    info.abi_version = FCAE_ABI_VERSION;
    info.check_in_progress = true;
    std::snprintf(info.status_message, sizeof(info.status_message), "Checking for updates\xe2\x80\xa6");
    info.error_kind = FCAE_UPDATE_ERROR_NONE;
    status = FCAE_TIMEOUT;
    ui_request_redraw();
    return true;
}

void ui_poll_update(FcaeStatus& status, FcaeUpdateInfo& info) {
    poll_update_state(status, info);
    update_poll_follow_up(status, info);
}

// Both ImGui update controls use this one observation point. A completed
// Available/Failed result opens its dialog once; Latest never opens one. A
// Busy/Idle transition arms the next completed result, including an identical
// answer to a repeated check, without reopening a result on every frame.
static void observe_update_result(fcae_update::State state, const FcaeUpdateInfo& info)
{
    if (state == fcae_update::State::Busy || state == fcae_update::State::Idle) {
        s_update_result_signature.clear();
        return;
    }
    const std::string signature = fcae_update::result_signature(state, info);
    const bool fresh_result = signature != s_update_result_signature;
    s_update_result_signature = signature;
    if (!fcae_update::dialog_for(state)) {
        if (state == fcae_update::State::Latest) s_update_check_requested = false;
        return;
    }
    if (fresh_result || s_update_check_requested) {
        s_update_check_requested = false;
        if (state == fcae_update::State::Available) {
            s_update_popup_open = true;
        } else if (s_update_error_kind == FCAE_UPDATE_ERROR_DECODE) {
            s_update_decode_popup_open = true;
        } else {
            s_update_error_popup_open = true;
        }
        ui_request_redraw();
    }
}

static FcaeSponsorInfo s_sponsor = {};
static std::vector<uint8_t> s_sponsor_rgba;
static std::vector<uint8_t> s_sponsor_background_rgba;
static uint64_t s_sponsor_loaded_foreground_generation = 0;
static uint64_t s_sponsor_loaded_background_generation = 0;
// Sponsor generation packs campaign/published metadata above bit 24,
// foreground frame in bits 12..23, and background frame in bits 0..11.
static constexpr uint64_t kSponsorBackgroundFrameMask = 0xFFFULL;
static constexpr uint64_t kSponsorForegroundFrameMask = 0xFFF000ULL;
static bool sponsor_foreground_changed(uint64_t current, uint64_t previous) {
    return ((current ^ previous) & ~kSponsorBackgroundFrameMask) != 0;
}
static bool sponsor_background_changed(uint64_t current, uint64_t previous) {
    return ((current ^ previous) & ~kSponsorForegroundFrameMask) != 0;
}

// A picture uploaded once stays on the GPU: its CPU frame is released after
// the upload and fetched or decoded again only if the view is recreated.
struct UiImageTexture {
    ImTextureID id = 0;
    uint64_t key = 0;
    int w = 0;
    int h = 0;
};
static UiImageTexture s_sponsor_fg_image;
static UiImageTexture s_sponsor_bg_image;

static ImTextureID ui_cached_image_texture(UiImageTexture& cache, std::vector<uint8_t>& pixels,
        int w, int h, uint64_t key, int slot, bool release_cpu) {
    if (cache.id && cache.key == key && cache.w == w && cache.h == h) return cache.id;
    if (w <= 0 || h <= 0 || key == 0 || pixels.empty()) return ImTextureID{};
    const ImTextureID id = sponsor_texture_update(pixels.data(), w, h, key, slot);
    if (id) {
        cache.id = id;
        cache.key = key;
        cache.w = w;
        cache.h = h;
        if (release_cpu) std::vector<uint8_t>().swap(pixels);
    }
    return id;
}

static bool ui_sponsor_frame_resident(const UiImageTexture& cache, uint64_t generation,
                                      int w, int h, uint64_t frame_mask) {
    const uint64_t key = generation & ~frame_mask;
    return cache.id && key != 0 && cache.key == key && cache.w == w && cache.h == h;
}
UiSponsorSnapshot ui_sponsor_snapshot() {
    return {s_sponsor, s_sponsor_rgba.empty() ? nullptr : s_sponsor_rgba.data(),
            s_sponsor_background_rgba.empty() ? nullptr : s_sponsor_background_rgba.data(),
            s_sponsor_rgba.size(), s_sponsor_background_rgba.size(),
            s_sponsor_loaded_foreground_generation, s_sponsor_loaded_background_generation};
}

static bool s_sponsor_started = false;
static uint64_t s_sponsor_logged_generation = 0;
static std::chrono::steady_clock::time_point s_sponsor_manifest_check = {};
// Sponsor polling honors this visibility gate so hidden windows keep audio disabled.
static std::atomic<bool> s_ui_window_visible{true};
static std::atomic<bool> s_ui_window_focused{true};
// Native window of the active platform front end, set once at startup; a
// redraw request posts to it so a worker thread wakes the parked window loop.
static std::atomic<uintptr_t> s_ui_window{0};
#ifdef _WIN32
// Tick count at which an elevated relaunch succeeded; the window thread ends
// this process once the hand-off window has passed. Zero while none is pending.
static std::atomic<DWORD> s_elevation_handoff_at{0};
static std::atomic<HANDLE> s_elevation_child{nullptr};
static std::atomic<bool> s_elevation_pending{false};
// How long the copy that asked for elevation may look like it is still there
// after the elevated process has started. Only long enough for the shell to
// bring the new window forward; the window is hidden and destroyed at this
// point, so nothing of this process stays on screen during cleanup.
static constexpr DWORD kHandoffWindowMs = 150;
#endif
static int s_sponsor_ui_active_sent = -1;
static int s_sponsor_connected_sent = -1;
static std::string s_sponsor_last_error;
static bool s_tun_paused = false;
static uint64_t s_logs_revision = ~0ULL;
static std::vector<std::pair<int, std::string>> s_logs_snapshot;
static std::vector<uint64_t> s_log_times;
static int s_log_filter = 0;
static int s_log_filter_seen = -1;

static void aurora_log_time(uint64_t ts_ms, char* out, size_t cap) {
    if (ts_ms == 0) { snprintf(out, cap, "--:--:--"); return; }
    const time_t secs = (time_t)(ts_ms / 1000);
    std::tm tmv{};
#if defined(_WIN32)
    localtime_s(&tmv, &secs);
#else
    localtime_r(&secs, &tmv);
#endif
    // 24-hour local time, HH:MM:SS; the milliseconds made every row noisy.
    snprintf(out, cap, "%02d:%02d:%02d", tmv.tm_hour, tmv.tm_min, tmv.tm_sec);
}

// Text selection in the log, so the reader can take a line and keep it.
//
// Dear ImGui has no selectable text, and the log is drawn with TextUnformatted
// for good reasons: it is clipped by a list clipper, it can be thousands of
// lines, and it must be cheap to paint. A real text widget per line would undo
// all three. So selection is modelled here instead of in the widget: a row and
// a character carry both ends of the selection, and the highlight is drawn as
// rectangles behind the glyphs of each visible row. Selectable() is then used
// for hit-testing one row -- it is already a click-drag control that knows
// about hover, long presses and keyboard focus -- and the pointer position
// decides which character of that row was hit.
//
// That means one implementation for every platform: on a phone, Selectable()
// turns a press-and-hold into a drag for us, on a desktop a click-drag selects
// and a double click takes the word, and Ctrl+A and Ctrl+C work as they would
// in any text control.
struct LogSelection
{
    /// Character offset of one end. `row` is an index into the snapshot.
    int anchor_row = -1;
    float anchor_x = 0.0f;
    int focus_row = -1;
    float focus_x = 0.0f;
    bool dragging = false;
    /// True between the press and the release. Distinct from `dragging`: a
    /// press on a row and letting go without moving is a click, which copies
    /// that line rather than selecting one character of it.
    bool pressed = false;

    bool empty() const { return anchor_row < 0 || focus_row < 0; }

    void clear() { anchor_row = focus_row = -1; anchor_x = focus_x = 0.0f; dragging = false; pressed = false; }

    void begin(int row, float x) { anchor_row = focus_row = row; anchor_x = focus_x = x; dragging = true; }

    void extend(int row, float x) { focus_row = row; focus_x = x; }

    /// The two ends in reading order, as (row, x) pairs.
    void ordered(int& row0, float& x0, int& row1, float& x1) const
    {
        if (focus_row < anchor_row || (focus_row == anchor_row && focus_x < anchor_x))
        {
            row0 = focus_row; x0 = focus_x;
            row1 = anchor_row; x1 = anchor_x;
        }
        else
        {
            row0 = anchor_row; x0 = anchor_x;
            row1 = focus_row; x1 = focus_x;
        }
    }
};

static LogSelection s_log_selection;
// A double click takes the word under the pointer, so the release that ends it
// must not also take the line the way a click does.
static bool s_log_word_taken = false;
// Where the user is in the UI. At file scope rather than inside render_ui(),
// so that ui_release_view() can put it back: on Android the process outlives
// the Activity, and a reopened UI has to start like a new one, on Home.
static int s_main_page = 1; // 0 = Settings, 1 = Home, 2 = Logs
static int s_settings_category = 0;
static int s_aether_settings_section = 0;
static int s_settings_scroll_cat = -1;
static bool s_log_follow_tail = true;
// Page and dock transitions. File scope like s_main_page so a released view
// starts with a settled page and dock instead of replaying the previous
// view's slide on its first frame.
static int s_page_shown = -1;
static float s_page_fade = 1.0f;
static float s_page_dir = 0.0f;
static float s_nav_sel = 1.0f;
static float s_nav_from = 1.0f;
static float s_nav_to = 1.0f;
static float s_nav_t = 1.0f;
static bool s_nav_sel_init = false;
static float s_nav_hover[3] = {};

static const std::string& data_dir();
static std::string join_path(const std::string& dir, const char* name);

/// A slider, with the one thing a touch screen needs to make it movable: the
/// host is told that a sideways drag starting on it belongs to the slider and
/// not to the page's scroll. Without that a finger on the track only ever
/// scrolls, and the only way to move the value is to tap the track, one tap per
/// step. See ui_touch_horizontal_drag_item() in ui_render.h.
static bool touch_slider_int(const char* label, int* v, int v_min, int v_max, const char* format = "%d") {
    const bool changed = fcae::SliderInt(label, v, v_min, v_max, format);
    ui_touch_horizontal_drag_item();
    return changed;
}

static void poll_sponsor() {
    const auto now = std::chrono::steady_clock::now();
    if (!s_sponsor_started) {
        // The FFI loads manifest.json and its persisted audio choice as part
        // of a successful set_cache_dir; calling load_cache on the failure
        // path would instead read whatever default directory was left behind.
        fcae_sponsor_set_cache_dir(join_path(data_dir(), "sponsors").c_str());
        s_sponsor_started = true;
    }
    const int ui_active = s_ui_window_visible.load() ? 1 : 0;
    if (ui_active != s_sponsor_ui_active_sent) {
        fcae_sponsor_set_ui_active(ui_active != 0);
        s_sponsor_ui_active_sent = ui_active;
    }
    const int connected = g_app.ffi_state.load() == FCAE_STATE_CONNECTED ? 1 : 0;
    if (connected != s_sponsor_connected_sent) {
        fcae_sponsor_set_connected(connected != 0);
        s_sponsor_connected_sent = connected;
    }
    if (now >= s_sponsor_manifest_check) {
        const uint64_t remaining = fcae_sponsor_manifest_refresh_remaining_secs();
        if (remaining == 0) fcae_sponsor_refresh_manifest_async();
        // Retry a failed due check without shortening the successful refresh interval.
        const uint64_t check_after = remaining == 0 ? 60 : remaining;
        s_sponsor_manifest_check = now + std::chrono::seconds(check_after);
    }
    FcaeSponsorInfo info = {};
    info.struct_size = sizeof(info);
    info.abi_version = FCAE_ABI_VERSION;
    const FcaeStatus poll_status = fcae_sponsor_poll(&info);
    if (poll_status != FCAE_OK) {
        const char* error = fcae_last_error();
        if (s_sponsor_last_error != error) {
            s_sponsor_last_error = error;
            g_app.add_log(FCAE_LOG_WARN, error);
        }
        return;
    }
    s_sponsor_last_error.clear();
    const bool card_available = info.available || info.campaign_count != 0;
    const bool card_changed = card_available != s_sponsor.available
        || info.generation != s_sponsor.generation;
    const bool foreground_shape_changed = info.width != s_sponsor.width
        || info.height != s_sponsor.height;
    const bool background_shape_changed = info.background_width != s_sponsor.background_width
        || info.background_height != s_sponsor.background_height;
    // Card metadata excludes frame indices, so animated cards log once when published.
    const uint64_t sponsor_card = info.generation >> 24;
    if (card_available && sponsor_card != s_sponsor_logged_generation) {
        s_sponsor_logged_generation = sponsor_card;
        char message[192];
        snprintf(message, sizeof(message),
                 "[sponsor] UI card available=%s: id=%s card=%llu campaigns=%u rgba=%u",
                 info.available ? "true" : "inferred",
                 info.id, (unsigned long long)sponsor_card,
                 info.campaign_count, info.rgba_size);
        g_app.add_log(FCAE_LOG_INFO, message);
    }
    s_sponsor = info;
    s_sponsor.available = card_available;
    // Do not immediately repopulate frames if a hidden platform happens to
    // poll the UI. The service retains the current still for later restoration.
    if (!ui_active) {
        if (card_changed) ui_request_redraw();
        return;
    }
    bool media_copied = false;
    if (!card_available) {
        std::vector<uint8_t>{}.swap(s_sponsor_rgba);
        std::vector<uint8_t>{}.swap(s_sponsor_background_rgba);
        s_sponsor_loaded_foreground_generation = 0;
        s_sponsor_loaded_background_generation = 0;
        s_sponsor_fg_image = {};
        s_sponsor_bg_image = {};
    } else {
        // An already uploaded frame needs no CPU copy; only a new generation
        // or shape fetches pixels again.
        const bool fg_resident = ui_sponsor_frame_resident(s_sponsor_fg_image,
            s_sponsor_loaded_foreground_generation, (int)s_sponsor.width, (int)s_sponsor.height,
            kSponsorBackgroundFrameMask);
        const bool bg_resident = ui_sponsor_frame_resident(s_sponsor_bg_image,
            s_sponsor_loaded_background_generation, (int)s_sponsor.background_width,
            (int)s_sponsor.background_height, kSponsorForegroundFrameMask);
        const bool foreground_changed = sponsor_foreground_changed(
            info.generation, s_sponsor_loaded_foreground_generation)
            || foreground_shape_changed
            || (info.rgba_size != 0 && s_sponsor_rgba.empty() && !fg_resident);
        const bool background_changed = sponsor_background_changed(
            info.generation, s_sponsor_loaded_background_generation)
            || background_shape_changed
            || (info.background_rgba_size != 0 && s_sponsor_background_rgba.empty() && !bg_resident);
        if (foreground_changed) {
            try {
                s_sponsor_rgba.resize(info.rgba_size);
            } catch (const std::bad_alloc&) {
                s_sponsor_rgba.clear();
                return;
            }
            const bool copied = info.rgba_size == 0
                || fcae_sponsor_copy_rgba(s_sponsor_rgba.data(), s_sponsor_rgba.size()) == FCAE_OK;
            if (copied) {
                s_sponsor_loaded_foreground_generation = info.generation;
                media_copied = true;
            } else {
                s_sponsor_rgba.clear();
                s_sponsor_loaded_foreground_generation = 0;
            }
        }
        if (background_changed) {
            try {
                s_sponsor_background_rgba.resize(info.background_rgba_size);
            } catch (const std::bad_alloc&) {
                s_sponsor_background_rgba.clear();
                return;
            }
            const bool copied = info.background_rgba_size == 0
                || fcae_sponsor_copy_background_rgba(
                    s_sponsor_background_rgba.data(), s_sponsor_background_rgba.size()) == FCAE_OK;
            if (copied) {
                s_sponsor_loaded_background_generation = info.generation;
                media_copied = true;
            } else {
                s_sponsor_background_rgba.clear();
                s_sponsor_loaded_background_generation = 0;
            }
        }
    }
    if (card_changed || media_copied) ui_request_redraw();
}

static ImVec4 sponsor_color(uint32_t packed, ImVec4 fallback) {
    if (packed == 0) return fallback;
    return ImVec4(
        ((packed >> 16) & 0xFF) / 255.0f,
        ((packed >> 8) & 0xFF) / 255.0f,
        (packed & 0xFF) / 255.0f,
        ((packed >> 24) & 0xFF) / 255.0f);
}

static ImVec4 sponsor_color(uint32_t packed, ImVec4 fallback, uint8_t opacity) {
    ImVec4 color = sponsor_color(packed, fallback);
    color.w *= (float)opacity / 100.0f;
    return color;
}

// Sponsor text coordinates share Android's contract: x_percent is the horizontal
// centre and top_y the top edge of the text block, both relative to the whole
// card, with every wrapped line centred inside the block.
struct SponsorText {
    const char* text = nullptr;
    const char* end = nullptr;
    float scale = 1.0f;
    float size = 0.0f;
    float wrap_w = 0.0f;
    ImVec2 block{};
    ImVec2 pos{};
    // Persian or Arabic text as its lines are drawn: broken at wrap_w already,
    // each in the order of its glyphs (UiText::lay_out). Empty for other text.
    std::string laid_out;
    const char* begin() const { return laid_out.empty() ? text : laid_out.c_str(); }
    const char* finish() const { return laid_out.empty() ? end : laid_out.c_str() + laid_out.size(); }
};

static SponsorText layout_sponsor_text(const char* text, const ImVec2& card, float inset,
                                       unsigned x_percent, float top_y, float scale) {
    SponsorText t;
    if (!text || !*text) return t;
    t.text = text;
    t.end = text + strlen(text);
    t.scale = scale;
    ImGui::PushFont(nullptr, ImGui::GetStyle().FontSizeBase * scale);
    t.size = ImGui::GetFontSize();
    t.wrap_w = std::max(1.0f, card.x - inset * 2.0f);
    if (UiBidi::has_rtl(t.text, t.end)) UiText::lay_out(t.text, t.end, t.wrap_w, t.laid_out);
    t.block = ImGui::GetFont()->CalcTextSizeA(t.size, FLT_MAX, t.laid_out.empty() ? t.wrap_w : 0.0f, t.begin(), t.finish());
    ImGui::PopFont();
    const float anchor_x = card.x * std::clamp((float)x_percent / 100.0f, 0.0f, 1.0f);
    t.pos.x = std::clamp(anchor_x - t.block.x * 0.5f, inset, std::max(inset, card.x - inset - t.block.x));
    t.pos.y = std::clamp(top_y, 0.0f, std::max(0.0f, card.y - t.block.y));
    return t;
}

// Title and message are placed independently, so positions meant for a taller
// card can stack them on top of each other. When the blocks collide the lower
// one moves below the upper one, and both are lifted to stay on the card.
// Android's positionSponsorText applies the same rule.
static void separate_sponsor_text(SponsorText& title, SponsorText& message, float card_h, float gap) {
    if (!title.text || !message.text) return;
    const bool overlap_x = title.pos.x < message.pos.x + message.block.x
        && message.pos.x < title.pos.x + title.block.x;
    const bool overlap_y = title.pos.y < message.pos.y + message.block.y + gap
        && message.pos.y < title.pos.y + title.block.y + gap;
    if (!overlap_x || !overlap_y) return;
    SponsorText& upper = message.pos.y < title.pos.y ? message : title;
    SponsorText& lower = &upper == &title ? message : title;
    lower.pos.y = upper.pos.y + upper.block.y + gap;
    const float overflow = lower.pos.y + lower.block.y - card_h;
    if (overflow > 0.0f) {
        upper.pos.y = std::max(0.0f, upper.pos.y - overflow);
        lower.pos.y = upper.pos.y + upper.block.y + gap;
    }
}

static void draw_sponsor_text(const SponsorText& t, const ImVec2& origin, const ImVec4& color) {
    if (!t.text) return;
    ImGui::PushFont(nullptr, ImGui::GetStyle().FontSizeBase * t.scale);
    ImFont* const font = ImGui::GetFont();
    ImDrawList* const draw = ImGui::GetWindowDrawList();
    const ImU32 col = ImGui::GetColorU32(color);
    const float left = origin.x + t.pos.x;
    float y = origin.y + t.pos.y;
    const char* const text_end = t.finish();
    for (const char* s = t.begin(); s < text_end; y += t.size) {
        const char* line_end = static_cast<const char*>(memchr(s, '\n', (size_t)(text_end - s)));
        if (!line_end) line_end = text_end;
        const char* const wrap = t.laid_out.empty() ? font->CalcWordWrapPosition(t.size, s, line_end, t.wrap_w) : line_end;
        const char* visible_end = wrap;
        while (visible_end > s && (visible_end[-1] == ' ' || visible_end[-1] == '\t')) --visible_end;
        const float line_w = font->CalcTextSizeA(t.size, FLT_MAX, 0.0f, s, visible_end).x;
        draw->AddText(font, t.size, ImVec2(left + (t.block.x - line_w) * 0.5f, y), col, s, visible_end);
        s = wrap;
        while (s < line_end && (*s == ' ' || *s == '\t')) ++s;
        if (s == line_end && line_end < text_end) ++s;
    }
    ImGui::PopFont();
}

// What the last painted frame looked like / when it was painted.
static uint64_t s_frame_log_revision = 0;
static bool s_log_scroll_pending = false;

// Every platform targets 60 FPS for interaction and UI animation; the sponsor
// card's media is capped at 30 FPS by the core, so when only it is moving the
// host wakes at that cadence and the poll/repaint budget is halved. A
// completely idle window sleeps until a worker wakes it or the 1 Hz telemetry
// poll sees a change, so animation never drops to a lower cadence.
static constexpr unsigned kUiFrameIntervalMs = 16;
static constexpr unsigned kUiAnimFrameMs = 16;
static constexpr unsigned kUiSponsorFrameMs = 33;
static constexpr unsigned kUiIdleSleepMs = 1000;
static constexpr unsigned kUiCaretSleepMs = 500;
// The platform loop already paces frames to 60 FPS. Keep this acceptance
// threshold inside that budget (8 ms) so timer jitter at a 60 Hz tick never
// rejects a legitimate animation frame and turns it into a 30 FPS stutter.
static constexpr double kUiAnimFrameInterval = 1.0 / 120.0;

// UI state that keeps needing frames on its own.
static bool s_busy_anim = false;      // connect/scan spinner is on screen
// True when the last painted frame asked for another one from inside the UI
// (easing, spinner, caret, page fade). Worker-thread requests leave this false
// so they paint immediately instead of waiting for the animation cadence.
static std::atomic<bool> s_anim_frame_requested{false};
static std::atomic<bool> s_frame_painting{false};
static std::atomic<bool> s_anim_requested_this_frame{false};
static double s_last_paint_at = 0.0;
static bool s_text_input_active = false;
static double s_next_caret_frame_at = 0.0;
static uint64_t s_idle_signature = 0;
static bool s_idle_signature_valid = false;
static bool s_live_exit_loading = false;
static bool ui_update_gate_tick(double now);

// The native runtime and config are initialized off the render thread. The UI
// never enters an FFI-backed code path until the release-store publishes all
// initialization writes, so startup is responsive without partial-runtime races.
enum class RuntimeInitState : uint8_t { Starting, Ready, Failed };
static std::atomic<RuntimeInitState> s_runtime_init{RuntimeInitState::Starting};
// Flips true once the settings file has been loaded into AppState. The UI
// may paint the real window as soon as this is set; the runtime itself
// publishes Ready separately.
static std::atomic<bool> s_config_loaded{false};
static std::thread s_runtime_init_thread;

bool build_is_prerelease() {
#ifdef FCAE_IS_PRERELEASE
    return true;
#else
    return false;
#endif
}

const char* fcae_display_version() {
    static char buf[64] = {};
    if (buf[0] == '\0') {
        snprintf(buf, sizeof(buf), "%s", FCAE_VERSION);
        char* pre = strstr(buf, "_pre-release");
        if (pre) *pre = '\0';
    }
    return buf;
}

double ui_now_seconds() {
    using clock = std::chrono::steady_clock;
    return std::chrono::duration<double>(clock::now().time_since_epoch()).count();
}

static uint64_t fnv_bytes(uint64_t h, const void* data, size_t len) {
    const unsigned char* p = (const unsigned char*)data;
    for (size_t i = 0; i < len; ++i) {
        h ^= (uint64_t)p[i];
        h *= 1099511628211ull;
    }
    return h;
}

static uint64_t fnv_cstr(uint64_t h, const char* s) {
    if (!s) return fnv_bytes(h, "", 1);
    return fnv_bytes(h, s, strlen(s) + 1);
}

template <typename T>
static uint64_t fnv_value(uint64_t h, const T& v) {
    return fnv_bytes(h, &v, sizeof(T));
}

/// The saved core configs and the one the main protocol runs: an edit has to
/// repaint and has to reach the config the engine reads.
static uint64_t fnv_core_configs(uint64_t h, bool include_tests = true) {
    h = fnv_value(h, g_app.core_selected);
    if (include_tests) for (int i = 0; i < kCoreTransportBase; ++i) h = fnv_value(h, g_app.builtin_ping_ms[i]);
    h = fnv_value(h, (int)g_app.core_configs.size());
    for (const AppState::CoreConfigEntry& entry : g_app.core_configs) {
        h = fnv_cstr(h, entry.name.c_str());
        h = fnv_value(h, entry.backend);
        h = fnv_cstr(h, entry.text.c_str());
        h = fnv_value(h, entry.group);
        if (include_tests) h = fnv_value(h, entry.last_test_ms);
    }
    h = fnv_value(h, (int)g_app.core_groups.size());
    for (const AppState::CoreGroupEntry& group : g_app.core_groups) {
        h = fnv_cstr(h, group.name.c_str());
        h = fnv_cstr(h, group.url.c_str());
        h = fnv_value(h, group.backend);
        h = fnv_value(h, group.updated);
    }
    return h;
}

static uint64_t config_signature(bool include_tests = true) {
    uint64_t h = 1469598103934665603ull;
    h = fnv_value(h, g_app.chain_transports.size());
    for (int transport : g_app.chain_transports) h = fnv_value(h, transport);
    h = fnv_core_configs(h, include_tests);
    h = fnv_value(h, g_app.auto_route);
    h = fnv_value(h, g_app.protocol);
    h = fnv_value(h, g_app.backend);
    h = fnv_cstr(h, g_app.firefox_account_id);
    h = fnv_cstr(h, g_app.firefox_location);
    h = fnv_cstr(h, g_app.firefox_server);
    h = fnv_value(h, g_app.firefox_transport);
    h = fnv_value(h, g_app.firefox_log);
    h = fnv_value(h, g_app.urnetwork_log);
    h = fnv_value(h, g_app.ur_socks_port);
    h = fnv_value(h, g_app.ur_http_port);
    h = fnv_value(h, g_app.ur_socks_enabled);
    h = fnv_value(h, g_app.ur_http_enabled);
    h = fnv_value(h, g_app.tor_socks_port);
    h = fnv_cstr(h, g_app.psiphon_region);
    h = fnv_cstr(h, g_app.psiphon_region_list);
    h = fnv_value(h, g_app.psiphon_transport);
    h = fnv_cstr(h, g_app.psiphon_data_dir);
    h = fnv_value(h, g_app.psiphon_socks_port);
    h = fnv_value(h, g_app.psiphon_http_port);
    h = fnv_value(h, g_app.mode);
    h = fnv_value(h, g_app.tun_engine);
    h = fnv_value(h, g_app.ios_app_draft_mode);
    for (const auto& id : g_app.ios_app_draft_ids) h = fnv_cstr(h, id.c_str());
    h = fnv_value(h, g_app.desktop_app_mode);
    h = fnv_cstr(h, g_app.desktop_app_platform.c_str());
    h = fnv_cstr(h, g_app.desktop_app_provider.c_str());
    for (const auto& path : g_app.desktop_app_paths) h = fnv_cstr(h, path.c_str());
    h = fnv_value(h, g_app.lan_sharing);
    h = fnv_value(h, g_app.scan_mode);
    h = fnv_value(h, g_app.ip_version);
    h = fnv_value(h, g_app.quick_reconnect);
    h = fnv_cstr(h, g_app.noize_profile);
    h = fnv_value(h, g_app.fragment_enabled);
    h = fnv_value(h, g_app.frag_min_size);
    h = fnv_value(h, g_app.frag_max_size);
    h = fnv_value(h, g_app.frag_min_delay);
    h = fnv_value(h, g_app.frag_max_delay);
    h = fnv_value(h, g_app.socks_port);
    h = fnv_value(h, g_app.http_port);
    h = fnv_value(h, g_app.firefox_socks_port);
    h = fnv_value(h, g_app.firefox_http_port);
    h = fnv_value(h, g_app.xray_socks_port);
    h = fnv_value(h, g_app.xray_http_port);
    h = fnv_value(h, g_app.singbox_socks_port);
    h = fnv_value(h, g_app.mihomo_socks_port);
    h = fnv_value(h, g_app.singbox_http_port);
    h = fnv_value(h, g_app.mihomo_http_port);
    h = fnv_value(h, g_app.tor_http_port);
    h = fnv_value(h, g_app.tor_http_enabled);
    h = fnv_value(h, g_app.socks_enabled);
    h = fnv_value(h, g_app.http_enabled);
    h = fnv_value(h, g_app.firefox_socks_enabled);
    h = fnv_value(h, g_app.firefox_http_enabled);
    h = fnv_value(h, g_app.xray_socks_enabled);
    h = fnv_value(h, g_app.xray_http_enabled);
    h = fnv_value(h, g_app.singbox_socks_enabled);
    h = fnv_value(h, g_app.mihomo_socks_enabled);
    h = fnv_value(h, g_app.singbox_http_enabled);
    h = fnv_value(h, g_app.mihomo_http_enabled);
    h = fnv_value(h, g_app.psiphon_socks_enabled);
    h = fnv_value(h, g_app.psiphon_http_enabled);
    h = fnv_value(h, g_app.tor_socks_enabled);
    h = fnv_cstr(h, g_app.force_peer);
    h = fnv_cstr(h, g_app.upstream_proxy);
    h = fnv_cstr(h, g_app.config_path);
    h = fnv_value(h, g_app.h2_enabled);
    h = fnv_value(h, g_app.ech_enabled);
    h = fnv_cstr(h, g_app.sni);
    h = fnv_cstr(h, g_app.ech_dns);
    h = fnv_cstr(h, g_app.ech_domain);
    h = fnv_cstr(h, g_app.gool_inner);
    h = fnv_cstr(h, g_app.tls_ciphers);
    h = fnv_cstr(h, g_app.api_address);
    h = fnv_cstr(h, g_app.api_host);
    h = fnv_cstr(h, g_app.api_sni);
    h = fnv_cstr(h, g_app.exit_loc);
    h = fnv_cstr(h, g_app.tls_groups);
    h = fnv_cstr(h, g_app.tls13_ciphers);
    h = fnv_cstr(h, g_app.tls_key_shares);
    h = fnv_cstr(h, g_app.tls_sigalgs);
    h = fnv_cstr(h, g_app.tls_cert_compression);
    h = fnv_cstr(h, g_app.tls_alps);
    h = fnv_cstr(h, g_app.tls_trust_anchors);
    h = fnv_cstr(h, g_app.tls_server_padding);
    h = fnv_value(h, g_app.tls_verify);
    h = fnv_value(h, g_app.disable_grease);
    h = fnv_value(h, g_app.fragment_sni);
    h = fnv_value(h, g_app.enable_grease_sigalgs);
    h = fnv_value(h, g_app.enable_ech_grease);
    h = fnv_value(h, g_app.disable_ocsp_stapling);
    h = fnv_value(h, g_app.disable_sct);
    h = fnv_value(h, g_app.disable_session_ticket);
    h = fnv_value(h, g_app.disable_extension_permutation);
    h = fnv_cstr(h, g_app.handshake_via);
    h = fnv_cstr(h, g_app.nat64);
    h = fnv_cstr(h, g_app.engine_config_dir);
    h = fnv_value(h, g_app.aether_insecure);
    h = fnv_cstr(h, g_app.tun_mtu);
    h = fnv_cstr(h, g_app.tun_tcp_sndbuf);
    h = fnv_cstr(h, g_app.tun_tcp_rcvbuf);
    h = fnv_value(h, g_app.tun_tcp_auto_tuning);
    h = fnv_value(h, g_app.tun_exclude_private);
    h = fnv_value(h, g_app.tun_leak_guard);
    h = fnv_cstr(h, g_app.tun_dns4);
    h = fnv_cstr(h, g_app.tun_dns6);
    h = fnv_value(h, g_app.logging_enabled.load());
    h = fnv_value(h, g_app.auto_scroll);
    h = fnv_value(h, g_app.auto_update_check);
    h = fnv_value(h, g_app.show_disconnected_real_ip);
    h = fnv_value(h, g_app.check_prereleases);
    h = fnv_value(h, g_app.sys_profile);
    h = fnv_value(h, g_app.engine_log);
    h = fnv_value(h, g_app.core_log);
    h = fnv_value(h, g_app.t2s_log);
    h = fnv_value(h, g_app.tor_bridges);
    h = fnv_cstr(h, g_app.tor_bridge_lines);
    h = fnv_cstr(h, g_app.team_name);
    h = fnv_cstr(h, g_app.access_token);
    h = fnv_cstr(h, g_app.access_client_id);
    h = fnv_cstr(h, g_app.access_client_secret);
    h = fnv_cstr(h, g_app.access_email);
    h = fnv_cstr(h, g_app.routes_inline);
    h = fnv_cstr(h, g_app.destination_rows);
    h = fnv_cstr(h, std::to_string(g_app.destination_mode).c_str());
    return h;
}




// Until this time the telemetry is read at the short pace below: a command was
// just given, and the state that answers it is what the user is looking for.
static double s_telemetry_soon_until = 0.0;

/// Pull telemetry from the FFI when due: once per second, matching the
/// engine's 1 s rate window — the published rates are bytes-per-second
/// measured over exactly that window, so faster polling would only repaint
/// the same numbers. Throttled by g_app.last_telem_t, so the in-frame poll
/// and this one never double-poll.
///
/// The state is not a rate. While a session is coming up, right after a
/// command, and for the first seconds of a session whose round trip is not
/// measured yet, it is read ten times a second: at one read a second
/// "connected" reached the screen up to a second after the engine had said so,
/// by which time the round trip was usually there as well.
// UI-thread owned: changing pages or frontends does not dismiss a notice.
static bool s_connection_error_active = false;
static bool s_connection_error_pending = false;
static std::string s_connection_error_last;
static std::string s_connection_error_message;
static std::mutex s_connection_error_queue_mutex;
static std::string s_connection_error_queued;
static bool s_connection_error_queued_set = false;
void ui_post_connection_error(const char* message) {
    {
        std::lock_guard<std::mutex> lock(s_connection_error_queue_mutex);
        s_connection_error_queued = message ? message : "";
        s_connection_error_queued_set = true;
    }
    ui_request_redraw();
}
void ui_observe_connection_error(const FcaeTelemetry& telemetry) {
    if (telemetry.state != FCAE_STATE_ERROR) {
        s_connection_error_active = false;
        s_connection_error_last.clear();
        return;
    }
    const char* end = std::find(telemetry.last_error, telemetry.last_error + sizeof(telemetry.last_error), '\0');
    const std::string detail(telemetry.last_error, end);
    if (!s_connection_error_active || detail != s_connection_error_last) {
        s_connection_error_active = true;
        s_connection_error_last = detail;
        s_connection_error_message = detail.empty()
            ? "The connection could not be established. Check the logs for more details." : detail;
        s_connection_error_pending = true;
        ui_request_redraw();
    }
}
static void ui_drain_connection_error() {
    std::string message;
    {
        std::lock_guard<std::mutex> lock(s_connection_error_queue_mutex);
        if (!s_connection_error_queued_set) return;
        s_connection_error_queued_set = false;
        message.swap(s_connection_error_queued);
    }
    // A single failed start may also be reported by telemetry. Do not re-open
    // the same error if that path already showed it.
    FcaeTelemetry error = {};
    error.state = FCAE_STATE_ERROR;
    std::snprintf(error.last_error, sizeof(error.last_error), "%s", message.c_str());
    if (s_connection_error_active && error.last_error == s_connection_error_last) return;
    ui_observe_connection_error(error);
}
bool ui_connection_error_pending() { return s_connection_error_pending; }
const char* ui_connection_error_message() { return s_connection_error_message.c_str(); }
void ui_dismiss_connection_error() { s_connection_error_pending = false; ui_request_redraw(); }

static bool ui_auto_route_active();
static void ui_poll_telemetry(double now) {
    const FcaeState shown = g_app.telem.state;
    const bool arriving = shown == FCAE_STATE_PROVISIONING || shown == FCAE_STATE_SCANNING
                       || shown == FCAE_STATE_CONNECTING || shown == FCAE_STATE_RECONNECTING;
    const bool measuring = shown == FCAE_STATE_CONNECTED && g_app.telem.rtt_ms == 0
                        && g_app.telem.uptime_secs < 10;
    const bool commanded = now < s_telemetry_soon_until || g_app.start_busy.load();
    const double interval = (arriving || measuring || commanded) ? 0.1 : 1.0;
    const bool stop_refresh = g_app.ffi_state.load() == FCAE_STATE_DISCONNECTED
                            && g_app.telem.state != FCAE_STATE_DISCONNECTED;
    if (!stop_refresh && now - g_app.last_telem_t < interval) return;

    FcaeTelemetry telem = {};
    telem.struct_size = sizeof(telem);
    telem.abi_version = FCAE_ABI_VERSION;
    if (fcae_get_telemetry(&telem) != FCAE_OK) return;
#if defined(ANDROID)
    android_ui_telemetry(telem);
#endif
    static double next_lan_probe = 0.0;
    if (telem.lan_enabled && now >= next_lan_probe) {
        char lan_ip[64] = {};
        if (fcae_detect_lan_ip(lan_ip, sizeof(lan_ip)) == FCAE_OK && lan_ip[0]) {
            snprintf(telem.lan_ip, sizeof(telem.lan_ip), "%s", lan_ip);
        }
        next_lan_probe = now + 5.0;
    }
    g_app.telem = telem;
    if (!ui_auto_route_active()) ui_observe_connection_error(telem);
    g_app.ffi_state.store(telem.state);
    g_app.ffi_connected.store(telem.state == FCAE_STATE_CONNECTED);
    g_app.last_telem_t = now;
}

/// Wake the window thread so it paints the state a caller just published.
///
/// Engine log lines, status notices and state changes all arrive on worker
/// threads. Without this the window thread parked in `MsgWaitForMultipleObjects`
/// keeps its full idle timeout, so a change shows up as a late repaint -- a
/// visible flicker -- instead of on the next frame. `windows.h` is included at
/// the top of this file on Windows, so the stored handle is cast back to HWND.
void ui_request_redraw() {
    // A request raised while a frame is being built belongs to that frame's
    // animation loop. Record it for the host cadence and let the painted frame
    // decide when the next one is due; do not queue a second wake from it.
    if (s_frame_painting.load(std::memory_order_relaxed)) {
        s_anim_requested_this_frame.store(true, std::memory_order_relaxed);
        g_app.redraw_requested.store(true);
        return;
    }
#if defined(ANDROID)
    if (!g_app.redraw_requested.exchange(true)) android_ui_wake();
#else
    // One wake per pending request: ui_frame() consumes the flag when a frame
    // starts, so a burst of engine log lines cannot flood the queue with
    // wake-ups. A window hidden to the tray builds no frame and keeps the flag
    // set, so after the first wake it stays parked on its idle timeout until
    // something real arrives -- a tray message, or the visibility change that
    // restores it.
    if (!g_app.redraw_requested.exchange(true)) {
#ifdef _WIN32
        if (auto window = reinterpret_cast<HWND>(s_ui_window.load())) PostMessageW(window, WM_NULL, 0, 0);
#elif defined(__linux__) && !defined(ANDROID)
        // glfwPostEmptyEvent() is safe from any thread and wakes whichever window
        // the host wait is parked on; the stored handle only decides whether a host
        // has registered at all, so the value itself is deliberately unused.
        // macOS renders through Metal: AppKit may only be poked from the main
        // thread, so that host bounds its wait instead.
        if (s_ui_window.load() != 0) glfwPostEmptyEvent();
#endif
    }
#endif
}

bool ui_runtime_ready() {
    return s_runtime_init.load(std::memory_order_acquire) == RuntimeInitState::Ready;
}

/// Finish an elevation hand-off from the window thread.
///
/// `PostQuitMessage` only posts to the calling thread's queue, so the exit the
/// elevated relaunch depends on has to happen here, not on the worker that
/// started it.
void ui_handoff_tick() {
#ifdef _WIN32
    const DWORD at = s_elevation_handoff_at.load(std::memory_order_relaxed);
    if (at == 0) return;
    // The elevated child has presented its first frame before this is armed.
    if (GetTickCount() - at >= kHandoffWindowMs) {
        s_elevation_handoff_at.store(0, std::memory_order_relaxed);
        HANDLE child = s_elevation_child.exchange(nullptr, std::memory_order_acq_rel);
        if (child) {
            const DWORD state = WaitForSingleObject(child, 0);
            DWORD exit_code = 0;
            if (state != WAIT_TIMEOUT) {
                GetExitCodeProcess(child, &exit_code);
                CloseHandle(child);
                fcae_ui_diagnostic(10, exit_code);
                g_app.add_log(FCAE_LOG_ERROR, "[ui] Administrator copy exited during handoff; keeping this window open. Check deps/logs.txt.");
                s_elevation_pending.store(false, std::memory_order_release);
                return;
            }
            CloseHandle(child);
        }
        g_app.running.store(false);
        const HWND hwnd = reinterpret_cast<HWND>(s_ui_window.load());
        if (hwnd != nullptr) {
            ShowWindow(hwnd, SW_HIDE);
            // Destroying now, not after ui_shutdown(), is what the user sees:
            // the window is gone before any route or DNS restore begins.
            DestroyWindow(hwnd);
            s_ui_window.store(0, std::memory_order_relaxed);
        }
        PostQuitMessage(0);
    }
#endif
}

void ui_set_window_handle(void* window) {
    s_ui_window.store(reinterpret_cast<uintptr_t>(window));
}

static void background_forget_pixels();
static void mountain_forget_pixels();
static void firefox_captcha_forget_pixels();

// Visibility transitions are delivered on the UI/render thread. The sponsor
// service owns its media independently; these vectors are only UI copies.
void ui_set_window_visible(bool visible) {
    s_ui_window_visible.store(visible);
    fcae_sponsor_set_ui_active(visible);
    s_sponsor_ui_active_sent = visible ? 1 : 0;
    if (!visible) {
        // Release every regenerable CPU-side frame without stopping a live
        // session or discarding editor/account state: sponsor media, the
        // decoded wallpaper and the Firefox CAPTCHA are decoded again when
        // the window returns (poll_sponsor copies the current frames again).
        std::vector<uint8_t>{}.swap(s_sponsor_rgba);
        std::vector<uint8_t>{}.swap(s_sponsor_background_rgba);
        s_sponsor_loaded_foreground_generation = 0;
        s_sponsor_loaded_background_generation = 0;
        s_sponsor_fg_image = {};
        s_sponsor_bg_image = {};
        background_forget_pixels();
        mountain_forget_pixels();
        firefox_captcha_forget_pixels();
    } else {
        // A window or GL surface that just became paintable may have nothing
        // on it yet (Android recreates its EGL surface, which starts black),
        // and the idle fingerprint cached for the previous surface must not
        // suppress its first paint. Force one frame and wake the host thread.
        s_idle_signature_valid = false;
        s_anim_frame_requested.store(false, std::memory_order_relaxed);
        ui_request_redraw();
    }
}

void ui_set_window_focused(bool focused) {
    s_ui_window_focused.store(focused);
}

static void expire_save_status(double now) {
    static uint64_t observed_revision = 0;
    static double deadline = 0.0;
    if (observed_revision != s_save_status_revision) {
        observed_revision = s_save_status_revision;
        deadline = g_app.save_status[0] ? now + 3.0 : 0.0;
    }
    if (deadline && now >= deadline) {
        g_app.save_status[0] = 0;
        deadline = 0.0;
    }
}

static void firefox_poll_captcha();
static void firefox_poll_job();
static void firefox_poll_background();
static void firefox_expire_status(double now);
static void expire_core_import_status(double now);
static bool firefox_requests_working();
static void firefox_refresh_usage(double now);

static void autosave_config(double now);
static bool save_config(bool quiet);

void ui_save_config() {
    save_config(false);
}

static void ui_auto_route_tick();

void ui_sync_core_test_results() {
    // A number only moves while a batch holds the lease, or in the few frames
    // after it releases it (the engine stores every result before the end
    // report). Polling 12+N cache entries 60 times a second outside that
    // window is work whose answer cannot have changed -- and the `changed`
    // branch below writes the config file synchronously, in the middle of a
    // frame, which is exactly the hitch a "Test all" run used to cause.
    static int settle = 0;
    static int tick = 0;
    const bool busy = fcae_core_test::busy();
    if (busy) { settle = 3; tick = 0; }
    else if (settle > 0) --settle;
    // A slow periodic pass keeps the numbers honest even when a batch finished
    // while no frame was being drawn (an occluded window), which is the one
    // case the busy/settle pair cannot see.
    else if (++tick < 30) return;
    else tick = 0;

    bool changed = false;
    for (int i=0; i<kCoreTransportBase; ++i) {
        int64_t ms = -2;
        if (ui_protocol_test_result(i, ms) && g_app.builtin_ping_ms[i] != ms) { g_app.builtin_ping_ms[i] = ms; changed = true; }
    }
    for (auto& entry : g_app.core_configs) {
        fcae_core_test::Result result;
        // -2 means this row is being tested and has no number yet; it is copied
        // through like -1 is, so a press clears the stored result instead of
        // leaving the last run's number on the row while this one runs.
        if (fcae_core_test::get({AppState::core_backend_id(entry.backend), entry.text}, result)
            && result.ms >= -2 && entry.last_test_ms != result.ms) {
            entry.last_test_ms = result.ms;
            changed = true;
        }
    }
    if (changed) save_config(true);
    ui_auto_route_tick();
}

void ui_autosave_tick() {
    if (s_runtime_init.load(std::memory_order_acquire) == RuntimeInitState::Ready) {
        ui_sync_core_test_results();
        autosave_config(ui_now_seconds());
    }
}

static uint64_t ui_live_state_signature();

bool ui_should_render(bool interacting) {
    const double now = ui_now_seconds();

    // Initialization owns the non-atomic AppState fields until it publishes
    // Ready. Do not fingerprint or poll them concurrently.
    if (s_runtime_init.load(std::memory_order_acquire) != RuntimeInitState::Ready) {
        return true;
    }

    autosave_config(now);

    // Telemetry and locally animated sponsor frames change without input.
    // Polls are paced here as well as inside the frame, because an idle window
    // now checks this gate once a second instead of sixty times a second.
    ui_poll_telemetry(now);
    ui_drain_connection_error();
    expire_save_status(now);
    expire_core_import_status(now);
    {
        static double s_next_sponsor_poll = 0.0;
        if (now >= s_next_sponsor_poll) {
            poll_sponsor();
            const bool sponsor_moving = s_sponsor.available && s_sponsor.animated
                && s_ui_window_visible.load() && g_app.ui_animations;
            // The core publishes sponsor frames at 30 Hz; polling at that
            // cadence halves the FFI clone/lock work and keeps the host's
            // sponsor-only wake-ups at the same 30 FPS budget.
            s_next_sponsor_poll = now + (sponsor_moving ? UiFrame::sponsor_interval : 1.0);
        }
    }
    {
        static double s_next_firefox_poll = 0.0;
        if (now >= s_next_firefox_poll) {
            s_next_firefox_poll = now + (firefox_requests_working() ? 0.1 : 1.0);
            firefox_poll_captcha();
            firefox_poll_job();
            firefox_poll_background();
        }
    }
    firefox_expire_status(now);
    firefox_refresh_usage(now);
    ui_update_gate_tick(now);
    if (s_runtime_init.load(std::memory_order_acquire) == RuntimeInitState::Ready) {
        ui_sync_core_test_results();
        ui_auto_route_tick();
    }
    s_tun_paused = ui_tun_paused();
    {
        std::lock_guard<std::mutex> lock(g_app.logs_mutex);
        s_frame_log_revision = g_app.logs_revision;
    }

    // The user is interacting: paint every frame the caller offers (hover,
    // drag, typing, scroll). The platform limits the frame rate.
    if (interacting) return true;

    // A redraw request is only cleared once a frame is really painted, so it
    // cannot be lost while the window is minimized. Requests raised inside the
    // last painted frame are animations: they run at the 60 FPS cadence, while
    // requests from worker threads paint immediately.
    const bool save_pending = g_app.save_status[0]
        && s_save_status_painted_revision != s_save_status_revision;
    const bool explicit_request = g_app.redraw_requested.load() || s_log_scroll_pending || save_pending;
    const double since_paint = now - s_last_paint_at;
    if (explicit_request) {
        if (!save_pending && !s_log_scroll_pending
            && s_anim_frame_requested.load(std::memory_order_relaxed)
            && since_paint < kUiAnimFrameInterval) {
            return false;
        }
        return true;
    }

    // Spinner/connect animation is running: it moves on its own.
    if (s_busy_anim && g_app.ui_animations) {
        if (since_paint < kUiAnimFrameInterval) return false;
        return true;
    }

    // The exit-IP spinner runs at the animation cadence, including while a
    // text field has focus (a keyboard must not freeze the lookup spinner).
    if (s_live_exit_loading && g_app.ui_animations) {
        if (since_paint < kUiAnimFrameInterval) return false;
        return true;
    }

    // A focused text field still needs the caret blink while nothing else
    // changes; twice a second is enough to toggle it and costs no frames.
    if (s_text_input_active) {
        if (now >= s_next_caret_frame_at) {
            s_next_caret_frame_at = now + 0.5;
            return true;
        }
        return false;
    }

    // Everything else is asleep until the cheap live-state fingerprint moves:
    // telemetry, logs, sponsor metadata/frames, Firefox state, config edits or
    // update state. A worker request still wakes the loop directly.
    const uint64_t signature = ui_live_state_signature();
    if (!s_idle_signature_valid || signature != s_idle_signature) {
        s_idle_signature = signature;
        s_idle_signature_valid = true;
        return true;
    }
    return false;
}

// UI motion that belongs on the 60 FPS interaction cadence: connect/scan
// spinners, page/modal/chip easing and the exit-IP lookup spinner.
static bool ui_fast_animating() {
    return s_busy_anim || s_anim_frame_requested.load(std::memory_order_relaxed)
        || s_live_exit_loading;
}

// The sponsor card's own media animation. The core caps its frames at 30 FPS,
// so it alone does not earn a 60 Hz wake-up schedule.
static bool ui_sponsor_animating() {
    return s_sponsor.available && s_sponsor.animated && s_ui_window_visible.load();
}

bool ui_animating() {
    if (!g_app.ui_animations) return false;
    return ui_fast_animating() || ui_sponsor_animating();
}

double ui_animation_interval() {
    if (g_app.ui_animations && !ui_fast_animating() && ui_sponsor_animating())
        return UiFrame::sponsor_interval;
    return UiFrame::animation_interval;
}

// How often an otherwise idle window has to check on its own: faster while a
// background operation is reporting progress, once a second at rest.
static unsigned ui_poll_interval_ms() {
    const double now = ui_now_seconds();
    const FcaeState shown = g_app.telem.state;
    const bool arriving = shown == FCAE_STATE_PROVISIONING || shown == FCAE_STATE_SCANNING
                       || shown == FCAE_STATE_CONNECTING || shown == FCAE_STATE_RECONNECTING;
    const bool measuring = shown == FCAE_STATE_CONNECTED && g_app.telem.rtt_ms == 0
                        && g_app.telem.uptime_secs < 10;
    const bool commanded = now < s_telemetry_soon_until || g_app.start_busy.load();
    if (arriving || measuring || commanded || firefox_requests_working()
            || s_update_in_progress || fcae_core_test::busy()
            || ui_auto_route_active()) {
        return 100;
    }
    return kUiIdleSleepMs;
}

unsigned ui_sleep_ms() {
    // Animation pacing wins over the caret blink: an active transition, modal
    // reveal or exit-IP spinner must keep 60 FPS even with a keyboard open.
    // The sponsor card alone is capped at the core's 30 FPS.
    if (g_app.ui_animations) {
        if (ui_fast_animating()) return kUiAnimFrameMs;
        if (ui_sponsor_animating()) return kUiSponsorFrameMs;
    }
    if (s_text_input_active) return kUiCaretSleepMs;
    return ui_poll_interval_ms();
}

void ui_note_frame_drawn() {
    // Preserve a wake if logs arrived while the frame was being built.
    if (s_runtime_init.load(std::memory_order_acquire) == RuntimeInitState::Ready) {
        std::lock_guard<std::mutex> lock(g_app.logs_mutex);
        if (g_app.logs_revision != s_frame_log_revision) g_app.redraw_requested.store(true);
    }
}


#if defined(_WIN32)
static constexpr char kPathSep = '\\';

static std::wstring widen(const std::string& s) {
    int n = MultiByteToWideChar(CP_UTF8, 0, s.c_str(), -1, nullptr, 0);
    if (n <= 0) return {};
    std::wstring w((size_t)n - 1, L'\0');
    MultiByteToWideChar(CP_UTF8, 0, s.c_str(), -1, &w[0], n);
    return w;
}

static std::string narrow(const wchar_t* w) {
    int n = WideCharToMultiByte(CP_UTF8, 0, w, -1, nullptr, 0, nullptr, nullptr);
    if (n <= 1) return {};
    std::string s((size_t)n - 1, '\0');
    WideCharToMultiByte(CP_UTF8, 0, w, -1, &s[0], n, nullptr, nullptr);
    return s;
}
#else
static constexpr char kPathSep = '/';
#endif

static bool is_absolute_path(const char* p) {
    return p[0] == '/' || p[0] == '\\' || (p[0] && p[1] == ':');
}

static std::string join_path(const std::string& dir, const char* name) {
    if (dir.empty()) return name;
    if (dir.back() == '/' || dir.back() == '\\') return dir + name;
    return dir + kPathSep + name;
}

static std::string join_cfg(const std::string& dir) { return join_path(dir, "FCAE_VPN.cfg"); }

static std::string exe_dir() {
#if defined(FCAE_IOS)
    return ios_data_dir();
#elif defined(ANDROID)
    return android_ui_data_dir();
#elif defined(_WIN32)
    std::wstring w(MAX_PATH, L'\0');
    for (;;) {
        DWORD n = GetModuleFileNameW(nullptr, &w[0], (DWORD)w.size());
        if (n == 0) return {};
        if (n < w.size()) { w.resize(n); break; }
        if (w.size() >= 32768) return {};
        w.resize(w.size() * 2);
    }
    size_t slash = w.find_last_of(L"\\/");
    if (slash != std::wstring::npos) w.resize(slash);
    return narrow(w.c_str());
#elif defined(__APPLE__)
    uint32_t size = 0;
    _NSGetExecutablePath(nullptr, &size);
    std::string p(size, '\0');
    if (_NSGetExecutablePath(&p[0], &size) != 0) return {};
    p.resize(strlen(p.c_str()));
    char real[PATH_MAX];
    if (realpath(p.c_str(), real)) p = real;
    size_t slash = p.find_last_of('/');
    if (slash != std::string::npos) p.resize(slash);
    return p;
#else
    char buf[4096];
    ssize_t n = readlink("/proc/self/exe", buf, sizeof(buf) - 1);
    if (n <= 0) return {};
    buf[n] = '\0';
    std::string p(buf);
    size_t slash = p.find_last_of('/');
    if (slash != std::string::npos) p.resize(slash);
    return p;
#endif
}

static bool dir_exists(const std::string& dir) {
#if defined(_WIN32)
    const DWORD attr = GetFileAttributesW(widen(dir).c_str());
    return attr != INVALID_FILE_ATTRIBUTES && (attr & FILE_ATTRIBUTE_DIRECTORY);
#else
    struct stat st;
    return stat(dir.c_str(), &st) == 0 && S_ISDIR(st.st_mode);
#endif
}

static bool make_dir(const std::string& dir, bool private_dir) {
#if defined(_WIN32)
    (void)private_dir;
    return CreateDirectoryW(widen(dir).c_str(), nullptr) || GetLastError() == ERROR_ALREADY_EXISTS;
#else
    return mkdir(dir.c_str(), private_dir ? 0700 : 0755) == 0 || errno == EEXIST;
#endif
}

// Open for read/write. On Windows use wide paths so UTF-8 exe dirs work.
static FILE* open_cfg(const std::string& path, const char* mode) {
#if defined(_WIN32)
    const std::wstring wpath = widen(path);
    const std::wstring wmode = widen(mode);
    if (wpath.empty() || wmode.empty()) return nullptr;
    return _wfopen(wpath.c_str(), wmode.c_str());
#else
    if (mode && mode[0] == 'w') {
        int fd = open(path.c_str(), O_WRONLY | O_CREAT | O_TRUNC, 0600);
        if (fd < 0) return nullptr;
        fchmod(fd, 0600);
        return fdopen(fd, mode);
    }
    return fopen(path.c_str(), mode);
#endif
}

static bool file_exists(const std::string& path) {
    FILE* f = open_cfg(path, "rb");
    if (!f) return false;
    fclose(f);
    return true;
}

static bool dir_writable(const std::string& dir) {
    if (dir.empty() || !make_dir(dir, false)) return false;
    const std::string probe = join_path(dir, ".fcae_write_probe");
    FILE* f = open_cfg(probe, "wb");
    if (!f) return false;
    fclose(f);
#if defined(_WIN32)
    _wremove(widen(probe).c_str());
#else
    unlink(probe.c_str());
#endif
    return true;
}

#if !defined(_WIN32) && !defined(ANDROID)
static std::string home_dir() {
    const char* home = getenv("HOME");
    if (!home || !*home) {
        const passwd* pw = getpwuid(getuid());
        home = pw ? pw->pw_dir : nullptr;
    }
    return home && *home ? home : "";
}
#endif

#if defined(__APPLE__)
static std::string mac_support_dir() {
    const std::string home = home_dir();
    if (home.empty()) return {};
    make_dir(home + "/Library/Application Support", false);
    std::string dir = home + "/Library/Application Support/FCAE VPN";
    return make_dir(dir, true) ? dir : std::string();
}

static bool ends_with(const std::string& s, const char* suffix) {
    const size_t n = strlen(suffix);
    return s.size() >= n && s.compare(s.size() - n, n, suffix) == 0;
}
#endif

// The folder that travels with the app: next to the .exe, next to the
// AppImage file (its own directory is a read-only mount), or next to the
// .app bundle (never inside it, which would break the signature). An app
// installed under /Applications is not portable.
static std::string portable_root() {
#if defined(FCAE_IOS)
    return ios_data_dir();
#elif defined(__APPLE__)
    std::string dir = exe_dir();
    if (!ends_with(dir, ".app/Contents/MacOS")) return dir;
    dir.resize(dir.size() - strlen("/Contents/MacOS"));
    const size_t slash = dir.find_last_of('/');
    if (slash == std::string::npos || slash == 0) return {};
    dir.resize(slash);
    if (ends_with(dir, "/Applications") || dir.find("/Applications/") != std::string::npos
        || dir.find("/AppTranslocation/") != std::string::npos)
        return {};
    return dir;
#elif defined(_WIN32) || defined(ANDROID)
    return exe_dir();
#else
    const char* appimage = getenv("APPIMAGE");
    if (appimage && appimage[0] == '/') {
        std::string dir(appimage);
        const size_t slash = dir.find_last_of('/');
        dir.resize(slash == 0 ? 1 : slash);
        return dir;
    }
    return exe_dir();
#endif
}

// Per-user location for when the portable folder is read-only.
static std::string user_data_dir() {
#if defined(FCAE_IOS)
    return ios_data_dir();
#elif defined(_WIN32)
    const wchar_t* root = _wgetenv(L"LOCALAPPDATA");
    if (!root || !*root) return {};
    std::string dir = narrow(root) + "\\FCAE_VPN";
    return make_dir(dir, true) ? dir : std::string();
#elif defined(__APPLE__)
    return mac_support_dir();
#elif defined(ANDROID)
    return {};
#else
    std::string base;
    const char* xdg = getenv("XDG_DATA_HOME");
    if (xdg && xdg[0] == '/') {
        base = xdg;
    } else {
        const std::string home = home_dir();
        if (home.empty()) return {};
        make_dir(home + "/.local", false);
        base = home + "/.local/share";
    }
    make_dir(base, false);
    std::string dir = base + "/fcae-vpn";
    return make_dir(dir, true) ? dir : std::string();
#endif
}

// Root of every file the app writes: settings, identity, Psiphon datastore,
// sponsor cache. Relative paths in the settings resolve against it.
static const std::string& data_dir() {
    static const std::string dir = [] {
        std::string root = portable_root();
        if (dir_writable(root)) return root;
        std::string user = user_data_dir();
        return user.empty() ? root : user;
    }();
    return dir;
}

static std::string resolve_data_path(const char* stored) {
    if (!stored[0] || is_absolute_path(stored)) return stored;
    return join_path(data_dir(), stored);
}

// Where the background pictures the user added are kept.
static std::string background_dir() {
    return join_path(data_dir(), "backgrounds");
}

// `name` when it is a plain file name, "" otherwise. The settings file is text
// anyone can edit, and a name read from it is joined onto that folder.
static std::string background_file_name(const std::string& name) {
    if (name.empty() || name.size() > 96 || name == "." || name == "..") return {};
    for (unsigned char c : name)
        if (c < 0x20 || c == '/' || c == '\\' || c == ':') return {};
    return name;
}

// An absolute path written by an older build becomes relative when it lies
// inside data_dir(), and falls back to its file name when it points into a
// folder that no longer exists (the portable folder moved).
static bool make_portable(char* buf, size_t cap) {
    if (!buf[0] || !is_absolute_path(buf)) return false;
    const std::string path = buf;
    const std::string& root = data_dir();
    const size_t n = root.size();
    if (n && path.size() > n + 1 && path.compare(0, n, root) == 0
        && (path[n] == '/' || path[n] == '\\')) {
        snprintf(buf, cap, "%s", path.c_str() + n + 1);
        return true;
    }
    const size_t slash = path.find_last_of("/\\");
    if (slash == std::string::npos || slash + 1 == path.size() || slash == 0) return false;
    if (dir_exists(path.substr(0, slash))) return false;
    snprintf(buf, cap, "%s", path.c_str() + slash + 1);
    return true;
}

static std::string get_config_path() {
    static const std::string path = join_cfg(data_dir());
    return path;
}

// Resolve which cfg to load: the write path first, then the locations older
// builds wrote to; the next save lands on the write path.
static std::string resolve_config_path_for_load() {
    const std::string primary = get_config_path();
    if (file_exists(primary)) return primary;
    std::vector<std::string> legacy = {join_cfg(exe_dir())};
#if defined(__APPLE__)
    legacy.push_back(join_cfg(mac_support_dir()));
#endif
    legacy.push_back("FCAE_VPN.cfg");
    for (const std::string& candidate : legacy)
        if (candidate != primary && file_exists(candidate)) return candidate;
    return primary;
}

/// Upper bound on saved core configs, mirroring fcae-runtime's library limit.
/// Nothing in the UI shows or enforces it: a library is the user's own list, and
/// the document's byte limit is what a real one runs into. It is here so a
/// corrupt config file cannot ask for an unbounded resize.
static constexpr int kMaxCoreConfigs = 1000;
/// Largest single saved config, mirroring fcae-runtime's library limit.
static constexpr size_t kMaxCoreConfigText = 128 * 1024;
/// Longest saved-config name in bytes, mirroring fcae-runtime's library limit.
static constexpr size_t kMaxCoreConfigName = 48;
/// Upper bound on subscription groups, for the same reason as kMaxCoreConfigs:
/// a corrupt file cannot ask for an unbounded resize.
static constexpr int kMaxCoreGroups = 64;

bool transport_is_core(int transport);
int current_transport();
void apply_transport(int transport);

/// Tor can run alone or as a chain hop. Psiphon can run as a standalone backend
/// or as an exit behind another carrier.
static constexpr int kTorTransport = 4;
static constexpr int kPsiphonTransport = 5;

// atoi wraps out-of-range and negative values; a config line saying
// socks_port=-1 would otherwise bind port 65535. Keep the previous value
// instead of trusting garbage.
static int parse_port(const std::string& v, int fallback) {
    int p = atoi(v.c_str());
    return (p > 0 && p < 65536) ? p : fallback;
}

static std::string encode_config_text(const char* text) {
    static constexpr char hex[] = "0123456789abcdef";
    std::string result;
    for (const unsigned char* p = reinterpret_cast<const unsigned char*>(text); *p; ++p) {
        result.push_back(hex[*p >> 4]);
        result.push_back(hex[*p & 15]);
    }
    return result;
}

/// A saved core config is one line of a line-based file, so its newlines are
/// escaped rather than hex-encoded: a native config JSON is mostly newlines and
/// indentation, and doubling every byte of it would only cost disk.
static std::string core_text_encode(const std::string& text) {
    std::string result;
    result.reserve(text.size());
    for (char c : text) {
        switch (c) {
            case '\\': result += "\\\\"; break;
            case '\n': result += "\\n"; break;
            case '\r': result += "\\r"; break;
            default: result.push_back(c); break;
        }
    }
    return result;
}

static std::string core_text_decode(const std::string& encoded) {
    std::string result;
    result.reserve(encoded.size());
    for (size_t i = 0; i < encoded.size(); ++i) {
        if (encoded[i] != '\\' || i + 1 >= encoded.size()) {
            result.push_back(encoded[i]);
            continue;
        }
        switch (encoded[++i]) {
            case 'n': result.push_back('\n'); break;
            case 'r': result.push_back('\r'); break;
            case '\\': result.push_back('\\'); break;
            default:
                result.push_back('\\');
                result.push_back(encoded[i]);
                break;
        }
    }
    return result;
}

static bool decode_config_text(const std::string& encoded, char* out, size_t size) {
    if (encoded.size() % 2 || encoded.size() / 2 >= size) return false;
    const auto digit = [](char c) -> int {
        if (c >= '0' && c <= '9') return c - '0';
        if (c >= 'a' && c <= 'f') return c - 'a' + 10;
        if (c >= 'A' && c <= 'F') return c - 'A' + 10;
        return -1;
    };
    std::string decoded;
    decoded.reserve(encoded.size() / 2);
    for (size_t i = 0; i < encoded.size(); i += 2) {
        const int hi = digit(encoded[i]), lo = digit(encoded[i + 1]);
        if (hi < 0 || lo < 0 || (hi == 0 && lo == 0)) return false;
        decoded.push_back(static_cast<char>((hi << 4) | lo));
    }
    memcpy(out, decoded.c_str(), decoded.size() + 1);
    return true;
}

static void apply_config_kv(const std::string& key, const std::string& val) {
    if (key == "protocol") g_app.protocol = atoi(val.c_str());
    else if (key == "backend") g_app.backend = atoi(val.c_str());
    else if (key == "auto_route") g_app.auto_route = atoi(val.c_str()) != 0;
    else if (key == "core_transport_base") s_loaded_transport_base = atoi(val.c_str());
    else if (key == "chain_transports") {
        g_app.chain_transports = parse_chain_transports(val);
        s_loaded_chain_transports = true;
    } else if (key == "chain_count") s_loaded_legacy_chain_count = atoi(val.c_str());
    else if (key == "chain_exit_0") s_loaded_legacy_chain_exits[0] = atoi(val.c_str());
    else if (key == "chain_exit_1") s_loaded_legacy_chain_exits[1] = atoi(val.c_str());
    else if (key == "chain_exit_2") s_loaded_legacy_chain_exits[2] = atoi(val.c_str());
    else if (key == "urnetwork_socks_port") g_app.ur_socks_port = (uint16_t)parse_port(val, g_app.ur_socks_port);
    else if (key == "urnetwork_http_port") g_app.ur_http_port = (uint16_t)parse_port(val, g_app.ur_http_port);
    else if (key == "urnetwork_socks_enabled") g_app.ur_socks_enabled = atoi(val.c_str()) != 0;
    else if (key == "urnetwork_http_enabled") g_app.ur_http_enabled = atoi(val.c_str()) != 0;
    else if (key == "background_mode") {
        snprintf(g_app.background_mode, sizeof(g_app.background_mode), "%s",
            val == "none" ? "none" : val == "image" ? "image" : "mountain");
    }
    else if (key == "background_image") g_app.background_image = background_file_name(val);
    else if (key == "background_dim") g_app.background_dim = std::clamp(atoi(val.c_str()), 0, 100);
    else if (key == "ui_background_opacity") g_app.ui_background_opacity = std::clamp(atoi(val.c_str()), 0, 100);
    else if (key == "ui_blur") g_app.ui_blur = atoi(val.c_str()) != 0;
    else if (key == "ui_blur_opacity") g_app.ui_blur_opacity = std::clamp(atoi(val.c_str()), 0, 100);
    else if (key == "ui_animations") g_app.ui_animations = atoi(val.c_str()) != 0;
    else if (key == "test_workers") g_app.test_workers = std::clamp(atoi(val.c_str()), 0, 32);
    else if (key == "background_saved") {
        // One line per picture the user added.
        const std::string name = background_file_name(val);
        if (!name.empty() && std::find(g_app.background_images.begin(), g_app.background_images.end(), name)
                == g_app.background_images.end())
            g_app.background_images.push_back(name);
    }
    else if (key == "dns_firewall") g_app.dns_firewall = (val != "0");
    else if (key == "firefox_account_id") snprintf(g_app.firefox_account_id, sizeof(g_app.firefox_account_id), "%s", val.c_str());
    else if (key == "firefox_location") snprintf(g_app.firefox_location, sizeof(g_app.firefox_location), "%s", val.c_str());
    else if (key == "firefox_server") snprintf(g_app.firefox_server, sizeof(g_app.firefox_server), "%s", val.c_str());
    else if (key == "firefox_log") g_app.firefox_log = std::max(0, std::min(4, atoi(val.c_str())));
    else if (key == "urnetwork_log") g_app.urnetwork_log = std::max(0, std::min(4, atoi(val.c_str())));
    else if (key == "firefox_transport") g_app.firefox_transport = atoi(val.c_str());
    else if (key == "tor_socks_port") g_app.tor_socks_port = parse_port(val, g_app.tor_socks_port);
    else if (key == "psiphon_region") snprintf(g_app.psiphon_region, sizeof(g_app.psiphon_region), "%s", val.c_str());
    else if (key == "tun_mtu") snprintf(g_app.tun_mtu, sizeof(g_app.tun_mtu), "%s", val.c_str());
    else if (key == "tun_tcp_sndbuf") snprintf(g_app.tun_tcp_sndbuf, sizeof(g_app.tun_tcp_sndbuf), "%s", val.c_str());
    else if (key == "tun_tcp_rcvbuf") snprintf(g_app.tun_tcp_rcvbuf, sizeof(g_app.tun_tcp_rcvbuf), "%s", val.c_str());
    else if (key == "tun_tcp_auto_tuning") g_app.tun_tcp_auto_tuning = atoi(val.c_str()) != 0;
    else if (key == "tun_exclude_private") g_app.tun_exclude_private = atoi(val.c_str()) != 0;
    else if (key == "tun_leak_guard") g_app.tun_leak_guard = atoi(val.c_str()) != 0;
    else if (key == "tun_dns4") snprintf(g_app.tun_dns4, sizeof(g_app.tun_dns4), "%s", val.c_str());
    else if (key == "tun_dns6") snprintf(g_app.tun_dns6, sizeof(g_app.tun_dns6), "%s", val.c_str());
    else if (key == "psiphon_region_list")
        snprintf(g_app.psiphon_region_list, sizeof(g_app.psiphon_region_list), "%s", val.c_str());
    else if (key == "psiphon_transport") g_app.psiphon_transport = atoi(val.c_str());
    else if (key == "psiphon_data_dir") snprintf(g_app.psiphon_data_dir, sizeof(g_app.psiphon_data_dir), "%s", val.c_str());
    else if (key == "psiphon_socks_port") g_app.psiphon_socks_port = parse_port(val, g_app.psiphon_socks_port);
    else if (key == "psiphon_http_port") g_app.psiphon_http_port = parse_port(val, g_app.psiphon_http_port);
    else if (key == "mode") g_app.mode = atoi(val.c_str());
    else if (key == "ios_app_draft_mode") g_app.ios_app_draft_mode = std::clamp(atoi(val.c_str()), 0, 2);
    else if (key == "ios_app_draft_id" && g_app.ios_app_draft_ids.size() < 8192) {
        auto id = core_text_decode(val);
        if (!id.empty() && id.size() <= 255) g_app.ios_app_draft_ids.push_back(std::move(id));
    }
    else if (key == "desktop_app_mode") g_app.desktop_app_mode = std::clamp(atoi(val.c_str()), 0, 2);
    else if (key == "desktop_app_provider" && val.size() <= 32) g_app.desktop_app_provider = val;
    else if (key == "desktop_app_platform" && val.size() <= 32) g_app.desktop_app_platform = val;
    else if (key == "desktop_app_path" && g_app.desktop_app_paths.size() < 8192) {
        auto path = core_text_decode(val);
        if (!path.empty() && path.size() <= 32768) g_app.desktop_app_paths.push_back(std::move(path));
    }
    else if (key == "tun_engine") { int e = atoi(val.c_str()); g_app.tun_engine = (e > 0 && e < (int)fcae_tun_engine_count()) ? e : 0; }
    else if (key == "lan_sharing") g_app.lan_sharing = atoi(val.c_str()) != 0;
    else if (key == "scan_mode") g_app.scan_mode = atoi(val.c_str());
    else if (key == "ip_version") g_app.ip_version = atoi(val.c_str());
    else if (key == "quick_reconnect") g_app.quick_reconnect = atoi(val.c_str()) != 0;
    else if (key == "noize_profile")
        snprintf(g_app.noize_profile, sizeof(g_app.noize_profile), "%s", val.c_str());
    else if (key == "fragment_enabled") g_app.fragment_enabled = atoi(val.c_str()) != 0;
    else if (key == "frag_min_size") g_app.frag_min_size = atoi(val.c_str());
    else if (key == "frag_max_size") g_app.frag_max_size = atoi(val.c_str());
    else if (key == "frag_min_delay") g_app.frag_min_delay = atoi(val.c_str());
    else if (key == "frag_max_delay") g_app.frag_max_delay = atoi(val.c_str());
    else if (key == "socks_port") { g_app.socks_port = (uint16_t)parse_port(val, g_app.socks_port); s_loaded_socks_port = true; }
    else if (key == "http_port") { g_app.http_port = (uint16_t)parse_port(val, g_app.http_port); s_loaded_http_port = true; }
    else if (key == "firefox_socks_port") {
        g_app.firefox_socks_port = (uint16_t)parse_port(val, g_app.firefox_socks_port);
        s_loaded_firefox_socks_port = true;
    }
    else if (key == "firefox_http_port") {
        g_app.firefox_http_port = (uint16_t)parse_port(val, g_app.firefox_http_port);
        s_loaded_firefox_http_port = true;
    }
    else if (key == "xray_socks_port") g_app.xray_socks_port = (uint16_t)parse_port(val, g_app.xray_socks_port);
    else if (key == "xray_http_port") g_app.xray_http_port = (uint16_t)parse_port(val, g_app.xray_http_port);
    else if (key == "singbox_socks_port") g_app.singbox_socks_port = (uint16_t)parse_port(val, g_app.singbox_socks_port);
    else if (key == "mihomo_socks_port") g_app.mihomo_socks_port = (uint16_t)parse_port(val, g_app.mihomo_socks_port);
    else if (key == "singbox_http_port") g_app.singbox_http_port = (uint16_t)parse_port(val, g_app.singbox_http_port);
    else if (key == "mihomo_http_port") g_app.mihomo_http_port = (uint16_t)parse_port(val, g_app.mihomo_http_port);
    else if (key == "xray_socks_enabled") g_app.xray_socks_enabled = atoi(val.c_str()) != 0;
    else if (key == "xray_http_enabled") g_app.xray_http_enabled = atoi(val.c_str()) != 0;
    else if (key == "singbox_socks_enabled") g_app.singbox_socks_enabled = atoi(val.c_str()) != 0;
    else if (key == "mihomo_socks_enabled") g_app.mihomo_socks_enabled = atoi(val.c_str()) != 0;
    else if (key == "singbox_http_enabled") g_app.singbox_http_enabled = atoi(val.c_str()) != 0;
    else if (key == "mihomo_http_enabled") g_app.mihomo_http_enabled = atoi(val.c_str()) != 0;
    else if (key == "aether_http_unified") { g_app.http_enabled = atoi(val.c_str()) != 0; s_loaded_unified_aether_http = true; }
    else if (key == "firefox_http_unified") { g_app.firefox_http_enabled = atoi(val.c_str()) != 0; s_loaded_unified_firefox_http = true; }
    else if (key == "aether_http_enabled" && !s_loaded_unified_aether_http) { g_app.http_enabled = atoi(val.c_str()) != 0; s_loaded_aether_http_enabled = true; }
    else if (key == "firefox_socks_enabled") { g_app.firefox_socks_enabled = atoi(val.c_str()) != 0; s_loaded_firefox_socks_enabled = true; }
    else if (key == "firefox_http_enabled" && !s_loaded_unified_firefox_http) { g_app.firefox_http_enabled = atoi(val.c_str()) != 0; s_loaded_firefox_http_enabled = true; }
    else if (key == "firefox_tun_http_enabled") { s_legacy_firefox_tun_http = atoi(val.c_str()) != 0; s_loaded_legacy_firefox_tun_http = true; }
    else if (key == "psiphon_socks_enabled") g_app.psiphon_socks_enabled = atoi(val.c_str()) != 0;
    else if (key == "psiphon_http_enabled") g_app.psiphon_http_enabled = atoi(val.c_str()) != 0;
    else if (key == "tor_socks_enabled") g_app.tor_socks_enabled = atoi(val.c_str()) != 0;
    else if (key == "socks_enabled") g_app.socks_enabled = atoi(val.c_str()) != 0;
    else if (key == "tor_http_port") g_app.tor_http_port = parse_port(val, g_app.tor_http_port);
    else if (key == "tor_http_enabled") g_app.tor_http_enabled = atoi(val.c_str()) != 0;
    else if (key == "http_enabled" && !s_loaded_aether_http_enabled && !s_loaded_unified_aether_http) g_app.http_enabled = atoi(val.c_str()) != 0;
    else if (key == "tun_http_enabled") s_legacy_tun_http = atoi(val.c_str()) != 0;
    else if (key == "force_peer")
        snprintf(g_app.force_peer, sizeof(g_app.force_peer), "%s", val.c_str());
    else if (key == "upstream_proxy")
        snprintf(g_app.upstream_proxy, sizeof(g_app.upstream_proxy), "%s", val.c_str());
    else if (key == "config_path")
        snprintf(g_app.config_path, sizeof(g_app.config_path), "%s", val.c_str());
    else if (key == "h2_enabled") g_app.h2_enabled = atoi(val.c_str()) != 0;
    else if (key == "ech_enabled") g_app.ech_enabled = atoi(val.c_str()) != 0;
    else if (key == "sni")
        snprintf(g_app.sni, sizeof(g_app.sni), "%s", val.c_str());
    else if (key == "ech_dns") snprintf(g_app.ech_dns, sizeof(g_app.ech_dns), "%s", val.c_str());
    else if (key == "ech_domain") snprintf(g_app.ech_domain, sizeof(g_app.ech_domain), "%s", val.c_str());
    else if (key == "gool_inner") snprintf(g_app.gool_inner, sizeof(g_app.gool_inner), "%s", val.c_str());
    else if (key == "tls_ciphers") snprintf(g_app.tls_ciphers, sizeof(g_app.tls_ciphers), "%s", val.c_str());
    // Read the v2.3 key as a migration path; saves always use api_address.
    else if (key == "api_address" || key == "enroll_address") snprintf(g_app.api_address, sizeof(g_app.api_address), "%s", val.c_str());
    else if (key == "api_host") snprintf(g_app.api_host, sizeof(g_app.api_host), "%s", val.c_str());
    else if (key == "api_sni") snprintf(g_app.api_sni, sizeof(g_app.api_sni), "%s", val.c_str());
    else if (key == "exit_loc") snprintf(g_app.exit_loc, sizeof(g_app.exit_loc), "%s", val.c_str());
    else if (key == "tls_groups") snprintf(g_app.tls_groups, sizeof(g_app.tls_groups), "%s", val.c_str());
    else if (key == "tls13_ciphers") snprintf(g_app.tls13_ciphers, sizeof(g_app.tls13_ciphers), "%s", val.c_str());
    else if (key == "tls_key_shares") snprintf(g_app.tls_key_shares, sizeof(g_app.tls_key_shares), "%s", val.c_str());
    else if (key == "tls_sigalgs") snprintf(g_app.tls_sigalgs, sizeof(g_app.tls_sigalgs), "%s", val.c_str());
    else if (key == "tls_cert_compression") snprintf(g_app.tls_cert_compression, sizeof(g_app.tls_cert_compression), "%s", val.c_str());
    else if (key == "tls_alps") snprintf(g_app.tls_alps, sizeof(g_app.tls_alps), "%s", val.c_str());
    else if (key == "tls_trust_anchors") snprintf(g_app.tls_trust_anchors, sizeof(g_app.tls_trust_anchors), "%s", val.c_str());
    else if (key == "tls_server_padding") snprintf(g_app.tls_server_padding, sizeof(g_app.tls_server_padding), "%s", val.c_str());
    else if (key == "handshake_via") snprintf(g_app.handshake_via, sizeof(g_app.handshake_via), "%s", val.c_str());
    else if (key == "nat64") snprintf(g_app.nat64, sizeof(g_app.nat64), "%s", val.c_str());
    else if (key == "engine_config_dir") snprintf(g_app.engine_config_dir, sizeof(g_app.engine_config_dir), "%s", val.c_str());
    else if (key == "aether_insecure") g_app.aether_insecure = atoi(val.c_str()) != 0;
    else if (key == "tls_verify") g_app.tls_verify = atoi(val.c_str()) != 0;
    else if (key == "disable_grease") g_app.disable_grease = atoi(val.c_str()) != 0;
    else if (key == "fragment_sni") g_app.fragment_sni = atoi(val.c_str()) != 0;
    else if (key == "enable_grease_sigalgs") g_app.enable_grease_sigalgs = atoi(val.c_str()) != 0;
    else if (key == "enable_ech_grease") g_app.enable_ech_grease = atoi(val.c_str()) != 0;
    else if (key == "disable_ocsp_stapling") g_app.disable_ocsp_stapling = atoi(val.c_str()) != 0;
    else if (key == "disable_sct") g_app.disable_sct = atoi(val.c_str()) != 0;
    else if (key == "disable_session_ticket") g_app.disable_session_ticket = atoi(val.c_str()) != 0;
    else if (key == "disable_extension_permutation") g_app.disable_extension_permutation = atoi(val.c_str()) != 0;
    else if (key == "logging_enabled") g_app.logging_enabled = atoi(val.c_str()) != 0;
    else if (key == "auto_scroll") g_app.auto_scroll = atoi(val.c_str()) != 0;
    else if (key == "auto_update_check") g_app.auto_update_check = atoi(val.c_str()) != 0;
    else if (key == "show_disconnected_real_ip" || key == "disconnected_real_ip" || key == "show_real_ip")
        g_app.show_disconnected_real_ip = atoi(val.c_str()) != 0;
    else if (key == "check_prereleases") g_app.check_prereleases = atoi(val.c_str()) != 0;
    else if (key == "ui_scale_percent") {
        // Clamped on load: a hand-edited file must not be able to ask for a
        // font size that pushes the layout off the window.
        int scale = atoi(val.c_str());
        if (scale < 75) scale = 75;
        if (scale > 250) scale = 250;
        g_app.ui_scale_percent = scale;
    }
    else if (key == "sys_profile") g_app.sys_profile = atoi(val.c_str());
    else if (key == "engine_log") g_app.engine_log = atoi(val.c_str());
    else if (key == "core_log") g_app.core_log = atoi(val.c_str());
    else if (key == "tun2socks_log") g_app.t2s_log = atoi(val.c_str());
    else if (key == "tor_mode") s_loaded_tor_mode = atoi(val.c_str());
    else if (key == "tor_bridges") g_app.tor_bridges = atoi(val.c_str());
    else if (key == "tor_bridge_lines")
        snprintf(g_app.tor_bridge_lines, sizeof(g_app.tor_bridge_lines), "%s", val.c_str());
    else if (key == "team_name")
        snprintf(g_app.team_name, sizeof(g_app.team_name), "%s", val.c_str());
    else if (key == "access_token")
        snprintf(g_app.access_token, sizeof(g_app.access_token), "%s", val.c_str());
    else if (key == "access_client_id")
        snprintf(g_app.access_client_id, sizeof(g_app.access_client_id), "%s", val.c_str());
    else if (key == "access_client_secret")
        snprintf(g_app.access_client_secret, sizeof(g_app.access_client_secret), "%s", val.c_str());
    else if (key == "access_email")
        snprintf(g_app.access_email, sizeof(g_app.access_email), "%s", val.c_str());
    else if (key == "destination_mode") { char* end=nullptr; long mode=strtol(val.c_str(),&end,10); g_app.destination_mode=end!=val.c_str() && *end==0 && mode>=0 && mode<=2 ? (int)mode : 0; }
    else if (key == "destination_rows_hex") decode_config_text(val,g_app.destination_rows,sizeof(g_app.destination_rows));
    else if (key == "routes_inline")
        snprintf(g_app.routes_inline, sizeof(g_app.routes_inline), "%s", val.c_str());
    else if (key == "routes_inline_hex")
        decode_config_text(val, g_app.routes_inline, sizeof(g_app.routes_inline));
    else if (key == "core_selected") g_app.core_selected = atoi(val.c_str());
    else if (key.rfind("builtin_ping", 0) == 0) {
        const char* cursor = key.c_str() + strlen("builtin_ping"); char* end = nullptr;
        const long index = strtol(cursor, &end, 10);
        if (end != cursor && *end == '\0' && index >= 0 && index < kCoreTransportBase) {
            char* tail = nullptr; long long value = strtoll(val.c_str(), &tail, 10);
            if (tail != val.c_str() && *tail == '\0' && value >= -1 && value <= UINT32_MAX)
                { g_app.builtin_ping_ms[index] = value; fcae_route_test_result_put((int32_t)index,value); }
        }
    }
    else if (key.rfind("core_config", 0) == 0) {
        // core_config<index>_<field>. The count key is not needed: an entry is
        // created by the fields that describe it, so a short or reordered file
        // still loads every field it does carry.
        const char* cursor = key.c_str() + strlen("core_config");
        char* end = nullptr;
        const long index = strtol(cursor, &end, 10);
        if (!end || end == cursor || index < 0 || index >= kMaxCoreConfigs) return;
        if (g_app.core_configs.size() < (size_t)index + 1)
            g_app.core_configs.resize((size_t)index + 1);
        AppState::CoreConfigEntry& entry = g_app.core_configs[(size_t)index];
        // A line longer than the largest config the engine accepts is a corrupt
        // file, not a config to keep in memory.
        if (strcmp(end, "_name") == 0 && val.size() <= kMaxCoreConfigName) entry.name = val;
        else if (strcmp(end, "_backend") == 0) entry.backend = std::clamp(atoi(val.c_str()), 0, 2);
        else if (strcmp(end, "_group") == 0) entry.group = atoi(val.c_str());
        else if (strcmp(end, "_ping_ms") == 0) {
            char* tail = nullptr; const long long ms = strtoll(val.c_str(), &tail, 10);
            if (tail && *tail == '\0' && tail != val.c_str() && ms >= -1 && ms <= UINT32_MAX) entry.last_test_ms = ms;
        }
        else if (strcmp(end, "_text") == 0) {
            std::string text = core_text_decode(val);
            if (text.size() <= kMaxCoreConfigText) entry.text = std::move(text);
        }
    }
    else if (key.rfind("core_group", 0) == 0) {
        // core_group<index>_<field>, read the way core_config<index>_<field> is.
        const char* cursor = key.c_str() + strlen("core_group");
        char* end = nullptr;
        const long index = strtol(cursor, &end, 10);
        if (!end || end == cursor || index < 0 || index >= kMaxCoreGroups) return;
        if (g_app.core_groups.size() < (size_t)index + 1)
            g_app.core_groups.resize((size_t)index + 1);
        AppState::CoreGroupEntry& group = g_app.core_groups[(size_t)index];
        if (strcmp(end, "_name") == 0 && val.size() <= kMaxCoreConfigName) group.name = val;
        else if (strcmp(end, "_backend") == 0) group.backend = std::clamp(atoi(val.c_str()), 0, 2);
        else if (strcmp(end, "_updated") == 0) group.updated = (int64_t)strtoll(val.c_str(), nullptr, 10);
        else if (strcmp(end, "_url") == 0) {
            std::string url = core_text_decode(val);
            if (url.size() <= 4096) group.url = std::move(url);
        }
    }
}

static bool s_config_needs_retry = false;
static bool s_config_load_failed = false;

static bool save_config(bool quiet = false) {
    const std::string path = get_config_path();
    const std::string temporary = path + ".tmp";
    FILE* f = open_cfg(temporary, "wb");
    if (!f) {
        s_config_needs_retry = true;
        set_save_status_error("Save failed");
        g_app.add_log(1, ("[ui] save failed: " + path).c_str());
        return false;
    }
    // Always LF; empty values allowed. Line-based load is robust on Win/Linux.
    fprintf(f, "protocol=%d\n", g_app.protocol);
    fprintf(f, "background_mode=%s\n", g_app.background_mode);
    fprintf(f, "background_image=%s\n", g_app.background_image.c_str());
    fprintf(f, "background_dim=%d\n", g_app.background_dim);
    fprintf(f, "ui_background_opacity=%d\n", g_app.ui_background_opacity);
    fprintf(f, "ui_blur=%d\n", g_app.ui_blur ? 1 : 0);
    fprintf(f, "ui_blur_opacity=%d\n", g_app.ui_blur_opacity);
    fprintf(f, "ui_animations=%d\n", g_app.ui_animations ? 1 : 0);
    fprintf(f, "test_workers=%d\n", std::clamp(g_app.test_workers, 0, 32));
    for (const std::string& name : g_app.background_images) fprintf(f, "background_saved=%s\n", name.c_str());
    fprintf(f, "dns_firewall=%d\n", g_app.dns_firewall ? 1 : 0);
    fprintf(f, "backend=%d\n", g_app.backend);
    fprintf(f, "auto_route=%d\n", g_app.auto_route ? 1 : 0);
    fprintf(f, "core_transport_base=%d\n", kCoreTransportBase);
    fprintf(f, "chain_transports=%s\n", join_chain_transports(g_app.chain_transports).c_str());
    fprintf(f, "core_selected=%d\n", g_app.core_selected);
    for (int i = 0; i < kCoreTransportBase; ++i)
        if (g_app.builtin_ping_ms[i] >= -1) fprintf(f, "builtin_ping%d=%lld\n", i, (long long)g_app.builtin_ping_ms[i]);
    for (size_t i = 0; i < g_app.core_configs.size(); ++i) {
        const AppState::CoreConfigEntry& entry = g_app.core_configs[i];
        fprintf(f, "core_config%zu_name=%s\n", i, entry.name.c_str());
        fprintf(f, "core_config%zu_backend=%d\n", i, entry.backend);
        fprintf(f, "core_config%zu_text=%s\n", i, core_text_encode(entry.text).c_str());
        if (entry.group >= 0) fprintf(f, "core_config%zu_group=%d\n", i, entry.group);
        if (entry.last_test_ms >= -1) fprintf(f, "core_config%zu_ping_ms=%lld\n", i, (long long)entry.last_test_ms);
    }
    for (size_t i = 0; i < g_app.core_groups.size(); ++i) {
        const AppState::CoreGroupEntry& group = g_app.core_groups[i];
        fprintf(f, "core_group%zu_name=%s\n", i, group.name.c_str());
        fprintf(f, "core_group%zu_url=%s\n", i, core_text_encode(group.url).c_str());
        fprintf(f, "core_group%zu_backend=%d\n", i, group.backend);
        fprintf(f, "core_group%zu_updated=%lld\n", i, (long long)group.updated);
    }
    fprintf(f, "firefox_account_id=%s\n", g_app.firefox_account_id);
    fprintf(f, "firefox_location=%s\n", g_app.firefox_location);
    fprintf(f, "firefox_server=%s\n", g_app.firefox_server);
    fprintf(f, "firefox_log=%d\n", g_app.firefox_log);
    fprintf(f, "urnetwork_log=%d\n", g_app.urnetwork_log);
    fprintf(f, "firefox_transport=%d\n", g_app.firefox_transport);
    fprintf(f, "tor_socks_port=%d\n", g_app.tor_socks_port);
    fprintf(f, "psiphon_region=%s\n", g_app.psiphon_region);
    fprintf(f, "psiphon_region_list=%s\n", g_app.psiphon_region_list);
    fprintf(f, "psiphon_transport=%d\n", g_app.psiphon_transport);
    fprintf(f, "psiphon_data_dir=%s\n", g_app.psiphon_data_dir);
    fprintf(f, "psiphon_socks_port=%d\n", g_app.psiphon_socks_port);
    fprintf(f, "psiphon_http_port=%d\n", g_app.psiphon_http_port);
    fprintf(f, "mode=%d\n", g_app.mode);
    fprintf(f, "tun_engine=%d\n", g_app.tun_engine);
    fprintf(f, "ios_app_draft_mode=%d\n", g_app.ios_app_draft_mode);
    for (const auto& id : g_app.ios_app_draft_ids) fprintf(f, "ios_app_draft_id=%s\n", core_text_encode(id).c_str());
    fprintf(f, "desktop_app_mode=%d\n", g_app.desktop_app_mode);
    fprintf(f, "desktop_app_platform=%s\n", g_app.desktop_app_platform.c_str());
    fprintf(f, "desktop_app_provider=%s\n", g_app.desktop_app_provider.c_str());
    for (const auto& path : g_app.desktop_app_paths) fprintf(f, "desktop_app_path=%s\n", core_text_encode(path).c_str());
    fprintf(f, "lan_sharing=%d\n", g_app.lan_sharing ? 1 : 0);
    fprintf(f, "scan_mode=%d\n", g_app.scan_mode);
    fprintf(f, "ip_version=%d\n", g_app.ip_version);
    fprintf(f, "quick_reconnect=%d\n", g_app.quick_reconnect ? 1 : 0);
    fprintf(f, "noize_profile=%s\n", g_app.noize_profile);
    fprintf(f, "fragment_enabled=%d\n", g_app.fragment_enabled ? 1 : 0);
    fprintf(f, "frag_min_size=%d\n", g_app.frag_min_size);
    fprintf(f, "frag_max_size=%d\n", g_app.frag_max_size);
    fprintf(f, "frag_min_delay=%d\n", g_app.frag_min_delay);
    fprintf(f, "frag_max_delay=%d\n", g_app.frag_max_delay);
    fprintf(f, "socks_port=%u\n", (unsigned)g_app.socks_port);
    fprintf(f, "http_port=%u\n", (unsigned)g_app.http_port);
    fprintf(f, "urnetwork_socks_port=%u\n", (unsigned)g_app.ur_socks_port);
    fprintf(f, "urnetwork_http_port=%u\n", (unsigned)g_app.ur_http_port);
    fprintf(f, "urnetwork_socks_enabled=%d\n", g_app.ur_socks_enabled ? 1 : 0);
    fprintf(f, "urnetwork_http_enabled=%d\n", g_app.ur_http_enabled ? 1 : 0);
    fprintf(f, "firefox_socks_port=%u\n", (unsigned)g_app.firefox_socks_port);
    fprintf(f, "firefox_http_port=%u\n", (unsigned)g_app.firefox_http_port);
    fprintf(f, "xray_socks_port=%u\n", (unsigned)g_app.xray_socks_port);
    fprintf(f, "xray_http_port=%u\n", (unsigned)g_app.xray_http_port);
    fprintf(f, "singbox_socks_port=%u\n", (unsigned)g_app.singbox_socks_port);
    fprintf(f, "mihomo_socks_port=%u\n", (unsigned)g_app.mihomo_socks_port);
    fprintf(f, "singbox_http_port=%u\n", (unsigned)g_app.singbox_http_port);
    fprintf(f, "mihomo_http_port=%u\n", (unsigned)g_app.mihomo_http_port);
    fprintf(f, "tor_http_port=%u\n", (unsigned)g_app.tor_http_port);
    fprintf(f, "tor_http_enabled=%d\n", g_app.tor_http_enabled ? 1 : 0);
    fprintf(f, "socks_enabled=%d\n", g_app.socks_enabled ? 1 : 0);
    fprintf(f, "aether_http_unified=%d\n", g_app.http_enabled ? 1 : 0);
    fprintf(f, "firefox_socks_enabled=%d\n", g_app.firefox_socks_enabled ? 1 : 0);
    fprintf(f, "firefox_http_unified=%d\n", g_app.firefox_http_enabled ? 1 : 0);
    fprintf(f, "xray_socks_enabled=%d\n", g_app.xray_socks_enabled ? 1 : 0);
    fprintf(f, "xray_http_enabled=%d\n", g_app.xray_http_enabled ? 1 : 0);
    fprintf(f, "singbox_socks_enabled=%d\n", g_app.singbox_socks_enabled ? 1 : 0);
    fprintf(f, "mihomo_socks_enabled=%d\n", g_app.mihomo_socks_enabled ? 1 : 0);
    fprintf(f, "singbox_http_enabled=%d\n", g_app.singbox_http_enabled ? 1 : 0);
    fprintf(f, "mihomo_http_enabled=%d\n", g_app.mihomo_http_enabled ? 1 : 0);
    fprintf(f, "psiphon_socks_enabled=%d\n", g_app.psiphon_socks_enabled ? 1 : 0);
    fprintf(f, "psiphon_http_enabled=%d\n", g_app.psiphon_http_enabled ? 1 : 0);
    fprintf(f, "tor_socks_enabled=%d\n", g_app.tor_socks_enabled ? 1 : 0);
    fprintf(f, "force_peer=%s\n", g_app.force_peer);
    fprintf(f, "upstream_proxy=%s\n", g_app.upstream_proxy);
    fprintf(f, "config_path=%s\n", g_app.config_path);
    fprintf(f, "h2_enabled=%d\n", g_app.h2_enabled ? 1 : 0);
    fprintf(f, "ech_enabled=%d\n", g_app.ech_enabled ? 1 : 0);
    fprintf(f, "sni=%s\n", g_app.sni);
    fprintf(f, "ech_dns=%s\n", g_app.ech_dns);
    fprintf(f, "ech_domain=%s\n", g_app.ech_domain);
    fprintf(f, "gool_inner=%s\n", g_app.gool_inner);
    fprintf(f, "tls_ciphers=%s\n", g_app.tls_ciphers);
    fprintf(f, "api_address=%s\n", g_app.api_address);
    fprintf(f, "api_host=%s\n", g_app.api_host);
    fprintf(f, "api_sni=%s\n", g_app.api_sni);
    fprintf(f, "exit_loc=%s\n", g_app.exit_loc);
    fprintf(f, "tls_groups=%s\n", g_app.tls_groups);
    fprintf(f, "tls13_ciphers=%s\n", g_app.tls13_ciphers);
    fprintf(f, "tls_key_shares=%s\n", g_app.tls_key_shares);
    fprintf(f, "tls_sigalgs=%s\n", g_app.tls_sigalgs);
    fprintf(f, "tls_cert_compression=%s\n", g_app.tls_cert_compression);
    fprintf(f, "tls_alps=%s\n", g_app.tls_alps);
    fprintf(f, "tls_trust_anchors=%s\n", g_app.tls_trust_anchors);
    fprintf(f, "tls_server_padding=%s\n", g_app.tls_server_padding);
    fprintf(f, "handshake_via=%s\n", g_app.handshake_via);
    fprintf(f, "nat64=%s\n", g_app.nat64);
    fprintf(f, "engine_config_dir=%s\n", g_app.engine_config_dir);
    fprintf(f, "aether_insecure=%d\n", g_app.aether_insecure ? 1 : 0);
    fprintf(f, "tls_verify=%d\n", g_app.tls_verify ? 1 : 0);
    fprintf(f, "disable_grease=%d\n", g_app.disable_grease ? 1 : 0);
    fprintf(f, "fragment_sni=%d\n", g_app.fragment_sni ? 1 : 0);
    fprintf(f, "enable_grease_sigalgs=%d\n", g_app.enable_grease_sigalgs ? 1 : 0);
    fprintf(f, "enable_ech_grease=%d\n", g_app.enable_ech_grease ? 1 : 0);
    fprintf(f, "disable_ocsp_stapling=%d\n", g_app.disable_ocsp_stapling ? 1 : 0);
    fprintf(f, "disable_sct=%d\n", g_app.disable_sct ? 1 : 0);
    fprintf(f, "disable_session_ticket=%d\n", g_app.disable_session_ticket ? 1 : 0);
    fprintf(f, "disable_extension_permutation=%d\n", g_app.disable_extension_permutation ? 1 : 0);
    fprintf(f, "tun_mtu=%s\n", g_app.tun_mtu);
    fprintf(f, "tun_tcp_sndbuf=%s\n", g_app.tun_tcp_sndbuf);
    fprintf(f, "tun_tcp_rcvbuf=%s\n", g_app.tun_tcp_rcvbuf);
    fprintf(f, "tun_tcp_auto_tuning=%d\n", g_app.tun_tcp_auto_tuning ? 1 : 0);
    fprintf(f, "tun_exclude_private=%d\n", g_app.tun_exclude_private ? 1 : 0);
    fprintf(f, "tun_leak_guard=%d\n", g_app.tun_leak_guard ? 1 : 0);
    fprintf(f, "tun_dns4=%s\n", g_app.tun_dns4);
    fprintf(f, "tun_dns6=%s\n", g_app.tun_dns6);
    fprintf(f, "logging_enabled=%d\n", g_app.logging_enabled ? 1 : 0);
    fprintf(f, "auto_scroll=%d\n", g_app.auto_scroll ? 1 : 0);
    fprintf(f, "auto_update_check=%d\n", g_app.auto_update_check ? 1 : 0);
    fprintf(f, "show_disconnected_real_ip=%d\n", g_app.show_disconnected_real_ip ? 1 : 0);
    fprintf(f, "check_prereleases=%d\n", g_app.check_prereleases ? 1 : 0);
    fprintf(f, "ui_scale_percent=%d\n", g_app.ui_scale_percent);
    fprintf(f, "sys_profile=%d\n", g_app.sys_profile);
    fprintf(f, "engine_log=%d\n", g_app.engine_log);
    fprintf(f, "core_log=%d\n", g_app.core_log);
    fprintf(f, "tun2socks_log=%d\n", g_app.t2s_log);
    fprintf(f, "tor_bridges=%d\n", g_app.tor_bridges);
    // The cfg file is line-based, so newlines in a value would corrupt it on
    // reload. The engine accepts ';' as a bridge-line separator too, so store
    // the multi-line box that way.
    {
        char tor_lines[sizeof(g_app.tor_bridge_lines)];
        snprintf(tor_lines, sizeof(tor_lines), "%s", g_app.tor_bridge_lines);
        for (char* p = tor_lines; *p; ++p) {
            if (*p == '\n' || *p == '\r') *p = ';';
        }
        fprintf(f, "tor_bridge_lines=%s\n", tor_lines);
    }
    fprintf(f, "team_name=%s\n", g_app.team_name);
    fprintf(f, "access_token=%s\n", g_app.access_token);
    fprintf(f, "access_client_id=%s\n", g_app.access_client_id);
    fprintf(f, "access_client_secret=%s\n", g_app.access_client_secret);
    fprintf(f, "access_email=%s\n", g_app.access_email);
    fprintf(f, "routes_inline_hex=%s\n", encode_config_text(g_app.routes_inline).c_str());
    fprintf(f, "destination_mode=%d\n", g_app.destination_mode);
    fprintf(f, "destination_rows_hex=%s\n", encode_config_text(g_app.destination_rows).c_str());
    const bool write_ok = !ferror(f);
    const bool close_ok = fclose(f) == 0;
#if defined(_WIN32)
    const bool replaced = write_ok && close_ok && MoveFileExW(widen(temporary).c_str(), widen(path).c_str(), MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH);
    if (!replaced) _wremove(widen(temporary).c_str());
#else
    const bool replaced = write_ok && close_ok && rename(temporary.c_str(), path.c_str()) == 0;
    if (!replaced) remove(temporary.c_str());
#endif
    if (!replaced) {
        s_config_needs_retry = true;
        set_save_status_error("Save failed");
        g_app.add_log(1, ("[ui] save failed: " + path).c_str());
        return false;
    }
    s_config_needs_retry = false;
#if defined(ANDROID)
    android_ui_save_session(false);
#endif
    if (!quiet) {
        g_app.add_log(4, ("[ui] config saved: " + path).c_str());
    }
    return true;
}

#if defined(ANDROID) || defined(FCAE_IOS)
#if defined(ANDROID)
void android_ui_flush_settings() {
#else
void ios_flush_settings() {
#endif
    if (s_runtime_init.load(std::memory_order_acquire) == RuntimeInitState::Ready)
        save_config(true);
}
#endif

static uint64_t s_config_observed = 0;
static uint64_t s_config_persisted = 0;
static double s_config_changed_at = 0;
static double s_config_retry_at = 0;
static bool s_config_tracking = false;

static void autosave_config(double now) {
    // Large pasted core configs otherwise get re-hashed at display refresh
    // rate, on top of rendering. Saving still has its existing 600ms debounce,
    // and explicit/background flushes still save immediately.
    static double next_observation = 0.0;
    if (s_config_tracking && now < next_observation) return;
    next_observation = now + 0.1;
    const uint64_t signature = config_signature();
    if (!s_config_tracking) {
        s_config_observed = signature;
        s_config_persisted = s_config_needs_retry ? ~signature : signature;
        s_config_changed_at = now;
        s_config_tracking = true;
        return;
    }
    if (signature != s_config_observed) {
        s_config_observed = signature;
        s_config_changed_at = now;
    }
    if ((s_config_needs_retry || signature != s_config_persisted) && now >= s_config_retry_at && now - s_config_changed_at >= 0.6) {
        if (save_config(true)) s_config_persisted = signature;
        else s_config_retry_at = now + 5.0;
    }
}

static bool load_config_from(const std::string& path) {
    s_config_load_failed = false;
    FILE* f = open_cfg(path, "rb");
    if (!f) { s_config_load_failed = file_exists(path); return false; }

    // A saved core config is one line and can be far longer than a page, so a
    // line is read to its newline: a split one would be parsed as two keys, and
    // the second half would be discarded as malformed.
    static std::vector<char> chunk(8192);
    std::string line;
    // The file is the source of truth for the saved core configs, exactly as it
    // is for every other setting.
    g_app.core_configs.clear();
    g_app.core_groups.clear();
    g_app.destination_mode=2;
    g_app.destination_rows[0]=0;
    g_app.ios_app_draft_ids.clear();
    g_app.ios_app_draft_mode = 0;
    g_app.desktop_app_paths.clear();
    g_app.desktop_app_mode = 0;
    g_app.desktop_app_platform.clear();
    g_app.desktop_app_provider="captured_flow";
    s_loaded_chain_transports = false;
    s_loaded_transport_base = 11;
    s_loaded_tor_mode = 0;
    s_loaded_socks_port = false;
    s_loaded_http_port = false;
    s_loaded_firefox_socks_port = false;
    s_loaded_firefox_http_port = false;
    s_loaded_firefox_socks_enabled = false;
    s_loaded_firefox_http_enabled = false;
    s_loaded_aether_http_enabled = false;
    s_loaded_unified_aether_http = false;
    s_loaded_unified_firefox_http = false;
    s_legacy_tun_http = false;
    s_legacy_firefox_tun_http = false;
    s_loaded_legacy_firefox_tun_http = false;
    s_loaded_legacy_chain_count = -1;
    int applied = 0;
    bool continued = false;
    while (fgets(chunk.data(), (int)chunk.size(), f)) {
        const size_t got = strlen(chunk.data());
        if (!continued) line.clear();
        line.append(chunk.data(), got);
        const bool complete = got > 0 && chunk[got - 1] == '\n';
        if (!complete && !feof(f)) {
            continued = true;
            if (chunk.size() < (1u << 21)) chunk.resize(chunk.size() * 2);
            continue;
        }
        continued = false;
        size_t len = line.size();
        while (len > 0 && (line[len - 1] == '\n' || line[len - 1] == '\r' ||
                           line[len - 1] == ' ' || line[len - 1] == '\t')) {
            --len;
        }
        line.resize(len);
        if (line.empty() || line[0] == '#' || line[0] == ';') continue;

        char* body = line.data();
        char* eq = strchr(body, '=');
        if (!eq) continue;
        *eq = '\0';
        const char* key = body;
        const char* val = eq + 1;
        while (*key == ' ' || *key == '\t') key++;
        char* kend = (char*)key + strlen(key);
        while (kend > key && (kend[-1] == ' ' || kend[-1] == '\t')) *--kend = '\0';
        // trim val leading only (preserve peer strings)
        while (*val == ' ' || *val == '\t') val++;

        if (*key) {
            apply_config_kv(key, val);
            applied++;
        }
    }
    fclose(f);

    if (applied == 0) { s_config_load_failed = true; return false; }
    if (s_loaded_transport_base < kCoreTransportBase) {
        for (int& value : g_app.chain_transports)
            if (value >= s_loaded_transport_base) value += kCoreTransportBase - s_loaded_transport_base;
    }
    if (!s_loaded_firefox_socks_enabled) g_app.firefox_socks_enabled = g_app.socks_enabled;
    if (!s_loaded_unified_firefox_http && !s_loaded_firefox_http_enabled)
        g_app.firefox_http_enabled = g_app.http_enabled;
    if (g_app.mode == 1) {
        if (!s_loaded_unified_aether_http) g_app.http_enabled = s_legacy_tun_http;
        if (!s_loaded_unified_firefox_http)
            g_app.firefox_http_enabled = s_loaded_legacy_firefox_tun_http ? s_legacy_firefox_tun_http : s_legacy_tun_http;
    }
    // Preserve explicit Firefox values and custom legacy ports; migrate old defaults.
    if (!s_loaded_firefox_socks_port)
        g_app.firefox_socks_port = s_loaded_socks_port && g_app.socks_port != 1819
            ? g_app.socks_port : AppState::kFirefoxDefaultSocksPort;
    if (!s_loaded_firefox_http_port)
        g_app.firefox_http_port = s_loaded_http_port && g_app.http_port != 1820
            ? g_app.http_port : AppState::kFirefoxDefaultHttpPort;
    if (!s_loaded_chain_transports && s_loaded_legacy_chain_count > 0) {
        g_app.chain_transports.clear();
        const int count = std::min(s_loaded_legacy_chain_count, 3);
        for (int i = 0; i < count; ++i) {
            const int backend = s_loaded_legacy_chain_exits[i];
            g_app.chain_transports.push_back(backend == 1 ? 5 : backend == 2 ? 10 : 0);
        }
    }
    // The protocol is the route's outermost element and the chain is what rides
    // it. Psiphon can also run directly with no chain. What used to be the
    // engine's Tor routing mode is rewritten once: 1 = Tor behind the tunnel,
    // 2 = the tunnel behind Tor, 3 = the Psiphon egress. The mode itself is no
    // longer written back.
    {
        const int stored = current_transport();
        const bool stored_is_hop = stored == kTorTransport || stored == kPsiphonTransport;
        bool repaired = false;
        // The hop the old mode added behind the carrier the profile keeps. Mode 2
        // is the one that moves the carrier itself: Tor carries there, so Tor is
        // the protocol and the transport the profile names is what rides it.
        int exit_hop = -1;
        if (!s_loaded_chain_transports && s_loaded_tor_mode == 2) {
            apply_transport(kTorTransport);
            // Preserve the old carrier only when it was a distinct transport;
            // never invent a MASQUE H3/Aether exit to replace a self-hop.
            exit_hop = stored_is_hop ? -1 : stored;
        } else if (!s_loaded_chain_transports && s_loaded_tor_mode == 1) {
            exit_hop = kTorTransport;
        } else if (!s_loaded_chain_transports && s_loaded_tor_mode == 3) {
            exit_hop = kPsiphonTransport;
        }
        if (exit_hop >= 0 && g_app.chain_transports.empty()
            && exit_hop != current_transport()) {
            g_app.chain_transports.push_back(exit_hop);
            repaired = true;
        }
        s_loaded_tor_mode = 0;
        if (repaired)
            g_app.add_log(4, "[ui] the saved legacy route was rewritten as an explicit chain");
    }
    // Saved config references are persistent positions. Keep incomplete slots
    // and dangling selections intact so a damaged file cannot shift a choice
    // onto a different config or silently replace a route with Aether.
    // A group reference is a position too; one that names no group is dropped,
    // which leaves a plain saved config rather than one tied to the wrong feed.
    for (AppState::CoreConfigEntry& entry : g_app.core_configs)
        if (entry.group < 0 || entry.group >= (int)g_app.core_groups.size()) entry.group = -1;
    for (const auto& entry : g_app.core_configs)
        if (entry.last_test_ms >= -1)
            fcae_core_test::put({AppState::core_backend_id(entry.backend),entry.text},{entry.last_test_ms,{}});
    g_app.refresh_core_listeners();
    g_app.add_log(4, ("[ui] config loaded (" + std::to_string(applied) + " keys): " + path).c_str());
    return true;
}

static bool load_config() {
    std::string path = resolve_config_path_for_load();
    if (!load_config_from(path)) return false;
    // A legacy cfg was loaded: write it to the current location for next time.
    std::string primary = get_config_path();
    if (path != primary && !file_exists(primary)) {
        save_config();
        g_app.add_log(4, ("[ui] migrated config to " + primary).c_str());
    }
    return true;
}

void log_callback(FcaeLogLevel level, const char* message, void* user_data) {
    (void)user_data;
    if (g_app.logging_enabled.load(std::memory_order_relaxed)) {
        // The core stamps each record once and writes that instant to its log
        // file; reuse it here so the Logs page and logs.txt agree.
        g_app.add_log((int)level, message, fcae_log_event_timestamp_ms());
        ui_request_redraw();
    }
}

// GetContentRegionAvail() after an item reports the next line's width, so
// right alignment must be measured from the previous item's end instead.
enum class UiIcon : uint8_t { Info, Refresh, SoundOn, SoundOff, Update };

// ---------------------------------------------------------------------------
// Aurora Glass: design tokens and shared glyphs.
//
// Every new surface and control on Home, Settings, Logs and the navigation
// dock draws from these values so the three pages read as one system. Glyphs
// come from the shared 112 px icon sheet (fcae_icons) and are tinted at draw
// time, which keeps them crisp at every font scale without more rasterisers.
// ---------------------------------------------------------------------------
namespace aurora {

inline ImU32 Ink()     { return IM_COL32(243, 248, 255, 255); }
inline ImU32 Ink2()    { return IM_COL32(159, 178, 206, 255); }
inline ImU32 Ink3()    { return IM_COL32(112, 134, 166, 255); }
inline ImU32 Mint()    { return IM_COL32(94, 234, 212, 255); }
inline ImU32 MintHi()  { return IM_COL32(155, 248, 235, 255); }
inline ImU32 Sky()     { return IM_COL32(125, 211, 252, 255); }
inline ImU32 Violet()  { return IM_COL32(196, 181, 253, 255); }
inline ImU32 Indigo()  { return IM_COL32(129, 140, 248, 255); }
inline ImU32 Rose()    { return IM_COL32(251, 113, 133, 255); }
inline ImU32 Amber()   { return IM_COL32(251, 191, 36, 255); }
inline ImU32 AmberHi() { return IM_COL32(252, 211, 77, 255); }

inline ImU32 Alpha(ImU32 c, int a) {
    const int clamped = std::clamp(a, 0, 255);
    return (c & ~IM_COL32_A_MASK) | ((ImU32)clamped << IM_COL32_A_SHIFT);
}
inline int AlphaOf(ImU32 c) { return (int)((c >> IM_COL32_A_SHIFT) & 0xFFu); }
inline ImU32 Mix(ImU32 a, ImU32 b, float t) { return fcae_paint::Mix(a, b, t); }

} // namespace aurora

enum class AuroraIcon : uint8_t {
    Help, Refresh, SoundOn, SoundOff, Power, Stop, Download, Upload, Ping, Clock,
    Home, Settings, Logs, ChevronDown, ChevronRight, Check, Route, Globe, Shield,
};

static ImTextureID aurora_icon_texture(AuroraIcon icon) {
    const unsigned char* pixels = nullptr;
    int slot = 0;
    switch (icon) {
    case AuroraIcon::Help:         pixels = fcae_icons::kHelp;         slot = kUiAboutIconSlot; break;
    case AuroraIcon::Refresh:      pixels = fcae_icons::kRefresh;      slot = kUiRefreshIconSlot; break;
    case AuroraIcon::SoundOn:      pixels = fcae_icons::kSoundOn;      slot = kUiSoundOnIconSlot; break;
    case AuroraIcon::SoundOff:     pixels = fcae_icons::kSoundOff;     slot = kUiSoundOffIconSlot; break;
    case AuroraIcon::Power:        pixels = fcae_icons::kPower;        slot = kUiPowerIconSlot; break;
    case AuroraIcon::Stop:         pixels = fcae_icons::kSquare;       slot = kUiStopIconSlot; break;
    case AuroraIcon::Download:     pixels = fcae_icons::kDownload;     slot = kUiDownloadIconSlot; break;
    case AuroraIcon::Upload:       pixels = fcae_icons::kUpload;       slot = kUiUploadIconSlot; break;
    case AuroraIcon::Ping:         pixels = fcae_icons::kPulse;        slot = kUiPingIconSlot; break;
    case AuroraIcon::Clock:        pixels = fcae_icons::kClock;        slot = kUiClockIconSlot; break;
    case AuroraIcon::Home:         pixels = fcae_icons::kNavHome;      slot = kUiNavHomeIconSlot; break;
    case AuroraIcon::Settings:     pixels = fcae_icons::kNavSettings;  slot = kUiNavSettingsIconSlot; break;
    case AuroraIcon::Logs:         pixels = fcae_icons::kNavLogs;      slot = kUiNavLogsIconSlot; break;
    case AuroraIcon::ChevronDown:  pixels = fcae_icons::kChevronDown;  slot = kUiChevronDownIconSlot; break;
    case AuroraIcon::ChevronRight: pixels = fcae_icons::kCaretRight;   slot = kUiChevronRightIconSlot; break;
    case AuroraIcon::Check:        pixels = fcae_icons::kCheck;        slot = kUiCheckIconSlot; break;
    case AuroraIcon::Route:        pixels = fcae_icons::kRoute;        slot = kUiRouteIconSlot; break;
    case AuroraIcon::Globe:        pixels = fcae_icons::kGlobe;        slot = kUiGlobeIconSlot; break;
    case AuroraIcon::Shield:       pixels = fcae_icons::kShield;       slot = kUiShieldIconSlot; break;
    }
    if (!pixels) return ImTextureID{};
    return sponsor_texture_update(pixels, fcae_icons::kSize, fcae_icons::kSize, 1, slot);
}

// Draws one glyph from the shared sheet, tinted through the image colour.
// When the backend has not uploaded its textures yet, a small ring keeps the
// control visible rather than leaving a blank spot.
static void aurora_glyph(ImDrawList* draw, AuroraIcon glyph, const ImVec2& center, float size, ImU32 tint) {
    if (!draw || size <= 0.0f) return;
    if (glyph == AuroraIcon::Stop) {
        // The design's stop mark is a filled rounded square (12 units in a
        // 24-unit box, radius 2.5); the baked sheet only has an outlined
        // square, which read as broken at pill size. Draw it directly.
        const float side = size * 0.5f;
        const float half = side * 0.5f;
        draw->AddRectFilled(ImVec2(std::floor(center.x - half), std::floor(center.y - half)),
                            ImVec2(std::floor(center.x - half) + side, std::floor(center.y - half) + side),
                            tint, side * (2.5f / 12.0f));
        return;
    }
    const ImTextureID tex = aurora_icon_texture(glyph);
    if (tex) {
        const float half = size * 0.5f;
        draw->AddImage(tex, ImVec2(center.x - half, center.y - half),
                       ImVec2(center.x + half, center.y + half),
                       ImVec2(0.0f, 0.0f), ImVec2(1.0f, 1.0f), tint);
        return;
    }
    draw->AddCircle(center, size * 0.32f, tint, 16, std::max(1.2f, size * 0.11f));
}

// Defined with the rest of the frosted-panel helpers below; round icon
// buttons use them so their circular fill is real glass.
static bool home_glass_backdrop(ImDrawList* draw, const ImVec2& min, const ImVec2& max, float rounding);
static ImU32 home_panel_fill(bool key_card = false);

// The round icon buttons follow the text: the whole row they sit on scales
// with the font, and a 20 px circle next to 26 px type looked like a speck.
// Every glyph below is expressed in units of this, through `k`, so the icon
// keeps its proportions at any size instead of growing a hollow circle.
static float icon_button_size() {
    return ImGui::GetTextLineHeight() * 1.15f;
}

// Circular glass icon button in the Aurora vocabulary: a quiet translucent
// disc with a hairline rim, turning mint while toggled. The hit target stays
// the full circle, independent of the inset glyph.
static bool round_icon_button(const char* id, UiIcon icon, bool toggled, const char* tooltip,
                              float size = 0.0f, ImU32 frosted_surface = 0) {
    const float kIconButtonSize = size > 0.0f ? size
        : (icon == UiIcon::Info ? std::max(25.0f, icon_button_size()) : icon_button_size());
    const ImVec2 pos = ImGui::GetCursorScreenPos();
    const bool clicked = ImGui::InvisibleButton(id, ImVec2(kIconButtonSize, kIconButtonSize), ImGuiButtonFlags_EnableNav);
    const bool hovered = ImGui::IsItemHovered();
    const bool held = ImGui::IsItemActive();
    if (hovered) ImGui::SetMouseCursor(ImGuiMouseCursor_Hand);
    if (tooltip && *tooltip) UiText::ItemTooltip("%s", tooltip);

    const float cx = pos.x + kIconButtonSize * 0.5f;
    const float cy = pos.y + kIconButtonSize * 0.5f;
    const float radius = kIconButtonSize * 0.5f;
    const ImVec2 center(cx, cy);
    ImDrawList* const draw = ImGui::GetWindowDrawList();

    // Every round icon button borrows the wallpaper's blur while the page is
    // drawn over a picture; a popup's opaque surface (or a build without the
    // picture) leaves it a solid glass dot.
    bool frosted = false;
    if (fcae_paint::FrostedButtons()) {
        if (fcae_paint::BackdropBlurFn fn = fcae_paint::BackdropBlur()) {
            frosted = fn(draw, fcae_paint::Rect(pos, ImVec2(pos.x + kIconButtonSize,
                                                            pos.y + kIconButtonSize)),
                         radius, frosted_surface);
        }
    }
    const int body_a = held ? 30 : (hovered ? 24 : 16);
    if (frosted) {
        draw->AddCircleFilled(center, radius, IM_COL32(255, 255, 255, toggled ? 34 : body_a), 32);
        draw->AddCircleFilled(center, radius, IM_COL32(10, 20, 36, 34), 32);
    } else {
        draw->AddCircleFilled(center, radius, IM_COL32(16, 29, 50, held ? 232 : (hovered ? 220 : 196)), 32);
        draw->AddCircleFilled(center, radius, IM_COL32(255, 255, 255, body_a), 32);
    }
    const int rim_a = toggled ? 128 : (held ? 52 : (hovered ? 42 : 26));
    draw->AddCircle(center, std::max(1.0f, radius - 0.5f),
                    toggled ? IM_COL32(94, 234, 212, rim_a) : IM_COL32(255, 255, 255, rim_a),
                    32, 1.0f);
    if (toggled)
        draw->AddCircleFilled(center, radius * 0.82f, IM_COL32(94, 234, 212, held ? 34 : 26), 24);

    if (ImGui::IsItemFocused() && ImGui::GetIO().NavVisible)
        draw->AddRect(ImVec2(pos.x - 2.0f, pos.y - 2.0f),
                      ImVec2(pos.x + kIconButtonSize + 2.0f, pos.y + kIconButtonSize + 2.0f),
                      IM_COL32(173, 220, 255, 255), radius + 2.0f, 0, 1.2f);

    AuroraIcon glyph = AuroraIcon::Help;
    switch (icon) {
    case UiIcon::Info: glyph = AuroraIcon::Help; break;
    case UiIcon::Refresh: glyph = AuroraIcon::Refresh; break;
    case UiIcon::SoundOn: glyph = AuroraIcon::SoundOn; break;
    case UiIcon::SoundOff: glyph = AuroraIcon::SoundOff; break;
    case UiIcon::Update: glyph = AuroraIcon::Download; break;
    }
    ImU32 fg = toggled ? aurora::MintHi() : aurora::Ink2();
    if (hovered || held) fg = aurora::Ink();
    aurora_glyph(draw, glyph, center, kIconButtonSize * 0.52f, fg);
    return clicked;
}

// Scale through exabytes instead of printing billions of GB in a narrow cell.
void telemetry_format_quantity(char* buf, size_t len, uint64_t value, bool rate) {
    static const char* const units[] = { "B", "KB", "MB", "GB", "TB", "PB", "EB" };
    double scaled = static_cast<double>(value);
    size_t unit = 0;
    while (scaled >= 1024.0 && unit + 1 < sizeof(units) / sizeof(units[0])) {
        scaled /= 1024.0;
        ++unit;
    }
    if (unit == 0)
        snprintf(buf, len, "%llu %s%s", static_cast<unsigned long long>(value), units[unit], rate ? "/s" : "");
    else
        snprintf(buf, len, "%.2f %s%s", scaled, units[unit], rate ? "/s" : "");
}

static void fmt_bytes(char* buf, size_t len, uint64_t b) { telemetry_format_quantity(buf, len, b, false); }
static void fmt_rate(char* buf, size_t len, uint64_t bps) { telemetry_format_quantity(buf, len, bps, true); }

/// Whether a session is running, starting or paused: anything but idle.
static bool session_live() {
    const FcaeState state = (FcaeState)g_app.telem.state;
    return s_tun_paused || (state != FCAE_STATE_DISCONNECTED && state != FCAE_STATE_ERROR);
}

/// Whether the session that is running routes through the TUN device.
/// `g_app.mode` is the mode the next connection starts in and may be changed
/// while this one runs; what this one does was fixed when it started, and the
/// engine reports it. With no session it is the mode the next one would use.
static bool session_is_tun() {
    if (s_tun_paused) return true;
    return session_live() ? g_app.telem.active_mode == FCAE_MODE_TUN : g_app.mode == 1;
}

// The tunnel half of the session control, as one state source for both render
// layers. ui_render.h says why the answer is not read straight from the engine.

// 0 = nothing outstanding, 1 = a pause was asked for, 2 = a resume was asked
// for. The request outlives the press so that the control can show what was
// asked for until the engine (or, on Android, the service) has answered.
static std::atomic<int> s_tun_command{0};
static std::atomic<double> s_tun_command_until{0.0};

static bool tun_paused_reported() {
#if defined(ANDROID)
    return android_ui_paused();
#else
    return fcae_tun_paused();
#endif
}

bool ui_tun_paused() {
    const bool reported = tun_paused_reported();
    const int command = s_tun_command.load(std::memory_order_acquire);
    bool paused = reported;
    if (command != 0) {
        const bool wanted = command == 1;
        // Settled: the engine agrees, or it never will (the session ended, the
        // request failed). Either way the control goes back to the engine's word.
        if (reported == wanted || ui_now_seconds() > s_tun_command_until.load(std::memory_order_acquire)) {
            s_tun_command.store(0, std::memory_order_release);
        } else {
            paused = wanted;
        }
    }
    // The page reads this through the session helpers as well; keep the one
    // copy they read in step with the answer just given.
    s_tun_paused = paused;
    return paused;
}

void ui_tun_set_paused(bool paused) {
    if (tun_paused_reported() == paused) {
        // Already there: drop any request still waiting for an answer that has
        // evidently arrived.
        s_tun_command.store(0, std::memory_order_release);
        ui_request_redraw();
        return;
    }
    s_tun_command.store(paused ? 1 : 2, std::memory_order_release);
    // Android answers through the service's snapshot, which is polled. A
    // request that is never answered must not pin the control to a state the
    // engine does not have.
    s_tun_command_until.store(ui_now_seconds() + 4.0, std::memory_order_release);
    s_telemetry_soon_until = ui_now_seconds() + 3.0;
    ui_request_redraw();
#if defined(ANDROID)
    android_ui_command(paused ? "pause" : "resume");
#else
    std::thread([paused] {
        const FcaeStatus result = paused ? fcae_pause_tun() : fcae_resume_tun();
        if (result != FCAE_OK) {
            // Nothing is outstanding any more: show the engine's state now
            // rather than the requested one until the deadline.
            s_tun_command.store(0, std::memory_order_release);
            g_app.add_log(FCAE_LOG_WARN, fcae_last_error());
        }
        ui_request_redraw();
    }).detach();
#endif
}

bool ui_tun_control_visible() {
    // A paused tunnel can only be started from here, so the control stays.
    if (ui_tun_paused()) return true;
    // From the moment a session with a tunnel starts coming up until it goes
    // down: there is a tunnel to stop the whole time, and once it is stopped
    // there is one to start. While nothing is running there is nothing to
    // stop, so there is no control on screen at all -- the connect button has
    // the whole row, and a placeholder that only says "TUN" is a control
    // pretending to be two.
    //
    // The engine reports the mode of the session it began (begin_session sets
    // it before the first state), so this is the mode of the session that is
    // coming up, not the one the next session would use.
    return session_live() && session_is_tun();
}

/// One proxy listener, the way sing-box configures one: a single switch and the
/// port it answers on, on the same line.
///
/// Every backend used to spell this out itself, with a checkbox named "<backend>
/// SOCKS5 proxy" and then an InputScalar a row or two below, enabled or not.
/// Two different widgets for one idea is what made the settings pages look
/// unlike each other, so they all go through here now. The port field is
/// disabled while the listener is off, because a port for something that is not
/// listening is only ever a way to mis-set it.
///
/// Returns true when the switch was toggled, so a caller that has to restart
/// something can react; the toggle itself is already applied.
static void aurora_draw_switch(ImDrawList* draw, const ImVec2& center_right, bool on, float anim,
                               float hover, float q);
static float aurora_ease(ImGuiID id, float target, float speed);

static bool listener_row(const char* label, bool* enabled, ImU16* port,
                         ImU16 min_port, ImU16 max_port, float width = 0.0f) {
    ImGuiContext& g = *GImGui;
    const float q = std::max(0.5f, g.FontSize / 22.0f);
    const float row_w = width > 0.0f ? width : std::max(1.0f, ImGui::GetContentRegionAvail().x);
    const float row_h = 46.0f * q;
    const ImVec2 p = ImGui::GetCursorScreenPos();
    ImDrawList* const draw = ImGui::GetWindowDrawList();
    ImGui::PushID(label);
    // Row anatomy: label on the left, a compact port field and an Aurora
    // switch on the right. The label ellipsizes, so a phone-width column never
    // pushes the port or the switch off the edge.
    const float sw_w = 50.0f * q;
    const float sw_h = 28.0f * q;
    const ImRect sw_bb(ImVec2(p.x + row_w - sw_w, p.y + (row_h - sw_h) * 0.5f),
                       ImVec2(p.x + row_w, p.y + (row_h + sw_h) * 0.5f));
    const float port_w = std::max(66.0f * q,
        ImGui::CalcTextSize("65535").x + g.Style.FramePadding.x * 2.0f);
    const float port_x = sw_bb.Min.x - 8.0f * q - port_w;
    const float fh = ImGui::GetFrameHeight();
    ImGui::SetCursorScreenPos(ImVec2(port_x, p.y + (row_h - fh) * 0.5f));
    ImGui::BeginDisabled(!*enabled);
    ImGui::PushItemWidth(port_w);
    fcae::InputScalar("##port", ImGuiDataType_U16, port, nullptr, nullptr, "%u");
    ImGui::PopItemWidth();
    ImGui::EndDisabled();
    // Clamp once the field has lost focus, so typing "18" on the way to "1819"
    // is not fought with on every keystroke.
    if (ImGui::IsItemDeactivatedAfterEdit()) {
        if (*port < min_port) *port = min_port;
        if (*port > max_port) *port = max_port;
    }
    const ImGuiID sw_id = ImGui::GetID("##enabled");
    ImGui::SetCursorScreenPos(sw_bb.Min);
    const bool toggle = ImGui::InvisibleButton("##enabled_btn", sw_bb.GetSize(),
                                               ImGuiButtonFlags_EnableNav);
    const bool hov = ImGui::IsItemHovered();
    const bool foc = ImGui::IsItemFocused();
    if (hov) ImGui::SetMouseCursor(ImGuiMouseCursor_Hand);
    if (foc && g.IO.NavVisible)
        draw->AddRect(ImVec2(sw_bb.Min.x - 2.0f, sw_bb.Min.y - 2.0f),
                      ImVec2(sw_bb.Max.x + 2.0f, sw_bb.Max.y + 2.0f),
                      IM_COL32(173, 220, 255, 210), sw_h * 0.5f + 2.0f, 0, 1.2f);
    if (toggle) *enabled = !*enabled;
    const float hover = aurora_ease(sw_id ^ 0x27D4EB2Fu, hov ? 1.0f : 0.0f, 18.0f);
    const float anim = aurora_ease(sw_id ^ 0x85EBCA6Bu, *enabled ? 1.0f : 0.0f, 20.0f);
    aurora_draw_switch(draw, ImVec2(sw_bb.Max.x, p.y + row_h * 0.5f), *enabled, anim, hover, q);
    const float lsize = 14.0f * q;
    const ImVec2 ts = ImGui::GetFont()->CalcTextSizeA(lsize, FLT_MAX, 0.0f, label);
    const float lx = p.x + 4.0f * q;
    const float max_w = std::max(1.0f, port_x - 8.0f * q - lx);
    fcae::detail::DrawDropdownText(draw, ImGui::GetFont(), lsize,
        ImVec2(lx, std::floor(p.y + (row_h - ts.y) * 0.5f)), max_w,
        *enabled ? IM_COL32(240, 247, 255, 255) : IM_COL32(196, 210, 232, 255), label);
    ImGui::SetCursorScreenPos(ImVec2(p.x, p.y + row_h + 2.0f * q));
    ImGui::PopID();
    return toggle;
}

/// The ring alone, centred where the caller says. It reserves nothing, so it
/// can be drawn over a control that is already laid out without moving
/// anything: the connect row used to put the ring on a line of its own under
/// the buttons, and that line pushed the whole page down for as long as a
/// session took to come up or go down, then let it spring back.
///
/// Every part of it follows `radius` -- the dots' size and how many of them
/// there are -- so the caller sizes it from the control it is in and it stays
/// the same ring at any size, instead of the same dozen dots spread thin over
/// a bigger circle.
static void draw_spinner_at(const ImVec2& centre, float radius, float speed) {
    const float t = fcae_paint::AnimationsEnabled() ? (float)ImGui::GetTime() * speed : 0.0f;
    ImDrawList* dl = ImGui::GetWindowDrawList();

    // One arc on a fixed radius, fading from transparent to bright along its
    // length, so it reads as a ring turning in place. The old version varied
    // the radius with the same parameter as the angle, which drew a spiral
    // and made the "ring" look lopsided and off-centre rather than orbiting.
    const float thickness = std::max(2.0f, radius * 0.28f);
    const int   arc_segments = radius > 12.0f ? 20 : 12;
    for (int i = 0; i < arc_segments; i++) {
        const float phase = (float)i / (float)arc_segments;
        const float a = phase * 4.7124f + t;      // three quarters of a turn
        // Alpha ramps up along the arc: the head is solid, the tail fades out.
        const float alpha = 0.15f + 0.85f * phase;
        const ImVec4 col(0.35f + 0.15f * phase, 0.65f + 0.15f * phase, 1.0f, alpha);
        dl->AddCircleFilled(ImVec2(centre.x + cosf(a) * radius, centre.y + sinf(a) * radius),
                            thickness, ImGui::ColorConvertFloat4ToU32(col), 8);
    }
}

void ui_init() {
    s_connection_error_active = s_connection_error_pending = false;
    s_connection_error_last.clear();
    s_connection_error_message.clear();
    {
        std::lock_guard<std::mutex> lock(s_connection_error_queue_mutex);
        s_connection_error_queued.clear();
        s_connection_error_queued_set = false;
    }
    s_runtime_init.store(RuntimeInitState::Starting, std::memory_order_relaxed);
    s_runtime_init_thread = std::thread([] {
        // Settings first: the file parse takes milliseconds and the first
        // paints need nothing else. Once this block finishes it flips
        // s_config_loaded and the UI swaps the splash shell for the real
        // window; runtime initialisation below runs in the background of
        // that first paint and publishes Ready separately.
        if (!load_config()) {
            if (s_config_load_failed) {
                // The file is there but none of it could be applied; don't
                // pretend this was a fresh install.
                set_save_status_error("Couldn't load config (invalid or unreadable)");
                g_app.add_log(1, ("[ui] couldn't load config (invalid or unreadable): "
                                  + resolve_config_path_for_load()).c_str());
            } else if (save_config()) {
                // First run: write defaults next to the executable (or app files on
                // Android). AppState defaults mode = 1, so a fresh install starts in
                // TUN (full-system) mode on every desktop platform; a saved config
                // keeps whatever the user last chose.
                g_app.add_log(4, ("[ui] created default config: " + get_config_path()).c_str());
            }
        }
        fcae_backend_set_log_level(2, (uint32_t)g_app.firefox_log);
        fcae_backend_set_log_level(6, (uint32_t)g_app.urnetwork_log);
        // Data paths stay relative to data_dir() so the folder can move
        // between machines; resolve_data_path() anchors them at use.
        bool migrated = make_portable(g_app.config_path, sizeof(g_app.config_path));
        migrated |= make_portable(g_app.psiphon_data_dir, sizeof(g_app.psiphon_data_dir));
        if (!g_app.psiphon_data_dir[0]) {
            snprintf(g_app.psiphon_data_dir, sizeof(g_app.psiphon_data_dir), "psiphon");
            migrated = true;
        }
        if (migrated) save_config();
        g_app.add_log(4, ("[ui] data folder: " + data_dir()).c_str());
        g_app.add_log(4, ("[ui] settings file: " + get_config_path()).c_str());
        g_app.add_log(4, ("[ui] identity file: " + resolve_data_path(g_app.config_path)).c_str());
        s_config_loaded.store(true, std::memory_order_release);
        ui_request_redraw();   // the first real frame becomes paintable
        // Nothing here needs the parent to be gone: process teardown is
        // independent, and there is no lock either process takes. The wait used
        // to run right here, in front of fcae_init(), so every byte of engine
        // setup was serialised behind a parent that can take its full eight
        // seconds to exit -- most of why an elevated start felt slow. It now
        // runs on its own thread purely to record how long the parent took,
        // and initialisation begins immediately.
        #ifdef _WIN32
        DWORD handoff_pid = 0;
        int argc = 0;
        LPWSTR* argv = CommandLineToArgvW(GetCommandLineW(), &argc);
        if (argv) {
            if (argc >= 3 && std::wcscmp(argv[1], L"--fcae-wait-parent") == 0) {
                wchar_t* end = nullptr;
                unsigned long pid = std::wcstoul(argv[2], &end, 10);
                if (end != argv[2] && *end == L'\0' && pid != 0 && pid != GetCurrentProcessId())
                    handoff_pid = static_cast<DWORD>(pid);
            }
            LocalFree(argv);
        }
        if (handoff_pid) {
            fcae_ui_diagnostic(6, handoff_pid);
            std::thread([handoff_pid] {
                DWORD handoff_result = WAIT_FAILED;
                HANDLE parent = OpenProcess(SYNCHRONIZE, FALSE, handoff_pid);
                if (parent) {
                    handoff_result = WaitForSingleObject(parent, 8000);
                    CloseHandle(parent);
                }
                fcae_ui_diagnostic(7, handoff_result);
            }).detach();
        }
        #endif
        bool runtime_ok = true;
        FcaeInitOptions opt = {};
        opt.struct_size   = sizeof(opt);
        opt.abi_version   = FCAE_ABI_VERSION;
        opt.log_cb        = log_callback;
        opt.state_cb      = nullptr;   // the UI already polls telemetry each frame
        opt.user_data     = nullptr;
        opt.max_log_level = FCAE_LOG_INFO;
#if defined(ANDROID)
        const FcaeStatus init_status = android_ui_initialize_runtime();
#else
        const FcaeStatus init_status = fcae_init(&opt);
#endif
        if (init_status != FCAE_OK) {
            g_app.add_log(FCAE_LOG_ERROR, fcae_last_error());
            runtime_ok = false;
        }
        if (runtime_ok && g_app.mode == 1)
            fcae_ui_diagnostic(0, uint32_t(g_app.tun_engine));

        // Auto-trigger update check once on startup if enabled and the FFI is live.
        if (runtime_ok && g_app.auto_update_check) {
            ui_update_check_async(g_app.check_prereleases);
        }
#if defined(ANDROID)
        if (runtime_ok) android_ui_save_session(false);
#endif
        s_runtime_init.store(
            runtime_ok ? RuntimeInitState::Ready : RuntimeInitState::Failed,
            std::memory_order_release);
        ui_request_redraw();
    });
}

#include "mountain_png.h"

// ---- Background pictures the user added -----------------------------------------
//
// "+ Add image..." in the Background setting opens the system's file picker.
// The picture chosen is copied into data_dir()/backgrounds, so it is still
// there when the original is moved or deleted, and the copies are what the
// setting lists after the built-in choices. Deleting an entry deletes the
// copy, never the file it was made from.

static constexpr size_t kMaxBackgroundImages = 16;
static constexpr size_t kMaxBackgroundFile = 64u * 1024u * 1024u;
// The longer side a picture is drawn from. A window is rarely wider, and a
// phone photo is several times this.
#if defined(ANDROID) || defined(FCAE_IOS)
static constexpr uint32_t kBackgroundMaxSide = 1600;
#else
static constexpr uint32_t kBackgroundMaxSide = 2560;
#endif

/// What the last add or delete has to say, shown under the setting.
static std::string s_background_note;

static void background_note(const char* text) {
    s_background_note = text;
    g_app.add_log(FCAE_LOG_WARN, (std::string("[ui] background: ") + text).c_str());
    ui_request_redraw();
}

static bool background_read_file(const std::string& path, std::vector<uint8_t>& bytes) {
    bytes.clear();
    FILE* f = open_cfg(path, "rb");
    if (!f) return false;
    std::vector<uint8_t> chunk(64 * 1024);
    bool ok = true;
    for (;;) {
        const size_t n = fread(chunk.data(), 1, chunk.size(), f);
        if (n == 0) break;
        if (bytes.size() + n > kMaxBackgroundFile) {
            ok = false;
            break;
        }
        bytes.insert(bytes.end(), chunk.begin(), chunk.begin() + (ptrdiff_t)n);
    }
    if (ferror(f)) ok = false;
    fclose(f);
    return ok && !bytes.empty();
}

static void background_delete_file(const std::string& path) {
#if defined(_WIN32)
    _wremove(widen(path).c_str());
#else
    remove(path.c_str());
#endif
}

static bool background_is_saved(const std::string& name) {
    return std::find(g_app.background_images.begin(), g_app.background_images.end(), name)
        != g_app.background_images.end();
}

/// Whether the picture drawn is one the user added.
static bool background_custom_active() {
    return strcmp(g_app.background_mode, "image") == 0 && background_is_saved(g_app.background_image);
}

/// The chosen picture's pixels. `generation` is what tells the renderer that
/// the pixels in the background's texture changed; 1 is the built-in picture's.
struct CustomBackground {
    std::string name;
    std::vector<uint8_t> rgba;
    int w = 0;
    int h = 0;
    uint64_t generation = 1;
    bool tried = false;
};
static CustomBackground s_custom_background;

/// Drop the decoded picture: another one is chosen, or none of them is.
static void background_forget_pixels() {
    s_custom_background.name.clear();
    std::vector<uint8_t>().swap(s_custom_background.rgba);
    s_custom_background.w = s_custom_background.h = 0;
    s_custom_background.tried = false;
}

/// Decode the chosen picture when the choice changed. A picture that cannot be
/// read is tried once, not on every frame.
static bool background_load_pixels() {
    CustomBackground& bg = s_custom_background;
    // A selection that could not be read is tried once, not on every frame.
    if (bg.name == g_app.background_image && bg.tried) return !bg.rgba.empty();
    background_forget_pixels();
    bg.name = g_app.background_image;
    bg.tried = true;
    std::vector<uint8_t> bytes;
    if (background_read_file(join_path(background_dir(), bg.name.c_str()), bytes)) {
        uint32_t w = 0, h = 0;
        const uint32_t size = fcae_decode_image_rgba(bytes.data(), (uint32_t)bytes.size(),
            kBackgroundMaxSide, nullptr, 0, &w, &h);
        if (size && w && h && w <= kBackgroundMaxSide && h <= kBackgroundMaxSide &&
            static_cast<uint64_t>(w) * h * 4 == size) {
            bg.rgba.resize(size);
            uint32_t aw = 0, ah = 0;
            if (fcae_decode_image_rgba(bytes.data(), (uint32_t)bytes.size(), kBackgroundMaxSide,
                    bg.rgba.data(), size, &aw, &ah) == size && aw == w && ah == h) {
                bg.w = (int)w;
                bg.h = (int)h;
                ++bg.generation;
            } else {
                std::vector<uint8_t>().swap(bg.rgba);
            }
        }
    }
    if (bg.rgba.empty())
        g_app.add_log(FCAE_LOG_WARN, ("[ui] background: " + bg.name
            + " could not be loaded; the built-in picture is shown").c_str());
    return !bg.rgba.empty();
}

/// What a picked file is saved as: its own name, reduced to what every file
/// system and the UI font can spell, and told apart from the ones already saved.
static std::string background_new_name(const std::string& source) {
    const size_t slash = source.find_last_of("/\\");
    std::string stem = slash == std::string::npos ? source : source.substr(slash + 1);
    std::string extension;
    const size_t dot = stem.find_last_of('.');
    if (dot != std::string::npos && dot > 0 && stem.size() - dot <= 6) {
        for (size_t i = dot + 1; i < stem.size(); ++i) {
            const unsigned char c = (unsigned char)stem[i];
            if (c < 0x80 && std::isalnum(c)) extension.push_back((char)std::tolower(c));
        }
        if (!extension.empty()) extension.insert(extension.begin(), '.');
        stem.erase(dot);
    }
    std::string plain;
    for (unsigned char c : stem) {
        const bool keep = (c < 0x80 && std::isalnum(c)) || c == '-' || c == '.' || c == ' ' || c == '(' || c == ')';
        if (keep) plain.push_back((char)c);
        else if (plain.empty() || plain.back() != '_') plain.push_back('_');
    }
    while (!plain.empty() && (plain.back() == '_' || plain.back() == ' ' || plain.back() == '.')) plain.pop_back();
    size_t first = 0;
    while (first < plain.size() && (plain[first] == '_' || plain[first] == ' ' || plain[first] == '.')) ++first;
    plain.erase(0, first);
    if (plain.empty()) plain = "image";
    if (plain.size() > 40) plain.resize(40);
    const auto taken = [](const std::string& name) {
        for (const std::string& saved : g_app.background_images) {
            if (saved.size() == name.size()
                && std::equal(saved.begin(), saved.end(), name.begin(), [](char a, char b) {
                       return std::tolower((unsigned char)a) == std::tolower((unsigned char)b);
                   }))
                return true;
        }
        return file_exists(join_path(background_dir(), name.c_str()));
    };
    std::string name = plain + extension;
    for (unsigned suffix = 2; taken(name) && suffix < 10000; ++suffix)
        name = plain + "-" + std::to_string(suffix) + extension;
    return name;
}

/// Copy the picture at `source` into the backgrounds folder and draw it.
static void background_add_image(const std::string& source) {
    std::vector<uint8_t> bytes;
    if (!background_read_file(source, bytes)) {
        background_note("That file could not be read, or it is larger than 64 MB.");
        return;
    }
    uint32_t w = 0, h = 0;
    if (!fcae_decode_image_rgba(bytes.data(), (uint32_t)bytes.size(), kBackgroundMaxSide, nullptr, 0, &w, &h)) {
        background_note("That file is not a PNG, JPEG, WebP, GIF or BMP image.");
        return;
    }
    if (g_app.background_images.size() >= kMaxBackgroundImages) {
        background_note("The list holds 16 pictures. Delete one to add another.");
        return;
    }
    const std::string dir = background_dir();
    const std::string name = background_new_name(source);
    const std::string path = join_path(dir, name.c_str());
    bool saved = make_dir(dir, false);
    if (saved) {
        FILE* f = open_cfg(path, "wb");
        saved = f && fwrite(bytes.data(), 1, bytes.size(), f) == bytes.size();
        if (f && fclose(f) != 0) saved = false;
        if (!saved) background_delete_file(path);
    }
    if (!saved) {
        background_note("The picture could not be saved in the app's folder.");
        return;
    }
    background_forget_pixels();
    g_app.background_images.push_back(name);
    g_app.background_image = name;
    snprintf(g_app.background_mode, sizeof(g_app.background_mode), "image");
    s_background_note.clear();
    save_config();
    ui_request_redraw();
}

/// Delete a picture the user added. The built-in one takes its place when it
/// was the one drawn.
static void background_remove_image(size_t index) {
    if (index >= g_app.background_images.size()) return;
    const std::string name = g_app.background_images[index];
    background_delete_file(join_path(background_dir(), name.c_str()));
    g_app.background_images.erase(g_app.background_images.begin() + (ptrdiff_t)index);
    if (g_app.background_image == name) {
        g_app.background_image.clear();
        if (strcmp(g_app.background_mode, "image") == 0)
            snprintf(g_app.background_mode, sizeof(g_app.background_mode), "mountain");
    }
    background_forget_pixels();
    s_background_note.clear();
    save_config();
    ui_request_redraw();
}

// ---- The system's file picker ---------------------------------------------------

static std::mutex s_background_pick_mutex;
static std::string s_background_picked;
static bool s_background_pick_ready = false;
#if !defined(__APPLE__) && !defined(ANDROID)
// Set while this process runs the dialog itself: one at a time.
static std::atomic<bool> s_background_picking{false};
#endif

static void background_pick_request(bool from_files = false);

void ui_background_image_picked(const char* path) {
    {
        std::lock_guard<std::mutex> lock(s_background_pick_mutex);
        s_background_picked = path ? path : "";
        s_background_pick_ready = true;
    }
    ui_request_redraw();
}

/// Take in what the picker answered. Called on the UI thread, once a frame.
static void background_pick_poll() {
    std::string path;
    {
        std::lock_guard<std::mutex> lock(s_background_pick_mutex);
        if (!s_background_pick_ready) return;
        s_background_pick_ready = false;
        path.swap(s_background_picked);
    }
    if (path.empty()) {
#if !defined(_WIN32) && !defined(__APPLE__) && !defined(ANDROID)
        background_note("No file dialog could be opened. Install zenity or kdialog.");
#else
        background_note("The picture could not be opened.");
#endif
        return;
    }
    background_add_image(path);
}


#if !defined(_WIN32) && !defined(__APPLE__) && !defined(ANDROID)
/// Run a desktop's own file dialog and read the path it prints. Returns its
/// exit status: 0 with a path, 1 when the user cancelled, 127 when the program
/// is not installed. The arguments are passed as they are, never through a
/// shell.
static int background_run_dialog(const char* const* argv, std::string& chosen) {
    chosen.clear();
    int out[2];
    if (pipe(out) != 0) return -1;
    const pid_t pid = fork();
    if (pid < 0) {
        close(out[0]);
        close(out[1]);
        return -1;
    }
    if (pid == 0) {
        dup2(out[1], STDOUT_FILENO);
        close(out[0]);
        close(out[1]);
        const int devnull = open("/dev/null", O_WRONLY);
        if (devnull >= 0) {
            dup2(devnull, STDERR_FILENO);
            close(devnull);
        }
        execvp(argv[0], const_cast<char* const*>(argv));
        _exit(127);
    }
    close(out[1]);
    char buffer[1024];
    for (;;) {
        const ssize_t n = read(out[0], buffer, sizeof(buffer));
        if (n > 0) {
            if (chosen.size() < 8192) chosen.append(buffer, (size_t)n);
        } else if (n == 0 || errno != EINTR) {
            break;
        }
    }
    close(out[0]);
    int status = 0;
    while (waitpid(pid, &status, 0) < 0 && errno == EINTR) {}
    while (!chosen.empty() && (chosen.back() == '\n' || chosen.back() == '\r')) chosen.pop_back();
    return WIFEXITED(status) ? WEXITSTATUS(status) : -1;
}
#endif

/// Open the system's picker for one image. It answers through
/// ui_background_image_picked(); the UI keeps drawing meanwhile. `from_files`
/// matters on iOS alone, where Photos and Files are two pickers.
static void background_pick_request(bool from_files) {
    (void)from_files;
#if defined(FCAE_IOS)
    ios_pick_background_image(from_files);
#elif defined(ANDROID)
    // The activity opens the system's document picker and copies the choice
    // somewhere this side can read: a picked document is a stream, not a path.
    android_ui_command("backgroundImage");
#elif defined(__APPLE__)
    mac_pick_background_image();
#else
    if (s_background_picking.exchange(true)) return;
#if defined(_WIN32)
    // On a thread of its own: the dialog runs a message loop, and this window's
    // procedure paints from inside one. The owner makes it modal to the window.
    const HWND owner = reinterpret_cast<HWND>(s_ui_window.load());
    std::thread([owner] {
        std::vector<wchar_t> file(32768, L'\0');
        OPENFILENAMEW dialog = {};
        dialog.lStructSize = sizeof(dialog);
        dialog.hwndOwner = owner;
        dialog.lpstrFilter = L"Images (*.png;*.jpg;*.jpeg;*.webp;*.gif;*.bmp)\0"
                             L"*.png;*.jpg;*.jpeg;*.webp;*.gif;*.bmp\0"
                             L"All files (*.*)\0*.*\0";
        dialog.lpstrFile = file.data();
        dialog.nMaxFile = (DWORD)file.size();
        dialog.lpstrTitle = L"Choose a background image";
        dialog.Flags = OFN_EXPLORER | OFN_FILEMUSTEXIST | OFN_PATHMUSTEXIST | OFN_HIDEREADONLY
            | OFN_NOCHANGEDIR;
        if (GetOpenFileNameW(&dialog)) ui_background_image_picked(narrow(file.data()).c_str());
        s_background_picking.store(false);
    }).detach();
#else
    // GTK desktops ship zenity and KDE ships kdialog: each is that desktop's
    // own file dialog.
    std::thread([] {
        const std::string home = home_dir();
        const char* const zenity[] = {
            "zenity", "--file-selection", "--title=Choose a background image",
            "--file-filter=Images | *.png *.jpg *.jpeg *.webp *.gif *.bmp *.PNG *.JPG *.JPEG *.WEBP *.GIF *.BMP",
            "--file-filter=All files | *", nullptr,
        };
        const char* const kdialog[] = {
            "kdialog", "--title", "Choose a background image", "--getopenfilename",
            home.empty() ? "." : home.c_str(),
            "Images (*.png *.jpg *.jpeg *.webp *.gif *.bmp)", nullptr,
        };
        std::string chosen;
        int status = background_run_dialog(zenity, chosen);
        if (status == 127) status = background_run_dialog(kdialog, chosen);
        if (status == 0 && !chosen.empty()) ui_background_image_picked(chosen.c_str());
        else if (status == 127 || status < 0) ui_background_image_picked("");
        s_background_picking.store(false);
    }).detach();
#endif
#endif
}

// The blurred copy of the wallpaper the glass panels draw behind themselves.
//
// ImGui cannot sample the framebuffer it is drawing over, and the wallpaper is
// a still picture, so the frosted layer is the picture's own blur: an
// area-downsampled, separable-Gaussian thumbnail built once per picture and
// magnified bilinearly by the GPU. `uv0`/`uv1`/`display` record the cover
// mapping the wallpaper was drawn with, so a panel's rectangle picks the exact
// slice of the picture that sits behind it.
struct BackdropBlurState {
    ImTextureID texture = 0;
    ImTextureID sharp_texture = 0;
    ImVec2 uv0{};
    ImVec2 uv1{};
    ImVec2 display{};
    bool ready = false;
    // CPU-side frosted thumbnail. Kept across frames: rebuilt only when the
    // picture, its source size or the cover scale (window size) changes.
    std::vector<uint8_t> thumb;
    int thumb_w = 0;
    int thumb_h = 0;
    int source_w = 0;
    int source_h = 0;
    int sigma_key = 0;
    uint64_t thumb_generation = 0;
};
static BackdropBlurState s_backdrop_blur;

// Stable mix of every input the thumbnail depends on, so the host uploads it
// again on a window resize even though the picture's generation is unchanged.
static uint64_t backdrop_blur_upload_key(uint64_t generation, int sw, int sh, int sigma_key) {
    uint64_t h = generation + 0x9E3779B97F4A7C15ull;
    h ^= (uint64_t)(uint32_t)sw << 32 | (uint32_t)sh;
    h *= 0xBF58476D1CE4E5B9ull;
    h ^= (uint64_t)(uint32_t)sigma_key;
    h ^= h >> 27;
    h *= 0x94D049BB133111EBull;
    h ^= h >> 31;
    return h;
}

static bool backdrop_blur_ensure(const std::vector<uint8_t>& rgba, int w, int h, uint64_t generation) {
    BackdropBlurState& b = s_backdrop_blur;
    b.ready = false;
    if (rgba.empty() || w <= 0 || h <= 0) return false;
    // About 192 px on the long side: the tile is magnified to the window by the
    // wallpaper's cover scale, so the Gaussian runs in thumbnail pixels.
    constexpr int kThumbLongSide = 192;
    const int long_side = std::max(w, h);
    const int sw = std::max(1, (w * kThumbLongSide + long_side / 2) / long_side);
    const int sh = std::max(1, (h * kThumbLongSide + long_side / 2) / long_side);
    // 22 dp on screen, whatever the window size (matching the stylesheet's
    // backdrop-filter radius): cover maps thumbnail pixels to screen points.
    const float cover = std::max(b.display.x / (float)sw, b.display.y / (float)sh);
    const float raw_sigma = cover > 0.0f ? 22.0f / cover : 3.0f;
    // Half-pixel steps: a resize drag does not rebuild on every pixel, and the
    // blur stays uniform across the window.
    const int sigma_key = std::clamp((int)std::lround(raw_sigma * 2.0f), 2, 20);
    const bool cached = !b.thumb.empty() && b.thumb_generation == generation
                        && b.source_w == w && b.source_h == h && b.thumb_w == sw
                        && b.thumb_h == sh && b.sigma_key == sigma_key;
    if (!cached) {
        const float sigma = sigma_key * 0.5f;
        std::vector<float> px((size_t)sw * sh * 4, 0.0f);
        for (int y = 0; y < sh; ++y) {
            const int y0 = y * h / sh, y1 = std::max(y0 + 1, (y + 1) * h / sh);
            for (int x = 0; x < sw; ++x) {
                const int x0 = x * w / sw, x1 = std::max(x0 + 1, (x + 1) * w / sw);
                float sum[4] = { 0.0f, 0.0f, 0.0f, 0.0f };
                int count = 0;
                for (int yy = y0; yy < y1; ++yy) {
                    for (int xx = x0; xx < x1; ++xx) {
                        const uint8_t* s = &rgba[((size_t)yy * w + xx) * 4];
                        for (int c = 0; c < 4; ++c) sum[c] += (float)s[c];
                        ++count;
                    }
                }
                float* d = &px[((size_t)y * sw + x) * 4];
                for (int c = 0; c < 4; ++c) d[c] = count ? sum[c] / (float)count : 0.0f;
            }
        }
        const int radius = (int)std::ceil(3.0f * sigma);
        std::vector<float> weight((size_t)2 * radius + 1);
        float total = 0.0f;
        for (int i = -radius; i <= radius; ++i) {
            weight[(size_t)(i + radius)] = std::exp(-(float)(i * i) / (2.0f * sigma * sigma));
            total += weight[(size_t)(i + radius)];
        }
        std::vector<float> tmp(px.size(), 0.0f);
        for (int y = 0; y < sh; ++y) {
            for (int x = 0; x < sw; ++x) {
                for (int c = 0; c < 4; ++c) {
                    float acc = 0.0f;
                    for (int i = -radius; i <= radius; ++i) {
                        const int sx = std::min(sw - 1, std::max(0, x + i));
                        acc += px[((size_t)y * sw + sx) * 4 + c] * weight[(size_t)(i + radius)];
                    }
                    tmp[((size_t)y * sw + x) * 4 + c] = acc / total;
                }
            }
        }
        for (int y = 0; y < sh; ++y) {
            for (int x = 0; x < sw; ++x) {
                for (int c = 0; c < 4; ++c) {
                    float acc = 0.0f;
                    for (int i = -radius; i <= radius; ++i) {
                        const int sy = std::min(sh - 1, std::max(0, y + i));
                        acc += tmp[((size_t)sy * sw + x) * 4 + c] * weight[(size_t)(i + radius)];
                    }
                    const float v = acc / total;
                    px[((size_t)y * sw + x) * 4 + c] = v < 0.0f ? 0.0f : (v > 255.0f ? 255.0f : v);
                }
            }
        }
        b.thumb.resize(px.size());
        for (size_t i = 0; i < px.size(); ++i) b.thumb[i] = (uint8_t)(px[i] + 0.5f);
        b.thumb_w = sw;
        b.thumb_h = sh;
        b.source_w = w;
        b.source_h = h;
        b.sigma_key = sigma_key;
        b.thumb_generation = generation;
    }
    const ImTextureID tex = sponsor_texture_update(
        b.thumb.data(), sw, sh, backdrop_blur_upload_key(generation, sw, sh, sigma_key),
        kUiBlurredBackdropSlot);
    if (!tex) return false;
    b.texture = tex;
    b.ready = true;
    return true;
}

/// The frosted slice of the wallpaper behind a rounded panel: the sharp
/// picture, the blurred copy blended over it by the blur-opacity setting, then
/// the darkness scrim the wallpaper itself carries. The caller paints its
/// translucent glass fill over this. Does nothing when no wallpaper is drawn.
static bool home_glass_backdrop(ImDrawList* draw, const ImVec2& min, const ImVec2& max, float rounding) {
    if (!draw) return false;
    const BackdropBlurState& b = s_backdrop_blur;
    if (b.display.x <= 0.0f || b.display.y <= 0.0f) return false;
    const bool have_sharp = b.sharp_texture != 0;
    const bool have_blur = g_app.ui_blur && b.ready && b.texture != 0;
    if (!have_sharp && !have_blur) return false;
    const float ux = (b.uv1.x - b.uv0.x) / b.display.x;
    const float uy = (b.uv1.y - b.uv0.y) / b.display.y;
    const ImVec2 a(std::clamp(b.uv0.x + min.x * ux, b.uv0.x, b.uv1.x),
                   std::clamp(b.uv0.y + min.y * uy, b.uv0.y, b.uv1.y));
    const ImVec2 c(std::clamp(b.uv0.x + max.x * ux, b.uv0.x, b.uv1.x),
                   std::clamp(b.uv0.y + max.y * uy, b.uv0.y, b.uv1.y));
    if (have_sharp)
        draw->AddImageRounded(b.sharp_texture, min, max, a, c, IM_COL32_WHITE, rounding);
    if (have_blur) {
        const int opacity = std::clamp(g_app.ui_blur_opacity, 0, 100);
        if (opacity > 0) {
            const int alpha = have_sharp ? (opacity * 255 + 50) / 100 : 255;
            draw->AddImageRounded(b.texture, min, max, a, c,
                                  IM_COL32(255, 255, 255, alpha), rounding);
        }
    }
    const int dim = std::clamp(g_app.background_dim, 0, 100);
    if (dim > 0)
        draw->AddRectFilled(min, max, IM_COL32(0, 0, 0, (dim * 255 + 50) / 100), rounding);
    return true;
}

/// One corner radius for every glass card and pane, so Home, Settings, Logs,
/// the shop panel and the dock share the same silhouette.
static float ui_glass_radius() {
    return std::clamp(std::floor(ImGui::GetTextLineHeight() * 1.02f), 12.0f, 30.0f);
}

/// The navy glass tint every panel and control shares: UI surface opacity
/// scaled down, floored for legibility, and 58 % for cards that hold live
/// readings. Transparent enough that the blurred wallpaper stays visible.
static ImU32 home_panel_fill(bool key_card) {
    const int surface_alpha = std::max(18,
        (std::clamp(g_app.ui_background_opacity, 0, 100) * 86 + 50) / 100);
    const int alpha = (std::max(surface_alpha, key_card ? 58 : 0) * 255 + 50) / 100;
    return IM_COL32(10, 22, 42, alpha);
}

/// Backdrop painter installed for fcae_paint buttons: the blurred wallpaper
/// slice, plus the tint of the glass card the button sits on when one is
/// given. A button straight on the wallpaper keeps just the blur and lays its
/// own translucent body over it; a button on a
/// card restores the card's tint first so the area is not a brighter patch of
/// sky. Popups and modal dialogs have their own opaque surfaces, so buttons
/// there keep their solid bodies: painting the wallpaper over a dialog would
/// erase the dialog.
static bool home_frosted_button_backdrop(ImDrawList* draw, const fcae_paint::Rect& r,
                                         float rounding, ImU32 surface_tint) {
    if (!draw) return false;
    for (ImGuiWindow* w = ImGui::GetCurrentWindow(); w; w = w->ParentWindow) {
        if (w->Flags & (ImGuiWindowFlags_Popup | ImGuiWindowFlags_Modal)) return false;
    }
    if (!home_glass_backdrop(draw, r.Min, r.Max, rounding)) return false;
    const ImU32 tint = surface_tint ? surface_tint : fcae_paint::BackdropTint();
    if (tint)
        draw->AddRectFilled(r.Min, r.Max, tint, rounding);
    return true;
}

/// `rgba` over the whole window: scaled to cover it, cropped around its centre.
static bool draw_background_picture(const ImGuiIO& io, const std::vector<uint8_t>& rgba, int w, int h,
                                    uint64_t generation) {
    if (rgba.empty() || w <= 0 || h <= 0 || io.DisplaySize.x <= 0.0f || io.DisplaySize.y <= 0.0f)
        return false;
    const ImTextureID tex = sponsor_texture_update(rgba.data(), w, h, generation, 3);
    if (!tex) return false;
    const float view_aspect = io.DisplaySize.x / io.DisplaySize.y;
    const float img_aspect = (float)w / (float)h;
    ImVec2 uv0(0.0f, 0.0f), uv1(1.0f, 1.0f);
    if (view_aspect > img_aspect) {
        const float h_frac = img_aspect / view_aspect;
        uv0.y = 0.5f - 0.5f * h_frac;
        uv1.y = 0.5f + 0.5f * h_frac;
    } else if (view_aspect < img_aspect) {
        const float w_frac = view_aspect / img_aspect;
        uv0.x = 0.5f - 0.5f * w_frac;
        uv1.x = 0.5f + 0.5f * w_frac;
    }
    ImGui::GetBackgroundDrawList()->AddImage(tex, ImVec2(0.0f, 0.0f), io.DisplaySize, uv0, uv1);
    s_backdrop_blur.sharp_texture = tex;
    s_backdrop_blur.uv0 = uv0;
    s_backdrop_blur.uv1 = uv1;
    s_backdrop_blur.display = io.DisplaySize;
    const bool want_blur = g_app.ui_blur && g_app.ui_blur_opacity > 0;
    s_backdrop_blur.ready = want_blur && backdrop_blur_ensure(rgba, w, h, generation);
    // A black scrim over the image implements the independent darkness setting.
    const int dim = std::clamp(g_app.background_dim, 0, 100);
    if (dim > 0) {
        const float a = (float)dim / 100.0f;
        ImGui::GetBackgroundDrawList()->AddRectFilled(ImVec2(0.0f, 0.0f), io.DisplaySize,
            IM_COL32(0, 0, 0, (int)(a * 255.0f)));
    }
    return true;
}

static std::vector<uint8_t> s_mountain_rgba;
static int s_mountain_w = 0;
static int s_mountain_h = 0;
static bool s_mountain_tried = false;

/// The built-in picture is decoded again on return after a hide/suspend.
static void mountain_forget_pixels() {
    std::vector<uint8_t>().swap(s_mountain_rgba);
    s_mountain_tried = false;
    s_mountain_w = s_mountain_h = 0;
}

/// Draw the background the setting names: the built-in picture, one the user
/// added, or nothing. Returns whether a picture is behind the window.
static bool draw_mountain_background(const ImGuiIO& io) {
    // Until this frame's picture (if any) refreshes it, panels draw no frost
    // and have no sharp slice to fall back to.
    s_backdrop_blur.ready = false;
    s_backdrop_blur.sharp_texture = 0;
    if (background_custom_active()) {
        if (background_load_pixels())
            return draw_background_picture(io, s_custom_background.rgba, s_custom_background.w,
                s_custom_background.h, s_custom_background.generation);
        // The file is gone or unreadable: the built-in picture, not nothing.
    } else {
        if (!s_custom_background.name.empty()) background_forget_pixels();
        if (strcmp(g_app.background_mode, "none") == 0) return false;
    }
    if (!s_mountain_tried) {
        s_mountain_tried = true;
        uint32_t w = 0, h = 0;
        const uint32_t size = fcae_decode_png_rgba(kMountainPng, kMountainPngSize, nullptr, 0, &w, &h);
        if (size && size <= 32 * 1024 * 1024 && w && h && (uint64_t)w * h * 4 == size) {
            s_mountain_rgba.resize(size);
            uint32_t aw = 0, ah = 0;
            if (fcae_decode_png_rgba(kMountainPng, kMountainPngSize, s_mountain_rgba.data(), size, &aw, &ah) == size) {
                s_mountain_w = (int)w;
                s_mountain_h = (int)h;
            } else {
                s_mountain_rgba.clear();
            }
        }
    }
    return draw_background_picture(io, s_mountain_rgba, s_mountain_w, s_mountain_h, 1);
}

static void render_startup_shell(bool failed) {
    const ImGuiIO& io = ImGui::GetIO();
    const bool has_bg = draw_mountain_background(io);
    if (has_bg) ImGui::PushStyleColor(ImGuiCol_WindowBg, ImVec4(0.06f, 0.08f, 0.12f, 0.55f));
    ImGui::SetNextWindowPos(ImVec2(0, 0), ImGuiCond_Always);
    ImGui::SetNextWindowSize(io.DisplaySize, ImGuiCond_Always);
    ImGui::Begin("##FCAE", nullptr,
        ImGuiWindowFlags_NoTitleBar | ImGuiWindowFlags_NoResize |
        ImGuiWindowFlags_NoMove | ImGuiWindowFlags_NoCollapse);
    if (has_bg) ImGui::PopStyleColor();
    ImGui::Text("FCAE VPN");
    ImGui::SameLine();
    ImGui::TextDisabled("%s  |  %s", fcae_display_version(),
                        build_is_prerelease() ? "pre-release" : "release");
    ImGui::Spacing();
    ImGui::TextColored(failed ? ImVec4(0.9f, 0.25f, 0.25f, 1.0f)
                              : ImVec4(0.55f, 0.58f, 0.65f, 1.0f),
                       failed ? "INITIALIZATION FAILED" : "INITIALIZING...");
    ImGui::BeginDisabled();
    fcae::Button("CONNECT", ImVec2(140, 34));
    ImGui::EndDisabled();
    ImGui::End();
}

void ui_frame() {
    const ImGuiIO& io = ImGui::GetIO();
    fcae_paint::SetSurfaceOpacity(g_app.ui_background_opacity);
    // An elevation hand-off is armed on a worker and has to be finished on this
    // thread. This is the only place that keeps running: the old single call
    // site was inside the CONNECT click handler, one instant after arming the
    // flag, so at the moment it ran the flag was still clear and the check
    // never fired again -- the relaunched elevated instance appeared while this
    // one went on living, which is the second window behind it.
    ui_handoff_tick();
    ui_core_import_tick();
    background_pick_poll();

    // The user's text scale, applied every frame. Font size is not baked at
    // init in this ImGui: the base size is multiplied by the scale factors
    // each frame and glyphs are rasterised per size on demand, so this is a
    // live setting, not a restart-to-apply one. FontSizeBase itself is left
    // alone -- ImGui resolves it from the loaded font on the first frame --
    // and per-monitor DPI stays the host's business (style.FontScaleDpi), so
    // the two factors never compound.
    {
        ImGuiStyle& style = ImGui::GetStyle();
        float user_scale = (float)g_app.ui_scale_percent / 100.0f;
        if (user_scale < 0.75f) user_scale = 0.75f;
        if (user_scale > 2.50f) user_scale = 2.50f;
        if (style.FontScaleMain != user_scale) style.FontScaleMain = user_scale;
    }

    // Consume the request before drawing so a request arriving during this
    // frame (including initialization completing) remains pending.
    g_app.redraw_requested.exchange(false);
    s_anim_requested_this_frame.store(false, std::memory_order_relaxed);
    s_frame_painting.store(true, std::memory_order_relaxed);
    const auto finish_paint = [&]() {
        const double painted_at = ui_now_seconds();
        s_text_input_active = ImGui::GetIO().WantTextInput;
        s_next_caret_frame_at = painted_at + 0.5;
        s_last_paint_at = painted_at;
        s_anim_frame_requested.store(
            s_anim_requested_this_frame.load(std::memory_order_relaxed),
            std::memory_order_relaxed);
        s_frame_painting.store(false, std::memory_order_relaxed);
    };

    const RuntimeInitState init = s_runtime_init.load(std::memory_order_acquire);
    if (!s_config_loaded.load()) {
        // Settings parse only: this phase lasts a frame or two.
        render_startup_shell(false);
        s_busy_anim = false;
        finish_paint();
        return;
    }
    if (init == RuntimeInitState::Failed) {
        render_startup_shell(true);
        s_busy_anim = false;
        finish_paint();
        return;
    }

    // The real UI from the first frame; engine-dependent actions gate
    // themselves on Ready inside render_ui() instead of blocking everything
    // behind the INITIALIZING shell.
    const bool has_background = draw_mountain_background(io);
    if (has_background) {
        ImGui::PushStyleColor(ImGuiCol_WindowBg, ImVec4(0, 0, 0, 0));
        ImGui::PushStyleColor(ImGuiCol_ChildBg, ImVec4(0.0f, 0.0f, 0.0f, 0.0f));
        ImGui::PushStyleColor(ImGuiCol_TitleBg, ImVec4(0.06f, 0.08f, 0.12f, 0.62f));
        ImGui::PushStyleColor(ImGuiCol_TitleBgActive, ImVec4(0.08f, 0.10f, 0.16f, 0.68f));
        ImGui::PushStyleColor(ImGuiCol_TitleBgCollapsed, ImVec4(0.06f, 0.08f, 0.12f, 0.52f));
    }
    // Popups and modals are opaque whatever the background-opacity setting says.
    // The setting is about how much of the window's picture shows through the
    // page; a dialog whose own surface fades with it lets the page's text show
    // through the dialog's text. The other modal scopes set alpha 1.0 too.
    ImGui::PushStyleColor(ImGuiCol_PopupBg, ImVec4(17.0f/255, 22.0f/255, 33.0f/255, 1.0f));
    // Every FCAE button, icon button, combo and button-shaped pill borrows
    // the wallpaper's blurred slice while the page is drawn over a picture.
    // The painter itself declines inside popups, which have opaque surfaces.
    fcae_paint::BackdropBlur() = home_frosted_button_backdrop;
    fcae_paint::FrostedButtons() = has_background;
    fcae_paint::AnimationsEnabled() = g_app.ui_animations;
    render_ui();
    fcae_paint::AnimationsEnabled() = true;
    fcae_paint::BackdropTint() = 0;
    fcae_paint::FrostedButtons() = false;
    fcae_paint::BackdropBlur() = nullptr;
    ImGui::PopStyleColor();
    if (has_background) ImGui::PopStyleColor(5);

    // The connect/scan spinner keeps requesting frames while it moves; every
    // other repaint is gated on content changes in ui_should_render().
    const int st = g_app.ffi_state.load();
    s_busy_anim = g_app.start_busy.load()
               || st == FCAE_STATE_PROVISIONING
               || st == FCAE_STATE_SCANNING
               || st == FCAE_STATE_CONNECTING
               || st == FCAE_STATE_RECONNECTING;

    finish_paint();
    ui_note_frame_drawn();
}

void ui_shutdown() {
#if !defined(ANDROID) && !defined(FCAE_IOS)
    // Give normal routing/DNS restoration time, but do not leave a headless
    // process forever if inventory, initialization or a core join is stuck.
    static std::atomic<bool> shutdown_finished{false};
    try {std::thread([] {
        for(int i=0;i<20;++i){std::this_thread::sleep_for(std::chrono::seconds(1));if(shutdown_finished.load())return;}
#if defined(_WIN32)
        TerminateProcess(GetCurrentProcess(),1);
#else
        std::_Exit(1);
#endif
    }).detach();} catch(...) {}
#endif
    // Request session cancellation before inventory/init joins so OS cleanup
    // can make progress even if one of those independent workers stalls.
    fcae_stop();
#if !defined(ANDROID)
    PlatformAppRouting::shutdown(); // Join inventory work before destroying UI/runtime state.
#endif
    // The initializer owns the runtime and AppState until it has finished.
    if (s_runtime_init_thread.joinable()) s_runtime_init_thread.join();
    fcae_ui_diagnostic(5, 0);
    fcae_sponsor_set_ui_active(false);
    s_sponsor_rgba.clear();
    s_sponsor_rgba.shrink_to_fit();
    s_sponsor_background_rgba.clear();
    s_sponsor_background_rgba.shrink_to_fit();
    s_sponsor_loaded_foreground_generation = 0;
    s_sponsor_loaded_background_generation = 0;
    if (s_config_tracking && (s_config_needs_retry || config_signature() != s_config_persisted)) save_config(true);

    // fcae_shutdown() stops any running session and then waits (bounded) for
    // the background worker to finish its OS restore — routes and DNS back —
    // so the process may exit with nothing left dangling. The wait is capped
    // because the slow tail (a Psiphon controller join) dies with the process
    // anyway, and the kernel cleans that up.
    FcaeStatus s = fcae_shutdown();
    if (s != FCAE_OK) {
        // Log the failure before forcing termination: a stuck session worker
        // (e.g. a route restore that never returns) otherwise hides its cause
        // behind an "app closed and the system DNS stayed broken" report. Not a
        // stderr printf -- this runs on GUI-subsystem Windows too, where the
        // in-process log is the only record still alive at this point.
        const char* why = fcae_last_error();
        g_app.add_log(FCAE_LOG_ERROR,
            why && why[0]
                ? why
                : "fcae_shutdown() failed; routes/DNS may need manual restore");
    }
#if defined(_WIN32)
    // Avoid DLL-detach deadlocks in an embedded core after cleanup returned.
    TerminateProcess(GetCurrentProcess(),0);
    ExitProcess(0);
#endif
#if !defined(ANDROID) && !defined(FCAE_IOS)
    shutdown_finished.store(true);
#endif
}

static const char* const kLinkUrSignup = "https://ur.io/c?bonus=HZ0G13";

// https only, host-allowlisted, exec'd as one argv entry (never shell text).
static bool open_external_url(const char* url) {
    if (!url || strncmp(url, "https://", 8) != 0) return false;

    static const char* const kAllowedHosts[] = { "github.com", "t.me" };
    const char* host = url + 8;
    bool host_ok = false;
    for (const char* allowed : kAllowedHosts) {
        const size_t n = strlen(allowed);
        if (strncmp(host, allowed, n) == 0 && (host[n] == '/' || host[n] == '\0')) {
            host_ok = true;
            break;
        }
    }
    if (!host_ok && strcmp(url, "https://accounts.firefox.com/signup") == 0) host_ok = true;
    if (!host_ok && strcmp(url, kLinkUrSignup) == 0) host_ok = true;
    if (!host_ok) return false;

    for (const char* c = url; *c; ++c) {
        if (*c == '\'' || *c == '"' || *c == '`' || *c == '\\' ||
            *c == '\n' || *c == '\r') return false;
    }
#if defined(FCAE_IOS)
    return ios_open_url(url);
#elif defined(_WIN32)
    return (INT_PTR)ShellExecuteA(nullptr, "open", url, nullptr, nullptr, SW_SHOWNORMAL) > 32;
#elif defined(ANDROID)
    android_ui_command("url", url);
    return true;
#else
    pid_t pid = fork();
    if (pid == 0) {
#if defined(__APPLE__)
        execlp("open", "open", url, static_cast<char*>(nullptr));
#else
        int devnull = open("/dev/null", O_WRONLY);
        if (devnull >= 0) { dup2(devnull, STDERR_FILENO); close(devnull); }
        execlp("xdg-open", "xdg-open", url, static_cast<char*>(nullptr));
#endif
        _exit(127);
    }
    if (pid < 0) return false;
    int status = 0;
    waitpid(pid, &status, 0);
    return status == 0;
#endif
}

static void open_link(const char* url) {
    if (open_external_url(url)) return;
    ImGui::SetClipboardText(url);
    g_app.add_log(FCAE_LOG_WARN, "[ui] could not open the link in a browser; it is on the clipboard");
}

// Path of the core's log file (desktop crash_log, Android JNI writer). This is
// the same logs.txt whose lines carry the timestamps shown on the Logs page.
static std::string latest_log_file_path() {
#if defined(ANDROID)
    return android_log_file_path();
#elif defined(FCAE_IOS)
    return {};
#else
    char buf[1024];
    const size_t n = fcae_log_file_path(buf, sizeof(buf));
    if (n == 0 || n >= sizeof(buf)) return {};
    return std::string(buf, n);
#endif
}

// Open a local file with the system handler. The path is passed as one argv
// entry (never shell text) and never reaches a URL allowlist.
static bool open_external_file(const std::string& path) {
    if (path.empty() || path.size() > 900) return false;
    for (char c : path) {
        if ((unsigned char)c < 0x20 || c == '\'' || c == '"' || c == '`') return false;
    }
#if defined(FCAE_IOS)
    return false;
#elif defined(_WIN32)
    return (INT_PTR)ShellExecuteA(nullptr, "open", path.c_str(), nullptr, nullptr, SW_SHOWNORMAL) > 32;
#elif defined(ANDROID)
    android_ui_command("logFile", path);
    return true;
#else
    pid_t pid = fork();
    if (pid == 0) {
#if defined(__APPLE__)
        execlp("open", "open", path.c_str(), static_cast<char*>(nullptr));
#else
        int devnull = open("/dev/null", O_WRONLY);
        if (devnull >= 0) { dup2(devnull, STDERR_FILENO); close(devnull); }
        execlp("xdg-open", "xdg-open", path.c_str(), static_cast<char*>(nullptr));
#endif
        _exit(127);
    }
    if (pid < 0) return false;
    int status = 0;
    waitpid(pid, &status, 0);
    return status == 0;
#endif
}

static void open_latest_log_file() {
    const std::string path = latest_log_file_path();
    if (path.empty() || !file_exists(path)) {
        g_app.add_log(FCAE_LOG_WARN, "[ui] the core log file is not available yet");
        g_app.note_copy("No log file yet");
        return;
    }
    if (open_external_file(path)) return;
    // No handler available: at least leave the path on the clipboard.
    ImGui::SetClipboardText(path.c_str());
    g_app.note_copy("Log path copied");
    g_app.add_log(FCAE_LOG_WARN, "[ui] could not open the log file; its path is on the clipboard");
}

void ui_open_sponsor_link(bool policy) {
    const char* url = policy || !s_sponsor.available
        ? "https://github.com/FCFlenkchy/FCAE_VPN/blob/main/SPONSOR_POLICY.md"
        : s_sponsor.destination_url;
    if (url && strncmp(url, "https://", 8) == 0) open_link(url);
}

// The release page of an update: this app's own releases and nothing else. The
// manifest is fetched over the network, so the URL it names is checked before it
// is shown as a link or handed to the browser. One rule for both frontends.
static bool update_download_url_is_safe(const char* url) {
    static const char kPrefix[] = "https://github.com/FCFlenkchy/FCAE_VPN/releases/tag/";
    if (strncmp(url, kPrefix, sizeof(kPrefix) - 1) != 0) return false;
    for (const char* c = url; *c; ++c) {
        if (*c == '\'' || *c == '"' || *c == '`' || *c == '\\' || *c == '\n' || *c == '\r') return false;
    }
    return true;
}

static ImVec2 viewport_center() {
    const ImGuiViewport* vp = ImGui::GetMainViewport();
    return ImVec2(vp->WorkPos.x + vp->WorkSize.x * 0.5f, vp->WorkPos.y + vp->WorkSize.y * 0.5f);
}

static const char* const kLinkTelegram = "https://t.me/FCAE_VPN";
static const char* const kLinkGithub = "https://github.com/FCFlenkchy/FCAE_VPN";
static const std::string kLinkCredits = std::string(kLinkGithub) + "#credits";
static const std::string kLinkLicense = std::string(kLinkGithub) + "/blob/main/LICENSE";
static const char* const kGramAddress = "UQAz9mcfJ5qlba97SPbrCw-Yt8OhhT58yG9PzARyu1Muz0jV";
struct CommunityLink { const char* label; const char* url; const char* shown; };
static const CommunityLink kCommunityLinks[] = {
    { "Telegram:", kLinkTelegram, "t.me/FCAE_VPN" },
    { "GitHub:",   kLinkGithub,   "github.com/FCFlenkchy/FCAE_VPN" },
};

static std::string firefox_json_escape(const char* value) {
    std::string out;
    if (!value) return out;
    for (const unsigned char c : std::string(value)) {
        switch (c) {
            case '\\': out += "\\\\"; break;
            case '"': out += "\\\""; break;
            case '\n': out += "\\n"; break;
            case '\r': out += "\\r"; break;
            case '\t': out += "\\t"; break;
            default:
                if (c < 0x20) {
                    char escaped[7];
                    snprintf(escaped, sizeof(escaped), "\\u%04x", (unsigned)c);
                    out += escaped;
                } else {
                    out.push_back((char)c);
                }
        }
    }
    return out;
}

static std::string firefox_json_string(const std::string& json, const char* key, size_t from = 0) {
    const std::string needle = std::string("\"") + key + "\"";
    size_t search = from;
    while (true) {
        size_t pos = json.find(needle, search);
        if (pos == std::string::npos) return {};
        pos = json.find(':', pos + needle.size());
        if (pos == std::string::npos) return {};
        ++pos;
        while (pos < json.size() && isspace((unsigned char)json[pos])) ++pos;
        if (pos >= json.size() || json[pos] != '"') {
            search = pos;
            continue;
        }
        ++pos;
        std::string out;
        while (pos < json.size()) {
            char c = json[pos++];
            if (c == '"') return out;
            if (c != '\\') {
                out.push_back(c);
                continue;
            }
            if (pos >= json.size()) return {};
            char escaped = json[pos++];
            switch (escaped) {
                case 'n': out.push_back('\n'); break;
                case 'r': out.push_back('\r'); break;
                case 't': out.push_back('\t'); break;
                case 'b': out.push_back('\b'); break;
                case 'f': out.push_back('\f'); break;
                case '"': case '\\': case '/': out.push_back(escaped); break;
                case 'u':
                    if (pos + 4 > json.size()) return {};
                    out.push_back('?');
                    pos += 4;
                    break;
                default: return {};
            }
        }
        return {};
    }
}

static bool firefox_json_bool(const std::string& json, const char* key, size_t from = 0) {
    const std::string needle = std::string("\"") + key + "\"";
    size_t pos = json.find(needle, from);
    if (pos == std::string::npos) return false;
    pos = json.find(':', pos + needle.size());
    if (pos == std::string::npos) return false;
    ++pos;
    while (pos < json.size() && isspace((unsigned char)json[pos])) ++pos;
    return json.compare(pos, 4, "true") == 0;
}

struct FirefoxLocationOption {
    std::string value;
    std::string label;
    std::string alias;
};

struct FirefoxAccountOption {
    std::string id;
    std::string email;
    std::string monthly_usage;
    bool usage_exhausted = false;
};

static bool s_firefox_has_locations = false;
static std::vector<FirefoxLocationOption> s_firefox_location_options = {
    {"", "Auto", ""},
};
static std::vector<FirefoxAccountOption> s_firefox_account_options;
static uint64_t s_firefox_status_revision = 0;

static void set_firefox_status(const char* format, ...) {
    va_list args;
    va_start(args, format);
    vsnprintf(g_app.firefox_status, sizeof(g_app.firefox_status), format, args);
    va_end(args);
    ++s_firefox_status_revision;
}

static void firefox_submit(const std::string& request, const char* pending);
static void firefox_start_regions(bool cached);
static void firefox_queue_usage(const std::string& id);
static bool s_firefox_accounts_loaded = false;
static std::string s_firefox_removing_account_id;
static bool s_firefox_settings_popup_open = false;
static bool s_firefox_settings_visible = false;
static double s_firefox_usage_refresh_at = 0.0;
static bool s_firefox_add_popup_open = false;
static bool s_firefox_code_popup_open = false;
static bool s_firefox_add_should_close = false;
static bool s_firefox_code_should_close = false;
static bool s_firefox_unblock_required = false;
static bool s_firefox_email_link = false;
static bool s_protocol_editor_popup_open = false;
static int s_protocol_draft = 0;
static std::vector<int> s_chain_draft;

static std::vector<std::string> firefox_json_objects(const std::string& json, const char* key) {
    std::vector<std::string> objects;
    const size_t key_pos = json.find(std::string("\"") + key + "\"");
    if (key_pos == std::string::npos) return objects;
    size_t cursor = json.find('[', key_pos);
    if (cursor == std::string::npos) return objects;
    ++cursor;
    while (cursor < json.size()) {
        const size_t start = json.find_first_of("{]", cursor);
        if (start == std::string::npos || json[start] == ']') break;
        bool quoted = false;
        bool escaped = false;
        int depth = 1;
        size_t end = start + 1;
        for (; end < json.size(); ++end) {
            const char c = json[end];
            if (escaped) {
                escaped = false;
            } else if (quoted && c == '\\') {
                escaped = true;
            } else if (c == '"') {
                quoted = !quoted;
            } else if (!quoted && c == '{') {
                ++depth;
            } else if (!quoted && c == '}' && --depth == 0) {
                break;
            }
        }
        if (end >= json.size()) break;
        objects.push_back(json.substr(start, end - start + 1));
        cursor = end + 1;
    }
    return objects;
}

static std::vector<FirefoxLocationOption> firefox_parse_locations(const std::string& json) {
    std::vector<FirefoxLocationOption> options;
    for (const std::string& object : firefox_json_objects(json, "locations")) {
        FirefoxLocationOption option{
            firefox_json_string(object, "value"),
            firefox_json_string(object, "label"),
            firefox_json_string(object, "alias"),
        };
        if (!option.value.empty() && !option.label.empty()) options.push_back(std::move(option));
    }
    return options;
}

static std::vector<FirefoxAccountOption> firefox_parse_accounts(const std::string& json) {
    std::vector<FirefoxAccountOption> accounts;
    for (const std::string& object : firefox_json_objects(json, "accounts")) {
        FirefoxAccountOption account{
            firefox_json_string(object, "id"),
            firefox_json_string(object, "email"),
            firefox_json_string(object, "usage_gib"),
            firefox_json_bool(object, "monthly_usage_exhausted"),
        };
        if (!account.id.empty()) accounts.push_back(std::move(account));
    }
    return accounts;
}

static void firefox_clear_login_form() {
    g_app.firefox_password[0] = 0;
    g_app.firefox_code[0] = 0;
    g_app.firefox_pending_id[0] = 0;
    g_app.firefox_totp = false;
    g_app.firefox_email[0] = 0;
    s_firefox_unblock_required = false;
    s_firefox_email_link = false;
}

static void firefox_select_account(const FirefoxAccountOption& account) {
    snprintf(g_app.firefox_account_id, sizeof(g_app.firefox_account_id), "%s", account.id.c_str());
    snprintf(g_app.firefox_email, sizeof(g_app.firefox_email), "%s", account.email.c_str());
    save_config();
}

static void firefox_account_rows(const std::string& root) {
    if (s_firefox_account_options.empty() && s_firefox_accounts_loaded) {
        ImGui::TextDisabled("No saved Firefox accounts.");
        ImGui::TextUnformatted("Don't have an account?");
        ImGui::SameLine();
        if (ImGui::TextLink("Create one")) open_link("https://accounts.firefox.com/signup");
    }
    for (const FirefoxAccountOption& account : s_firefox_account_options) {
        ImGui::PushID(account.id.c_str());
        const std::string email = account.email.empty() ? account.id : account.email;
        const bool selected = g_app.firefox_account_id == account.id;
        {
            const float qe = std::max(0.5f, ImGui::GetFontSize() / 22.0f);
            const float ew = std::max(1.0f, ImGui::GetContentRegionAvail().x);
            ImDrawList* const ed = ImGui::GetWindowDrawList();
            const float es = 15.0f * qe;
            const ImVec2 et = ImGui::GetFont()->CalcTextSizeA(es, FLT_MAX, 0.0f, email.c_str());
            fcae::detail::DrawDropdownText(ed, ImGui::GetFont(), es, ImGui::GetCursorScreenPos(), ew,
                                           IM_COL32(243, 248, 255, 255), email.c_str());
            ImGui::Dummy(ImVec2(ew, et.y));
            ImGui::PushStyleColor(ImGuiCol_Text, ImGui::ColorConvertU32ToFloat4(IM_COL32(112, 134, 166, 255)));
            ImGui::Text("Usage: %s", account.monthly_usage.empty() ? "Unavailable" : account.monthly_usage.c_str());
            ImGui::PopStyleColor();
        }
        ImGui::BeginDisabled(selected);
        if (fcae::SmallButton(selected ? "Selected" : "Use")) firefox_select_account(account);
        ImGui::EndDisabled();
        ImGui::SameLine();
        ImGui::BeginDisabled(g_app.firefox_job != 0);
        if (fcae::SmallButton("Remove")) {
            s_firefox_removing_account_id = account.id;
            g_app.firefox_remove_in_flight = true;
            firefox_submit("{\"op\":\"remove\",\"data_dir\":\"" + root
                + "\",\"account_id\":\"" + firefox_json_escape(account.id.c_str()) + "\"}",
                "Removing Firefox account…");
        }
        ImGui::EndDisabled();
        {
            const ImVec2 hp = ImGui::GetCursorScreenPos();
            ImGui::GetWindowDrawList()->AddRectFilled(hp, ImVec2(hp.x + std::max(1.0f, ImGui::GetContentRegionAvail().x), hp.y + 1.0f),
                                                      IM_COL32(255, 255, 255, 22));
            ImGui::Dummy(ImVec2(0, 1.0f));
        }
        ImGui::Spacing();
        ImGui::PopID();
    }
    if (g_app.firefox_pending_id[0] && fcae::Button("Continue verification")) {
        s_firefox_code_popup_open = true;
    }
    if (s_firefox_unblock_required && fcae::Button("Continue sign-in with emailed code")) {
        s_firefox_code_popup_open = true;
    }
    ImGui::BeginDisabled(g_app.firefox_job != 0);
    if (fcae::Button("Add new account")) {
        firefox_clear_login_form();
        s_firefox_add_popup_open = true;
        s_firefox_add_should_close = false;
    }
    ImGui::EndDisabled();
    ImGui::Spacing();
}

#include "fcae_ui/shared/region_labels.h"
#include "fcae_ui/shared/address_text.h"

// The discovery cache is shared by both frontends; never rewrite the selected
// identifier just because a provider temporarily omits it from its list.
// Returns a reference to a cache refreshed only when the list changes, so the
// Settings page does not allocate a fresh vector every frame.
const std::vector<std::string>& ui_psiphon_regions() {
    static std::vector<std::string> codes;
    static std::vector<std::string> result;
    static std::string last_codes;
    static std::string last_selected;
    static bool seeded=false;
    static double last_poll=-100;
    auto add_list = [&](const char* input) {
        bool added=false; std::string text=input ? input : ""; size_t start=0;
        while(start<=text.size()) {
            const auto end=text.find(',',start);
            std::string code=RegionUi::upper(text.substr(start,end==std::string::npos ? end : end-start));
            code.erase(0,code.find_first_not_of(" \t\r\n"));
            const auto last=code.find_last_not_of(" \t\r\n"); if(last!=std::string::npos)code.erase(last+1);
            if(code.size()==2 && code[0]>='A' && code[0]<='Z' && code[1]>='A' && code[1]<='Z' &&
               std::find(codes.begin(),codes.end(),code)==codes.end()) { codes.push_back(code); added=true; }
            if(end==std::string::npos) break;
            start=end+1;
        }
        return added;
    };
    if(!seeded) { seeded=true; add_list(g_app.psiphon_region_list); }
    const double now=ui_now_seconds();
    if(now-last_poll>=2.0) {
        last_poll=now; char buf[2048]{}; fcae_psiphon_regions(buf,(uint32_t)sizeof(buf));
        if(add_list(buf)) {
            std::sort(codes.begin(),codes.end()); std::string joined;
            for(const auto& c:codes) { if(!joined.empty())joined+=","; joined+=c; }
            snprintf(g_app.psiphon_region_list,sizeof(g_app.psiphon_region_list),"%s",joined.c_str());
            ui_save_config();
        }
    }
    std::string joined; joined.reserve(codes.size()*3);
    for (const auto& c : codes) { joined += c; joined.push_back(','); }
    std::string selected=RegionUi::upper(g_app.psiphon_region);
    if (joined != last_codes || selected != last_selected) {
        last_codes = joined;
        last_selected = selected;
        result.assign(1, std::string());
        result.insert(result.end(),codes.begin(),codes.end());
        if(!selected.empty() && std::find(result.begin(),result.end(),selected)==result.end())
            result.push_back(selected);
    }
    return result;
}

#include "shared_account_ui.h"

static void firefox_location_combo() {
    std::vector<FirefoxLocationOption> options = s_firefox_location_options;
    const std::string saved = g_app.firefox_location;
    auto normalize = [](std::string value) {
        std::transform(value.begin(), value.end(), value.begin(), [](unsigned char c) { return (char)std::tolower(c); });
        return value;
    };
    const std::string normalized = normalize(saved);
    auto selected = std::find_if(options.begin(), options.end(), [&](const FirefoxLocationOption& option) {
        return normalize(option.value) == normalized;
    });
    if (normalized == "rec" || normalized == "recommended") {
        selected = options.begin();
    } else if (selected == options.end() && !saved.empty()) {
        selected = std::find_if(options.begin(), options.end(), [&](const FirefoxLocationOption& option) {
            return !option.alias.empty() && normalize(option.alias) == normalized;
        });
    }
    int selected_index = selected == options.end() ? 0 : (int)std::distance(options.begin(), selected);
    if (!saved.empty() && selected == options.end()) {
        options.push_back({saved, saved + " (saved location)", ""});
        selected_index = (int)options.size() - 1;
    }
    std::vector<std::pair<std::string, std::string>> rows;
    for (const auto& option : options) rows.emplace_back(option.value, option.label);
    std::string value = options[(size_t)selected_index].value;
    if (account_region_combo("firefox", value, rows))
        snprintf(g_app.firefox_location, sizeof(g_app.firefox_location), "%s", value.c_str());
}

static uint64_t firefox_account_submit(const std::string& request) {
    static const char* const transports[] = {"auto", "h2", "h1", "h3"};
    const int selected = g_app.firefox_transport;
    const char* transport = transports[(selected >= 0 && selected <= 3) ? selected : 0];
    const size_t end = request.rfind('}');
    if (end == std::string::npos) return 0;
    std::string with_transport = request;
    with_transport.insert(end, std::string(",\"transport\":\"") + transport + "\"");
    const uint64_t job=fcae_firefox_account_submit(with_transport.c_str());
    std::fill(with_transport.begin(),with_transport.end(),'\0');
    return job;
}

static void firefox_submit(const std::string& request, const char* pending) {
    if (g_app.firefox_job != 0) return;
    g_app.firefox_job = firefox_account_submit(request);
    if (g_app.firefox_job) {
        const std::string operation = firefox_json_string(request, "op");
        snprintf(g_app.firefox_operation, sizeof(g_app.firefox_operation), "%s", operation.c_str());
    } else {
        g_app.firefox_operation[0] = 0;
        g_app.firefox_remove_in_flight = false;
    }
    set_firefox_status("%s",
             g_app.firefox_job ? pending : "Could not submit the Firefox account operation");
}

static void firefox_expire_status(double now) {
    static AccountRequestStatusTimer timer;
    if (timer.expired(firefox_requests_working(), s_firefox_status_revision,
            g_app.firefox_status[0] != 0, now)) {
        g_app.firefox_status[0] = 0;
        ui_request_redraw();
    }
}

static bool firefox_background_snapshot(uint64_t id, std::string& json);

static void firefox_poll_job() {
    if (!g_app.firefox_job) return;
    const uint64_t job = g_app.firefox_job;
    std::string json;
    if (!firefox_background_snapshot(job, json)) {
        fcae_firefox_job_release(job);
        g_app.firefox_job = 0;
        set_firefox_status("Firefox account job is missing, invalid, or too large");
        return;
    }
    const std::string status = firefox_json_string(json, "status");
    if (status == "running") return;
    fcae_firefox_job_release(job);
    g_app.firefox_job = 0;
    if (status != "complete" && status != "error") {
        set_firefox_status("Firefox account job returned an invalid snapshot");
        return;
    }
    if (status == "error") {
        g_app.firefox_remove_in_flight = false;
        s_firefox_removing_account_id.clear();
        const std::string message = firefox_json_string(json, "message");
        set_firefox_status("%s",
                 message.empty() ? "Firefox account operation failed" : message.c_str());
        if (strcmp(g_app.firefox_operation, "login") == 0) {
            const bool reopen_add = s_firefox_unblock_required;
            g_app.firefox_password[0] = 0;
            g_app.firefox_code[0] = 0;
            s_firefox_unblock_required = false;
            s_firefox_email_link = false;
            if (reopen_add) {
                s_firefox_code_should_close = true;
                s_firefox_add_popup_open = true;
                s_firefox_add_should_close = false;
            }
        }
        return;
    }
    if (strcmp(g_app.firefox_operation, "locations") == 0) {
        std::vector<FirefoxLocationOption> options = firefox_parse_locations(json);
        if (!options.empty()) {
            std::vector<FirefoxLocationOption> unique;
            unique.reserve(options.size() + 1);
            unique.push_back({"", "Auto", ""});
            for (auto& option : options) {
                const bool duplicate = std::any_of(unique.begin(), unique.end(), [&](const FirefoxLocationOption& existing) {
                    return existing.value == option.value;
                });
                if (!duplicate) unique.push_back(std::move(option));
            }
            options = std::move(unique);
            s_firefox_location_options = std::move(options);
            s_firefox_has_locations = true;
            set_firefox_status("Mozilla region list updated");
        } else {
            set_firefox_status(
                     "No Mozilla regions are available; the saved location is preserved");
        }
        return;
    }
    if (strcmp(g_app.firefox_operation, "list") == 0) {
        s_firefox_account_options = firefox_parse_accounts(json);
        s_firefox_accounts_loaded = true;
        const auto selected = std::find_if(s_firefox_account_options.begin(), s_firefox_account_options.end(),
            [&](const FirefoxAccountOption& account) { return account.id == g_app.firefox_account_id; });
        if (selected == s_firefox_account_options.end()) {
            if (g_app.firefox_account_id[0]) {
                g_app.firefox_account_id[0] = 0;
                save_config();
            }
        } else {
            snprintf(g_app.firefox_email, sizeof(g_app.firefox_email), "%s", selected->email.c_str());
        }
        for (const auto& account : s_firefox_account_options) firefox_queue_usage(account.id);
        set_firefox_status("%s",
                 s_firefox_account_options.empty() ? "No saved Firefox accounts" : "Saved Firefox accounts loaded");
        return;
    }
    const std::string state = firefox_json_string(json, "state");
    if (state == "email_code" || state == "email_link" || state == "totp") {
        const std::string pending = firefox_json_string(json, "pending_id");
        snprintf(g_app.firefox_pending_id, sizeof(g_app.firefox_pending_id), "%s", pending.c_str());
        g_app.firefox_totp = state == "totp";
        g_app.firefox_password[0] = 0;
        g_app.firefox_code[0] = 0;
        s_firefox_unblock_required = false;
        s_firefox_email_link = state == "email_link";
        s_firefox_add_should_close = true;
        s_firefox_code_popup_open = true;
        s_firefox_code_should_close = false;
        set_firefox_status("%s",
                 g_app.firefox_totp ? "Enter the authenticator code"
                    : s_firefox_email_link ? "Open Mozilla's emailed confirmation link, then continue"
                    : "Enter the code sent to your email");
        return;
    }
    if (state == "unblock_code") {
        const std::string email = firefox_json_string(json, "email");
        if (!email.empty()) snprintf(g_app.firefox_email, sizeof(g_app.firefox_email), "%s", email.c_str());
        g_app.firefox_pending_id[0] = 0;
        g_app.firefox_totp = false;
        g_app.firefox_code[0] = 0;
        s_firefox_unblock_required = true;
        s_firefox_email_link = false;
        s_firefox_add_should_close = true;
        s_firefox_code_popup_open = true;
        s_firefox_code_should_close = false;
        set_firefox_status("%s",
                 json.find("\"sent\":true") != std::string::npos
                    ? "Mozilla emailed an unblock code. Enter it to continue sign-in."
                    : "That unblock code was not accepted. Check the latest email from Mozilla.");
        return;
    }
    if (state == "complete") {
        const size_t account = json.find("\"account\"");
        const std::string id = account == std::string::npos ? std::string() : firefox_json_string(json, "id", account);
        const std::string email = account == std::string::npos ? std::string() : firefox_json_string(json, "email", account);
        const std::string monthly_usage = account == std::string::npos ? std::string() : firefox_json_string(json, "usage_gib", account);
        const bool usage_exhausted = account != std::string::npos && firefox_json_bool(json, "monthly_usage_exhausted", account);
        if (!id.empty()) {
            snprintf(g_app.firefox_account_id, sizeof(g_app.firefox_account_id), "%s", id.c_str());
            snprintf(g_app.firefox_email, sizeof(g_app.firefox_email), "%s", email.c_str());
            const auto existing = std::find_if(s_firefox_account_options.begin(), s_firefox_account_options.end(),
                [&](const FirefoxAccountOption& option) { return option.id == id; });
            if (existing == s_firefox_account_options.end()) {
                s_firefox_account_options.push_back({id, email, monthly_usage, usage_exhausted});
            } else {
                existing->email = email;
                existing->monthly_usage = monthly_usage;
                existing->usage_exhausted = usage_exhausted;
            }
            save_config();
            firefox_queue_usage(id);
        }
        g_app.firefox_password[0] = 0;
        g_app.firefox_code[0] = 0;
        g_app.firefox_pending_id[0] = 0;
        g_app.firefox_totp = false;
        s_firefox_unblock_required = false;
        s_firefox_email_link = false;
        s_firefox_add_should_close = true;
        s_firefox_code_should_close = true;
        set_firefox_status("Firefox account signed in and selected for connections");
        return;
    }
    if (g_app.firefox_remove_in_flight) {
        g_app.firefox_remove_in_flight = false;
        s_firefox_account_options.erase(std::remove_if(s_firefox_account_options.begin(), s_firefox_account_options.end(),
            [&](const FirefoxAccountOption& account) { return account.id == s_firefox_removing_account_id; }),
            s_firefox_account_options.end());
        if (s_firefox_removing_account_id == g_app.firefox_account_id) {
            g_app.firefox_account_id[0] = 0;
        }
        s_firefox_removing_account_id.clear();
        save_config();
    } else if (strcmp(g_app.firefox_operation, "cancel") == 0) {
        g_app.firefox_pending_id[0] = 0;
        g_app.firefox_totp = false;
        s_firefox_unblock_required = false;
        s_firefox_email_link = false;
        s_firefox_code_should_close = true;
    } else if (strcmp(g_app.firefox_operation, "reset") == 0) {
        g_app.firefox_password[0] = 0;
        g_app.firefox_code[0] = 0;
        g_app.firefox_pending_id[0] = 0;
        s_firefox_email_link = false;
        if (json.find("\"account_removed\":true") != std::string::npos) {
            g_app.firefox_account_id[0] = 0;
            s_firefox_account_options.erase(std::remove_if(s_firefox_account_options.begin(), s_firefox_account_options.end(),
                [&](const FirefoxAccountOption& account) { return account.email == g_app.firefox_email; }),
                s_firefox_account_options.end());
            save_config();
        }
    }
    set_firefox_status("%s",
             strcmp(g_app.firefox_operation, "cancel") == 0 ? "Sign-in verification cancelled" : "Firefox account operation completed");
}

static uint64_t s_firefox_region_job = 0;
static bool s_firefox_region_cached = false;
static uint64_t s_firefox_usage_job = 0;
static std::string s_firefox_usage_account;
static std::vector<std::string> s_firefox_usage_queue;

static bool firefox_requests_working() {
    return g_app.firefox_job || s_firefox_region_job || s_firefox_usage_job || !s_firefox_usage_queue.empty();
}
static void firefox_request_status() {
    if (firefox_requests_working()) {
        ImGui::PushStyleColor(ImGuiCol_Text, aurora::Ink2());
        ImGui::TextUnformatted("Working…");
        ImGui::PopStyleColor();
    } else if (g_app.firefox_status[0]) {
        const bool failed = strstr(g_app.firefox_status, "Could not") != nullptr
            || strstr(g_app.firefox_status, "invalid") != nullptr
            || strstr(g_app.firefox_status, "missing") != nullptr
            || strstr(g_app.firefox_status, "expired") != nullptr
            || strstr(g_app.firefox_status, "blocked") != nullptr;
        ImGui::PushStyleColor(ImGuiCol_Text, failed ? aurora::Rose() : aurora::Amber());
        UiText::TextWrapped("%s", g_app.firefox_status);
        ImGui::PopStyleColor();
    }
}

static void firefox_start_regions(bool cached) {
    if (s_firefox_region_job) return;
    const std::string request = "{\"op\":\"" + std::string(cached ? "locations_cached" : "locations")
        + "\",\"refresh\":true,\"data_dir\":\"" + firefox_json_escape(data_dir().c_str()) + "\"}";
    s_firefox_region_job = firefox_account_submit(request);
    s_firefox_region_cached = cached;
}

static void firefox_start_next_usage() {
    if (s_firefox_usage_job) return;
    while (!s_firefox_usage_queue.empty()) {
        std::string id = s_firefox_usage_queue.front();
        s_firefox_usage_queue.erase(s_firefox_usage_queue.begin());
        const auto account = std::find_if(s_firefox_account_options.begin(), s_firefox_account_options.end(),
            [&](const FirefoxAccountOption& item) { return item.id == id; });
        if (account == s_firefox_account_options.end()) continue;
        const std::string request = "{\"op\":\"usage\",\"data_dir\":\"" + firefox_json_escape(data_dir().c_str())
            + "\",\"account_id\":\"" + firefox_json_escape(id.c_str()) + "\"}";
        s_firefox_usage_job = firefox_account_submit(request);
        if (s_firefox_usage_job) { s_firefox_usage_account = std::move(id); break; }
    }
}

static void firefox_queue_usage(const std::string& id) {
    if (id.empty() || id == s_firefox_usage_account || std::find(s_firefox_usage_queue.begin(), s_firefox_usage_queue.end(), id) != s_firefox_usage_queue.end()) return;
    s_firefox_usage_queue.push_back(id);
    firefox_start_next_usage();
}

static void firefox_refresh_usage(double now) {
    if (!s_firefox_settings_visible || !s_ui_window_visible.load() || now < s_firefox_usage_refresh_at) return;
    s_firefox_usage_refresh_at = now + 60.0;
    for (const auto& account : s_firefox_account_options) firefox_queue_usage(account.id);
}

static bool firefox_background_snapshot(uint64_t id, std::string& json) {
    char small[512] = {};
    uint32_t needed = fcae_firefox_job_poll(id, small, sizeof(small));
    if (needed && needed < sizeof(small)) { json.assign(small, needed); return true; }
    for (int attempt = 0; attempt < 4 && needed && needed <= 1024 * 1024; ++attempt) {
        json.assign(needed + 1, '\0');
        const uint32_t written = fcae_firefox_job_poll(id, json.data(), (uint32_t)json.size());
        if (!written || written > 1024 * 1024) break;
        if (written <= needed) { json.resize(written); return true; }
        needed = written;
    }
    json.clear();
    return false;
}

static void firefox_poll_background() {
    if (s_firefox_region_job) {
        std::string json;
        const bool valid = firefox_background_snapshot(s_firefox_region_job, json);
        const std::string status = valid ? firefox_json_string(json, "status") : "error";
        if (status != "running") {
            fcae_firefox_job_release(s_firefox_region_job);
            s_firefox_region_job = 0;
            if (status == "complete") {
                auto options = firefox_parse_locations(json);
                if (!options.empty()) {
                    std::vector<FirefoxLocationOption> unique = {{"", "Auto", ""}};
                    for (auto& option : options) {
                        if (std::none_of(unique.begin(), unique.end(), [&](const FirefoxLocationOption& x) { return x.value == option.value; })) unique.push_back(std::move(option));
                    }
                    s_firefox_location_options = std::move(unique);
                    s_firefox_has_locations = true;
                }
            }
            if (s_firefox_region_cached) firefox_start_regions(false);
            else if (status != "complete") {
                std::string reason = firefox_json_string(json, "message");
                if (reason.empty()) reason = "Could not read the region refresh result";
                const std::string log = "[firefox] Mozilla regions refresh failed: " + reason;
                g_app.add_log(FCAE_LOG_WARN, log.c_str());
                if (!g_app.firefox_job) {
                    set_firefox_status("%s: %s",
                        s_firefox_has_locations ? "Region refresh failed; using previous regions" : "Region refresh failed",
                        reason.c_str());
                }
            }
            g_app.redraw_requested.store(true);
        }
    }
    if (s_firefox_usage_job) {
        std::string json;
        const bool valid = firefox_background_snapshot(s_firefox_usage_job, json);
        const std::string status = valid ? firefox_json_string(json, "status") : "error";
        if (status != "running") {
            fcae_firefox_job_release(s_firefox_usage_job);
            s_firefox_usage_job = 0;
            const size_t account_pos = json.find("\"account\"");
            const std::string usage = status == "complete" && account_pos != std::string::npos
                ? firefox_json_string(json, "usage_gib", account_pos) : std::string();
            for (auto& account : s_firefox_account_options) {
                if (account.id == s_firefox_usage_account) {
                    if (!usage.empty()) {
                        account.monthly_usage = usage;
                        account.usage_exhausted = firefox_json_bool(json, "monthly_usage_exhausted", account_pos);
                    } else {
                        account.monthly_usage = "Unavailable";
                        account.usage_exhausted = false;
                    }
                    break;
                }
            }
            s_firefox_usage_account.clear();
            firefox_start_next_usage();
            g_app.redraw_requested.store(true);
        }
    }
}

static std::vector<uint8_t> s_firefox_captcha_rgba;
static uint32_t s_firefox_captcha_width = 0;
static uint32_t s_firefox_captcha_height = 0;
static bool s_firefox_captcha_embedded = false;
static UiImageTexture s_firefox_captcha_image;

// Released when the window hides; the core keeps the pending CAPTCHA and the
// next poll copies its pixels again.
static void firefox_captcha_forget_pixels() {
    std::vector<uint8_t>{}.swap(s_firefox_captcha_rgba);
    s_firefox_captcha_width = s_firefox_captcha_height = 0;
    s_firefox_captcha_image = {};
    g_app.firefox_captcha_id = 0;
}

static void firefox_poll_captcha() {
    const uint64_t id = fcae_firefox_captcha_pending();
    if (id == g_app.firefox_captcha_id) return;
    g_app.firefox_captcha_id = id;
    g_app.firefox_captcha_answer[0] = 0;
    std::vector<uint8_t>{}.swap(s_firefox_captcha_rgba);
    s_firefox_captcha_width = s_firefox_captcha_height = 0;
    s_firefox_captcha_image = {};
    if (id) {
        uint32_t width = 0, height = 0;
        const uint32_t size = fcae_firefox_captcha_rgba(id, nullptr, 0, &width, &height);
        if (size && size <= 16 * 1024 * 1024 && width && height &&
            (uint64_t)width * height * 4 == size) {
            s_firefox_captcha_rgba.resize(size);
            uint32_t actual_width = 0, actual_height = 0;
            if (fcae_firefox_captcha_rgba(id, s_firefox_captcha_rgba.data(), size,
                    &actual_width, &actual_height) == size && width == actual_width && height == actual_height) {
                s_firefox_captcha_width = width;
                s_firefox_captcha_height = height;
            } else {
                s_firefox_captcha_rgba.clear();
            }
        }
        set_firefox_status(s_firefox_captcha_rgba.empty()
            ? "The Firefox CAPTCHA image could not be decoded."
            : "Enter the CAPTCHA shown in the app to continue.");
    }
    g_app.redraw_requested.store(true);
}

// Everything that can change the painted UI without a redraw request. The
// gate samples this once per idle wake-up; only a different value wakes ImGui.
static uint64_t ui_live_state_signature() {
    uint64_t h = config_signature(true);
    {
        std::lock_guard<std::mutex> lock(g_app.logs_mutex);
        h = fnv_value(h, g_app.logs_revision);
    }
    const FcaeTelemetry& t = g_app.telem;
    h = fnv_value(h, t.state);
    h = fnv_value(h, t.backend);
    h = fnv_value(h, t.active_mode);
    h = fnv_value(h, t.lan_enabled);
    h = fnv_value(h, t.rtt_ms);
    h = fnv_value(h, t.rx_bytes_sec);
    h = fnv_value(h, t.tx_bytes_sec);
    h = fnv_value(h, t.total_rx);
    h = fnv_value(h, t.total_tx);
    h = fnv_value(h, t.uptime_secs);
    h = fnv_value(h, t.reconnect_count);
    h = fnv_cstr(h, t.connected_peer);
    h = fnv_cstr(h, t.lan_ip);
    h = fnv_cstr(h, t.status_message);
    h = fnv_cstr(h, t.last_error);
    h = fnv_value(h, s_tun_paused);

    h = fnv_value(h, s_sponsor.available);
    h = fnv_value(h, s_sponsor.animated);
    h = fnv_value(h, s_sponsor.generation);
    h = fnv_value(h, s_sponsor.width);
    h = fnv_value(h, s_sponsor.height);
    h = fnv_value(h, s_sponsor.background_width);
    h = fnv_value(h, s_sponsor.background_height);
    h = fnv_cstr(h, s_sponsor.title);
    h = fnv_cstr(h, s_sponsor.message);
    h = fnv_cstr(h, s_sponsor.destination_url);
    h = fnv_value(h, s_sponsor_loaded_foreground_generation);
    h = fnv_value(h, s_sponsor_loaded_background_generation);
    h = fnv_value(h, (uint64_t)s_sponsor_rgba.size());
    h = fnv_value(h, (uint64_t)s_sponsor_background_rgba.size());
    h = fnv_value(h, (uint64_t)(s_sponsor_fg_image.id != 0));
    h = fnv_value(h, (uint64_t)(s_sponsor_bg_image.id != 0));

    h = fnv_cstr(h, g_app.firefox_status);
    h = fnv_value(h, g_app.firefox_captcha_id);
    h = fnv_value(h, s_firefox_captcha_width);
    h = fnv_value(h, s_firefox_captcha_height);
    h = fnv_value(h, s_firefox_has_locations);
    h = fnv_value(h, (int)s_firefox_location_options.size());
    for (const auto& option : s_firefox_location_options) {
        h = fnv_cstr(h, option.value.c_str());
        h = fnv_cstr(h, option.label.c_str());
    }
    h = fnv_value(h, s_firefox_accounts_loaded);
    h = fnv_value(h, (int)s_firefox_account_options.size());
    for (const auto& account : s_firefox_account_options) {
        h = fnv_cstr(h, account.id.c_str());
        h = fnv_cstr(h, account.email.c_str());
        h = fnv_cstr(h, account.monthly_usage.c_str());
        h = fnv_value(h, account.usage_exhausted);
    }

    h = fnv_cstr(h, s_update_status);
    h = fnv_cstr(h, s_update_latest);
    h = fnv_cstr(h, s_update_date);
    h = fnv_cstr(h, s_update_notes);
    h = fnv_cstr(h, s_update_dl_url);
    h = fnv_value(h, s_update_error_kind);
    h = fnv_value(h, s_update_in_progress);

    uint64_t exit_generation = 0;
    uint32_t exit_state = FCAE_EXIT_IP_DISCONNECTED;
    char ip4[46] = {}, ip6[46] = {}, country[4] = {};
    if (fcae_poll_exit_ip(&exit_generation, &exit_state, g_app.show_disconnected_real_ip,
            ip4, sizeof(ip4), ip6, sizeof(ip6), country, sizeof(country)) != FCAE_OK) {
        exit_state = FCAE_EXIT_IP_FAILED;
    }
    h = fnv_value(h, exit_generation);
    h = fnv_value(h, exit_state);
    h = fnv_cstr(h, ip4);
    h = fnv_cstr(h, ip6);
    h = fnv_cstr(h, country);
    s_live_exit_loading = exit_state == FCAE_EXIT_IP_LOADING;
    return h;
}

static void render_firefox_captcha_content() {
    if (!g_app.firefox_captcha_id) return;
    ImGui::TextColored(ImVec4(1.0f, 0.72f, 0.3f, 1.0f), "Firefox account CAPTCHA");
    const ImTextureID texture = ui_cached_image_texture(s_firefox_captcha_image, s_firefox_captcha_rgba,
        (int)s_firefox_captcha_width, (int)s_firefox_captcha_height, g_app.firefox_captcha_id, 2, true);
    if (texture) {
        const float scale = std::min(1.0f, std::min(
            std::max(1.0f, ImGui::GetContentRegionAvail().x) / s_firefox_captcha_width,
            220.0f / s_firefox_captcha_height));
        ImGui::Image(texture, ImVec2(s_firefox_captcha_width * scale, s_firefox_captcha_height * scale));
    } else if (!s_firefox_captcha_rgba.empty()) {
        ImGui::TextWrapped("Could not display the CAPTCHA image.");
    } else {
        ImGui::TextWrapped("The CAPTCHA image is unavailable or uses an unsupported format.");
    }
    UiText::InputText("CAPTCHA answer", g_app.firefox_captcha_answer, sizeof(g_app.firefox_captcha_answer));
    if (fcae::Button("Submit CAPTCHA answer")) {
        if (fcae_firefox_captcha_answer(g_app.firefox_captcha_id, g_app.firefox_captcha_answer)) {
            g_app.firefox_captcha_answer[0] = 0;
            set_firefox_status("CAPTCHA answer submitted; continuing Firefox account sign-in");
        } else {
            set_firefox_status("CAPTCHA answer is empty, expired, or already submitted");
        }
    }
    ImGui::Spacing();
}

/// Width for a dialog, from the widest line it must show *unbroken*.
///
/// Pass the structural lines -- endpoint readouts, labels, group headers -- not
/// sentences. Prose is meant to wrap and TextWrapped() does it; sizing a dialog
/// to its longest sentence makes a 900 px window for one paragraph. The result
/// is capped so a dialog never takes over the screen.
///
/// These dialogs used to be given fixed widths (480, 520, 500, 560, 440) when
/// the font was 13 px. At the current base size the connection dialog's longest
/// listener line is ~617 px, so a 480 px window wrapped it at a point nobody
/// chose -- which is the "spacing is not automatic" report.
static ImVec2 dialog_width_for(const char* const* widest_lines, int count, float min_w) {
    float content_w = min_w;
    for (int i = 0; i < count; ++i) {
        if (!widest_lines[i]) continue;
        const float w = ImGui::CalcTextSize(widest_lines[i]).x;
        if (w > content_w) content_w = w;
    }
    // Both horizontal paddings, plus a scrollbar's worth so a long line does not
    // sit flush against the bar when one appears.
    content_w += ImGui::GetStyle().WindowPadding.x * 2.0f
               + ImGui::GetStyle().ScrollbarSize
               + 8.0f;
    // Never wider than 70% of the screen, and never wider than the work area
    // less a margin: beyond that a dialog stops reading as a dialog.
    const ImVec2 work = ImGui::GetMainViewport()->WorkSize;
    const float cap = (std::min)(work.x * 0.70f, work.x - 48.0f);
    if (content_w > cap) content_w = cap;
    if (content_w < min_w) content_w = min_w;
    return ImVec2(content_w, 0.0f);
}

static void render_firefox_captcha_popup() {
    const char* name = "Firefox account CAPTCHA";
    const bool open = ImGui::IsPopupOpen(name);
    if (g_app.firefox_captcha_id && !s_firefox_captcha_embedded && !open &&
        !ImGui::IsPopupOpen(nullptr, ImGuiPopupFlags_AnyPopupId | ImGuiPopupFlags_AnyPopupLevel)) {
        ImGui::OpenPopup(name);
    }
    // This dialog is prose: its body is TextWrapped(), so it is meant to wrap.
    // The width only has to be a readable measure, not the length of the
    // longest sentence -- sizing to prose here produced a 885 px window.
    if (!fcae_dialog(name, ImVec2(480.0f, 0.0f))) return;
    if (!g_app.firefox_captcha_id) {
        ImGui::CloseCurrentPopup();
    } else {
        render_firefox_captcha_content();
    }
    ImGui::EndPopup();
}

static const char* const kTransportNames[kCoreTransportBase] = {
    "MASQUE (HTTP/3)",
    "MASQUE (HTTP/2)",
    "WireGuard",
    "WARP-in-WARP (Gool)",
    "Tor",
    "Psiphon",
    "MASQUE-in-MASQUE (HTTP/3)",
    "MASQUE-in-MASQUE (HTTP/2)",
    "WARP-in-MASQUE (HTTP/3)",
    "WARP-in-MASQUE (HTTP/2)",
    "Firefox IP Protection",
    "URnetwork",
};

/// The core a saved-config row is tagged with, lower case and unparenthesised:
/// it is a label, not a sentence. A built-in transport answers nullptr.
static const char* transport_tag(int transport) {
    const AppState::CoreConfigEntry* entry = g_app.core_config_at(transport);
    if (!entry) return nullptr;
    return entry->backend == 2 ? "Mihomo" : entry->backend == 1 ? "sing-box" : "xray";
}

/// The subscription group a saved config is listed under, or -1: one added by
/// hand, or one whose group is not there, which is then listed with those
/// rather than nowhere.
static int core_config_group(const AppState::CoreConfigEntry& entry) {
    return entry.group >= 0 && entry.group < (int)g_app.core_groups.size() ? entry.group : -1;
}

/// The colour the tag is drawn in: distinct from the row's white name, and the
/// same across all three cores so the list stays quiet. Aurora sky, so the tag
/// belongs to the same palette as the rest of the app.
static const ImVec4 kCoreTagColor(125.0f / 255.0f, 211.0f / 255.0f, 252.0f / 255.0f, 1.0f);
/// Space between a saved config's name and its tag.
static constexpr float kCoreTagGap = 8.0f;
/// A test result beside the name it was measured for: Aurora mint when the
/// route answered, Aurora rose when it did not.
static const ImVec4 kPingOkColor(94.0f / 255.0f, 234.0f / 255.0f, 212.0f / 255.0f, 1.0f);
static const ImVec4 kPingFailedColor(251.0f / 255.0f, 113.0f / 255.0f, 133.0f / 255.0f, 1.0f);
/// The result text itself: "400ms" when the route answered, and nothing at all
/// when it did not.
///
/// It used to print "-1ms", which reads as a measurement -- a negative round
/// trip, sitting where the number belongs. The row already greys its Test
/// button while a press is running and the error goes in the tooltip, so a
/// failure with no figure is the honest thing to show: there is no number, and
/// saying so with a fake one is what made a cleared row look like a tested one.
static std::string ping_text(int64_t ms) {
    // -1 is a finished test with no answer, and it prints as itself: a failed
    // row carries a figure in the same slot a working one does. Anything
    // below it (-2) is a test still running, which has no figure yet.
    if (ms == -1) return "-1ms";
    return ms < 0 ? std::string() : std::to_string(ms) + "ms";
}

/// The protocol list as the user sees it: the built-in transports followed by
/// one entry per saved core config, named after it.
///
/// The name is the whole row. Which core runs a saved config is what the
/// settings dialog that manages them says, where the choice between Xray and
/// sing-box is being made; a protocol chooser offers a route, and a row that
/// carried its core there would read as a different protocol per entry.
void transport_labels(TransportLabels& labels, bool visual_order) {
    const size_t count = (size_t)kCoreTransportBase + g_app.core_configs.size();
    labels.names.clear();
    labels.names.reserve(count);
    for (const char* name : kTransportNames) {
        labels.names.emplace_back(name);
    }
    for (size_t i = 0; i < g_app.core_configs.size(); ++i) {
        const std::string& name = g_app.core_configs[i].name;
        labels.names.push_back(name.empty() ? "Saved config " + std::to_string(i + 1) : (visual_order ? std::string(UiText::rtl(name)) : name));
    }
    labels.pointers.clear();
    labels.pointers.reserve(labels.names.size());
    for (const std::string& name : labels.names) labels.pointers.push_back(name.c_str());
}

bool transport_is_core(int transport) {
    return transport >= kCoreTransportBase;
}

int current_transport() {
    if (g_app.auto_route) return -1;
    // A saved config is the main protocol exactly when core_selected names one.
    if ((g_app.backend >= 3 && g_app.backend <= 5)) {
        if (g_app.core_selected >= 0 && g_app.core_selected < (int)g_app.core_configs.size())
            return kCoreTransportBase + g_app.core_selected;
        return kCoreTransportBase + (int)g_app.core_configs.size();
    }
    if (g_app.backend == 6) return 11;
    if (g_app.backend == 2) return 10;
    if (g_app.backend == 1) return 5;
    if (g_app.protocol == 6) return g_app.h2_enabled ? 9 : 8;
    if (g_app.protocol == 5) return g_app.h2_enabled ? 7 : 6;
    if (g_app.protocol == 4) return 4;
    if (g_app.protocol == 0) return g_app.h2_enabled ? 1 : 0;
    return g_app.protocol == 1 ? 2 : 3;
}

/// The FcaeBackend an app-level id ends at. Saved configs answer with their own
/// core, which is why they chain like a built-in hop.
static int transport_carrier(int transport) {
    if (const AppState::CoreConfigEntry* entry = g_app.core_config_at(transport))
        return AppState::core_backend_id(entry->backend);
    if (transport == 5) return 1;
    if (transport == 10) return 2;
    if (transport == 11) return 6;
    return 0;
}

void apply_transport(int transport) {
    if (transport == -1) { g_app.auto_route = true; return; }
    g_app.auto_route = false;
    if (transport_is_core(transport)) {
        const int index = transport - kCoreTransportBase;
        if (index >= 0 && index < (int)g_app.core_configs.size()) {
            g_app.core_selected = index;
            g_app.backend = AppState::core_backend_id(g_app.core_configs[(size_t)index].backend);
            // A saved config has no transport of its own: the profile carries it.
            g_app.protocol = 3;
            return;
        }
        transport = 0;
    }
    g_app.core_selected = -1;
    g_app.backend = transport_carrier(transport);
    switch (transport) {
        case 0: g_app.protocol = 0; g_app.h2_enabled = false; break;
        case 1: g_app.protocol = 0; g_app.h2_enabled = true; break;
        case 2: g_app.protocol = 1; break;
        case 3: g_app.protocol = 2; break;
        case 4: g_app.protocol = 4; break;
        case 5: case 10: case 11: g_app.protocol = 3; break;
        case 6: g_app.protocol = 5; g_app.h2_enabled = false; break;
        case 7: g_app.protocol = 5; g_app.h2_enabled = true; break;
        case 8: g_app.protocol = 6; g_app.h2_enabled = false; break;
        case 9: g_app.protocol = 6; g_app.h2_enabled = true; break;
        default: g_app.protocol = 2; g_app.backend = 0; break;
    }
}

// A press is described on the UI thread and parsed by Rust on its own worker, so
// every FcaeConfig pointer stays on the UI thread and each candidate carries the
// chain the press described. A test does not need the app to be disconnected: it
// starts its own cores beside a live session and reports what it measures.
namespace {
// The batch a result belongs to. Every Test press starts a new one, and a
// report from an older batch is dropped instead of printed: a batch that was
// superseded cannot be cancelled inside Rust once its threads are running, so
// its late answers arrive after the board was emptied for the new batch, and
// without this they would refill it with results for routes this press did not
// test. Incremented on the UI thread, read on the pool's threads.
static std::atomic<uint32_t> s_route_test_generation{1};

/// Which routes a running batch is already measuring.
///
/// "Test all again" has to test every route, including the ones another batch
/// is measuring right now -- but not by starting the same route twice at once.
/// A route that is in flight is skipped by the second batch and keeps the
/// result the first one is about to give it; every other route is tested again,
/// whatever it has already got. Owned by the UI thread; read on it too.
static std::vector<int> s_routes_in_flight;
static void in_flight_clear() { s_routes_in_flight.clear(); }
static bool in_flight_has(int transport) {
    return std::find(s_routes_in_flight.begin(), s_routes_in_flight.end(), transport) != s_routes_in_flight.end();
}

/// One route a batch will test, as the press described it. Not prepared here:
/// parsing the session config is refused while a session is live, so the batch
/// carries the description and parses it on its own worker instead. That is what
/// makes a Test press acceptable at any time, connected or not.
// A self-owned copy of an FcaeConfig. to_config() points most of its string
// fields into buffers AppState rebuilds in place on the next call (the core
// library, routing envelope, Psiphon JSON, DNS join, chain hops), so any config
// that outlives the press that made it -- a queued route test or a start
// worker -- must copy every pointed-to string and re-point those fields at its
// own storage. The strings live behind unique_ptr so moving this object never
// invalidates a pointer already written into config.
class FcaeConfigSnapshot {
public:
    FcaeConfig config{};
    std::vector<std::unique_ptr<std::string>> strings;
    std::vector<FcaeChainHop> hops;

    FcaeConfigSnapshot() = default;
    FcaeConfigSnapshot(const FcaeConfigSnapshot&) = delete;
    FcaeConfigSnapshot& operator=(const FcaeConfigSnapshot&) = delete;
    FcaeConfigSnapshot(FcaeConfigSnapshot&& other) noexcept
        : config(other.config), strings(std::move(other.strings)), hops(std::move(other.hops)) {
        config.chain.hops = hops.empty() ? nullptr : hops.data();
        other.config.chain.hops = nullptr;
    }
    FcaeConfigSnapshot& operator=(FcaeConfigSnapshot&& other) noexcept {
        if (this != &other) {
            config = other.config;
            strings = std::move(other.strings);
            hops = std::move(other.hops);
            config.chain.hops = hops.empty() ? nullptr : hops.data();
            other.config.chain.hops = nullptr;
        }
        return *this;
    }

    void capture(const FcaeConfig& source) {
        config = source;
        strings.clear();
        hops.clear();
        config.chain.hops = nullptr;
        auto keep = [this](const char*& field, const char* value) {
            if (!value) {
                field = nullptr;
                return;
            }
            strings.push_back(std::make_unique<std::string>(value));
            field = strings.back()->c_str();
        };
        keep(config.force_peer, source.force_peer);
        keep(config.config_path, source.config_path);
        keep(config.data_dir, source.data_dir);
        keep(config.tun_name, source.tun_name);
        keep(config.upstream_proxy, source.upstream_proxy);
        keep(config.obfuscation.noize_profile, source.obfuscation.noize_profile);
        keep(config.dns.server, source.dns.server);
        keep(config.dns.doh_url, source.dns.doh_url);
        keep(config.dns.tls_groups, source.dns.tls_groups);
        keep(config.dns.sni, source.dns.sni);
        keep(config.routing.rules_file, source.routing.rules_file);
        keep(config.routing.rules_inline, source.routing.rules_inline);
        keep(config.zero_trust.team_name, source.zero_trust.team_name);
        keep(config.zero_trust.access_token, source.zero_trust.access_token);
        keep(config.zero_trust.access_email, source.zero_trust.access_email);
        keep(config.psiphon.config_json, source.psiphon.config_json);
        keep(config.psiphon.embedded_server_list, source.psiphon.embedded_server_list);
        keep(config.psiphon.egress_region, source.psiphon.egress_region);
        keep(config.psiphon.data_root_dir, source.psiphon.data_root_dir);
        keep(config.tor.bind, source.tor.bind);
        keep(config.tor.state_dir, source.tor.state_dir);
        keep(config.tor.bridge_lines, source.tor.bridge_lines);
        keep(config.tor.pt_path, source.tor.pt_path);
        keep(config.aether.ech_dns, source.aether.ech_dns);
        keep(config.aether.ech_domain, source.aether.ech_domain);
        keep(config.aether.gool_inner, source.aether.gool_inner);
        keep(config.aether.tls_ciphers, source.aether.tls_ciphers);
        keep(config.aether.api_address, source.aether.api_address);
        keep(config.aether.api_host, source.aether.api_host);
        keep(config.aether.api_sni, source.aether.api_sni);
        keep(config.aether.exit_loc, source.aether.exit_loc);
        keep(config.aether.tls13_ciphers, source.aether.tls13_ciphers);
        keep(config.aether.tls_key_shares, source.aether.tls_key_shares);
        keep(config.aether.tls_sigalgs, source.aether.tls_sigalgs);
        keep(config.aether.tls_cert_compression, source.aether.tls_cert_compression);
        keep(config.aether.tls_alps, source.aether.tls_alps);
        keep(config.aether.tls_trust_anchors, source.aether.tls_trust_anchors);
        keep(config.aether.tls_server_padding, source.aether.tls_server_padding);
        keep(config.aether.handshake_via, source.aether.handshake_via);
        keep(config.aether.nat64, source.aether.nat64);
        keep(config.aether.config_dir, source.aether.config_dir);
        keep(config.firefox.account_id, source.firefox.account_id);
        keep(config.firefox.location, source.firefox.location);
        keep(config.firefox.server, source.firefox.server);
        keep(config.firefox.transport, source.firefox.transport);
        keep(config.core.profile, source.core.profile);
        keep(config.core.library, source.core.library);
        keep(config.core.config_ref, source.core.config_ref);
        if (source.chain.hops && source.chain.hop_count) {
            hops.assign(source.chain.hops, source.chain.hops + source.chain.hop_count);
            for (FcaeChainHop& hop : hops) {
                const char* ref = hop.config_ref;
                keep(hop.config_ref, ref);
            }
            config.chain.hops = hops.data();
        }
    }
};

struct RouteTestJob {
    int transport;          // row in the pages' list, for the answer
    int backend;            // the core's backend, for a saved share-link
    std::string text;       // the saved share-link, empty for a built-in route
    FcaeConfigSnapshot snapshot; // the press's own copy of the app state
    uint32_t generation;
    RouteTestJob(int t, int b, std::string value, uint32_t gen)
        : transport(t), backend(b), text(std::move(value)), snapshot(), generation(gen) {}
    RouteTestJob(const RouteTestJob&) = delete;
    RouteTestJob& operator=(const RouteTestJob&) = delete;
    RouteTestJob(RouteTestJob&& other) noexcept
        : transport(other.transport), backend(other.backend), text(std::move(other.text)),
          snapshot(std::move(other.snapshot)), generation(other.generation) {}
};

// State is owned by the UI thread except for the atomic completion/cancel flags.
// An attempt owns its snapshots and drains the temporary supervisor before it
// publishes completion. Cancel prevents further attempts and the final start.
struct AutoRouteState {
    std::atomic<bool> active{false};
    std::atomic<bool> cancel{false};
    std::atomic<int> result{-2}; // -2 running, -1 no candidate, -3 cancelled
    uint64_t signature = 0;
};
AutoRouteState& auto_route_state() { static auto* s = new AutoRouteState; return *s; }

// One report from the Rust test pool, on a pool thread: the route's result is
// stored where the route list reads it, and the final report releases the test
// lease this batch took. `context` owns the batch the indices refer to.
static void on_route_test_result(uint32_t index, uint32_t ms, const char* error, void* user_data) noexcept {
    try {
        const auto* context = static_cast<const std::shared_ptr<std::vector<RouteTestJob>>*>(user_data);
        if (index == UINT32_MAX) {
            // The batch is over, and this is the one report that owns the
            // context: every earlier report only borrows it.
            std::unique_ptr<const std::shared_ptr<std::vector<RouteTestJob>>> owned(context);
            in_flight_clear();
            // The batch is over: a route test's end report is where its press
            // releases the engine's test lease.
            fcae_core_test::finish();
            ui_request_redraw();
            return;
        }
        if (!context || index >= (*context)->size()) return;
        const RouteTestJob& job = (**context)[index];
        // A batch that has since been superseded reports into an empty board:
        // its numbers describe routes this press did not test.
        if (job.generation != s_route_test_generation.load(std::memory_order_acquire)) return;
        const int64_t value = ms == UINT32_MAX ? -1 : (int64_t)ms;
        if (job.transport >= kCoreTransportBase)
            fcae_core_test::put({job.backend, job.text}, {value, error ? error : "Test failed"});
        else
            fcae_route_test_result_put(job.transport, value);
        ui_request_redraw();
    } catch (...) {
        // A report must never take the pool's thread down.
    }
}

/// One route-test press, built: the routes it will test, as the press
/// described them, and how many of them may run at once.
///
/// A press is built when it is made, not when it starts. The app's Test
/// buttons queue behind a running batch, and a press that waits must still
/// test what it named when it was pressed -- not whatever the list has become
/// by the time its turn comes. Building only snapshots the app state (each
/// route's config is parsed on the test worker, never here), so it is safe to
/// do while another batch is running.
struct ProtocolBatch {
    std::vector<RouteTestJob> jobs;
    uint32_t workers = 0;
    bool automatic = false;
};

static std::shared_ptr<ProtocolBatch> build_protocol_batch(const std::vector<int>& transports,
                                                           bool automatic) {
    auto batch = std::make_shared<ProtocolBatch>();
    batch->automatic = automatic;
    batch->workers = (uint32_t)std::clamp(g_app.test_workers, 0, 32);
    batch->jobs.reserve(transports.size());
    const int old_backend = g_app.backend, old_protocol = g_app.protocol, old_selected = g_app.core_selected;
    const bool old_h2 = g_app.h2_enabled, old_auto = g_app.auto_route;
    try {
        for (int transport : transports) {
            if (transport < 0 || transport >= kCoreTransportBase + (int)g_app.core_configs.size()) continue;
            apply_transport(transport);
            FcaeConfig cfg = g_app.to_config();
            // Match the normal connection's portable paths. The Rust prepare
            // call copies these strings synchronously before locals disappear.
            const std::string config_path = resolve_data_path(g_app.config_path);
            const std::string root = data_dir();
            const std::string psi_dir = resolve_data_path(g_app.psiphon_data_dir);
            std::string embedded;
            if (FILE* file = open_cfg(join_path(root, "psiphon_servers.txt"), "rb")) {
                char bytes[16384]; size_t count;
                while ((count = fread(bytes, 1, sizeof(bytes), file)) > 0) embedded.append(bytes, count);
                fclose(file);
            }
            cfg.config_path = config_path.c_str(); cfg.data_dir = root.c_str();
            cfg.psiphon.data_root_dir = psi_dir.empty() ? nullptr : psi_dir.c_str();
            cfg.psiphon.embedded_server_list = embedded.empty() ? nullptr : embedded.c_str();
            RouteTestJob job{transport, 0, {}, 0};
            if (transport >= kCoreTransportBase) {
                const auto& entry = g_app.core_configs[(size_t)(transport - kCoreTransportBase)];
                job.backend = AppState::core_backend_id(entry.backend); job.text = entry.text;
            }
            // Copy every pointer's string now, while the temporaries above and
            // the app's own config buffers are live; the next route overwrites
            // the shared build buffers this to_config() pointed into.
            job.snapshot.capture(cfg);
            batch->jobs.push_back(std::move(job));
        }
    } catch (...) {
        g_app.backend = old_backend; g_app.protocol = old_protocol; g_app.core_selected = old_selected; g_app.h2_enabled = old_h2; g_app.auto_route = old_auto;
        return nullptr;
    }
    g_app.backend = old_backend; g_app.protocol = old_protocol; g_app.core_selected = old_selected; g_app.h2_enabled = old_h2; g_app.auto_route = old_auto;
    if (batch->jobs.empty()) return nullptr;
    return batch;
}

/// Submit a built batch. The caller holds the engine's test lease: this is
/// the one moment the board can be emptied without erasing a live run's
/// results. Everything below this line belongs to the new batch, including
/// the -1 a route that cannot even be prepared reports.
static bool launch_protocol_batch(const std::shared_ptr<ProtocolBatch>& batch) {
    const bool automatic = batch->automatic;
    try {
        // Only a *replaced* batch loses its reports: the new generation is what
        // marks the previous worker's late answers as belonging to a board that
        // has moved on.
        const uint32_t generation = s_route_test_generation.fetch_add(1, std::memory_order_acq_rel) + 1;
        in_flight_clear();
        for (auto& job : batch->jobs) {
            job.generation = generation;
            s_routes_in_flight.push_back(job.transport);
        }
        // The rows this press is about lose their old numbers now.
        //
        // A test replaces the number beside a row, but nothing removed the number
        // first, so a press looked like it had done nothing: the row kept showing
        // the result of the last run while this one was still climbing through its
        // handshake, and a route that has not been measured in a week looked as
        // current as one measured a minute ago. Clearing them here -- while the
        // lease is ours, so no other batch is reporting -- is what makes the press
        // visible from its first frame.
        for (const auto& job : batch->jobs) {
            if (job.transport < kCoreTransportBase)
                fcae_route_test_result_put(job.transport, -2);   // -2 is "not tested", not "-1 failed"
            else
                fcae_core_test::put({job.backend, job.text}, {-2, {}});
        }
        std::vector<RouteTestJob> jobs = std::move(batch->jobs);
        if (!automatic) {
            // The app's own Test buttons. The batch runs on Rust's worker pool:
            // it holds the engine barrier once for all of it, runs up to the
            // configured number of routes at a time -- each one starting its
            // core, waiting for it to connect, then timing one generate-204
            // request through its SOCKS5 or HTTP proxy -- and releases the test
            // lease when it reports completion.
            auto routes_batch = std::make_shared<std::vector<RouteTestJob>>(std::move(jobs));
            // The batch copies every route out of this array before it returns,
            // so the strings each config leans on stay live exactly as long as
            // that copy needs them.
            std::vector<FcaeRouteJob> routes;
            routes.reserve(routes_batch->size());
            for (auto& job : *routes_batch) {
                FcaeRouteJob route{job.snapshot.config,
                                   job.text.empty() || job.transport < kCoreTransportBase ? nullptr : job.text.c_str(),
                                   job.backend};
                routes.push_back(route);
            }
            auto* context = new std::shared_ptr<std::vector<RouteTestJob>>(routes_batch);
            if (fcae_test_routes_async(routes.data(), (uint32_t)routes.size(), batch->workers, on_route_test_result, context) == FCAE_OK)
                return true;
            // Refused before anything was taken: the lease is still ours.
            delete context;
            in_flight_clear();
            fcae_core_test::finish();
            ui_request_redraw();
            return false;
        }
        auto& state = auto_route_state();
        state.signature = config_signature(false);
        state.cancel.store(false); state.result.store(-2); state.active.store(true);
        g_app.start_busy.store(true);
        std::string routing;
#if !defined(ANDROID) && !defined(FCAE_IOS)
        routing = PlatformAppRouting::connection_policy();
#endif
    std::thread([jobs = std::move(jobs), automatic, routing = std::move(routing)]() mutable {
            int chosen = -1;
            for (auto& job : jobs) {
                if (automatic && auto_route_state().cancel.load()) break;
                uint32_t ms = UINT32_MAX;
                FcaeStatus status;
                // Parsed here, not at the press: see RouteTestJob.
                void* handle = nullptr;
                if (fcae_test_route_prepare(&job.snapshot.config, &handle) != FCAE_OK || !handle) {
                    const char* message = fcae_last_error();
                    if (job.transport >= kCoreTransportBase)
                        fcae_core_test::put({job.backend, job.text}, {-1, message ? message : "Invalid route"});
                    else
                        fcae_route_test_result_put(job.transport, -1);
                    ui_request_redraw();
                    continue;
                }
#if !defined(ANDROID) && !defined(FCAE_IOS)
                if (automatic) {
                    // Cancellation can land after the loop's check but before
                    // the FFI has installed a session. A single stop request
                    // then sees nothing to stop. Keep issuing the idempotent,
                    // non-blocking abort until this attempt has returned; join
                    // before another attempt or connection can begin.
                    std::atomic<bool> attempt_done{false};
                    std::thread cancel_watch;
                    try {
                        cancel_watch = std::thread([&attempt_done] {
                            while (!attempt_done.load()) {
                                if (auto_route_state().cancel.load()) fcae_stop_begin();
                                std::this_thread::sleep_for(std::chrono::milliseconds(10));
                            }
                        });
                    } catch (...) {
                        fcae_test_route_discard(handle);
                        handle = nullptr;
                        g_app.add_log(FCAE_LOG_ERROR, "[auto] Unable to start cancellation monitor");
                        break;
                    }
                    status = fcae_auto_route_run(handle, routing.c_str(), &ms);
                    attempt_done.store(true);
                    cancel_watch.join();
                } else
#endif
                    status = fcae_test_route_run(handle, &ms);
                handle = nullptr;
                const int64_t value = status == FCAE_OK && ms != UINT32_MAX ? (int64_t)ms : -1;
                const char* message = status == FCAE_OK ? "" : fcae_last_error();
                if (automatic) {
                    std::string line = "[auto] Route " + std::to_string(job.transport) +
                        (value >= 0 ? " passed" : " failed");
                    if (value < 0 && message && *message) line += ": " + std::string(message);
                    g_app.add_log(value >= 0 ? FCAE_LOG_INFO : FCAE_LOG_WARN, line.c_str());
                }
                if (job.generation == s_route_test_generation.load(std::memory_order_acquire)) {
                    if (job.transport >= kCoreTransportBase) {
                        fcae_core_test::put({job.backend,job.text},{value,message ? message : "Test failed"});
                    } else {
                        fcae_route_test_result_put(job.transport,value);
                    }
                }
                ui_request_redraw();
                if (automatic && value >= 0) { chosen = job.transport; break; }
            }
            fcae_core_test::finish();
            if (automatic) auto_route_state().result.store(auto_route_state().cancel.load() ? -3 : chosen);
            ui_request_redraw();
        }).detach();
        return true;
    } catch (...) {
        if (automatic) { auto_route_state().active.store(false); g_app.start_busy.store(false); }
        fcae_core_test::finish();
        return false;
    }
}

bool start_protocol_jobs(const std::vector<int>& transports, bool automatic = false) {
    if (transports.empty()) return false;
    // One test at a time: refuse before touching a row, so a press while a
    // batch is measuring cannot clear and restore the board for nothing.
    if (fcae_core_test::busy()) return false;
    auto batch = build_protocol_batch(transports, automatic);
    if (!batch) return false;
    if (automatic) {
        // Auto's own sweep is a connection attempt, not a Test press: it is
        // refused while the engine is already testing, and starts the moment
        // it is not.
        if (!fcae_core_test::try_begin()) return false;
        return launch_protocol_batch(batch);
    }
    // The rows this press is about lose their old numbers now: a row standing
    // to be measured would keep the last run's number up while this one is
    // still climbing through its handshake, and a route that has not been
    // measured in a week looked as current as one measured a minute ago.
    //
    // The engine's refusal is the one case that must not stick -- nothing will
    // ever report against these rows -- so what was there goes back when the
    // press could not be taken at all.
    struct RowClear { int transport; int backend; std::string text; bool had; int64_t ms; std::string error; };
    std::vector<RowClear> before;
    before.reserve(batch->jobs.size());
    for (const auto& job : batch->jobs) {
        RowClear row{job.transport, job.backend, job.text, false, -1, {}};
        if (job.transport < kCoreTransportBase) {
            row.had = fcae_route_test_result_get(job.transport, &row.ms);
        } else {
            fcae_core_test::Result result;
            if (fcae_core_test::get({job.backend, job.text}, result)) {
                row.had = true; row.ms = result.ms; row.error = result.error;
            } else {
                const auto* entry = g_app.core_config_at(job.transport);
                // A persisted number still shows on the row, so it counts as
                // something to clear; its restore is that same number.
                if (entry && entry->last_test_ms >= -1) { row.had = true; row.ms = entry->last_test_ms; }
            }
        }
        if (!row.had) continue;
        if (job.transport < kCoreTransportBase) fcae_route_test_result_put(job.transport, -2);
        else fcae_core_test::put({job.backend, job.text}, {-2, {}});
        before.push_back(std::move(row));
    }
    if (!fcae_core_test::try_begin() || !launch_protocol_batch(batch)) {
        for (const auto& row : before) {
            if (row.transport < kCoreTransportBase) fcae_route_test_result_put(row.transport, row.ms);
            else fcae_core_test::put({row.backend, row.text}, {row.ms, row.error});
        }
        return false;
    }
    return true;
}
}
static bool ui_auto_route_active() { return auto_route_state().active.load(); }

bool ui_test_protocol(int transport) {
    return start_protocol_jobs({transport});
}
/// Test every route again -- the ones with a result included. Only a route an
/// already-running batch is measuring is left out: it is being tested right now,
/// and starting a second test of the same route would only race the first.
bool ui_test_all_protocols() {
    std::vector<int> jobs;
    for (int i = 0; i < kCoreTransportBase + (int)g_app.core_configs.size(); ++i)
        if (!in_flight_has(i)) jobs.push_back(i);
    return start_protocol_jobs(jobs);
}
bool ui_protocol_test_result(int transport, int64_t& ms) {
    if (transport < 0) return false;
    if (transport < kCoreTransportBase) {
        if (!fcae_route_test_result_get(transport,&ms)) ms=g_app.builtin_ping_ms[transport];
        // -2 is "being tested, no number yet": not a result, and not a failure.
        return ms >= -1;
    }
    const auto* entry = g_app.core_config_at(transport); if (!entry) return false;
    fcae_core_test::Result result;
    // -2 is "being tested, no number yet" here too, exactly as on the built-in
    // branch above: the row shows nothing rather than a red -1 while the press
    // that owns it -- queued or running -- has not produced a number.
    if (fcae_core_test::get({AppState::core_backend_id(entry->backend), entry->text}, result)) { ms=result.ms; return ms >= -1; }
    ms = entry->last_test_ms; return ms >= -1;
}

static ImVec2 modal_size(float width, float height) {
    const ImVec2 work = ImGui::GetMainViewport()->WorkSize;
    return ImVec2(std::max(1.0f, std::min(width, work.x - 24.0f)),
                  std::max(1.0f, std::min(height, work.y - 24.0f)));
}

/// Which subscription groups a list shows opened, keyed by their identity
/// (URL + name) rather than their position. Adding, removing or refreshing a
/// group must not transfer one subscription's state to another, and the state
/// must survive any number of frames while the dialog stays open.
static std::map<std::string, bool> s_core_group_open;
static std::map<std::string, bool> s_protocol_group_open;
static std::string core_group_state_key(const AppState::CoreGroupEntry& group) {
    return group.url + "\n" + group.name;
}
static bool core_group_expanded(const std::map<std::string, bool>& states, const std::string& key) {
    const auto it = states.find(key);
    return it != states.end() && it->second;
}
static void set_core_group_expanded(std::map<std::string, bool>& states, const std::string& key, bool open) {
    if (open) states[key] = true;
    else states.erase(key);
}
static void transfer_core_group_state(const std::string& old_key, const std::string& new_key) {
    if (old_key == new_key) return;
    for (auto* states : {&s_core_group_open, &s_protocol_group_open}) {
        const auto it = states->find(old_key);
        if (it == states->end()) continue;
        const bool open = it->second;
        states->erase(it);
        if (open) (*states)[new_key] = true;
    }
}

/// The protocol dialog, opened from the Protocol button on the card. It is the
/// only place the route and the chain of extra exits are edited, and both
/// drafts start from what the session has now -- Add exit appends to the chain
/// as it stands rather than to an empty list.
static void open_protocol_editor() {
    s_protocol_draft = current_transport();
    s_chain_draft = g_app.chain_transports;
    s_protocol_editor_popup_open = true;
}

// ---- Saved Xray / sing-box / Mihomo configs --------------------------------
//
// The editor writes AppState::core_configs. The engine only ever sees the
// resulting library document (FcaeCore::library), and a protocol-list position
// >= kCoreTransportBase names an entry by position, so a saved config is
// pickable as the main protocol and as a chain hop with no extra plumbing.

static bool s_core_configs_popup_open = false;
/// The saved-config editor, a modal of its own. Adding and editing are the same
/// act — a name, a core and a config — so they are the same dialog:
/// `s_core_editor_row` is the row it rewrites, or -1 while a new one is added.
static bool s_core_editor_open = false;
static int s_core_editor_row = -1;
/// Set when the editor was opened, so the first frame it draws validates what
/// it was filled with instead of waiting for the first keystroke.
static bool s_core_editor_fresh = false;
static char s_core_name_buf[64] = {};
static int s_core_backend_buf = 0;
static std::vector<char> s_core_text_buf;
static char s_core_status[256] = {};
static bool s_core_status_error = false;
/// The name the editor's config is saved under while its Name field is empty.
static std::string s_core_auto_name;

static bool s_core_import_popup_open = false;
static bool s_core_import_in_progress = false;
static char s_core_import_url[4097] = {};
static char s_core_import_name[kMaxCoreConfigName + 1] = {};
static char s_core_import_status[512] = {};
static bool s_core_import_status_error = false;
static bool s_core_import_status_warning = false;
/// Counts the messages written to it, so the one that is timed out is the one
/// that was timed: the same words said again are news again.
static uint64_t s_core_import_status_revision = 0;
/// The group the subscription dialog manages, or -1 while it imports a new one.
static int s_core_import_group = -1;
/// Set when an import succeeded: the dialog closes itself and the list shows
/// the new group, which is the answer the user was waiting for.
static bool s_core_import_should_close = false;
/// What the download in flight is for. Captured when it starts, so nothing
/// typed into the dialog meanwhile can redirect its result.
static int s_core_fetch_group = -1;
static std::string s_core_fetch_url;
static std::string s_core_fetch_name;
/// Where the download in flight was asked for. The list's Refresh fetches what
/// the group already says; the dialog fetches what its fields say, and those
/// become the group's only once the download has succeeded.
enum CoreFetchOrigin { kCoreFetchList, kCoreFetchManage, kCoreFetchImport };
static CoreFetchOrigin s_core_fetch_origin = kCoreFetchList;
/// A group the list scrolls to the next time it is drawn, or -1: the one an
/// import just made, which may be below everything that was already there.
static int s_core_group_reveal = -1;
/// The same for a config added by hand: the first one a paste just added,
/// which goes under every row of its kind that was already there.
static int s_core_row_reveal = -1;
/// Set by "+ Paste" where the host reads its clipboard on a thread of its own:
/// the paste is carried out on the frame that text arrives.
static bool s_core_paste_pending = false;
/// UiText::clipboard_revision when that read was asked for.
static unsigned s_core_paste_revision = 0;
/// When to stop waiting for it.
static double s_core_paste_deadline = 0.0;
/// Whether the subscription dialog is on screen. It says how a download is
/// going itself, so the list behind it does not say it a second time.
static bool s_core_import_visible = false;
static std::mutex s_core_import_mutex;
static uint64_t s_core_import_request_id = 0;
static bool s_core_import_awaiting = false;
static bool s_core_import_result_ready = false;
static bool s_core_import_result_ok = false;
static std::string s_core_import_result;
static std::string s_core_import_result_title;
static std::string s_core_import_result_file_name;

static void ui_core_subscription_fetch_complete(uint64_t request_id, bool success,
                                                const std::string& response_or_error,
                                                const std::string& title,
                                                const std::string& file_name) {
    {
        std::lock_guard<std::mutex> lock(s_core_import_mutex);
        if (!s_core_import_awaiting || request_id != s_core_import_request_id) return;
        s_core_import_result_ok = success;
        s_core_import_result = response_or_error;
        s_core_import_result_title = title;
        s_core_import_result_file_name = file_name;
        s_core_import_result_ready = true;
    }
    ui_request_redraw();
}

/// Open the subscription dialog on `group`, or on a new import (`-1`).
static void open_core_subscription_import(int group = -1) {
    const AppState::CoreGroupEntry* entry =
        (group >= 0 && group < (int)g_app.core_groups.size()) ? &g_app.core_groups[(size_t)group] : nullptr;
    s_core_import_group = entry ? group : -1;
    s_core_import_popup_open = true;
    s_core_import_should_close = false;
    snprintf(s_core_import_url, sizeof(s_core_import_url), "%s", entry ? entry->url.c_str() : "");
    snprintf(s_core_import_name, sizeof(s_core_import_name), "%s", entry ? entry->name.c_str() : "");
    if (!s_core_import_in_progress) {
        s_core_import_status[0] = 0;
        s_core_import_status_error = false;
        s_core_import_status_warning = false;
    }
}

static void open_core_configs() {
    s_core_configs_popup_open = true;
    s_core_editor_open = false;
    s_core_editor_row = -1;
    s_core_status[0] = 0;
    // How a subscription download ended last time is not news any more.
    if (!s_core_import_in_progress) s_core_import_status[0] = 0;
    s_core_import_visible = false;
    // Neither is a clipboard nobody was there to see arrive.
    s_core_paste_pending = false;
}

/// Open the editor on `row`, or on a config that does not exist yet (`-1`).
static void open_core_editor(int row) {
    const AppState::CoreConfigEntry* entry =
        (row >= 0 && row < (int)g_app.core_configs.size())
            ? &g_app.core_configs[(size_t)row] : nullptr;
    s_core_editor_row = entry ? row : -1;
    snprintf(s_core_name_buf, sizeof(s_core_name_buf), "%s", entry ? entry->name.c_str() : "");
    s_core_backend_buf = entry ? entry->backend : 0;
    // One spare byte for the terminator past the largest accepted config.
    if (s_core_text_buf.size() < kMaxCoreConfigText + 1)
        s_core_text_buf.assign(kMaxCoreConfigText + 1, '\0');
    snprintf(s_core_text_buf.data(), s_core_text_buf.size(), "%s", entry ? entry->text.c_str() : "");
    s_core_status[0] = 0;
    s_core_status_error = false;
    s_core_editor_fresh = true;
    s_core_editor_open = true;
}

/// Keep every reference into `core_configs` pointing at the same config after
/// one was removed. A chain exit whose config is gone is dropped rather than
/// silently re-pointed at a different one.
static void core_configs_forget(int removed) {
    if (g_app.core_selected == removed) {
        // The config the session ran is gone, so the whole choice goes with it:
        // leaving `protocol` at Auto with nothing behind it is a state neither
        // the settings panel nor the engine can read, and it would keep the
        // profile the user had picked before this config ever existed.
        apply_transport(0);
    } else if (g_app.core_selected > removed) {
        g_app.core_selected--;
    }
    std::vector<int> rebuilt;
    rebuilt.reserve(g_app.chain_transports.size());
    for (int transport : g_app.chain_transports) {
        if (!transport_is_core(transport)) {
            rebuilt.push_back(transport);
            continue;
        }
        const int index = transport - kCoreTransportBase;
        if (index == removed) continue;
        rebuilt.push_back(kCoreTransportBase + (index > removed ? index - 1 : index));
    }
    g_app.chain_transports.swap(rebuilt);
    // The editor follows the rows it can name, so opening it on a row that moved
    // still rewrites the config the user pointed at.
    if (s_core_editor_row == removed) {
        s_core_editor_row = -1;
        s_core_editor_open = false;
    } else if (s_core_editor_row > removed) {
        s_core_editor_row--;
    }
}

/// Whether `name` is free for row `row` (-1 = a row that does not exist yet).
/// A name identifies a config in the library the engine parses, so a duplicate
/// makes that document ambiguous and gets the later entry dropped.
static bool core_config_name_free(const char* name, int row) {
    const size_t length = strlen(name);
    if (length == 0 || length > kMaxCoreConfigName) return false;
    for (int i = 0; i < (int)g_app.core_configs.size(); ++i) {
        if (i == row) continue;
        const std::string& other = g_app.core_configs[(size_t)i].name;
        const bool same = other.size() == length
            && std::equal(other.begin(), other.end(), name, [](char a, char b) {
                   return std::tolower((unsigned char)a) == std::tolower((unsigned char)b);
               });
        if (same) return false;
    }
    return true;
}

static std::string trim_subscription_text(std::string text) {
    if (text.size() >= 3 && (unsigned char)text[0] == 0xef
        && (unsigned char)text[1] == 0xbb && (unsigned char)text[2] == 0xbf)
        text.erase(0, 3);
    size_t begin = 0;
    while (begin < text.size() && std::isspace((unsigned char)text[begin])) ++begin;
    size_t end = text.size();
    while (end > begin && std::isspace((unsigned char)text[end - 1])) --end;
    return text.substr(begin, end - begin);
}

static bool subscription_uri_line(const std::string& line) {
    if (line.size() >= 11) {
        static const char* const kAnyConnect = "anyconnect:";
        bool match = true;
        for (size_t i = 0; i < 11; ++i)
            if (std::tolower((unsigned char)line[i]) != kAnyConnect[i]) match = false;
        if (match) return true;
    }
    const size_t scheme_end = line.find("://");
    if (scheme_end == std::string::npos || scheme_end == 0) return false;
    for (size_t i = 0; i < scheme_end; ++i) {
        const unsigned char c = (unsigned char)line[i];
        if (!std::isalnum(c) && c != '+' && c != '.' && c != '-') return false;
    }
    return true;
}

/// Whether `line` opens with `key`, which is given in lower case.
static bool subscription_line_opens_with(const std::string& line, const char* key) {
    const size_t length = strlen(key);
    if (line.size() < length) return false;
    for (size_t i = 0; i < length; ++i)
        if (std::tolower((unsigned char)line[i]) != key[i]) return false;
    return true;
}

static bool subscription_metadata_line(const std::string& line) {
    // The two lines a Shadowrocket-style feed opens with: how much of the plan
    // is used, and what the feed is called.
    if (subscription_line_opens_with(line, "status=") || subscription_line_opens_with(line, "remarks="))
        return true;
    const size_t colon = line.find(':');
    if (colon == std::string::npos) return false;
    std::string key = line.substr(0, colon);
    std::transform(key.begin(), key.end(), key.begin(), [](unsigned char c) {
        return (char)std::tolower(c);
    });
    static const char* const keys[] = {
        "profile-title", "profile-update-interval", "profile-web-page-url",
        "subscription-userinfo", "support-url", "announce", "expire"
    };
    for (const char* known : keys) if (key == known) return true;
    return false;
}

static bool is_valid_subscription_utf8(const std::string& text);

static int subscription_base64_value(unsigned char c) {
    if (c >= 'A' && c <= 'Z') return c - 'A';
    if (c >= 'a' && c <= 'z') return c - 'a' + 26;
    if (c >= '0' && c <= '9') return c - '0' + 52;
    if (c == '+' || c == '-') return 62;
    if (c == '/' || c == '_') return 63;
    return -1;
}

/// Accept the standard and URL-safe base64 spellings used by proxy feeds,
/// with or without padding. Whitespace between encoded characters is ignored.
static bool decode_subscription_base64(const std::string& text, std::string& decoded) {
    uint32_t accumulator = 0;
    int bits = 0;
    size_t characters = 0;
    size_t padding = 0;
    bool saw_padding = false;
    decoded.clear();
    decoded.reserve(text.size() * 3 / 4);
    for (unsigned char c : text) {
        if (std::isspace(c)) continue;
        if (c == '=') {
            saw_padding = true;
            if (++padding > 2) return false;
            continue;
        }
        const int value = subscription_base64_value(c);
        if (value < 0 || saw_padding) return false;
        accumulator = (accumulator << 6) | (uint32_t)value;
        bits += 6;
        ++characters;
        if (bits >= 8) {
            bits -= 8;
            decoded.push_back((char)((accumulator >> bits) & 0xff));
        }
    }
    if (characters == 0 || characters % 4 == 1) return false;
    if (padding && ((characters + padding) % 4 != 0
        || (padding == 1 && characters % 4 != 3)
        || (padding == 2 && characters % 4 != 2))) return false;
    if (bits && (accumulator & ((1u << bits) - 1u)) != 0) return false;
    return !decoded.empty() && decoded.find('\0') == std::string::npos
        && is_valid_subscription_utf8(decoded);
}

static std::vector<std::string> subscription_links(const std::string& text,
                                                    int& ignored, int& overflow) {
    std::vector<std::string> links;
    ignored = 0;
    overflow = 0;
    size_t start = 0;
    while (start <= text.size()) {
        const size_t end = text.find('\n', start);
        std::string line = trim_subscription_text(text.substr(start,
            end == std::string::npos ? std::string::npos : end - start));
        if (!line.empty() && line[0] != '#' && line.rfind("//", 0) != 0) {
            if (subscription_uri_line(line)) {
                if (links.size() < (size_t)kMaxCoreConfigs) links.push_back(std::move(line));
                else ++overflow;
            } else if (!subscription_metadata_line(line)) {
                ++ignored;
            }
        }
        if (end == std::string::npos) break;
        start = end + 1;
    }
    return links;
}

static std::string valid_subscription_utf8(const std::string& text) {
    std::string valid;
    valid.reserve(text.size());
    for (size_t i = 0; i < text.size();) {
        const unsigned char first = (unsigned char)text[i];
        size_t length = 0;
        if (first <= 0x7f) length = 1;
        else if (first >= 0xc2 && first <= 0xdf) length = 2;
        else if (first >= 0xe0 && first <= 0xef) length = 3;
        else if (first >= 0xf0 && first <= 0xf4) length = 4;
        bool well_formed = length != 0 && i + length <= text.size();
        for (size_t j = 1; well_formed && j < length; ++j) {
            const unsigned char byte = (unsigned char)text[i + j];
            well_formed = (byte & 0xc0) == 0x80;
            if (j == 1 && ((first == 0xe0 && byte < 0xa0)
                || (first == 0xed && byte >= 0xa0)
                || (first == 0xf0 && byte < 0x90)
                || (first == 0xf4 && byte >= 0x90))) well_formed = false;
        }
        if (!well_formed) {
            valid.push_back('?');
            ++i;
            continue;
        }
        valid.append(text, i, length);
        i += length;
    }
    return valid;
}

static bool is_valid_subscription_utf8(const std::string& text) {
    return valid_subscription_utf8(text) == text;
}

static std::string utf8_prefix(std::string text, size_t max_bytes) {
    text = valid_subscription_utf8(text);
    if (text.size() <= max_bytes) return text;
    text.resize(max_bytes);
    while (!text.empty() && ((unsigned char)text.back() & 0xc0) == 0x80) text.pop_back();
    if (!text.empty() && (unsigned char)text.back() >= 0xc0) text.pop_back();
    return text;
}

// ---- Names --------------------------------------------------------------------
//
// A saved config is referenced by name in the library the engine parses, so a
// name is always present and always unique. The user may leave it out: the
// config then goes by the name it gives itself, or by one made up for it.

static bool core_names_equal(const std::string& a, const std::string& b) {
    return a.size() == b.size()
        && std::equal(a.begin(), a.end(), b.begin(), [](char x, char y) {
               return std::tolower((unsigned char)x) == std::tolower((unsigned char)y);
           });
}

/// `name` as a list row can show it and the library accepts it: one line, no
/// surrounding space, whole UTF-8 characters, within the byte limit.
static std::string clean_core_name(std::string name) {
    std::replace_if(name.begin(), name.end(), [](unsigned char c) { return std::iscntrl(c) != 0; }, ' ');
    name = utf8_prefix(trim_subscription_text(std::move(name)), kMaxCoreConfigName);
    return trim_subscription_text(std::move(name));
}

/// `wanted`, or `wanted (2)`, `wanted (3)`, ... : the first that `taken` does
/// not already claim.
template <typename Taken>
static std::string unique_core_name(const std::string& wanted, const Taken& taken) {
    if (!taken(wanted)) return wanted;
    for (unsigned suffix = 2; suffix < 100000; ++suffix) {
        const std::string tail = " (" + std::to_string(suffix) + ")";
        // Cut to make room for the number, a name does not end in a space.
        const std::string candidate =
            trim_subscription_text(utf8_prefix(wanted, kMaxCoreConfigName - tail.size())) + tail;
        if (!taken(candidate)) return candidate;
    }
    return wanted;
}

static uint32_t core_text_hash(const std::string& text) {
    uint32_t hash = 2166136261u;
    for (unsigned char c : text) {
        hash ^= c;
        hash *= 16777619u;
    }
    return hash ^ (hash >> 15);
}

/// `<prefix>-<4 digits>`, for something that names itself nothing. The digits
/// are drawn from `seed`, not from a clock: the same config gets the same name
/// when its subscription is refreshed, so a selection that points at it holds.
template <typename Taken>
static std::string numbered_core_name(const char* prefix, const std::string& seed, const Taken& taken) {
    const uint32_t start = core_text_hash(seed);
    char name[40];
    for (uint32_t step = 0; step < 10000u; ++step) {
        snprintf(name, sizeof(name), "%s-%04u", prefix, (unsigned)((start + step) % 10000u));
        if (!taken(name)) break;
    }
    return name;
}

/// The name a config gives itself -- a share link's #fragment, a VMess `ps`, a
/// native config's own label -- or "" when it gives none.
static std::string core_profile_own_name(const std::string& text, int backend) {
    char name[4 * kMaxCoreConfigName + 1] = {};
    if (!fcae_core_profile_name(text.c_str(), AppState::core_backend_id(backend), name, sizeof(name)))
        return {};
    return clean_core_name(name);
}

/// `<core>-<digits>` for a config of `backend` that names itself nothing.
template <typename Taken>
static std::string numbered_config_name(const std::string& text, int backend, const Taken& taken) {
    return numbered_core_name(backend == 2 ? "mihomo" : backend == 1 ? "sing-box" : "xray", text, taken);
}

/// The name an unnamed config is saved under: its own, else `<core>-<digits>`.
template <typename Taken>
static std::string core_auto_name(const std::string& text, int backend, const Taken& taken) {
    const std::string own = core_profile_own_name(text, backend);
    if (!own.empty()) return unique_core_name(own, taken);
    return numbered_config_name(text, backend, taken);
}

// ---- Subscription groups --------------------------------------------------------
//
// An imported subscription is a group: the URL it came from and the configs it
// produced. The configs are ordinary saved configs -- pickable as the protocol
// and as chain exits like any other -- and the group is what lets them be
// refreshed from the URL, or removed, as one.

static int core_group_size(int group) {
    int count = 0;
    for (const AppState::CoreConfigEntry& entry : g_app.core_configs)
        if (entry.group == group) ++count;
    return count;
}

static bool core_group_name_taken(const std::string& name, int except_group) {
    for (int i = 0; i < (int)g_app.core_groups.size(); ++i)
        if (i != except_group && core_names_equal(g_app.core_groups[(size_t)i].name, name)) return true;
    return false;
}

/// The site a subscription URL belongs to, when its host is a name: what a
/// group is called if neither the user nor the feed names it. An address is not
/// a name, and neither is a bare label such as `localhost`.
static std::string subscription_site_name(const std::string& url) {
    const size_t scheme = url.find("://");
    if (scheme == std::string::npos) return {};
    const size_t begin = scheme + 3;
    const size_t end = url.find_first_of("/?#", begin);
    std::string host = url.substr(begin, end == std::string::npos ? std::string::npos : end - begin);
    const size_t at = host.rfind('@');
    if (at != std::string::npos) host.erase(0, at + 1);
    if (host.empty() || host[0] == '[') return {};
    const size_t port = host.rfind(':');
    if (port != std::string::npos) host.resize(port);
    std::transform(host.begin(), host.end(), host.begin(), [](unsigned char c) { return (char)std::tolower(c); });
    if (host.rfind("www.", 0) == 0) host.erase(0, 4);
    bool letter = false, dot = false;
    for (unsigned char c : host) {
        if (std::isalpha(c) || c >= 0x80) letter = true;
        else if (c == '.') dot = true;
        else if (!std::isdigit(c) && c != '-') return {};
    }
    if (!letter || !dot || host.back() == '.') return {};
    return clean_core_name(host);
}

/// What a group is called: the name the user typed, else the one the feed gives
/// itself, else its site, else `gp-<digits>`. Unique among the groups.
static std::string core_group_auto_name(const std::string& typed, const std::string& title,
                                        const std::string& url, int except_group) {
    const auto taken = [&](const std::string& name) { return core_group_name_taken(name, except_group); };
    for (std::string wanted : {clean_core_name(typed), clean_core_name(title), subscription_site_name(url)})
        if (!wanted.empty()) return unique_core_name(wanted, taken);
    return numbered_core_name("gp", url, taken);
}

/// The name a feed gives itself in its body rather than in a response header.
/// That is `profile-title` on a line of its own, usually commented out so that
/// link parsers skip it, and often base64-encoded; or, where the feed has no
/// such line, the `REMARKS=` line a Shadowrocket-style feed opens with.
static std::string subscription_body_title(const std::string& text) {
    static const char kKey[] = "profile-title:";
    static const char kRemarks[] = "remarks=";
    std::string remarks;
    size_t start = 0;
    for (int line_number = 0; start < text.size() && line_number < 64; ++line_number) {
        const size_t end = text.find('\n', start);
        std::string line = trim_subscription_text(text.substr(start,
            end == std::string::npos ? std::string::npos : end - start));
        start = end == std::string::npos ? text.size() : end + 1;
        if (remarks.empty() && subscription_line_opens_with(line, kRemarks)) {
            remarks = clean_core_name(trim_subscription_text(line.substr(sizeof(kRemarks) - 1)));
            continue;
        }
        size_t skip = 0;
        while (skip < line.size() && (line[skip] == '#' || line[skip] == '/' || line[skip] == ' ')) ++skip;
        line.erase(0, skip);
        if (line.size() <= sizeof(kKey) - 1 || !subscription_line_opens_with(line, kKey)) continue;
        std::string value = trim_subscription_text(line.substr(sizeof(kKey) - 1));
        if (value.rfind("base64:", 0) == 0) {
            std::string decoded;
            if (!decode_subscription_base64(value.substr(7), decoded)) return {};
            value = decoded;
        }
        return clean_core_name(value);
    }
    return remarks;
}

struct SubscriptionProfile {
    std::string text;
    /// The name the profile gives itself, or "" when it gives none.
    std::string name;
    /// The core it is stored under: 0 = Xray, 1 = sing-box, 2 = Mihomo.
    int backend = 0;
};

struct SubscriptionParse {
    /// Every profile the selected core accepts, in feed order.
    std::vector<SubscriptionProfile> profiles;
    int skipped = 0;
    std::string first_problem;
    /// The feed's own name, when its body carries one.
    std::string title;
};

static bool validate_subscription_profile(const std::string& text, int backend,
                                          std::string& reason) {
    if (text.empty()) {
        reason = "the profile is empty";
        return false;
    }
    if (text.size() > kMaxCoreConfigText) {
        reason = "the profile exceeds the 128 KiB saved-config limit";
        return false;
    }
    char error[224] = {};
    if (!fcae_core_check_profile(text.c_str(), AppState::core_backend_id(backend),
                                 error, sizeof(error))) {
        reason = error[0] ? error : "the selected core rejected this profile";
        return false;
    }
    return true;
}

/// Why configs past the end of the list were left out.
static std::string core_list_limit_text() {
    return "the saved-config list holds at most " + std::to_string(kMaxCoreConfigs) + " configs";
}

/// Whether `text` opens with a share link: the first line of it that says
/// anything is one. Comments and the feed's own header lines say nothing.
static bool subscription_starts_with_link(const std::string& text) {
    size_t start = 0;
    while (start <= text.size()) {
        const size_t end = text.find('\n', start);
        const std::string line = trim_subscription_text(text.substr(start,
            end == std::string::npos ? std::string::npos : end - start));
        if (!line.empty() && line[0] != '#' && line.rfind("//", 0) != 0 && !subscription_metadata_line(line))
            return subscription_uri_line(line);
        if (end == std::string::npos) break;
        start = end + 1;
    }
    return false;
}

/// The core a profile from a subscription is stored under: the first of Xray,
/// sing-box and Mihomo that accepts it, so a feed that mixes protocols is
/// imported whole and nobody has to know which core runs which. -1 when none
/// of them does, with `reason` saying why: what two cores agree on is the
/// profile's own fault, and otherwise the first core's answer stands.
static int subscription_profile_backend(const std::string& text, std::string& reason) {
    std::string reasons[3];
    for (int backend = 0; backend < 3; ++backend)
        if (validate_subscription_profile(text, backend, reasons[backend])) return backend;
    reason = reasons[1] == reasons[2] ? reasons[1] : reasons[0];
    return -1;
}

/// Read what a subscription offers: share links, one to a line, or one native
/// config, either of them possibly base64-encoded, each under the core that
/// takes it. Nothing is stored here; the caller decides what the profiles
/// replace.
static SubscriptionParse parse_core_subscription(const std::string& raw_body) {
    SubscriptionParse parsed;
    const std::string body = trim_subscription_text(raw_body);
    parsed.title = subscription_body_title(body);
    std::string validation_error;
    int ignored = 0, overflow = 0;
    std::vector<std::string> links;
    const auto read = [&](const std::string& text) {
        links = subscription_links(text, ignored, overflow);
        // Text that opens with a link is a list of links and is read line by
        // line, never as one profile. The engine reads a link's name on to the
        // end of the text, so a whole list checks out as its first link, named
        // after all the others: asked first, it made one config of a feed.
        if (!links.empty() && subscription_starts_with_link(text)) return true;
        std::string reason;
        const int backend = subscription_profile_backend(text, reason);
        if (backend >= 0) {
            links.clear();
            ignored = overflow = 0;
            parsed.profiles.push_back({text, core_profile_own_name(text, backend), backend});
            return true;
        }
        // Links under lines that are neither links nor a config.
        if (!links.empty()) return true;
        validation_error = std::move(reason);
        return false;
    };
    if (!read(body)) {
        std::string decoded;
        if (decode_subscription_base64(body, decoded) && decoded != body) {
            if (parsed.title.empty()) parsed.title = subscription_body_title(decoded);
            read(decoded);
        }
    }
    for (const std::string& link : links) {
        std::string reason;
        const int backend = subscription_profile_backend(link, reason);
        if (backend >= 0) {
            parsed.profiles.push_back({link, core_profile_own_name(link, backend), backend});
        } else {
            ++parsed.skipped;
            if (parsed.first_problem.empty()) parsed.first_problem = std::move(reason);
        }
    }
    if (links.empty()) {
        if (parsed.profiles.empty())
            parsed.first_problem = "no share links were found, and the text is not a native Xray, "
                "sing-box or Mihomo config"
                + (validation_error.empty() ? std::string() : " (" + validation_error + ")");
        return parsed;
    }
    parsed.skipped += overflow + ignored;
    if (parsed.first_problem.empty() && overflow) parsed.first_problem = core_list_limit_text();
    if (parsed.first_problem.empty() && ignored)
        parsed.first_problem = "some lines are not share links or recognized subscription headers";
    return parsed;
}

/// Re-point everything that names a saved config by position after the list was
/// rebuilt. `moved[i]` is where old row `i` went, or -1 when it is gone. A
/// selection whose config is gone is given up rather than handed to whichever
/// config now sits in its place, and one that already pointed past the list
/// keeps pointing past it.
static void core_configs_remap(const std::vector<int>& moved) {
    const int old_count = (int)moved.size();
    const int new_count = (int)g_app.core_configs.size();
    const auto remap = [&](int index, bool& gone) {
        gone = false;
        if (index < 0) return index;
        if (index >= old_count) return new_count + (index - old_count);
        gone = moved[(size_t)index] < 0;
        return moved[(size_t)index];
    };
    bool gone = false;
    if (g_app.core_selected >= 0) {
        const int to = remap(g_app.core_selected, gone);
        if (gone) apply_transport(0);
        else g_app.core_selected = to;
    }
    std::vector<int> rebuilt;
    rebuilt.reserve(g_app.chain_transports.size());
    for (int transport : g_app.chain_transports) {
        if (!transport_is_core(transport)) {
            rebuilt.push_back(transport);
            continue;
        }
        const int to = remap(transport - kCoreTransportBase, gone);
        if (!gone) rebuilt.push_back(kCoreTransportBase + to);
    }
    g_app.chain_transports.swap(rebuilt);
    if (s_core_editor_row >= 0) {
        const int to = remap(s_core_editor_row, gone);
        if (gone) {
            s_core_editor_row = -1;
            s_core_editor_open = false;
        } else {
            s_core_editor_row = to;
        }
    }
}

struct CoreGroupChange {
    int total = 0;
    int added = 0;
    int removed = 0;
    /// The config the main protocol ran is no longer in the subscription.
    bool lost_selection = false;
};

/// Put what a subscription now offers into `group`, in place of what it held.
/// A config the feed still lists under the same name stays the same row as far
/// as the protocol choice and the chain are concerned. Returns false and leaves
/// the group alone when nothing usable came back: a feed that is down must not
/// empty the list the user connects with.
static bool core_group_apply(int group, const std::string& group_name,
                             SubscriptionParse& parsed, CoreGroupChange& change) {
    const int old_count = (int)g_app.core_configs.size();
    int outside = 0;
    for (const AppState::CoreConfigEntry& entry : g_app.core_configs)
        if (entry.group != group) ++outside;

    std::vector<AppState::CoreConfigEntry> fresh;
    fresh.reserve(parsed.profiles.size());
    const auto taken = [&](const std::string& name) {
        for (const AppState::CoreConfigEntry& entry : g_app.core_configs)
            if (entry.group != group && core_names_equal(entry.name, name)) return true;
        for (const AppState::CoreConfigEntry& entry : fresh)
            if (core_names_equal(entry.name, name)) return true;
        return false;
    };
    const bool lone = parsed.profiles.size() == 1;
    for (SubscriptionProfile& profile : parsed.profiles) {
        if (outside + (int)fresh.size() >= kMaxCoreConfigs) {
            ++parsed.skipped;
            if (parsed.first_problem.empty()) parsed.first_problem = core_list_limit_text();
            continue;
        }
        AppState::CoreConfigEntry entry;
        entry.backend = profile.backend;
        entry.group = group;
        // A feed that is one unnamed config is what the group is: it goes by
        // the group's name instead of a made-up one.
        if (!profile.name.empty()) entry.name = unique_core_name(profile.name, taken);
        else if (lone && !group_name.empty()) entry.name = unique_core_name(group_name, taken);
        else entry.name = numbered_config_name(profile.text, profile.backend, taken);
        entry.text = std::move(profile.text);
        AppState::refresh_core_listeners(entry);
        fresh.push_back(std::move(entry));
    }
    if (fresh.empty()) return false;

    // The group keeps its place in the list: its new configs go where its first
    // old one was, or at the end when it held none.
    int insert_at = outside;
    {
        int before = 0;
        for (const AppState::CoreConfigEntry& entry : g_app.core_configs) {
            if (entry.group == group) {
                insert_at = before;
                break;
            }
            ++before;
        }
    }
    std::vector<int> moved((size_t)old_count, -1);
    std::vector<AppState::CoreConfigEntry> rebuilt;
    rebuilt.reserve((size_t)outside + fresh.size());
    const int fresh_count = (int)fresh.size();
    int kept = 0;
    for (int i = 0, others = 0; i < old_count; ++i) {
        const AppState::CoreConfigEntry& entry = g_app.core_configs[(size_t)i];
        if (entry.group != group) {
            moved[(size_t)i] = others < insert_at ? others : others + fresh_count;
            ++others;
            continue;
        }
        for (int j = 0; j < fresh_count; ++j) {
            if (core_names_equal(fresh[(size_t)j].name, entry.name)) {
                moved[(size_t)i] = insert_at + j;
                ++kept;
                break;
            }
        }
    }
    change.total = fresh_count;
    change.added = fresh_count - kept;
    change.removed = (old_count - outside) - kept;
    change.lost_selection = g_app.core_selected >= 0 && g_app.core_selected < old_count
        && moved[(size_t)g_app.core_selected] < 0;

    bool inserted = false;
    const auto insert_fresh = [&] {
        for (AppState::CoreConfigEntry& entry : fresh) rebuilt.push_back(std::move(entry));
        inserted = true;
    };
    for (int i = 0, others = 0; i < old_count; ++i) {
        AppState::CoreConfigEntry& entry = g_app.core_configs[(size_t)i];
        if (entry.group == group) continue;
        if (!inserted && others == insert_at) insert_fresh();
        rebuilt.push_back(std::move(entry));
        ++others;
    }
    if (!inserted) insert_fresh();
    g_app.core_configs.swap(rebuilt);
    core_configs_remap(moved);
    return true;
}

/// Remove a group and every config it holds.
static void core_group_remove(int group) {
    if (group < 0 || group >= (int)g_app.core_groups.size()) return;
    const int old_count = (int)g_app.core_configs.size();
    std::vector<int> moved((size_t)old_count, -1);
    std::vector<AppState::CoreConfigEntry> rebuilt;
    rebuilt.reserve(g_app.core_configs.size());
    for (int i = 0; i < old_count; ++i) {
        AppState::CoreConfigEntry& entry = g_app.core_configs[(size_t)i];
        if (entry.group == group) continue;
        if (entry.group > group) --entry.group;
        moved[(size_t)i] = (int)rebuilt.size();
        rebuilt.push_back(std::move(entry));
    }
    g_app.core_configs.swap(rebuilt);
    const std::string removed_key = core_group_state_key(g_app.core_groups[(size_t)group]);
    s_core_group_open.erase(removed_key);
    s_protocol_group_open.erase(removed_key);
    g_app.core_groups.erase(g_app.core_groups.begin() + group);
    core_configs_remap(moved);
    // The dialogs name groups by position as well, and so does a download that
    // is still on its way: one for this group is left with a position no group
    // has, so its result is dropped instead of filling another group.
    if (s_core_import_group == group) s_core_import_group = -1;
    else if (s_core_import_group > group) --s_core_import_group;
    if (s_core_fetch_group == group) s_core_fetch_group = kMaxCoreGroups;
    else if (s_core_fetch_group > group && s_core_fetch_group < kMaxCoreGroups) --s_core_fetch_group;
}

/// How long ago a group was filled, as its row says it: "5 min ago", or
/// nothing for a group that never was.
static std::string core_group_age(int64_t updated) {
    if (updated <= 0) return {};
    const int64_t age = (int64_t)std::time(nullptr) - updated;
    char text[32];
    if (age < 90) return "just now";
    if (age < 5400) snprintf(text, sizeof(text), "%d min ago", (int)((age + 30) / 60));
    else if (age < 2 * 86400) snprintf(text, sizeof(text), "%d h ago", (int)((age + 1800) / 3600));
    else snprintf(text, sizeof(text), "%d d ago", (int)(age / 86400));
    return text;
}
/// The same as a clause: "updated 5 min ago", or "never updated".
static std::string core_group_updated(int64_t updated) {
    const std::string age = core_group_age(updated);
    return age.empty() ? "never updated" : "updated " + age;
}

static void set_core_import_status(bool error, bool warning, const char* format, ...) {
    va_list args;
    va_start(args, format);
    vsnprintf(s_core_import_status, sizeof(s_core_import_status), format, args);
    va_end(args);
    s_core_import_status_error = error;
    s_core_import_status_warning = warning;
    ++s_core_import_status_revision;
}

/// How a download, a save or a removal ended is news for a moment and after
/// that only in the way, so the line takes itself down: after five seconds, or
/// after the time a longer one takes to read. What a download is doing stays
/// up for as long as it runs.
static void expire_core_import_status(double now) {
    static uint64_t timed_revision = 0;
    static double deadline = 0.0;
    if (!s_core_import_status[0] || s_core_import_in_progress) {
        deadline = 0.0;
        return;
    }
    if (!deadline || timed_revision != s_core_import_status_revision) {
        timed_revision = s_core_import_status_revision;
        deadline = now + std::clamp(2.0 + (double)strlen(s_core_import_status) / 20.0, 5.0, 12.0);
        return;
    }
    if (now >= deadline) {
        s_core_import_status[0] = 0;
        deadline = 0.0;
        ui_request_redraw();
    }
}

/// `text` as the end of a status sentence: with a full stop, but only one.
static std::string sentence_end(std::string text) {
    while (!text.empty() && std::isspace((unsigned char)text.back())) text.pop_back();
    if (!text.empty() && text.back() != '.' && text.back() != '!' && text.back() != '?') text.push_back('.');
    return text;
}

/// A download finished: fill the group it was for, creating it for an import.
static void finish_core_subscription_fetch(const std::string& body, const std::string& header_title,
                                           const std::string& file_name) {
    SubscriptionParse parsed = parse_core_subscription(body);
    int group = s_core_fetch_group;
    const bool creating = group < 0;
    if (!creating && group >= (int)g_app.core_groups.size()) {
        set_core_import_status(true, false, "The group was removed before its subscription arrived.");
        return;
    }
    if (creating && g_app.core_groups.size() >= (size_t)kMaxCoreGroups) {
        set_core_import_status(true, false, "There are already %d groups. Remove one first.", kMaxCoreGroups);
        return;
    }
    // The response header is the feed speaking for itself; a title line in the
    // body is the same statement by other means. The name of the file it is
    // sent as is all a Clash-style feed says, and says less: it comes last.
    // The core returns a URL fragment in file_name only when no filename exists.
    const std::string title = !header_title.empty() ? header_title
        : !parsed.title.empty() ? parsed.title : file_name;
    std::string name;
    if (creating) {
        name = core_group_auto_name(s_core_fetch_name, title, s_core_fetch_url, -1);
    } else if (s_core_fetch_origin == kCoreFetchManage) {
        // The dialog's name field decides, and emptied it asks for the feed's.
        name = core_group_auto_name(s_core_fetch_name, title, s_core_fetch_url, group);
    } else if (!clean_core_name(s_core_fetch_name).empty()) {
        // A URL that is already a group, imported again under a name.
        name = core_group_auto_name(s_core_fetch_name, {}, s_core_fetch_url, group);
    } else {
        name = g_app.core_groups[(size_t)group].name;
    }
    if (creating) {
        g_app.core_groups.emplace_back();
        group = (int)g_app.core_groups.size() - 1;
    }
    const std::string old_group_key = creating ? std::string()
        : core_group_state_key(g_app.core_groups[(size_t)group]);
    CoreGroupChange change;
    if (!core_group_apply(group, name, parsed, change)) {
        if (creating) g_app.core_groups.pop_back();
        const std::string problem = sentence_end(parsed.first_problem.empty()
            ? "check the URL" : parsed.first_problem);
        set_core_import_status(true, false, "Nothing was imported: %s%s", problem.c_str(),
            creating ? "" : " The group keeps the configs it had.");
        return;
    }
    {
        AppState::CoreGroupEntry& entry = g_app.core_groups[(size_t)group];
        entry.name = name;
        entry.url = s_core_fetch_url;
        // Each config keeps its own core now. The field stays in the settings
        // file for the builds that read one core per group.
        entry.backend = parsed.profiles.empty() ? 0 : parsed.profiles.front().backend;
        entry.updated = (int64_t)std::time(nullptr);
    }
    const std::string new_group_key = core_group_state_key(g_app.core_groups[(size_t)group]);
    if (!creating) transfer_core_group_state(old_group_key, new_group_key);
    if (s_core_fetch_origin == kCoreFetchImport) {
        // An import answers in the list: the dialog closes on the group it
        // made, or found, opened and in view.
        set_core_group_expanded(s_core_group_open, new_group_key, true);
        s_core_group_reveal = group;
        s_core_import_should_close = true;
    } else if (s_core_fetch_origin == kCoreFetchManage && s_core_import_group == group) {
        snprintf(s_core_import_name, sizeof(s_core_import_name), "%s", name.c_str());
        snprintf(s_core_import_url, sizeof(s_core_import_url), "%s", s_core_fetch_url.c_str());
    }
    std::string text;
    char counts[192];
    if (creating) {
        snprintf(counts, sizeof(counts), "Imported %d config%s into \"%s\".",
                 change.total, change.total == 1 ? "" : "s", name.c_str());
    } else {
        snprintf(counts, sizeof(counts), "\"%s\" now has %d config%s (%d new, %d removed).",
                 name.c_str(), change.total, change.total == 1 ? "" : "s", change.added, change.removed);
    }
    text = counts;
    if (parsed.skipped > 0) {
        snprintf(counts, sizeof(counts), " Skipped %d line%s", parsed.skipped, parsed.skipped == 1 ? "" : "s");
        text += counts;
        text += parsed.first_problem.empty() ? "." : ": " + sentence_end(parsed.first_problem);
    }
    if (change.lost_selection)
        text += " The config that was selected as the protocol is no longer in it, so the protocol was reset.";
    set_core_import_status(false, parsed.skipped > 0 || change.lost_selection, "%s", text.c_str());
}

/// Download `url` for `group`, or for a group that does not exist yet (`-1`).
/// `name` is what the user typed as the group's name, "" when nothing.
static void begin_core_subscription_fetch(int group, const std::string& url_text, const std::string& name,
                                          CoreFetchOrigin origin) {
    const std::string url = trim_subscription_text(url_text);
    if (url.empty()) {
        set_core_import_status(true, false, "Enter the subscription URL.");
        return;
    }
    s_core_fetch_group = group;
    s_core_fetch_url = url;
    s_core_fetch_name = name;
    s_core_fetch_origin = origin;
    if (group >= 0 && group < (int)g_app.core_groups.size())
        set_core_import_status(false, false, "Refreshing \"%s\"...", g_app.core_groups[(size_t)group].name.c_str());
    else
        set_core_import_status(false, false, "Downloading subscription...");
    uint64_t request_id;
    {
        std::lock_guard<std::mutex> lock(s_core_import_mutex);
        request_id = ++s_core_import_request_id;
        s_core_import_awaiting = true;
        s_core_import_result_ready = false;
        s_core_import_result.clear();
        s_core_import_result_title.clear();
        s_core_import_result_file_name.clear();
    }
    s_core_import_in_progress = true;
    try {
        std::thread([request_id, url] {
            try {
                std::vector<char> response((size_t)FCAE_SUBSCRIPTION_MAX_BODY + 1, '\0');
                char title[256] = {};
                char file_name[256] = {};
                const bool success = fcae_fetch_subscription_titled(
                    url.c_str(), response.data(), (uint32_t)response.size(), title, sizeof(title),
                    file_name, sizeof(file_name));
                ui_core_subscription_fetch_complete(request_id, success, response.data(), title, file_name);
            } catch (...) {
                ui_core_subscription_fetch_complete(request_id, false,
                    "Could not start the subscription download.", {}, {});
            }
        }).detach();
    } catch (...) {
        ui_core_subscription_fetch_complete(request_id, false,
            "Could not start the subscription download.", {}, {});
    }
}

static void cancel_core_subscription_fetch() {
    {
        std::lock_guard<std::mutex> lock(s_core_import_mutex);
        ++s_core_import_request_id;
        s_core_import_awaiting = false;
        s_core_import_result_ready = false;
        s_core_import_result.clear();
        s_core_import_result_title.clear();
        s_core_import_result_file_name.clear();
    }
    s_core_import_in_progress = false;
    set_core_import_status(false, false, "Download cancelled.");
}

static void poll_core_subscription_fetch() {
    bool ready = false;
    bool success = false;
    std::string result, title, file_name;
    {
        std::lock_guard<std::mutex> lock(s_core_import_mutex);
        if (s_core_import_result_ready) {
            ready = true;
            success = s_core_import_result_ok;
            result = std::move(s_core_import_result);
            title = std::move(s_core_import_result_title);
            file_name = std::move(s_core_import_result_file_name);
            s_core_import_result.clear();
            s_core_import_result_title.clear();
            s_core_import_result_file_name.clear();
            s_core_import_result_ready = false;
            s_core_import_awaiting = false;
        }
    }
    if (!ready) return;
    s_core_import_in_progress = false;
    if (!success) {
        // The engine's reasons start lower case; a status line is a sentence.
        if (!result.empty()) result[0] = (char)std::toupper((unsigned char)result[0]);
        set_core_import_status(true, false, "%s", sentence_end(result).c_str());
    } else {
        finish_core_subscription_fetch(result, title, file_name);
    }
}

// ---- Paste ------------------------------------------------------------------------
//
// "+ Paste" adds what the clipboard holds and asks nothing: share links, one
// to a line, or one native config, either of them possibly base64-encoded.
// That is what a subscription's body may be, and it is read by the same
// parser, so each config goes under the first of Xray, sing-box and Mihomo
// that accepts it. Links that share a line, as a chat or a web page may hand
// them over, are put on a line each first. A lone web address that none of
// the cores runs as a proxy is where a subscription is fetched from, and is
// imported as one.

/// Whether `text` is one http(s) address and nothing else.
static bool is_web_address(const std::string& text) {
    if (text.size() >= sizeof(s_core_import_url)) return false;
    if (!subscription_line_opens_with(text, "https://") && !subscription_line_opens_with(text, "http://"))
        return false;
    return std::none_of(text.begin(), text.end(), [](unsigned char c) {
        return std::isspace(c) != 0 || std::iscntrl(c) != 0;
    });
}

/// Whether a web address names a user or a port, the way one that is a proxy
/// does: `https://user:secret@host`, `http://10.0.0.1:8080`. The link grammar
/// also reads a bare `https://host` as an open proxy on port 443, but nobody
/// shares a proxy like that and every site's address looks like it, so one
/// that names neither is never offered to the cores.
static bool web_address_names_proxy(const std::string& url) {
    const size_t begin = url.find("://") + 3;
    const size_t end = url.find_first_of("/?#", begin);
    const std::string authority = url.substr(begin, end == std::string::npos ? std::string::npos : end - begin);
    if (authority.find('@') != std::string::npos) return true;
    // A colon inside brackets belongs to an IPv6 address.
    const size_t colon = authority.rfind(':');
    return colon != std::string::npos && colon + 1 < authority.size()
        && authority.find(']', colon) == std::string::npos;
}

/// Share links that came on one line with blanks between them, put on a line
/// each. The engine reads a link's name on to the end of its line, so left
/// alone the first link is saved under a name made of the others, or the line
/// is refused. A line is broken only where what follows is a link that one of
/// the cores takes by itself, so a name that merely mentions a scheme stays
/// whole, and never at a web address, which is far more often part of a name
/// than an HTTP proxy. Text that holds no such line comes back as it was.
static std::string unjoin_pasted_links(const std::string& text) {
    // Whether a link may start at `at`: a scheme that follows a blank.
    const auto link_starts_at = [](const std::string& line, size_t at) {
        if (line[at - 1] != ' ' && line[at - 1] != '\t') return false;
        size_t scheme_end = at;
        while (scheme_end < line.size()) {
            const unsigned char c = (unsigned char)line[scheme_end];
            if (!std::isalnum(c) && c != '+' && c != '.' && c != '-') break;
            ++scheme_end;
        }
        if (scheme_end == at || line.compare(scheme_end, 3, "://") != 0) return false;
        const std::string scheme = line.substr(at, scheme_end + 3 - at);
        return !subscription_line_opens_with(scheme, "http://")
            && !subscription_line_opens_with(scheme, "https://");
    };
    std::string out;
    int breaks = 0;
    size_t start = 0;
    while (start <= text.size()) {
        const size_t end = text.find('\n', start);
        const std::string raw = text.substr(start,
            end == std::string::npos ? std::string::npos : end - start);
        const std::string line = trim_subscription_text(raw);
        std::vector<size_t> starts;
        if (subscription_uri_line(line))
            for (size_t at = 1; at < line.size(); ++at)
                if (link_starts_at(line, at)) starts.push_back(at);
        size_t from = 0;
        for (size_t i = 0; i < starts.size() && breaks < kMaxCoreConfigs; ++i) {
            const size_t next = i + 1 < starts.size() ? starts[i + 1] : line.size();
            std::string reason;
            if (subscription_profile_backend(
                    trim_subscription_text(line.substr(starts[i], next - starts[i])), reason) < 0)
                continue;
            out += trim_subscription_text(line.substr(from, starts[i] - from));
            out += '\n';
            from = starts[i];
            ++breaks;
        }
        out += from ? line.substr(from) : raw;
        if (end == std::string::npos) break;
        out += '\n';
        start = end + 1;
    }
    return breaks ? out : text;
}

/// Add what `clipboard` holds to the configs added by hand, and say on the
/// list's status line what became of it.
static void paste_core_configs(const char* clipboard) {
    const std::string text = trim_subscription_text(clipboard ? clipboard : "");
    if (text.empty()) {
        set_core_import_status(true, false, "The clipboard holds no text.");
        return;
    }
    if (text.size() > FCAE_SUBSCRIPTION_MAX_BODY) {
        set_core_import_status(true, false, "The clipboard holds more than %u MiB of text.",
                               (unsigned)(FCAE_SUBSCRIPTION_MAX_BODY / (1024u * 1024u)));
        return;
    }
    const bool web_address = is_web_address(text);
    SubscriptionParse parsed;
    if (!web_address || web_address_names_proxy(text))
        parsed = parse_core_subscription(unjoin_pasted_links(text));
    if (parsed.profiles.empty() && web_address) {
        // The same URL is the group that already exists: it is refreshed, the
        // way the import dialog does it.
        int existing = -1;
        for (int g = 0; g < (int)g_app.core_groups.size() && existing < 0; ++g)
            if (g_app.core_groups[(size_t)g].url == text) existing = g;
        begin_core_subscription_fetch(existing, text, {}, kCoreFetchImport);
        return;
    }
    if (parsed.profiles.empty()) {
        set_core_import_status(true, false, "Nothing was added: %s", sentence_end(
            parsed.first_problem.empty() ? "the clipboard holds no config" : parsed.first_problem).c_str());
        return;
    }
    const auto taken = [](const std::string& name) { return !core_config_name_free(name.c_str(), -1); };
    int added = 0;
    int known = 0;
    int per_core[3] = {};
    int first_row = -1;
    for (SubscriptionProfile& profile : parsed.profiles) {
        // Pasting the same text twice is one config, not two: without this a
        // second press doubles a list that has no way to remove rows in bulk.
        const bool saved = std::any_of(g_app.core_configs.begin(), g_app.core_configs.end(),
            [&](const AppState::CoreConfigEntry& entry) {
                return core_config_group(entry) < 0 && entry.backend == profile.backend
                    && entry.text == profile.text;
            });
        if (saved) {
            ++known;
            continue;
        }
        if (g_app.core_configs.size() >= (size_t)kMaxCoreConfigs) {
            ++parsed.skipped;
            if (parsed.first_problem.empty()) parsed.first_problem = core_list_limit_text();
            continue;
        }
        AppState::CoreConfigEntry entry;
        entry.backend = profile.backend;
        entry.name = profile.name.empty() ? numbered_config_name(profile.text, profile.backend, taken)
                                          : unique_core_name(profile.name, taken);
        entry.text = std::move(profile.text);
        AppState::refresh_core_listeners(entry);
        if (first_row < 0) first_row = (int)g_app.core_configs.size();
        ++per_core[std::clamp(entry.backend, 0, 2)];
        g_app.core_configs.push_back(std::move(entry));
        ++added;
    }
    if (added == 0 && known == 0) {
        // Every one of them ran into the list's limit.
        set_core_import_status(true, false, "Nothing was added: %s", sentence_end(parsed.first_problem).c_str());
        return;
    }
    std::string message;
    char part[192];
    if (added > 0) {
        // How many, and under which core: "Added 1 Xray config." Where it was
        // not one core for all of them, how many each core took.
        std::string cores;
        int cores_used = 0;
        for (int backend = 0; backend < 3; ++backend) {
            if (!per_core[backend]) continue;
            snprintf(part, sizeof(part), "%s%d %s", cores.empty() ? "" : ", ", per_core[backend],
                     AppState::core_backend_name(backend));
            cores += part;
            ++cores_used;
        }
        if (cores_used == 1)
            snprintf(part, sizeof(part), "Added %s config%s.", cores.c_str(), added == 1 ? "" : "s");
        else
            snprintf(part, sizeof(part), "Added %d configs: %s.", added, cores.c_str());
        message = part;
    }
    if (known > 0) {
        if (added > 0) snprintf(part, sizeof(part), " %d more %s already saved.", known, known == 1 ? "was" : "were");
        else if (known == 1) snprintf(part, sizeof(part), "This config is already saved.");
        else snprintf(part, sizeof(part), "These %d configs are already saved.", known);
        message += part;
    }
    if (parsed.skipped > 0) {
        snprintf(part, sizeof(part), "%sSkipped %d line%s", message.empty() ? "" : " ", parsed.skipped,
                 parsed.skipped == 1 ? "" : "s");
        message += part;
        message += parsed.first_problem.empty() ? "." : ": " + sentence_end(parsed.first_problem);
    }
    if (added > 0) s_core_row_reveal = first_row;
    set_core_import_status(false, added == 0 || parsed.skipped > 0, "%s", message.c_str());
}

void ui_core_import_tick() {
    const bool was_busy = s_core_import_in_progress;
    poll_core_subscription_fetch();
    if (was_busy && !s_core_import_in_progress) ui_save_config();
}
/// Every config in the library, as one batch -- what Test All asks for.
static std::vector<fcae_core_test::Config> core_test_batch() {
    std::vector<fcae_core_test::Config> jobs;
    jobs.reserve(g_app.core_configs.size());
    for (const auto& entry : g_app.core_configs)
        jobs.push_back({AppState::core_backend_id(entry.backend), entry.text});
    return jobs;
}

/// The hint a Test button carries for one subscription group: which group and
/// how many of its configs.
static const char* group_test_tooltip(int count, const char* name) {
    static std::string text;
    text = (count == 1 ? "Test the one config in \"" : "Test all " + std::to_string(count) + " configs in \"")
        + std::string(name) + "\".";
    return text.c_str();
}

/// Starts a core-config batch over the rows it measures. The rows are marked
/// first, and every mark is rolled back when the engine refuses the batch.
static bool start_core_batch(std::vector<fcae_core_test::Config> jobs,
                             const std::vector<int64_t>& rows) {
    if (fcae_core_test::busy()) return false;
    const uint32_t workers = (uint32_t)std::clamp(g_app.test_workers, 0, 32);
    struct PreviousRow { size_t row; int64_t saved_ms; };
    std::vector<PreviousRow> previous_rows;
    std::map<std::pair<int, std::string>, fcae_core_test::Result> previous_results;
    previous_rows.reserve(std::min(jobs.size(), rows.size()));
    for (size_t i = 0; i < jobs.size() && i < rows.size(); ++i) {
        if (rows[i] < 0 || (size_t)rows[i] >= g_app.core_configs.size()) continue;
        const size_t row = (size_t)rows[i];
        previous_rows.push_back({row, g_app.core_configs[row].last_test_ms});
        g_app.core_configs[row].last_test_ms = -2;
        const auto key = std::make_pair(jobs[i].backend, jobs[i].text);
        if (previous_results.find(key) != previous_results.end()) continue;
        fcae_core_test::Result result;
        if (fcae_core_test::get(jobs[i], result)) {
            previous_results.emplace(key, std::move(result));
            fcae_core_test::put(jobs[i], {-2, {}});
        }
    }
    if (!fcae_core_test::start(jobs, workers)) {
        for (const auto& item : previous_rows) g_app.core_configs[item.row].last_test_ms = item.saved_ms;
        for (const auto& item : previous_results)
            fcae_core_test::put({item.first.first, item.first.second}, item.second);
        return false;
    }
    return true;
}

/// The hint a Test button carries, said once for all of them: what the press
/// will test.
static const char* test_tooltip(int count) {
    static std::string text;
    text = count == 1 ? "Test this config." : ("Test these " + std::to_string(count) + " configs.");
    return text.c_str();
}

/// The configs of one subscription group, as a batch. Shared by the library's
/// group rows and the protocol dialog's rows, so "the group's configs" means
/// the same set in both places.
static std::vector<fcae_core_test::Config> core_group_test_batch(int group) {
    std::vector<fcae_core_test::Config> jobs;
    for (const auto& entry : g_app.core_configs)
        if (entry.group == group) jobs.push_back({AppState::core_backend_id(entry.backend), entry.text});
    return jobs;
}

int ui_core_group_config_count(int group) {
    int count = 0;
    for (const auto& entry : g_app.core_configs)
        if (entry.group == group) ++count;
    return count;
}

bool ui_core_test_group(int group) {
    if (group<0 || (size_t)group>=g_app.core_groups.size()) return false;
    // The rows this press measures are the group's own configs, by position in
    // the library.
    std::vector<int64_t> rows;
    for (size_t i = 0; i < g_app.core_configs.size(); ++i)
        if (g_app.core_configs[i].group == group) rows.push_back((int64_t)i);
    return start_core_batch(core_group_test_batch(group), rows);
}
/// "+ Paste" was pressed.
static void request_core_paste() {
    if (!UiText::refresh_clipboard) {
        paste_core_configs(ImGui::GetClipboardText());
        return;
    }
    // This host hands ImGui a copy of the clipboard and reads the real one on
    // its own thread, so what is there now arrives a frame or two from here.
    s_core_paste_pending = true;
    s_core_paste_revision = UiText::clipboard_revision;
    s_core_paste_deadline = ui_now_seconds() + 3.0;
    UiText::refresh_clipboard();
    ui_request_redraw();
}

/// Carry out a paste whose clipboard has arrived, or give up on one that never
/// will. Called on every frame the saved-configs dialog draws.
static void poll_core_paste() {
    if (!s_core_paste_pending) return;
    if (UiText::clipboard_revision != s_core_paste_revision) {
        s_core_paste_pending = false;
        paste_core_configs(ImGui::GetClipboardText());
    } else if (ui_now_seconds() >= s_core_paste_deadline) {
        s_core_paste_pending = false;
        set_core_import_status(true, false, "Could not read the clipboard.");
    } else {
        // Frames are what brings the answer, and the deadline, round.
        ui_request_redraw();
    }
}

/// Validate the editor's buffers against the rules the engine parses the
/// library with, so a config that saves is a config that runs: the name is a
/// reference in that document and must be unique, the profile has to parse for
/// the core it is stored under, and every field is bounded in bytes.
///
/// `row` is the entry being rewritten, or -1 for one that does not exist yet.
static void core_config_check(int row) {
    s_core_status_error = true;
    s_core_auto_name.clear();
    const std::string name = trim_subscription_text(s_core_name_buf);
    const bool empty_text = s_core_text_buf.empty() || s_core_text_buf[0] == 0;
    if (name.empty() && empty_text) {
        // A form nobody has filled in yet is not a mistake to paint red: the
        // Save button stays disabled and the status stays silent.
        s_core_status[0] = 0;
        return;
    }
    // The name is optional: left empty, the config goes by the name it gives
    // itself, or by one made up for it (below, once it is known to be valid).
    if (name.size() > kMaxCoreConfigName) {
        snprintf(s_core_status, sizeof(s_core_status), "Names are limited to %d bytes.",
                 (int)kMaxCoreConfigName);
        return;
    }
    if (std::any_of(name.begin(), name.end(),
                    [](char c) { return std::iscntrl((unsigned char)c) != 0; })) {
        snprintf(s_core_status, sizeof(s_core_status), "Names cannot contain control characters.");
        return;
    }
    if (!name.empty() && !core_config_name_free(name.c_str(), row)) {
        snprintf(s_core_status, sizeof(s_core_status),
                 "Another config is already called \"%s\".", name.c_str());
        return;
    }
    if (empty_text) {
        snprintf(s_core_status, sizeof(s_core_status),
                 "Paste a share link or the core's native config.");
        return;
    }
    const size_t length = strlen(s_core_text_buf.data());
    if (length > kMaxCoreConfigText) {
        snprintf(s_core_status, sizeof(s_core_status),
                 "Configs are limited to %d KiB.", (int)(kMaxCoreConfigText / 1024));
        return;
    }
    char reason[224] = {};
    const int32_t backend = AppState::core_backend_id(s_core_backend_buf);
    if (!fcae_core_check_profile(s_core_text_buf.data(), backend, reason, sizeof(reason))) {
        snprintf(s_core_status, sizeof(s_core_status), "%s", reason);
        return;
    }
    // Every session dialect dials its listener through SOCKS5 — TUN mode, a
    // chained hop, the Psiphon egress — but that is a fact about running the
    // config, not about it being one. An HTTP-only config is valid and stays
    // saved; the status says what it cannot do instead of failing the row.
    uint32_t socks_port = 0;
    uint32_t http_port = 0;
    const uint32_t kinds = fcae_core_listeners(s_core_text_buf.data(), backend, &socks_port, &http_port);
    const char* core = AppState::core_backend_name(s_core_backend_buf);
    // Said before Save, so the row that appears is the row that was promised.
    std::string saved_as;
    if (name.empty()) {
        const auto taken = [&](const std::string& candidate) {
            return !core_config_name_free(candidate.c_str(), row);
        };
        s_core_auto_name = core_auto_name(s_core_text_buf.data(), s_core_backend_buf, taken);
        saved_as = " It will be saved as \"" + s_core_auto_name + "\".";
    }
    if ((kinds & FCAE_CORE_LISTENER_SOCKS) == 0) {
        s_core_status_error = false;
        snprintf(s_core_status, sizeof(s_core_status),
                 "Valid %s config. It declares no SOCKS5 inbound, so TUN mode and a chained "
                 "hop cannot run it.%s", core, saved_as.c_str());
        return;
    }
    s_core_status_error = false;
    snprintf(s_core_status, sizeof(s_core_status), "Valid %s config.%s", core, saved_as.c_str());
}

/// Store the editor's buffers as the row it was opened on, or as a new one.
/// Only called with a validated form, so the entry it writes always parses.
static void apply_core_editor() {
    AppState::CoreConfigEntry entry;
    entry.name = trim_subscription_text(s_core_name_buf);
    if (entry.name.empty()) entry.name = s_core_auto_name;
    entry.backend = s_core_backend_buf;
    entry.text = s_core_text_buf.data();
    if (s_core_editor_row >= 0 && s_core_editor_row < (int)g_app.core_configs.size()) {
        // An edited config stays in the subscription group it came from.
        entry.group = g_app.core_configs[(size_t)s_core_editor_row].group;
        g_app.core_configs[(size_t)s_core_editor_row] = std::move(entry);
    } else {
        g_app.core_configs.push_back(std::move(entry));
    }
    // What a listener can answer on is a property of the config, so the cache
    // the settings and the protocol list read is rebuilt from what was stored.
    g_app.refresh_core_listeners();
}

/// `text` shortened with an ellipsis when it does not fit `width`, so the core
/// tag beside it keeps its place on the row. What comes back is for drawing: a
/// Persian or Arabic name is measured and returned as it is drawn (UiText::rtl),
/// cut at the end it is read to.
static std::string fit_core_name(const std::string& text, float width) {
    if (ImGui::CalcTextSize(UiText::rtl(text)).x <= width) return UiText::rtl(text);
    static const char kEllipsis[] = "...";
    std::string out = text;
    while (!out.empty() && ImGui::CalcTextSize(UiText::rtl(out + kEllipsis)).x > width) {
        size_t cut = out.size() - 1;
        // Never cut a UTF-8 sequence in half: its tail bytes are 10xxxxxx.
        while (cut > 0 && ((unsigned char)out[cut] & 0xC0) == 0x80) --cut;
        out.resize(cut);
    }
    return UiText::rtl(out + kEllipsis);
}

/// One core's listener: the same switches and ports Aether and Firefox have.
/// Every control stays live whatever the library holds — a switch that greys out
/// because no saved config declares that inbound is one the user cannot set
/// before saving the config that needs it, and what a listener actually answers
/// on is the engine's call at start time.
static void core_listener_block(int backend, float width = 0.0f) {
    const char* label = AppState::core_backend_name(backend);
    bool& socks_enabled = backend == 2 ? g_app.mihomo_socks_enabled : backend == 1 ? g_app.singbox_socks_enabled : g_app.xray_socks_enabled;
    bool& http_enabled  = backend == 2 ? g_app.mihomo_http_enabled : backend == 1 ? g_app.singbox_http_enabled : g_app.xray_http_enabled;
    uint16_t& socks_port = backend == 2 ? g_app.mihomo_socks_port : backend == 1 ? g_app.singbox_socks_port : g_app.xray_socks_port;
    uint16_t& http_port  = backend == 2 ? g_app.mihomo_http_port : backend == 1 ? g_app.singbox_http_port : g_app.xray_http_port;

    // Both pairs stay live whatever the library holds. The switch is a stored
    // preference and the port is a stored value either way; what a listener can
    // answer on is decided at start time, by the config the session runs.
    fcae::SectionCaption(label);
    listener_row(backend == 2 ? "Mihomo SOCKS5" : backend == 1 ? "sing-box SOCKS5" : "Xray SOCKS5", &socks_enabled, &socks_port, 1, 65535, width);
    listener_row(backend == 2 ? "Mihomo HTTP" : backend == 1 ? "sing-box HTTP" : "Xray HTTP", &http_enabled, &http_port, 1, 65535, width);
}

/// The saved-config editor: the name the user gives a config, the core that runs
/// it and the config itself. It writes the row it was opened on, or a new one,
/// and nothing is stored before Save -- the same dialog for both acts, because
/// they are the same three fields.
static void render_core_editor() {
    static const char* const kTitle = "##core-config-editor";
    if (s_core_editor_open) {
        ImGui::OpenPopup(kTitle);
        s_core_editor_open = false;
    }
    if (!fcae_dialog(kTitle, ImVec2(680.0f, 620.0f))) return;

    fcae::SectionCaption(s_core_editor_row < 0 ? "Add config" : "Edit config");

    // This frame's edits have to be validated whether or not anything was typed:
    // an entry can be pre-filled (an edit) and a name can collide with a row the
    // user added meanwhile.
    bool changed = s_core_editor_fresh;
    s_core_editor_fresh = false;
    // A caption over its control, the way every other setting in the app is
    // laid out: a label and its field on one line collide as soon as one of them
    // grows, and the field gets the width the caption does not need. The Android
    // dialog does the same, so the two editors read alike.
    fcae::FieldCaption("Name");
    ImGui::PushItemWidth(-FLT_MIN);
    // The engine's limit plus the terminator: typing past it does nothing.
    changed |= UiText::InputTextWithHint("##core_name", "optional: taken from the config when left empty",
                                        s_core_name_buf, kMaxCoreConfigName + 1);
    ImGui::PopItemWidth();
    // Three cores, so all stay on screen: radio circles like Outbound IP
    // version, not a dropdown that hides a choice behind a click.
    fcae::FieldCaption("Core");
    {
        if (fcae::RadioButton("xray", s_core_backend_buf == 0)) {
            s_core_backend_buf = 0;
            changed = true;
        }
        ImGui::SameLine();
        if (fcae::RadioButton("sing-box", s_core_backend_buf == 1)) {
            s_core_backend_buf = 1;
            changed = true;
        }
        ImGui::SameLine();
        if (fcae::RadioButton("Mihomo", s_core_backend_buf == 2)) {
            s_core_backend_buf = 2;
            changed = true;
        }
    }
    ImGui::Spacing();
    fcae::FieldCaption("Config (share link or native config)");
    const float status_width = std::max(1.0f, ImGui::GetContentRegionAvail().x
        - ImGui::GetStyle().WindowPadding.x * 2.0f - ImGui::GetStyle().ScrollbarSize);
    const float status_height = std::clamp(ImGui::CalcTextSize(s_core_status, nullptr, false, status_width).y,
        ImGui::GetTextLineHeight(), ImGui::GetTextLineHeightWithSpacing() * 5.0f);
    float text_height = ImGui::GetContentRegionAvail().y
        - status_height - ImGui::GetFrameHeightWithSpacing()
        - ImGui::GetStyle().ItemSpacing.y * 3.0f;
    if (text_height < 160.0f) text_height = 160.0f;
    changed |= UiText::InputTextMultiline("##core_text", s_core_text_buf.data(),
                                         s_core_text_buf.size(), ImVec2(-FLT_MIN, text_height), ImGuiInputTextFlags_WordWrap);
    {
        // The config box is a text control, so it is already selectable and
        // Ctrl+C already works -- but a control holding a whole share link is
        // most often read on a phone, where there is no Ctrl and no drag that
        // does not scroll the box. The same mark the log rows carry sits in its
        // top-right corner while the pointer is over it: one press and the whole
        // config is on the clipboard. It is hit-tested rather than submitted, so
        // it never takes the press that starts a selection, and it is drawn over
        // the text area's own scrollbar end, which is empty space there.
        const ImVec2 box_min = ImGui::GetItemRectMin();
        const ImVec2 box_max = ImGui::GetItemRectMax();
        const bool box_hot = ImGui::IsItemHovered();
        const float mark_size = ImGui::GetTextLineHeight() * 0.9f;
        const ImVec2 mark_min(box_max.x - mark_size - 10.0f, box_min.y + 8.0f);
        const ImRect mark_rect(mark_min, ImVec2(mark_min.x + mark_size, mark_min.y + mark_size));
        const bool mark_hot = box_hot && mark_rect.Contains(ImGui::GetIO().MousePos);
        if (mark_hot) ImGui::SetMouseCursor(ImGuiMouseCursor_Hand);
        if (box_hot)
            UiText::Detail::DrawCopyMark(ImGui::GetWindowDrawList(), mark_min, mark_size,
                mark_hot ? IM_COL32(156, 200, 255, 255) : IM_COL32(127, 147, 176, 255));
        if (mark_hot && ImGui::IsMouseClicked(0)) {
            ImGui::SetClipboardText(s_core_text_buf.data());
            // The box's own status line says what happened, where every other
            // answer about this form already goes; no second message of its own.
            snprintf(s_core_status, sizeof(s_core_status), "Config copied to the clipboard.");
            s_core_status_error = false;
        }
        if (mark_hot) UiText::Tooltip("Copy this config");
    }
    if (changed) core_config_check(s_core_editor_row);
    ImGui::BeginChild("##core_validation", ImVec2(0, status_height));
    UiText::TextColoredWrapped(s_core_status_error ? ImVec4(1.0f, 0.45f, 0.45f, 1.0f) : kPingOkColor,
                       "%s", s_core_status);
    ImGui::EndChild();
    ImGui::Spacing();
    // Save only commits a config that validated, so the library never holds one
    // the engine would refuse -- that rejection takes the whole session with it.
    ImGui::BeginDisabled(s_core_status_error);
    // Widths from the labels: 120 was comfortably wide for "Save" and
    // "Cancel" at 13 px, and measuring keeps that true at any size instead of
    // by luck.
    const float dlg_btn_w = (std::max)(ImGui::CalcTextSize("Save").x,
                                       ImGui::CalcTextSize("Cancel").x)
                          + ImGui::GetStyle().FramePadding.x * 2.0f + 24.0f;
    if (fcae::Button("Save", ImVec2(dlg_btn_w, 0))) {
        apply_core_editor();
        ImGui::CloseCurrentPopup();
    }
    ImGui::EndDisabled();
    ImGui::SameLine();
    if (fcae::Button("Cancel", ImVec2(dlg_btn_w, 0))) ImGui::CloseCurrentPopup();
    ImGui::EndPopup();
}

static ImVec4 core_import_status_color() {
    return s_core_import_status_error ? ImVec4(1.0f, 0.45f, 0.45f, 1.0f)
        : s_core_import_status_warning ? ImVec4(251.0f / 255.0f, 191.0f / 255.0f, 36.0f / 255.0f, 1.0f)
        : ImVec4(94.0f / 255.0f, 234.0f / 255.0f, 212.0f / 255.0f, 1.0f);
}

/// The tooltip of the button just drawn. Pressing the button puts it away until
/// the pointer has left: a tooltip opens just under the pointer, and that is
/// where a press shows what it did -- the message under a dialog's buttons, the
/// rows of the group a list button refreshed.
static void core_button_tooltip(bool pressed, const char* text) {
    static ImGuiID s_pressed = 0;
    static int s_pressed_frame = 0;
    const int frame = ImGui::GetFrameCount();
    const ImGuiID id = ImGui::GetItemID();
    // Disabled still counts as under the pointer: a button is disabled for as
    // long as the download it started is running.
    const bool over = ImGui::IsItemHovered(ImGuiHoveredFlags_AllowWhenDisabled);
    if (pressed) s_pressed = id;
    else if (s_pressed == id && (!over || s_pressed_frame + 1 < frame)) s_pressed = 0;
    if (s_pressed == id) {
        s_pressed_frame = frame;
        return;
    }
    if (over && ImGui::IsItemHovered()) UiText::Tooltip("%s", text);
}

/// The subscription dialog: a URL and the group it fills. It imports a new
/// group, or edits one that exists: refresh it from its URL, rename or
/// re-point it, remove it. The core is not asked for: each config goes under
/// the first of Xray, sing-box and Mihomo that takes it.
static void render_core_subscription_import() {
    static const char* const kTitle = "##core-subscription-import";
    if (s_core_import_popup_open) {
        ImGui::OpenPopup(kTitle);
        s_core_import_popup_open = false;
    }
    poll_core_subscription_fetch();
    s_core_import_visible = false;
    if (!begin_account_dialog(kTitle, 620.0f)) return;
    if (s_core_import_group >= (int)g_app.core_groups.size()) s_core_import_group = -1;
    const bool managing = s_core_import_group >= 0;
    if (s_core_import_should_close) {
        s_core_import_should_close = false;
        ImGui::CloseCurrentPopup();
        ImGui::EndPopup();
        return;
    }
    s_core_import_visible = true;
    // One download runs at a time, and it may have been started from the list
    // behind this dialog: only the dialog's own download is its to cancel.
    const bool busy = s_core_import_in_progress;
    const bool busy_here = busy && s_core_fetch_origin != kCoreFetchList;

    fcae::SectionCaption(managing ? "Edit subscription group" : "Import a subscription URL");
    ImGui::BeginDisabled(busy_here);
    // Enter in either field is the dialog's primary button.
    bool enter = false;
    fcae::FieldCaption("Subscription URL");
    ImGui::PushItemWidth(-FLT_MIN);
    enter |= UiText::InputTextWithHint("##core_subscription_url", "https://example.com/subscription",
                                       s_core_import_url, sizeof(s_core_import_url),
                                       ImGuiInputTextFlags_EnterReturnsTrue);
    fcae::FieldCaption("Group name (optional)");
    enter |= UiText::InputTextWithHint("##core_subscription_name", "named after the subscription when left empty",
                                       s_core_import_name, sizeof(s_core_import_name),
                                       ImGuiInputTextFlags_EnterReturnsTrue);
    ImGui::PopItemWidth();
    ImGui::EndDisabled();
    if (managing) {
        const int count = core_group_size(s_core_import_group);
        ImGui::PushStyleColor(ImGuiCol_Text, ImGui::ColorConvertU32ToFloat4(IM_COL32(112, 134, 166, 255)));
        UiText::TextWrapped("%d config%s, %s", count, count == 1 ? "" : "s",
            core_group_updated(g_app.core_groups[(size_t)s_core_import_group].updated).c_str());
        ImGui::PopStyleColor();
    }
    ImGui::Spacing();

    const bool can_fetch = !busy && !trim_subscription_text(s_core_import_url).empty();
    ImGui::BeginDisabled(!can_fetch);
    if (!managing) {
        if ((fcae::Button("Import") || enter) && can_fetch) {
            // The same URL is the group that already exists: importing it
            // again refreshes that group instead of copying it.
            const std::string url = trim_subscription_text(s_core_import_url);
            int existing = -1;
            for (int g = 0; g < (int)g_app.core_groups.size() && existing < 0; ++g)
                if (g_app.core_groups[(size_t)g].url == url) existing = g;
            begin_core_subscription_fetch(existing, url, s_core_import_name, kCoreFetchImport);
        }
    } else {
        const bool refresh = fcae::Button("Refresh");
        core_button_tooltip(refresh,
            "Download the subscription again and replace this group's configs with what it lists now.");
        if ((refresh || enter) && can_fetch)
            begin_core_subscription_fetch(s_core_import_group, s_core_import_url, s_core_import_name,
                                          kCoreFetchManage);
        // Refresh fetches what the fields say and keeps it when that worked;
        // Save keeps it without asking the URL anything.
        button_row_next("Save");
        const bool save = secondary_button("Save");
        core_button_tooltip(save, "Keep the name and URL as written here without downloading anything.");
        if (save) {
            AppState::CoreGroupEntry& group = g_app.core_groups[(size_t)s_core_import_group];
            const std::string old_key = core_group_state_key(group);
            group.url = trim_subscription_text(s_core_import_url);
            group.name = core_group_auto_name(s_core_import_name, {}, group.url, s_core_import_group);
            transfer_core_group_state(old_key, core_group_state_key(group));
            snprintf(s_core_import_name, sizeof(s_core_import_name), "%s", group.name.c_str());
            snprintf(s_core_import_url, sizeof(s_core_import_url), "%s", group.url.c_str());
            set_core_import_status(false, false, "Saved.");
        }
    }
    ImGui::EndDisabled();
    if (managing) {
        button_row_next("Remove group");
        ImGui::BeginDisabled(busy);
        // One click, and no second question: the button says what it does,
        // and the URL brings the group back.
        if (secondary_button("Remove group")) {
            const std::string name = g_app.core_groups[(size_t)s_core_import_group].name;
            core_group_remove(s_core_import_group);
            s_core_import_group = -1;
            set_core_import_status(false, false, "Removed \"%s\".", name.c_str());
            ImGui::CloseCurrentPopup();
        }
        ImGui::EndDisabled();
    }
    button_row_next("Cancel");
    if (secondary_button(busy_here ? "Cancel" : "Close")) {
        if (busy_here) cancel_core_subscription_fetch();
        ImGui::CloseCurrentPopup();
    }
    // Under the buttons, where the account dialogs say theirs: a message that
    // comes and goes makes the dialog longer or shorter and moves nothing in it.
    if (s_core_import_status[0])
        UiText::TextColoredWrapped(core_import_status_color(), "%s", s_core_import_status);
    ImGui::EndPopup();
}

/// One saved config's row: the name the user gave the config, the core that
/// runs it and the two things that can be done to it -- the same `name  core`
/// row the Android dialog shows. Buttons are the only items in a row that take
/// input, so nothing can swallow their clicks: a full-width Selectable claimed
/// the whole row, which is why Remove never fired.
static void core_config_row(int i, int& edit_row, int& remove_row) {
    const AppState::CoreConfigEntry& entry = g_app.core_configs[(size_t)i];
    const char* tag = transport_tag(kCoreTransportBase + i);
    fcae_core_test::Config test_config{AppState::core_backend_id(entry.backend), entry.text};
    fcae_core_test::Result result;
    bool tested = fcae_core_test::get(test_config, result);
    if (!tested && entry.last_test_ms >= -1) { result.ms = entry.last_test_ms; tested = true; }
    // -2 is "a press is testing this row and has no number yet": the row shows
    // nothing rather than the number from the last run.
    if (tested && result.ms < -1) tested = false;
    ImGui::PushID(i);
    ImGui::PushStyleVar(ImGuiStyleVar_ChildRounding, 7.0f);
    ImGui::PushStyleVar(ImGuiStyleVar_ChildBorderSize, 1.5f);
    ImGui::PushStyleVar(ImGuiStyleVar_WindowPadding, ImVec2(9, 7));
    ImGui::PushStyleColor(ImGuiCol_Border, ImVec4(0.33f, 0.45f, 0.56f, 1.0f));
    ImGui::BeginChild("##saved_config", ImVec2(0, 0), ImGuiChildFlags_Borders |
        ImGuiChildFlags_AlwaysUseWindowPadding | ImGuiChildFlags_AutoResizeY,
        ImGuiWindowFlags_NoScrollbar | ImGuiWindowFlags_NoScrollWithMouse);
    const std::string latency = !tested ? std::string() : ping_text(result.ms);
    // The tag and the result are measured before the name is fitted, because the
    // name is what gives way: it is the only part of the line that can be cut
    // without losing an answer. The buttons below then share the row's own
    // width, so "Test Edit Remove" never lands on top of the name.
    const float tag_width = tag ? ImGui::CalcTextSize(tag).x + kCoreTagGap : 0.0f;
    const float latency_width = (tested && !latency.empty())
        ? ImGui::CalcTextSize(latency.c_str()).x + kCoreTagGap : 0.0f;
    const std::string name = entry.name.empty() ? "(unnamed)" : entry.name;
    ImGui::TextUnformatted(fit_core_name(name, std::max(0.0f, ImGui::GetContentRegionAvail().x - tag_width - latency_width)).c_str());
    if (tag) { ImGui::SameLine(0, kCoreTagGap); ImGui::TextColored(kCoreTagColor, "%s", tag); }
    // The result belongs on the heading line only when there is one; a failed
    // test has no figure, and an empty span would sit there as a gap.
    if (tested && !latency.empty()) {
        ImGui::SameLine(0, kCoreTagGap);
        ImGui::TextColored(result.ms < 0 ? kPingFailedColor : kPingOkColor, "%s", latency.c_str());
    }
    // A press while the engine is already testing is refused, not queued:
    // the button is visibly gated instead of accepting and ignoring the press.
    const bool test_busy = fcae_core_test::busy();
    ImGui::BeginDisabled(test_busy);
    if (fcae::SmallButton("Test"))
        start_core_batch({test_config}, {i});
    ImGui::EndDisabled();
    if (test_busy && ImGui::IsItemHovered(ImGuiHoveredFlags_AllowWhenDisabled))
        UiText::Tooltip("A test is already running.");
    // The button is the word "Test" and stays that word. A hint that repeats
    // what the label already says, on the one control in the row that is
    // pressed most often, is noise the pointer trips over on the way to it.
    const auto next_small = [](const char* label) {
        const float needed=ImGui::CalcTextSize(label).x + ImGui::GetStyle().FramePadding.x*2.0f;
        const float right = ImGui::GetWindowPos().x + ImGui::GetWindowContentRegionMax().x;
        if (ImGui::GetItemRectMax().x + ImGui::GetStyle().ItemSpacing.x + needed <= right + 0.5f) ImGui::SameLine();
    };
    next_small("Edit");
    if (fcae::SmallButton("Edit")) edit_row = i;
    next_small("Remove");
    if (fcae::SmallButton("Remove")) remove_row = i;
    if (tested && !result.error.empty())
        UiText::TextColoredWrapped(ImVec4(1.0f, 0.65f, 0.55f, 1), "%s", result.error.c_str());
    ImGui::EndChild();
    ImGui::PopStyleColor();
    ImGui::PopStyleVar(3);
    ImGui::PopID();
}

/// A subscription group's header: its name, what it holds, and the actions
/// that can be done to it. The whole bar opens and closes the group; the
/// buttons sit on top of it and take their own clicks. Returns whether the
/// group is open.
static bool core_group_header(int g, int& refresh_group, int& manage_group) {
    const ImGuiStyle& style = ImGui::GetStyle();
    const AppState::CoreGroupEntry& group = g_app.core_groups[(size_t)g];
    const std::string state_key = core_group_state_key(group);
    const int count = core_group_size(g);
    const std::string name = group.name.empty() ? "(unnamed group)" : group.name;
    char count_text[32];
    snprintf(count_text, sizeof(count_text), "%d config%s", count, count == 1 ? "" : "s");
    const std::string age = core_group_age(group.updated);
    const std::string count_and_age = age.empty() ? std::string(count_text) : std::string(count_text) + ", " + age;
    const float buttons_width = ImGui::CalcTextSize("Test").x + ImGui::CalcTextSize("Refresh").x + ImGui::CalcTextSize("Edit").x
        + 6.0f * style.FramePadding.x + 2.0f * style.ItemSpacing.x;
    const float row_x = ImGui::GetCursorPosX();
    const float row_avail = std::max(1.0f, ImGui::GetContentRegionAvail().x);
    const bool compact = row_avail < buttons_width + ImGui::GetFrameHeight() + ImGui::CalcTextSize("...").x + 50.0f;
    ImGui::PushID("group");
    ImGui::PushID(g);
    ImGui::PushStyleColor(ImGuiCol_Header, ImVec4(0.13f, 0.18f, 0.27f, 1.0f));
    ImGui::PushStyleColor(ImGuiCol_HeaderHovered, ImVec4(0.17f, 0.24f, 0.36f, 1.0f));
    ImGui::PushStyleColor(ImGuiCol_HeaderActive, ImVec4(0.21f, 0.31f, 0.45f, 1.0f));
    ImGui::SetNextItemOpen(core_group_expanded(s_core_group_open, state_key), ImGuiCond_Always);
    const bool open = ImGui::TreeNodeEx("##header", ImGuiTreeNodeFlags_Framed
        | ImGuiTreeNodeFlags_NoTreePushOnOpen | ImGuiTreeNodeFlags_AllowOverlap);
    ImGui::PopStyleColor(3);
    const bool bar_hovered = ImGui::IsItemHovered(ImGuiHoveredFlags_ForTooltip);
    set_core_group_expanded(s_core_group_open, state_key, open);

    ImGui::SameLine();
    const float name_room = std::max(0.0f, row_x + row_avail - (compact ? 0.0f : buttons_width + style.ItemSpacing.x) - ImGui::GetCursorPosX());
    // Beside the name, as far as the row has room: how many configs and how
    // long since they were fetched, else how many, else the name alone. The
    // age gives way before the name is cut at all; the count only once the
    // name would be left too short to tell the groups apart.
    const float name_width = ImGui::CalcTextSize(name.c_str()).x;
    const char* detail = nullptr;
    if (name_room - ImGui::CalcTextSize(count_and_age.c_str()).x - kCoreTagGap >= name_width)
        detail = count_and_age.c_str();
    else if (name_room - ImGui::CalcTextSize(count_text).x - kCoreTagGap >= std::min(name_width, 160.0f))
        detail = count_text;
    ImGui::TextUnformatted(fit_core_name(name,
        name_room - (detail ? ImGui::CalcTextSize(detail).x + kCoreTagGap : 0.0f)).c_str());
    if (detail) {
        ImGui::SameLine(0.0f, kCoreTagGap);
        ImGui::TextDisabled("%s", detail);
    }
    bool button_hovered = false;
    if (!compact) ImGui::SameLine(row_x + row_avail - buttons_width);
    // An empty group has nothing to test, and one test runs at a time.
    ImGui::BeginDisabled(count == 0 || fcae_core_test::busy());
    const bool test_pressed=fcae::SmallButton("Test");
    if (test_pressed && ui_core_test_group(g))
        set_core_group_expanded(s_core_group_open, state_key, true);
    ImGui::EndDisabled();
    if (ImGui::IsItemHovered(ImGuiHoveredFlags_AllowWhenDisabled)) {
        button_hovered=true;
        UiText::Tooltip(test_tooltip(count));
    }
    ImGui::SameLine();
    ImGui::BeginDisabled(s_core_import_in_progress);
    const bool refresh = fcae::SmallButton("Refresh");
    if (refresh) refresh_group = g;
    ImGui::EndDisabled();
    if (ImGui::IsItemHovered(ImGuiHoveredFlags_AllowWhenDisabled)) button_hovered = true;
    // Put away by the press: it would lie over the rows being refreshed.
    core_button_tooltip(refresh,
        "Download the subscription again and replace this group's configs with what it lists now.");
    ImGui::SameLine();
    if (fcae::SmallButton("Edit")) manage_group = g;
    if (ImGui::IsItemHovered()) {
        button_hovered = true;
        UiText::Tooltip("Rename the group, change its URL, or remove it with its configs.");
    }
    // Everything about the group in one place, for the rows too narrow to say
    // it. The buttons lie on the bar, so over them it is theirs to explain.
    if (bar_hovered && !button_hovered)
        UiText::Tooltip("%s\n%s, %s", name.c_str(), count_text, core_group_updated(group.updated).c_str());
    ImGui::PopID();
    ImGui::PopID();
    return open;
}

/// The saved configs: the ones added by hand first, then each subscription
/// group under a header that opens it, refreshes it and manages it.
static void render_core_library() {
    const ImGuiStyle& style = ImGui::GetStyle();
    // The buttons under the list and the count beside them, on as many rows
    // as the dialog's width makes of them: one on a desktop, two on a phone.
    // Worked out before the list is drawn, because the list takes what they
    // and Close leave.
    static const char* const kButtons[] = { "+ Add config", "+ Paste", "+ Import URL" };
    char count_text[32];
    snprintf(count_text, sizeof(count_text), "%d/%d", (int)g_app.core_configs.size(), kMaxCoreConfigs);
    float item_width[4];
    for (int i = 0; i < 3; ++i)
        item_width[i] = ImGui::CalcTextSize(kButtons[i]).x + style.FramePadding.x * 2.0f;
    item_width[3] = ImGui::CalcTextSize(count_text).x;
    // Whether an item goes beside the one before it.
    bool beside[4] = {};
    int button_rows = 1;
    {
        const float row_width = ImGui::GetContentRegionAvail().x;
        float used = item_width[0];
        for (int i = 1; i < 4; ++i) {
            beside[i] = used + style.ItemSpacing.x + item_width[i] <= row_width;
            if (beside[i]) {
                used += style.ItemSpacing.x + item_width[i];
            } else {
                used = item_width[i];
                ++button_rows;
            }
        }
    }
    const float list_height = (std::max)(146.0f,
        ImGui::GetContentRegionAvail().y - ImGui::GetFrameHeightWithSpacing() * (float)(button_rows + 2));
    // What a subscription download is doing, or how the last one ended, is said
    // on a strip along the bottom of the list's own frame, up to three lines of
    // it. The message takes itself down again (expire_core_import_status), and
    // inside the frame its coming and going moves no button: the ones under
    // the list stay where they are, and the rows lend it the room.
    ImGui::PushStyleVar(ImGuiStyleVar_WindowPadding, ImVec2(style.ChildBorderSize, style.ChildBorderSize));
    ImGui::BeginChild("##core_list_frame", ImVec2(0, list_height), ImGuiChildFlags_Borders,
                      ImGuiWindowFlags_NoScrollbar | ImGuiWindowFlags_NoScrollWithMouse);
    ImGui::PopStyleVar();
    const bool status_shown = s_core_import_status[0] && !s_core_import_visible;
    const float status_width = std::max(1.0f, ImGui::GetContentRegionAvail().x - style.WindowPadding.x * 2.0f);
    const float status_height = status_shown
        ? std::min(ImGui::CalcTextSize(s_core_import_status, nullptr, false, status_width).y,
                   ImGui::GetTextLineHeight() * 3.0f)
        : 0.0f;
    // A rule, and the same space above the words as under them.
    const float strip_height = status_shown ? status_height + style.ItemSpacing.y * 2.0f + 1.0f : 0.0f;
    ImGui::BeginChild("##core_list", ImVec2(0, -strip_height), ImGuiChildFlags_AlwaysUseWindowPadding,
                      ImGuiWindowFlags_HorizontalScrollbar);
    {
        // A list that was scrolled to its end keeps its end in view: the rows
        // a refresh just changed are not what its message should cover.
        static float shown_strip_height = 0.0f;
        const float grown = strip_height - shown_strip_height;
        if (grown > 0.0f && ImGui::GetScrollY() > 0.0f
            && ImGui::GetScrollY() >= ImGui::GetScrollMaxY() - grown - 1.0f)
            ImGui::SetScrollY(ImGui::GetScrollMaxY());
        shown_strip_height = strip_height;
    }
    int edit_row = -1;
    int remove_row = -1;
    int refresh_group = -1;
    int manage_group = -1;
    for (int i = 0; i < (int)g_app.core_configs.size(); ++i) {
        if (core_config_group(g_app.core_configs[(size_t)i]) >= 0) continue;
        core_config_row(i, edit_row, remove_row);
        if (i == s_core_row_reveal) ImGui::SetScrollHereY(0.0f);
    }
    s_core_row_reveal = -1;
    for (int g = 0; g < (int)g_app.core_groups.size(); ++g) {
        // The group surface contains both the header and its expanded rows,
        // so nested configs remain visually distinct from ungrouped ones.
        ImGui::PushID(g);
        ImGui::PushStyleColor(ImGuiCol_ChildBg, ImVec4(0.055f,0.095f,0.15f,1.0f));
        ImGui::PushStyleColor(ImGuiCol_Border, ImVec4(0.24f,0.43f,0.61f,0.9f));
        ImGui::PushStyleVar(ImGuiStyleVar_ChildRounding, 7.0f);
        ImGui::PushStyleVar(ImGuiStyleVar_WindowPadding, ImVec2(6.0f,6.0f));
        ImGui::BeginChild("##subscription_group", ImVec2(0,0), ImGuiChildFlags_Borders |
            ImGuiChildFlags_AutoResizeY | ImGuiChildFlags_AlwaysUseWindowPadding,
            ImGuiWindowFlags_NoScrollbar | ImGuiWindowFlags_NoScrollWithMouse);
        const bool open = core_group_header(g, refresh_group, manage_group);
        if (open) {
            const float indent = ImGui::GetContentRegionAvail().x < 400.0f ? 4.0f : ImGui::GetFontSize();
            ImGui::Indent(indent);
            bool any = false;
            for (int i = 0; i < (int)g_app.core_configs.size(); ++i) {
                if (g_app.core_configs[(size_t)i].group != g) continue;
                core_config_row(i, edit_row, remove_row);
                any = true;
            }
            if (!any) ImGui::TextDisabled("No configs. Refresh to fetch them.");
            ImGui::Unindent(indent);
        }
        ImGui::EndChild();
        ImGui::PopStyleVar(2); ImGui::PopStyleColor(2); ImGui::PopID();
        if (g == s_core_group_reveal) ImGui::SetScrollHereY(0.0f);
    }
    s_core_group_reveal = -1;
    if (g_app.core_configs.empty() && g_app.core_groups.empty()) {
        ImGui::TextDisabled("No configs found.");
    }
    ImGui::EndChild();
    if (status_shown) {
        const ImVec2 frame_min = ImGui::GetWindowPos();
        const ImVec2 frame_size = ImGui::GetWindowSize();
        const float strip_y = frame_min.y + frame_size.y - style.ChildBorderSize - strip_height;
        ImGui::GetWindowDrawList()->AddLine(
            ImVec2(frame_min.x + style.ChildBorderSize, strip_y),
            ImVec2(frame_min.x + frame_size.x - style.ChildBorderSize, strip_y),
            ImGui::GetColorU32(ImGuiCol_Separator));
        ImGui::SetCursorScreenPos(ImVec2(frame_min.x + style.ChildBorderSize + style.WindowPadding.x,
                                         strip_y + 1.0f + style.ItemSpacing.y));
        ImGui::BeginChild("##core_import_status", ImVec2(status_width, status_height));
        UiText::TextColoredWrapped(core_import_status_color(), "%s", s_core_import_status);
        ImGui::EndChild();
    }
    ImGui::EndChild();

    // Test All asks for the whole list again, including the rows that already
    // have a number, and re-measures every one of them.
    ImGui::BeginDisabled(g_app.core_configs.empty() || fcae_core_test::busy());
    if (fcae::Button("Test All")) {
        // Every config's own position, in the order core_test_batch() lists them.
        std::vector<int64_t> rows;
        rows.reserve(g_app.core_configs.size());
        for (size_t i = 0; i < g_app.core_configs.size(); ++i) rows.push_back((int64_t)i);
        start_core_batch(core_test_batch(), rows);
    }
    ImGui::EndDisabled();
    if (ImGui::IsItemHovered(ImGuiHoveredFlags_AllowWhenDisabled))
        UiText::Tooltip("Test every config in the library again, whether or not it already has a result.");

    // Nothing is stored until Save: a config the engine cannot parse is one
    // library that does not start, and a draft is not a config yet. The count
    // beside it is the list's place in the library the engine accepts, and
    // nothing gates on it: the limit is there to be read, not to be hit.
    if (fcae::Button(kButtons[0])) open_core_editor(-1);
    if (beside[1]) ImGui::SameLine();
    // One thing at a time on the status line: a paste waits for the download
    // that is writing there, and for the clipboard it has already asked for.
    ImGui::BeginDisabled(s_core_import_in_progress || s_core_paste_pending);
    const bool paste = fcae::Button(kButtons[1]);
    ImGui::EndDisabled();
    core_button_tooltip(paste,
        "Add what is on the clipboard: share links, a native config or a subscription URL. "
        "Each config goes under the first of Xray, sing-box and Mihomo that accepts it.");
    if (beside[2]) ImGui::SameLine();
    if (fcae::Button(kButtons[2])) open_core_subscription_import(-1);
    if (beside[3]) ImGui::SameLine();
    else ImGui::AlignTextToFramePadding();
    ImGui::TextDisabled("%s", count_text);

    // After the loops, so nothing reads a vector whose size changed under it.
    if (paste) request_core_paste();
    if (edit_row >= 0) open_core_editor(edit_row);
    if (remove_row >= 0) {
        g_app.core_configs.erase(g_app.core_configs.begin() + remove_row);
        // Re-points the protocol choice and the chain, and drops the editor's
        // own row number with the config it named.
        core_configs_forget(remove_row);
        g_app.refresh_core_listeners();
    }
    if (manage_group >= 0) open_core_subscription_import(manage_group);
    if (refresh_group >= 0) {
        const AppState::CoreGroupEntry& group = g_app.core_groups[(size_t)refresh_group];
        begin_core_subscription_fetch(refresh_group, group.url, {}, kCoreFetchList);
    }
}

static bool aurora_chip_rail(const char* const* items, int count, int* selected,
                             float x, float width, float q, const int* counts);

static void render_core_configs() {
    static const char* const kTitle = "Saved core configs";
    bool opened = false;
    if (s_core_configs_popup_open) {
        ImGui::OpenPopup(kTitle);
        s_core_configs_popup_open = false;
        opened = true;
    }
    // A dialog must remain readable over the page at any surface-opacity
    // setting; the saved-config list contains important controls and text.
    // fcae_dialog keeps the surface opaque and presents a card on desktop or
    // the full work area on a phone.
    if (!fcae_dialog(kTitle, ImVec2(760.0f, 720.0f))) return;

    // Before the list is drawn, so the frame the clipboard arrives on already
    // shows what was pasted.
    poll_core_paste();

    // Two pages, because one could not hold both: the listeners and the log
    // level under the list left it a few rows and still pushed Close off the
    // bottom of a window that does not resize. The library comes first: one
    // list of configs, because that is what all three cores run. The switcher
    // is the same Aurora chip rail the Settings and Logs pages use, so it
    // slides with the same ease instead of ImGui's stock green tab highlight.
    const float q = std::max(0.5f, ImGui::GetFontSize() / 22.0f);
    static int s_core_page = 0;
    if (opened) s_core_page = 0;
    static const char* const kCorePages[] = { "Saved configs", "Listeners" };
    const ImVec2 rail_pos = ImGui::GetCursorScreenPos();
    const float rail_w = std::max(1.0f, ImGui::GetContentRegionAvail().x);
    ImGui::Dummy(ImVec2(0, 0));
    aurora_chip_rail(kCorePages, IM_ARRAYSIZE(kCorePages), &s_core_page, rail_pos.x, rail_w, q, nullptr);
    ImGui::Spacing();
    const float close_height = ImGui::GetFrameHeightWithSpacing();
    if (s_core_page == 0) {
        render_core_library();
    } else {
        ImGui::BeginChild("##core_listeners", ImVec2(0, -close_height),
                          ImGuiChildFlags_AlwaysUseWindowPadding,
                          ImGuiWindowFlags_AlwaysVerticalScrollbar);
        const float lw = std::max(1.0f, ImGui::GetContentRegionAvail().x);
        const auto core_hairline = [&]() {
            const ImVec2 hp = ImGui::GetCursorScreenPos();
            ImGui::GetWindowDrawList()->AddRectFilled(hp, ImVec2(hp.x + lw, hp.y + 1.0f), IM_COL32(255, 255, 255, 22));
            ImGui::Dummy(ImVec2(lw, 1.0f));
            ImGui::Spacing();
        };
        core_listener_block(0, lw);
        ImGui::Spacing(); core_hairline();
        core_listener_block(1, lw);
        ImGui::Spacing(); core_hairline();
        core_listener_block(2, lw);
        ImGui::Spacing(); core_hairline();
        // The dropdown has to be wide enough for its own longest option, or the
        // arrow crowds the text at a larger font.
        {
            static const char* const kCoreLogs[] = { "Silent", "Error", "Warn", "Info", "Debug", "Trace" };
            fcae::FieldCaption("Xray / sing-box / Mihomo log level");
            ImGui::SetNextItemWidth(lw);
            fcae::Combo("##core_log_level", &g_app.core_log, kCoreLogs, 6);
            if (ImGui::IsItemHovered())
                UiText::Tooltip("Applies on the next connection. Mihomo maps Trace to Debug.");
        }
        ImGui::Dummy(ImVec2(0, 4.0f * q));
        ImGui::EndChild();
    }
    // The editor and the subscription dialog are modals of their own, opened
    // from the buttons above and drawn inside this one so they stay scoped to
    // the core settings.
    render_core_editor();
    render_core_subscription_import();
    if (fcae::Button("Close")) ImGui::CloseCurrentPopup();
    ImGui::EndPopup();
}

static void render_protocol_editor() {
    if (s_protocol_editor_popup_open) {
        ImGui::OpenPopup("Protocol##protocol-editor");
        s_protocol_editor_popup_open = false;
    }
    // One dialog, opened from the Protocol button, and it carries what the
    // session is made of: the route on top, the chain of extra exits below it.
    // Mode stays on the card: it is the one setting that is flipped while a
    // session starts, and a dialog is a poor place for a two-value switch.
    if (!fcae_dialog("Protocol##protocol-editor", ImVec2(560.0f, 470.0f))) return;

    bool changed = false;
    const float footer_width = ImGui::CalcTextSize("+ Add exit").x + ImGui::CalcTextSize("Test All").x + ImGui::CalcTextSize("Close").x
        + 6.0f * ImGui::GetStyle().FramePadding.x + 2.0f * ImGui::GetStyle().ItemSpacing.x;
    const bool compact_footer = ImGui::GetContentRegionAvail().x < footer_width;
    const float footer_height = ImGui::GetFrameHeightWithSpacing() * (compact_footer ? 2.0f : 1.0f) + 8.0f;
    ImGui::BeginChild("##protocol-scroll", ImVec2(0, -footer_height),
                      ImGuiChildFlags_AlwaysUseWindowPadding, ImGuiWindowFlags_AlwaysVerticalScrollbar);
    const auto protocol_hairline = [&]() {
        const ImVec2 hp = ImGui::GetCursorScreenPos();
        ImGui::GetWindowDrawList()->AddRectFilled(hp, ImVec2(hp.x + std::max(1.0f, ImGui::GetContentRegionAvail().x), hp.y + 1.0f),
                                                  IM_COL32(255, 255, 255, 22));
        ImGui::Dummy(ImVec2(0, 1.0f));
        ImGui::Spacing();
    };
    TransportLabels labels;
    transport_labels(labels);
    const char* const* names = labels.pointers.data();
    const int transport_choices = (int)labels.pointers.size();
    // A dangling saved selection remains unresolved until the user chooses a
    // replacement; opening this popup must not reset it to MASQUE.
    const int protocol_before = s_protocol_draft;

    // The route, under its own heading: the list is twelve rows and a bookmark
    // each, and it sits above the chain that hangs off the chosen one.
    fcae::SectionCaption("Route");
    // Every main-route choice uses the same compact outline, including Auto.
    // Test All sits outside the Auto card because it acts on all routes.
    auto begin_route_card = [](bool selected) {
        ImGui::PushStyleVar(ImGuiStyleVar_ChildRounding, 6.0f);
        ImGui::PushStyleVar(ImGuiStyleVar_ChildBorderSize, 1.0f);
        ImGui::PushStyleVar(ImGuiStyleVar_WindowPadding, ImVec2(8, 5));
        ImGui::PushStyleColor(ImGuiCol_Border, selected ? ImVec4(118.0f/255, 184.0f/255, 250.0f/255, 1) : ImVec4(0.33f, 0.45f, 0.56f, 1.0f));
        ImGui::PushStyleColor(ImGuiCol_ChildBg, selected ? ImVec4(28.0f/255, 54.0f/255, 81.0f/255, 1) : ImVec4(14.0f/255, 25.0f/255, 40.0f/255, 1));
        ImGui::BeginChild("##route_config", ImVec2(0, 0), ImGuiChildFlags_Borders |
            ImGuiChildFlags_AlwaysUseWindowPadding | ImGuiChildFlags_AutoResizeY,
            ImGuiWindowFlags_NoScrollbar | ImGuiWindowFlags_NoScrollWithMouse);
    };
    auto end_route_card = [] { ImGui::EndChild(); ImGui::PopStyleColor(2); ImGui::PopStyleVar(3); };
    // True while the press being handled was a button inside a route card
    // (the Test button) rather than the card itself: that press tests the route
    // and must not also choose it. Reset per row, because a press belongs to one
    // row.
    bool s_route_card_pressed_excluded = false;
    // The card is the choice, not just the line of type on it: the row is as
    // wide as the dialog and most of it is empty, and a press on that emptiness
    // used to do nothing at all. The whole config card carries the route. It is
    // submitted after the card's own
    // contents (so the radio button and the Test button take their own presses
    // first), and it covers the card's rectangle, so it only ever sees the parts
    // nothing else claimed. The press that changes the draft and the press that
    // presses Test therefore stay apart.
    auto card_choice = [&](int transport) {
        // The card's own box, not the last item's: this is called after the
        // card's contents, when the last item is the Test button. The content
        // region is used rather than the window rectangle because the card
        // shrinks to its content: an item placed over the padding would count as
        // content and the card would grow a little every frame.
        //
        // The item is submitted at a position, and then the layout cursor is put
        // back -- which is the one thing Dear ImGui forbids doing without
        // submitting another item: a cursor moved past the content it has
        // measured is how the old API grew a parent's boundaries, and the
        // framework raises a user error for it ("Please submit an item e.g.
        // Dummy() afterwards"), then spams it every frame inside the tooltip. A
        // zero-sized Dummy() is that item: it measures nothing, so the card stays
        // the height of its contents, and the cursor is left where the card's
        // layout had already put it. Dear ImGui also suggests disabling the check
        // for helpers like this one (see ErrorCheckUsingSetCursorPos...), so the
        // build-wide switch below does that too.
        const ImVec2 card_pos = ImGui::GetWindowPos();
        const ImVec2 card_min(card_pos.x + ImGui::GetWindowContentRegionMin().x,
                              card_pos.y + ImGui::GetWindowContentRegionMin().y);
        const ImVec2 card_max(card_pos.x + ImGui::GetWindowContentRegionMax().x,
                              card_pos.y + ImGui::GetWindowContentRegionMax().y);
        const ImVec2 saved = ImGui::GetCursorScreenPos();
        ImGui::SetCursorScreenPos(card_min);
        ImGui::SetNextItemAllowOverlap();
        const bool pressed = ImGui::InvisibleButton("##route_card_choice", ImVec2(card_max.x - card_min.x,
            card_max.y - card_min.y), ImGuiButtonFlags_MouseButtonLeft);
        const bool hovered = ImGui::IsItemHovered(ImGuiHoveredFlags_AllowWhenBlockedByActiveItem);
        if (hovered) ImGui::SetMouseCursor(ImGuiMouseCursor_Hand);
        if (pressed && !s_route_card_pressed_excluded && s_protocol_draft != transport) {
            s_protocol_draft = transport;
            changed = true;
        }
        // The press that a button in this card already took is done: the release
        // that follows belongs to that button, and the card must not answer it.
        if (s_route_card_pressed_excluded && ImGui::IsMouseReleased(ImGuiMouseButton_Left) && hovered)
            ImGui::ClearActiveID();
        ImGui::SetCursorScreenPos(saved);
        ImGui::Dummy(ImVec2(0.0f, 0.0f));
        return hovered;
    };
    ImGui::PushID(-1); begin_route_card(s_protocol_draft == -1);
    changed |= fcae::RadioButton("Auto", &s_protocol_draft, -1);
    card_choice(-1);
    end_route_card(); ImGui::PopID();
    ImGui::Spacing();
    // Saved configs read the way the settings list shows them: the ones added
    // by hand, then each subscription group under its name. Only the order on
    // screen is different; a row's value is still its position in the list.
    std::vector<int> rows;
    rows.reserve((size_t)transport_choices);
    for (int i = 0; i < transport_choices && i < kCoreTransportBase; ++i) rows.push_back(i);
    for (int group = -1; group < (int)g_app.core_groups.size(); ++group)
        for (int i = kCoreTransportBase; i < transport_choices; ++i)
            if (core_config_group(g_app.core_configs[(size_t)(i - kCoreTransportBase)]) == group) rows.push_back(i);
    int heading = -2;
    bool group_open = true;
    // A subscription group is one surface, the way the saved-configs list
    // draws it: the framed bar and every config under it sit inside a single
    // background, so the group's configs read as one set rather than as loose
    // cards under a heading. The surface opens with the group's heading and
    // closes where the next heading begins.
    bool protocol_group_surface = false;
    auto end_protocol_group_surface = [&] {
        if (!protocol_group_surface) return;
        ImGui::EndChild();
        ImGui::PopStyleVar(2);
        ImGui::PopStyleColor(2);
        ImGui::PopID();
        ImGui::PopID();
        protocol_group_surface = false;
        ImGui::Spacing();
    };
    for (int i : rows) {
        if (i >= kCoreTransportBase) {
            const int group = core_config_group(g_app.core_configs[(size_t)(i - kCoreTransportBase)]);
            if (group != heading) {
                end_protocol_group_surface();
                heading = group;
                if (group < 0) { fcae::SectionCaption("Saved configs"); group_open = true; }
                else {
                    ImGui::PushID("protocol_list_group");
                    ImGui::PushID(group);
                    ImGui::PushStyleColor(ImGuiCol_ChildBg, ImVec4(0.055f, 0.095f, 0.15f, 1.0f));
                    ImGui::PushStyleColor(ImGuiCol_Border, ImVec4(0.24f, 0.43f, 0.61f, 0.9f));
                    ImGui::PushStyleVar(ImGuiStyleVar_ChildRounding, 7.0f);
                    ImGui::PushStyleVar(ImGuiStyleVar_WindowPadding, ImVec2(6.0f, 6.0f));
                    ImGui::BeginChild("##protocol_group_surface", ImVec2(0, 0), ImGuiChildFlags_Borders
                        | ImGuiChildFlags_AutoResizeY | ImGuiChildFlags_AlwaysUseWindowPadding,
                        ImGuiWindowFlags_NoScrollbar | ImGuiWindowFlags_NoScrollWithMouse);
                    protocol_group_surface = true;
                    const std::string& group_name = g_app.core_groups[(size_t)group].name;
                    const std::string group_key = core_group_state_key(g_app.core_groups[(size_t)group]);
                    const int group_configs = ui_core_group_config_count(group);
                    // The group as the saved-configs list draws it: one framed
                    // bar carrying the name and its Test button, the name
                    // fitted to the room the button leaves -- on the bar, so
                    // it tests the group while the group is collapsed too,
                    // and never over the name it belongs to.
                    const ImGuiStyle& style = ImGui::GetStyle();
                    const float buttons_width = ImGui::CalcTextSize("Test").x + 2.0f * style.FramePadding.x;
                    const float row_x = ImGui::GetCursorPosX();
                    const float row_avail = std::max(1.0f, ImGui::GetContentRegionAvail().x);
                    const bool compact = row_avail < buttons_width + ImGui::GetFrameHeight() + 50.0f;
                    ImGui::PushID("protocol_group");
                    ImGui::PushID(group);
                    ImGui::PushStyleColor(ImGuiCol_Header, ImVec4(0.13f, 0.18f, 0.27f, 1.0f));
                    ImGui::PushStyleColor(ImGuiCol_HeaderHovered, ImVec4(0.17f, 0.24f, 0.36f, 1.0f));
                    ImGui::PushStyleColor(ImGuiCol_HeaderActive, ImVec4(0.21f, 0.31f, 0.45f, 1.0f));
                    ImGui::SetNextItemOpen(core_group_expanded(s_protocol_group_open, group_key), ImGuiCond_Always);
                    group_open = ImGui::TreeNodeEx("##header", ImGuiTreeNodeFlags_Framed
                        | ImGuiTreeNodeFlags_NoTreePushOnOpen | ImGuiTreeNodeFlags_AllowOverlap);
                    ImGui::PopStyleColor(3);
                    set_core_group_expanded(s_protocol_group_open, group_key, group_open);
                    ImGui::SameLine();
                    const float name_room = std::max(0.0f, row_x + row_avail
                        - (compact ? 0.0f : buttons_width + style.ItemSpacing.x) - ImGui::GetCursorPosX());
                    ImGui::TextUnformatted(fit_core_name(group_name, name_room).c_str());
                    if (!compact) ImGui::SameLine(row_x + row_avail - buttons_width);
                    else ImGui::SameLine();
                    ImGui::BeginDisabled(group_configs == 0 || fcae_core_test::busy());
                    const bool pressed = fcae::SmallButton("Test");
                    ImGui::EndDisabled();
                    if (ImGui::IsItemHovered(ImGuiHoveredFlags_AllowWhenDisabled))
                        UiText::Tooltip("%s", group_test_tooltip(group_configs, group_name.c_str()));
                    if (pressed && ui_core_test_group(group)) {
                        set_core_group_expanded(s_protocol_group_open, group_key, true);
                        group_open = true;
                    }
                    ImGui::PopID();
                    ImGui::PopID();
                }
            }
            if (!group_open) continue;
        }
        // The position is the row's identity here: two saved configs may well
        // share a name, and a radio button's own id is its label.
        ImGui::PushID(i);
        s_route_card_pressed_excluded = false;
        begin_route_card(s_protocol_draft == i);
        // The result of a test belongs beside the name it was measured for, in
        // the colour of its outcome: green "400ms" when the route answered, red
        // "-1ms" when it did not. It used to sit next to the Test button under
        // the name, in the page's own text colour, where neither the pairing
        // nor the outcome was visible.
        const bool saved = i >= kCoreTransportBase;
        int64_t ping_ms = -2;
        const bool tested = ui_protocol_test_result(i, ping_ms);
        const std::string ping = tested ? ping_text(ping_ms) : std::string();
        const float ping_width = tested ? ImGui::CalcTextSize(ping.c_str()).x + kCoreTagGap : 0.0f;
        const std::string label = fit_core_name(labels.names[(size_t)i],
            std::max(1.0f, ImGui::GetContentRegionAvail().x - ImGui::GetFrameHeight() - 10.0f - ping_width));
        changed |= fcae::RadioButton(label.c_str(), &s_protocol_draft, i);
        if (tested) {
            ImGui::SameLine(0, kCoreTagGap);
            ImGui::TextColored(ping_ms < 0 ? kPingFailedColor : kPingOkColor, "%s", ping.c_str());
            if (saved) {
                const auto& entry = g_app.core_configs[(size_t)(i - kCoreTransportBase)];
                fcae_core_test::Result result;
                if (fcae_core_test::get({AppState::core_backend_id(entry.backend), entry.text}, result)
                    && !result.error.empty())
                    UiText::ItemTooltip("%s", result.error.c_str());
            }
        }
        // One press, one act: the card's own press covers the rest of the card
        // and is submitted below, after this button, so Test is never also a
        // choice of the route it tests. While a batch runs, Test is gated
        // here instead of silently refusing the press.
        const bool row_busy = fcae_core_test::busy() || in_flight_has(i);
        ImGui::Indent();
        ImGui::BeginDisabled(row_busy);
        const bool test_pressed = fcae::SmallButton("Test");
        ImGui::EndDisabled();
        if (row_busy && ImGui::IsItemHovered(ImGuiHoveredFlags_AllowWhenDisabled))
            UiText::Tooltip("This route is already being tested.");
        if (test_pressed) {
            ui_test_protocol(i);
            s_route_card_pressed_excluded = true;
        }
        ImGui::Unindent();
        card_choice(i);
        end_route_card();
        ImGui::PopID();
    }
    end_protocol_group_surface();
    ImGui::Spacing(); protocol_hairline();

    // Additional exits are shown in the order the session walks them.
    fcae::SectionCaption("Additional exits");
    int remove_index = -1;
    for (size_t i = 0; i < s_chain_draft.size(); ++i) {
        ImGui::PushID((int)i);
        {
            char exit_label[32];
            snprintf(exit_label, sizeof(exit_label), "Exit %d", (int)i + 1);
            fcae::FieldCaption(exit_label);
        }
        const float remove_width = ImGui::CalcTextSize("Remove").x + 2.0f * ImGui::GetStyle().FramePadding.x;
        ImGui::SetNextItemWidth(std::max(1.0f, ImGui::GetContentRegionAvail().x - remove_width - ImGui::GetStyle().ItemSpacing.x));
        changed |= fcae::Combo("##transport", &s_chain_draft[i], names, transport_choices);
        ImGui::SameLine();
        if (fcae::Button("Remove")) remove_index = (int)i;
        ImGui::PopID();
    }
    ImGui::EndChild();
    if (remove_index >= 0) { s_chain_draft.erase(s_chain_draft.begin() + remove_index); changed = true; }
    if (fcae::Button("+ Add exit")) { s_chain_draft.push_back(s_protocol_draft < 0 ? 0 : s_protocol_draft); changed = true; }
    if (!compact_footer) ImGui::SameLine();
    ImGui::BeginDisabled(fcae_core_test::busy());
    if (fcae::Button("Test All"))
        ui_test_all_protocols();
    ImGui::EndDisabled();
    if (fcae_core_test::busy() && ImGui::IsItemHovered(ImGuiHoveredFlags_AllowWhenDisabled))
        UiText::Tooltip("A test is already running.");
    ImGui::SameLine();
    if (fcae::Button("Close")) ImGui::CloseCurrentPopup();
    if (changed) {
        if (s_protocol_draft != protocol_before) apply_transport(s_protocol_draft);
        // Selecting Tor or Psiphon never invents a MASQUE H3/Aether exit; only
        // the chain edits the user made above are applied.
        g_app.chain_transports = s_chain_draft;
    }
    ImGui::EndPopup();
}

bool ui_firefox_relay_get(std::string& value) {
    char url[4097] = {};
    const uint32_t length=fcae_firefox_relay_get(data_dir().c_str(),url,sizeof(url));
    if (length==UINT32_MAX || length>=sizeof(url)) return false;
    value.assign(url,length);
    return true;
}
bool ui_firefox_relay_set(const std::string& value) {
    return value.size()<4097 && fcae_firefox_relay_set(data_dir().c_str(),value.c_str());
}

static char s_firefox_relay_url[4097] = {};
static bool s_firefox_relay_error = false;

#include "urnetwork_ui.h"

void ui_open_account_signup(bool firefox) { open_link(firefox ? "https://accounts.firefox.com/signup" : kLinkUrSignup); }
void ui_ur_tick() { ur_poll(); }
void ui_ur_feedback(const char* text) { ur_set_status(text ? text : ""); }
UiUrSnapshot ui_ur_snapshot() {
    UiUrSnapshot result; result.busy=s_ur_job!=0; result.verify=s_ur_verify;
    result.signed_in=s_ur_signed_in; result.status=s_ur_status;
    result.selected=s_ur_selected; result.region=s_ur_region; result.transport=s_ur_transport;
    for(const auto& row:s_ur_accounts) {auto usage=s_ur_usage.find(row.first);result.accounts.push_back({row.first,row.second,usage==s_ur_usage.end()?std::string():usage->second.text});}
    result.regions=s_ur_regions; return result;
}
bool ui_ur_command(const std::string& action, const std::string& first, const std::string& second) {
    if(s_ur_job) return false;
    if(action=="load" || action=="regions") ur_submit(action.c_str());
    else if(action=="login") {
        if(first.empty() || first.size()>=sizeof(s_ur_email) || second.size()>=sizeof(s_ur_password)) return false;
        snprintf(s_ur_email,sizeof(s_ur_email),"%s",first.c_str());s_ur_verify=false;
        if(second.empty()) ur_submit("verify-send", ",\"email\":\""+firefox_json_escape(s_ur_email)+"\"");
        else ur_submit("login", ",\"email\":\""+firefox_json_escape(s_ur_email)+"\",\"password\":\""+firefox_json_escape(second.c_str())+"\"");
    } else if(action=="code-login") {
        const std::string code=ur_auth_code(first.c_str()); if(code.empty())return false;s_ur_verify=false;
        ur_submit("code-login", ",\"code\":\""+firefox_json_escape(code.c_str())+"\"");
    } else if(action=="verify") {
        if(!s_ur_email[0] || first.empty())return false;
        ur_submit("verify", ",\"email\":\""+firefox_json_escape(s_ur_email)+"\",\"code\":\""+firefox_json_escape(ur_trimmed(first.c_str()).c_str())+"\"");
    } else if(action=="resend") {
        if(!s_ur_email[0])return false;
        ur_submit("verify-send", ",\"email\":\""+firefox_json_escape(s_ur_email)+"\"");
    } else if(action=="usage") {
        if(std::none_of(s_ur_accounts.begin(),s_ur_accounts.end(),[&](const auto& a){return a.first==first;}))return false;
        ur_submit("usage", ",\"account_id\":\""+firefox_json_escape(first.c_str())+"\"");
    } else if(action=="select" || action=="remove") {
        if(std::none_of(s_ur_accounts.begin(),s_ur_accounts.end(),[&](const auto& a){return a.first==first;}))return false;
        ur_submit(action.c_str(), ",\"account_id\":\""+firefox_json_escape(first.c_str())+"\"");
    } else if(action=="save") {
        int transport=0; for(int i=0;i<5;++i)if(second==s_ur_modes[i])transport=i;
        ur_submit("save", ",\"region\":\""+firefox_json_escape(first.c_str())+"\",\"transport\":\""+s_ur_modes[transport]+"\"");
        if(s_ur_job){s_ur_region=first;s_ur_transport=transport;}
    } else return false;
    return s_ur_job!=0;
}


static void open_firefox_settings() {
    s_firefox_relay_url[0] = 0;
    const uint32_t size = fcae_firefox_relay_get(data_dir().c_str(), s_firefox_relay_url, sizeof(s_firefox_relay_url));
    s_firefox_relay_error = size == UINT32_MAX || size >= sizeof(s_firefox_relay_url);
    if (s_firefox_relay_error) s_firefox_relay_url[0] = 0;
    s_firefox_settings_popup_open = true;
    s_firefox_usage_refresh_at = ui_now_seconds() + 60.0;
    firefox_start_regions(true);
    if (!g_app.firefox_job) {
        firefox_submit("{\"op\":\"list\",\"data_dir\":\"" + firefox_json_escape(data_dir().c_str()) + "\"}",
                       "Loading saved Firefox accounts…");
    }
}


void ui_app_routing_open() {
#if defined(ANDROID)
    android_app_routing_open();
#else
    PlatformAppRouting::panel().renderer_open();
#endif
}
UiAppRoutingSnapshot ui_app_routing_snapshot() {
#if defined(ANDROID)
    return android_app_routing_snapshot();
#else
    return PlatformAppRouting::panel().renderer_snapshot();
#endif
}
bool ui_app_routing_mode(int mode) {
#if defined(ANDROID)
    return android_app_routing_mode(mode);
#else
    return PlatformAppRouting::panel().renderer_mode(mode);
#endif
}
bool ui_app_routing_toggle(const std::string& id) {
#if defined(ANDROID)
    return android_app_routing_toggle(id);
#else
    return PlatformAppRouting::panel().renderer_toggle(id);
#endif
}
bool ui_app_routing_add(const std::string& id) {
#if defined(ANDROID)
    return android_app_routing_add(id);
#else
    return PlatformAppRouting::panel().renderer_add(id);
#endif
}

bool ui_app_routing_android_control(bool tile, bool enabled) {
#if defined(ANDROID)
    return android_app_routing_control(tile,enabled);
#else
    (void)tile;(void)enabled;return false;
#endif
}
void ui_firefox_feedback(const char* text) {set_firefox_status("%s",text?text:"");}
void ui_firefox_tick() { firefox_poll_captcha(); firefox_poll_job(); firefox_poll_background(); }
UiFirefoxSnapshot ui_firefox_snapshot() {
    UiFirefoxSnapshot out; out.busy=g_app.firefox_job!=0; out.verification=g_app.firefox_pending_id[0]!=0;
    out.unblock=s_firefox_unblock_required; out.email_link=s_firefox_email_link; out.totp=g_app.firefox_totp; out.completed=s_firefox_code_should_close || (s_firefox_add_should_close && !out.verification && !out.unblock);
    out.captcha=g_app.firefox_captcha_id; out.status=g_app.firefox_status;out.selected=g_app.firefox_account_id;out.location=g_app.firefox_location;
    for(const auto& a:s_firefox_account_options)out.accounts.push_back({a.id,a.email,a.monthly_usage});
    for(const auto& p:s_firefox_location_options)out.locations.emplace_back(p.value,p.label);
    return out;
}
bool ui_firefox_captcha_pixels(const uint8_t*& rgba,int& width,int& height,uint64_t& generation) {
    rgba=s_firefox_captcha_rgba.empty()?nullptr:s_firefox_captcha_rgba.data(); width=(int)s_firefox_captcha_width;height=(int)s_firefox_captcha_height;generation=g_app.firefox_captcha_id;
    return rgba && width>0 && height>0;
}
bool ui_firefox_command(const std::string& action,const std::string& first,const std::string& second) {
    if(action=="clear-secrets") {if(!g_app.firefox_job && !s_firefox_unblock_required){g_app.firefox_password[0]=0;g_app.firefox_code[0]=0;}return true;}
    if(action=="captcha") {
        if(!g_app.firefox_captcha_id || first.empty())return false;
        return fcae_firefox_captcha_answer(g_app.firefox_captcha_id,first.c_str());
    }
    if(action=="location") { if(first.size()>=sizeof(g_app.firefox_location))return false;snprintf(g_app.firefox_location,sizeof(g_app.firefox_location),"%s",first.c_str());save_config();return true; }
    if(action=="select") {auto it=std::find_if(s_firefox_account_options.begin(),s_firefox_account_options.end(),[&](const auto& a){return a.id==first;});if(it==s_firefox_account_options.end())return false;firefox_select_account(*it);return true;}
    if(g_app.firefox_job)return false;
    std::string root=firefox_json_escape(data_dir().c_str());
    std::string request="{\"data_dir\":\""+root+"\"";
    if(action=="load") {firefox_start_regions(true);request+=",\"op\":\"list\"}";}
    else if(action=="login") {
        if(first.empty()||second.empty()||first.size()>=sizeof(g_app.firefox_email)||second.size()>=sizeof(g_app.firefox_password))return false;
        s_firefox_add_should_close=false;s_firefox_code_should_close=false;firefox_clear_login_form();snprintf(g_app.firefox_email,sizeof(g_app.firefox_email),"%s",first.c_str());snprintf(g_app.firefox_password,sizeof(g_app.firefox_password),"%s",second.c_str());
        request+=",\"op\":\"login\",\"email\":\""+firefox_json_escape(first.c_str())+"\",\"password\":\""+firefox_json_escape(second.c_str())+"\"}";
    } else if(action=="verify") {
        s_firefox_add_should_close=false;s_firefox_code_should_close=false;
        if(s_firefox_unblock_required) {
            if(first.empty()||!g_app.firefox_password[0])return false;
            request+=",\"op\":\"login\",\"email\":\""+firefox_json_escape(g_app.firefox_email)+"\",\"password\":\""+firefox_json_escape(g_app.firefox_password)+"\",\"unblock_code\":\""+firefox_json_escape(first.c_str())+"\"}";
        } else {
            if(!g_app.firefox_pending_id[0] || (first.empty()&&!s_firefox_email_link))return false;
            const char* op=g_app.firefox_totp?"verify_totp":s_firefox_email_link?"confirm_email_link":"verify_email";
            request+=",\"op\":\""+std::string(op)+"\",\"pending_id\":\""+firefox_json_escape(g_app.firefox_pending_id)+"\"";
            if(!s_firefox_email_link)request+=",\"code\":\""+firefox_json_escape(first.c_str())+"\"";
            request+="}";
        }
    } else if(action=="cancel") {
        if(s_firefox_unblock_required){g_app.firefox_password[0]=0;g_app.firefox_code[0]=0;s_firefox_unblock_required=false;s_firefox_email_link=false;s_firefox_code_should_close=true;set_firefox_status("Direct sign-in cancelled");return true;}
        if(!g_app.firefox_pending_id[0])return false;
        s_firefox_code_should_close=false;request+=",\"op\":\"cancel\",\"pending_id\":\""+firefox_json_escape(g_app.firefox_pending_id)+"\"}";
    } else if(action=="resend") {
        if(s_firefox_unblock_required)request+=",\"op\":\"unblock\",\"email\":\""+firefox_json_escape(g_app.firefox_email)+"\"}";
        else if(g_app.firefox_pending_id[0]&&!g_app.firefox_totp&&!s_firefox_email_link)request+=",\"op\":\"resend\",\"pending_id\":\""+firefox_json_escape(g_app.firefox_pending_id)+"\"}";
        else return false;
    } else if(action=="remove") {
        if(std::none_of(s_firefox_account_options.begin(),s_firefox_account_options.end(),[&](const auto& a){return a.id==first;}))return false;
        s_firefox_removing_account_id=first;g_app.firefox_remove_in_flight=true;request+=",\"op\":\"remove\",\"account_id\":\""+firefox_json_escape(first.c_str())+"\"}";
    } else return false;
    firefox_submit(request,"Working...");std::fill(request.begin(),request.end(),'\0');if(action=="login" && !g_app.firefox_job)g_app.firefox_password[0]=0;return g_app.firefox_job!=0;
}

static void render_ip_version_setting();

static void render_firefox_settings() {
    if (s_firefox_settings_popup_open) {
        ImGui::OpenPopup("Firefox IP Protection settings");
        s_firefox_settings_popup_open = false;
    }
    if (!fcae_dialog("Firefox IP Protection settings", ImVec2(680.0f, 620.0f))) {
        s_firefox_settings_visible = false;
        return;
    }
    s_firefox_settings_visible = true;
    s_firefox_captcha_embedded = true;
    render_firefox_captcha_content();
    firefox_request_status();
    ImGui::BeginChild("##firefox_scroll",
        ImVec2(0, -ImGui::GetFrameHeightWithSpacing() - 8.0f),
        ImGuiChildFlags_None, ImGuiWindowFlags_AlwaysVerticalScrollbar);
    const float q = std::max(0.5f, ImGui::GetFontSize() / 22.0f);
    const float fw = std::max(1.0f, ImGui::GetContentRegionAvail().x);
    const auto ff_hairline = [&]() {
        const ImVec2 p = ImGui::GetCursorScreenPos();
        ImGui::GetWindowDrawList()->AddRectFilled(p, ImVec2(p.x + fw, p.y + 1.0f), IM_COL32(255, 255, 255, 22));
        ImGui::Dummy(ImVec2(fw, 1.0f));
        ImGui::Spacing();
    };
    const std::string root = firefox_json_escape(data_dir().c_str());
    firefox_location_combo();
    fcae::FieldCaption("Firefox relay URL");
    ImGui::SetNextItemWidth(-FLT_MIN);
    UiText::InputTextWithHint("##firefox_relay_url", "Optional HTTP or HTTPS URL", s_firefox_relay_url,
        sizeof(s_firefox_relay_url));
    if (ImGui::IsItemDeactivatedAfterEdit()) {
        s_firefox_relay_error = !fcae_firefox_relay_set(data_dir().c_str(), s_firefox_relay_url);
    }
    if (s_firefox_relay_error) {
        ImGui::PushStyleColor(ImGuiCol_Text, ImVec4(1.0f, 0.45f, 0.45f, 1.0f));
        ImGui::TextWrapped("Could not save or load the relay URL. Use a valid HTTP or HTTPS URL; the previous setting may still be active.");
        ImGui::PopStyleColor();
    }
    ImGui::Spacing(); ff_hairline();
    firefox_account_rows(root);
    ImGui::Spacing(); ff_hairline();
    listener_row("Firefox SOCKS5", &g_app.firefox_socks_enabled, &g_app.firefox_socks_port, 1, 65535,
                 fw);
    listener_row("Firefox HTTP", &g_app.firefox_http_enabled, &g_app.firefox_http_port, 1, 65535,
                 fw);
    fcae::FieldCaption("Server override");
    ImGui::SetNextItemWidth(-FLT_MIN);
    UiText::InputTextWithHint("##firefox_server", "Optional proxy host[:port]", g_app.firefox_server, sizeof(g_app.firefox_server));
    static const char* const firefox_transports[] = {"Auto (H3 > H2 > H1)", "HTTP/2", "HTTP/1.1", "HTTP/3"};
    fcae::FieldCaption("Firefox transport");
    ImGui::SetNextItemWidth(-FLT_MIN);
    fcae::Combo("##firefox_transport", &g_app.firefox_transport, firefox_transports, 4);
    render_ip_version_setting();
    backend_log_combo("Firefox log level", 2, g_app.firefox_log);
    ImGui::Dummy(ImVec2(0, 4.0f * q));
    ImGui::EndChild();
    if (fcae::Button("Close")) {
        if (!g_app.firefox_job && !s_firefox_unblock_required) {
            g_app.firefox_password[0] = 0;
            g_app.firefox_code[0] = 0;
        }
        s_firefox_settings_visible = false;
        ImGui::CloseCurrentPopup();
    }
    ImGui::EndPopup();
}

static void render_firefox_add_account() {
    if (s_firefox_add_popup_open) {
        ImGui::OpenPopup("Add Firefox account");
        s_firefox_add_popup_open = false;
    }
    if (!begin_account_dialog("Add Firefox account", 520)) return;
    if (s_firefox_add_should_close) {
        s_firefox_add_should_close = false;
        ImGui::CloseCurrentPopup();
        ImGui::EndPopup();
        return;
    }
    s_firefox_captcha_embedded = true;
    render_firefox_captcha_content();
    const bool enter = account_identity_fields(g_app.firefox_email, sizeof(g_app.firefox_email),
        g_app.firefox_password, sizeof(g_app.firefox_password));
    const bool ready = g_app.firefox_job == 0 && g_app.firefox_email[0] && g_app.firefox_password[0];
    ImGui::BeginDisabled(!ready);
    const bool pressed = fcae::Button("Sign in");
    ImGui::EndDisabled();
    if ((pressed || enter) && ready) {
        const std::string root = firefox_json_escape(data_dir().c_str());
        const std::string request = "{\"op\":\"login\",\"data_dir\":\"" + root
            + "\",\"email\":\"" + firefox_json_escape(g_app.firefox_email)
            + "\",\"password\":\"" + firefox_json_escape(g_app.firefox_password) + "\"}";
        g_app.firefox_pending_id[0] = 0;
        g_app.firefox_totp = false;
        s_firefox_unblock_required = false;
        firefox_submit(request, "Signing in to Firefox Accounts…");
    }
    button_row_next("Close");
    if (secondary_button("Close")) {
        if (!g_app.firefox_job && !s_firefox_unblock_required) {
            g_app.firefox_password[0] = 0;
            g_app.firefox_code[0] = 0;
        }
        ImGui::CloseCurrentPopup();
    }
    firefox_request_status();
    ImGui::EndPopup();
}

static void render_firefox_code_prompt() {
    const bool verification = g_app.firefox_pending_id[0] != 0;
    if (!verification && !s_firefox_unblock_required && !s_firefox_code_should_close) return;
    if (s_firefox_code_popup_open) {
        ImGui::OpenPopup("Firefox account security code");
        s_firefox_code_popup_open = false;
    }
    if (!begin_account_dialog("Firefox account security code", 500)) return;
    if (s_firefox_code_should_close) {
        s_firefox_code_should_close = false;
        ImGui::CloseCurrentPopup();
        ImGui::EndPopup();
        return;
    }
    s_firefox_captcha_embedded = true;
    render_firefox_captcha_content();
    const std::string root = firefox_json_escape(data_dir().c_str());
    const bool email_link = verification && s_firefox_email_link;
    if (verification) {
        ImGui::TextWrapped("%s", g_app.firefox_totp
            ? "Enter the six-digit code from your authenticator app."
            : email_link ? "Mozilla sent a confirmation link to your email. Open that link, then continue here. No code is required."
            : "Mozilla sent a verification code to your email. Enter it to finish adding the account.");
    } else {
        ImGui::TextWrapped("Mozilla blocked this direct sign-in as unusual and sent an unblock code to %s.", g_app.firefox_email);
    }
    bool enter = false;
    if (!email_link) {
        ImGui::SetNextItemWidth(-FLT_MIN);
        enter = UiText::InputTextWithHint("##firefox_code", verification ? "Verification code" : "Unblock code",
            g_app.firefox_code, sizeof(g_app.firefox_code), ImGuiInputTextFlags_EnterReturnsTrue);
    }
    firefox_request_status();
    // Enter in the field is the dialog's primary button.
    const bool can_submit = g_app.firefox_job == 0 && (email_link || g_app.firefox_code[0]);
    enter = enter && can_submit;
    ImGui::BeginDisabled(!can_submit);
    if (verification && (fcae::Button(email_link ? "Continue after opening link" : "Verify") || enter)) {
        const char* operation = g_app.firefox_totp ? "verify_totp" : email_link ? "confirm_email_link" : "verify_email";
        std::string request = std::string("{\"op\":\"") + operation + "\",\"data_dir\":\"" + root
            + "\",\"pending_id\":\"" + firefox_json_escape(g_app.firefox_pending_id) + "\"";
        if (!email_link) request += ",\"code\":\"" + firefox_json_escape(g_app.firefox_code) + "\"";
        request += "}";
        firefox_submit(request, "Checking Firefox account verification…");
    }
    if (!verification && (fcae::Button("Sign in with code") || enter)) {
        if (!g_app.firefox_password[0]) {
            set_firefox_status("Restart direct sign-in to enter the password again");
            s_firefox_unblock_required = false;
            ImGui::CloseCurrentPopup();
        } else {
            firefox_submit("{\"op\":\"login\",\"data_dir\":\"" + root
                + "\",\"email\":\"" + firefox_json_escape(g_app.firefox_email)
                + "\",\"password\":\"" + firefox_json_escape(g_app.firefox_password)
                + "\",\"unblock_code\":\"" + firefox_json_escape(g_app.firefox_code) + "\"}",
                "Signing in with the emailed unblock code…");
        }
    }
    ImGui::EndDisabled();
    ImGui::BeginDisabled(g_app.firefox_job != 0);
    if (verification && !g_app.firefox_totp && !email_link) {
        button_row_next("Resend email");
        if (secondary_button("Resend email")) {
            firefox_submit("{\"op\":\"resend\",\"data_dir\":\"" + root
                + "\",\"pending_id\":\"" + firefox_json_escape(g_app.firefox_pending_id) + "\"}",
                "Resending verification code…");
        }
    }
    if (!verification) {
        button_row_next("Resend unblock code");
        if (secondary_button("Resend unblock code")) {
            firefox_submit("{\"op\":\"unblock\",\"data_dir\":\"" + root
                + "\",\"email\":\"" + firefox_json_escape(g_app.firefox_email) + "\"}",
                "Requesting another unblock code…");
        }
    }
    ImGui::EndDisabled();
    if (verification) {
        ImGui::BeginDisabled(g_app.firefox_job != 0);
        if (secondary_button("Cancel verification")) {
            firefox_submit("{\"op\":\"cancel\",\"data_dir\":\"" + root
                + "\",\"pending_id\":\"" + firefox_json_escape(g_app.firefox_pending_id) + "\"}",
                "Cancelling sign-in verification…");
        }
        ImGui::EndDisabled();
    } else {
        ImGui::BeginDisabled(g_app.firefox_job != 0);
        if (secondary_button("Cancel sign-in")) {
            g_app.firefox_password[0] = 0;
            g_app.firefox_code[0] = 0;
            s_firefox_unblock_required = false;
            s_firefox_email_link = false;
            set_firefox_status("Direct sign-in cancelled");
            ImGui::CloseCurrentPopup();
        }
        ImGui::EndDisabled();
    }
    button_row_next("Later");
    if (secondary_button("Later")) ImGui::CloseCurrentPopup();
    ImGui::EndPopup();
}

#ifdef _WIN32
static std::atomic<int> s_tray_toggle_requested{0};
// 0: none, 1: stop, 2: start. Preserve the action the menu displayed.
static std::atomic<int> s_tray_tun_requested{0};
void ui_request_tray_toggle(int action) {
    // The window thread consumes this even while the main window is hidden.
    // Refresh telemetry first so the action is checked against current state.
    g_app.last_telem_t = 0;
    s_tray_toggle_requested.store(action, std::memory_order_release);
    ui_request_redraw();
}
void ui_request_tray_tun_control(bool resume) {
    g_app.last_telem_t = 0;
    s_tray_tun_requested.store(resume ? 2 : 1, std::memory_order_release);
    ui_request_redraw();
}
bool ui_tray_action_pending() {
    return s_tray_toggle_requested.load(std::memory_order_acquire) != 0
        || s_tray_tun_requested.load(std::memory_order_acquire) != 0;
}
#endif

/// What the Home page's panels are drawn on. Straight on the background
/// picture, text is only as readable as the part of the picture behind it, and
/// the sky is the brightest part. The panel has no colour of its own: it is
/// the window's colour without a picture (`ImGuiCol_WindowBg` in ui_style.h),
/// 30% see-through. With "Background: None" it is that background.
static void home_panel_background(const ImVec2& min, const ImVec2& max, float rounding = 0.0f,
                                  bool key_card = false) {
    // The unified iPhone-style glass recipe: soft shadow, blurred wallpaper
    // slice, translucent navy fill, white veil, hairline rim and a specular
    // top edge. Every page panel goes through this one painter.
    if (rounding <= 0.0f) rounding = ui_glass_radius();
    ImDrawList* const draw = ImGui::GetWindowDrawList();
    if (max.x > min.x && max.y > min.y) {
        draw->AddRectFilled(ImVec2(min.x + 1.0f, min.y + 3.0f),
                            ImVec2(max.x - 1.0f, max.y + 4.0f),
                            IM_COL32(0, 0, 0, 38), rounding);
    }
    home_glass_backdrop(draw, min, max, rounding);
    draw->AddRectFilled(min, max, home_panel_fill(key_card), rounding);
    draw->AddRectFilled(min, max, IM_COL32(255, 255, 255, key_card ? 10 : 7), rounding);
    draw->AddRect(min, max, IM_COL32(255, 255, 255, key_card ? 46 : 34), rounding, 0, 1.0f);
    if (rounding > 0.0f) {
        const float y = min.y + 1.5f;
        const ImVec2 a(std::min(max.x, min.x + rounding), y);
        const ImVec2 b(std::max(a.x, max.x - rounding), y);
        if (b.x > a.x)
            draw->AddRectFilledMultiColor(a, ImVec2(b.x, y + 1.0f),
                IM_COL32(255, 255, 255, 0), IM_COL32(255, 255, 255, 58),
                IM_COL32(255, 255, 255, 58), IM_COL32(255, 255, 255, 0));
    }
}
/// The room a Home panel leaves around what it holds.
static float home_panel_padding() {
    return std::floor(ImGui::GetTextLineHeight() * 0.5f);
}

// ---------------------------------------------------------------------------
// Aurora Glass: controls shared by Home, Settings, Logs and the dock.
// ---------------------------------------------------------------------------

// PushFont(NULL, size) keeps the current font and only changes the size, so
// passing the current font and `size` straight to AddText/CalcTextSizeA is
// the same draw without the font-stack push/pop on every label every frame.
static void aurora_text(ImDrawList* draw, const ImVec2& pos, ImU32 col, const char* text,
                        float size, bool bold = false) {
    if (!draw || !text || !*text) return;
    ImFont* const font = ImGui::GetFont();
    draw->AddText(font, size, pos, col, text);
    if (bold)
        draw->AddText(font, size, ImVec2(pos.x + std::max(0.45f, size * 0.022f), pos.y), col, text);
}

static ImVec2 aurora_text_size(const char* text, float size, bool bold = false) {
    if (!text || !*text) return ImVec2(0.0f, size);
    ImVec2 s = ImGui::GetFont()->CalcTextSizeA(size, FLT_MAX, 0.0f, text);
    s.x = std::ceil(s.x); // matches ImGui::CalcTextSize's rounding
    if (bold) s.x += std::max(0.45f, size * 0.022f);
    return s;
}

// A frosted panel at an explicit rectangle. home_panel_background already
// owns the shadow, blurred wallpaper slice, navy fill, white veil, hairline
// rim and specular top edge; every Aurora sheet goes through it.
static void aurora_panel(const ImVec2& min, const ImVec2& max, float radius, bool key_card = true) {
    home_panel_background(min, max, radius, key_card);
}

// Eased 0..1 value parked in ImGui's per-window state, so a hover does not
// need a file-scope array and Animations off snaps in one frame.
static float aurora_ease(ImGuiID id, float target, float speed = 16.0f) {
    const float start = ImGui::GetStateStorage()->GetFloat(id, target);
    if (!fcae_paint::AnimationsEnabled()) {
        ImGui::GetStateStorage()->SetFloat(id, target);
        return target;
    }
    const float dt = std::clamp(ImGui::GetIO().DeltaTime, 0.0f, 0.1f);
    float v = start + (target - start) * (1.0f - std::exp(-dt * speed));
    const bool settled = std::fabs(target - v) < 0.002f;
    if (settled) v = target;
    ImGui::GetStateStorage()->SetFloat(id, v);
    // Without a wake-up the app parks its event loop once input stops, which
    // would freeze a hover, switch or nav ease mid-travel until the next event.
    if (!settled) ui_request_redraw();
    return v;
}

// Opening progress 0..1 for a centred popup: a short ease-out slide and fade,
// parked in ImGui's per-window state. Animations off snaps it open.
static float ui_popup_reveal(ImGuiID id, bool open) {
    ImGuiStorage* const storage = ImGui::GetStateStorage();
    if (!open) {
        storage->SetFloat(id, 0.0f);
        return 1.0f;
    }
    if (!fcae_paint::AnimationsEnabled()) {
        storage->SetFloat(id, 1.0f);
        return 1.0f;
    }
    const float dt = std::clamp(ImGui::GetIO().DeltaTime, 0.0f, 0.05f);
    const float t = std::min(1.0f, storage->GetFloat(id, 0.0f) + dt / 0.16f);
    storage->SetFloat(id, t);
    if (t < 1.0f) ui_request_redraw();
    return t;
}

static float ui_reveal_ease(float t) {
    const float inv = 1.0f - std::clamp(t, 0.0f, 1.0f);
    return 1.0f - inv * inv * inv;
}

static ImU32 ui_fade_color(ImU32 col, float alpha) {
    const int a = (int)std::lround(((col >> IM_COL32_A_SHIFT) & 0xFF) * std::clamp(alpha, 0.0f, 1.0f));
    return (col & ~IM_COL32_A_MASK) | ((ImU32)a << IM_COL32_A_SHIFT);
}

// ---------------------------------------------------------------------------
// Unified Aurora dropdown. Every dropdown in the app (connection mode,
// background picker, outbound IP version) opens this same glass menu directly
// below its control, with the same slide/fade reveal and row anatomy.
// ---------------------------------------------------------------------------
struct AuroraDropdown {
    ImDrawList* draw = nullptr;
    ImVec2 pmin{};
    ImVec2 pmax{};
    float q = 1.0f;
    float reveal = 1.0f;
    float menu_w = 0.0f;
    float menu_pad = 0.0f;
    float row_h = 0.0f;
    float row_gap = 0.0f;
    float cursor_y = 0.0f;
    ImGuiID popup_id = 0;
    int index = 0;
    bool visible = false;
};

static bool aurora_dropdown_begin(AuroraDropdown& dd, const char* popup_name,
                                  const ImVec2& anchor_min, const ImVec2& anchor_max,
                                  float menu_w, float q, const char* header,
                                  float body_h, float row_h, float row_gap) {
    if (!popup_name || !ImGui::IsPopupOpen(popup_name)) return false;
    const ImGuiID popup_id = ImGui::GetID(popup_name);
    const float reveal_t = ui_popup_reveal(popup_id ^ 0x51ED270Bu, true);
    const float reveal = ui_reveal_ease(reveal_t);
    const float menu_pad = 8.0f * q;
    const float header_h = (header && *header) ? 30.0f * q : 0.0f;
    const float min_h = menu_pad * 2.0f + (row_h > 0.0f ? row_h : 40.0f * q);
    const fcae::detail::MenuPlacement mp = fcae::detail::PlaceDropdownMenu(
        anchor_min, anchor_max, menu_w, menu_pad * 2.0f + header_h + body_h, q, min_h);
    menu_w = mp.w;
    const ImVec2 menu_size(mp.w, mp.h);
    // Mirrors the field menu: opening below slides up into place, opening
    // above slides down into place.
    const float slide = (1.0f - reveal) * 8.0f * q * (mp.above ? 1.0f : -1.0f);
    ImGui::SetNextWindowPos(ImVec2(mp.x, mp.y + slide), ImGuiCond_Always, ImVec2(0.0f, 0.0f));
    ImGui::SetNextWindowSize(menu_size, ImGuiCond_Always);
    ImGui::PushStyleColor(ImGuiCol_PopupBg, ImVec4(0, 0, 0, 0));
    ImGui::PushStyleColor(ImGuiCol_Border, ImVec4(0, 0, 0, 0));
    ImGui::PushStyleVar(ImGuiStyleVar_WindowPadding, ImVec2(0, 0));
    ImGui::PushStyleVar(ImGuiStyleVar_WindowRounding, 0.0f);
    ImGui::PushStyleVar(ImGuiStyleVar_PopupRounding, 0.0f);
    ImGui::PushStyleVar(ImGuiStyleVar_PopupBorderSize, 0.0f);
    const bool visible = ImGui::BeginPopup(popup_name,
        ImGuiWindowFlags_NoScrollbar | ImGuiWindowFlags_NoScrollWithMouse);
    ImGui::PopStyleVar(4);
    ImGui::PopStyleColor(2);
    if (!visible) return false;

    ImDrawList* const mdraw = ImGui::GetWindowDrawList();
    const ImVec2 pmin = ImGui::GetWindowPos();
    const ImVec2 pmax(pmin.x + menu_size.x, pmin.y + menu_size.y);
    fcae::detail::PaintDropdownMenu(mdraw, pmin, pmax, q, 20.0f * q, reveal);
    if (header_h > 0.0f) {
        aurora_text(mdraw,
            ImVec2(pmin.x + menu_pad + 12.0f * q, pmin.y + menu_pad + 4.0f * q),
            ui_fade_color(IM_COL32(160, 184, 214, 235), reveal),
            header, 12.5f * q, true);
    }

    dd.draw = mdraw;
    dd.pmin = pmin;
    dd.pmax = pmax;
    dd.q = q;
    dd.reveal = reveal;
    dd.menu_w = menu_w;
    dd.menu_pad = menu_pad;
    dd.row_h = row_h;
    dd.row_gap = row_gap;
    dd.cursor_y = pmin.y + menu_pad + header_h;
    dd.popup_id = popup_id;
    dd.index = 0;
    dd.visible = true;
    return true;
}

// One option in a unified dropdown. Rich rows (with an icon and a hint) match
// the connection-mode picker; plain rows are the compact list form. A trailing
// delete control lets the background list remove its own pictures without a
// second row implementation.
static bool aurora_dropdown_row(AuroraDropdown& dd, const char* label, const char* hint,
                                AuroraIcon icon, bool show_icon, bool selected,
                                float row_h = 0.0f, bool radio_style = false,
                                bool trailing_delete = false, bool* delete_clicked = nullptr) {
    if (!dd.visible || !dd.draw) return false;
    const float q = dd.q;
    const float rh = row_h > 0.0f ? row_h : dd.row_h;
    const ImVec2 rmin(dd.pmin.x + dd.menu_pad, dd.cursor_y);
    const ImVec2 rmax(dd.pmax.x - dd.menu_pad, rmin.y + rh);
    dd.cursor_y += rh + dd.row_gap;
    const int idx = dd.index++;
    ImDrawList* const mdraw = dd.draw;
    const float reveal = dd.reveal;
    const bool has_hint = hint && *hint;

    ImGui::SetCursorScreenPos(rmin);
    ImGui::PushID(idx);
    const bool clicked = ImGui::InvisibleButton("##dd_row",
        ImVec2(std::max(1.0f, rmax.x - rmin.x), std::max(1.0f, rh)),
        ImGuiButtonFlags_EnableNav);
    const bool rhover = ImGui::IsItemHovered();
    const bool rfocus = ImGui::IsItemFocused();
    const float del_r = 12.0f * q;
    const ImVec2 del_c(rmax.x - 20.0f * q, rmin.y + rh * 0.5f);
    const bool del_hover = trailing_delete
        && ImGui::IsMouseHoveringRect(ImVec2(del_c.x - del_r, del_c.y - del_r),
                                      ImVec2(del_c.x + del_r, del_c.y + del_r));
    if (rhover || del_hover) ImGui::SetMouseCursor(ImGuiMouseCursor_Hand);
    bool removed = false;
    if (clicked && trailing_delete && del_hover) {
        removed = true;
        if (delete_clicked) *delete_clicked = true;
    }
    const bool row_hot = rhover && !del_hover;
    const float hv = aurora_ease(dd.popup_id ^ (uint32_t)(0x9E3779B9u * (idx + 1)),
                                 row_hot ? 1.0f : 0.0f, 18.0f);
    const float del_hv = trailing_delete
        ? aurora_ease(dd.popup_id ^ (uint32_t)(0x85EBCA6Bu * (idx + 3)),
                      del_hover ? 1.0f : 0.0f, 18.0f)
        : 0.0f;

    const float row_radius = 14.0f * q;
    const ImU32 row_fill = selected
        ? IM_COL32(94, 234, 212, 28 + (int)std::lround(22.0f * hv))
        : IM_COL32(255, 255, 255, 10 + (int)std::lround(16.0f * hv));
    mdraw->AddRectFilled(rmin, rmax, ui_fade_color(row_fill, reveal), row_radius);
    if (selected)
        mdraw->AddRect(rmin, rmax,
            ui_fade_color(IM_COL32(94, 234, 212, 110), reveal), row_radius, 0, 1.0f);
    else if (rfocus && ImGui::GetIO().NavVisible)
        mdraw->AddRect(ImVec2(rmin.x - 2.0f, rmin.y - 2.0f),
            ImVec2(rmax.x + 2.0f, rmax.y + 2.0f),
            ui_fade_color(IM_COL32(173, 220, 255, 210), reveal),
            row_radius + 2.0f, 0, 1.2f);

    const float text_x = rmin.x + (show_icon ? 56.0f * q : 14.0f * q);
    if (show_icon) {
        const ImVec2 ic(rmin.x + 28.0f * q, rmin.y + rh * 0.5f);
        const float icr = 17.0f * q;
        mdraw->AddCircleFilled(ic, icr,
            ui_fade_color(selected ? IM_COL32(94, 234, 212, 56)
                                   : IM_COL32(255, 255, 255, 20), reveal), 32);
        if (selected)
            mdraw->AddCircle(ic, icr,
                ui_fade_color(IM_COL32(94, 234, 212, 150), reveal), 32, 1.0f);
        const ImU32 glyph_col = selected ? IM_COL32(190, 246, 235, 255) : aurora::Ink2();
        aurora_glyph(mdraw, icon, ic, 18.0f * q, ui_fade_color(glyph_col, reveal));
    }
    const ImU32 title_col = selected ? IM_COL32(236, 253, 248, 255) : aurora::Ink();
    const float check_x = rmax.x - (trailing_delete ? 52.0f * q : 26.0f * q);
    const float text_max_w = std::max(1.0f, check_x - 12.0f * q - text_x);
    ImFont* const row_font = ImGui::GetFont();
    if (has_hint) {
        const float lsize = 16.0f * q;
        const ImU32 lcol = ui_fade_color(title_col, reveal);
        fcae::detail::DrawDropdownText(mdraw, row_font, lsize, ImVec2(text_x, rmin.y + 13.0f * q),
                                       text_max_w, lcol, label);
        fcae::detail::DrawDropdownText(mdraw, row_font, lsize,
                                       ImVec2(text_x + std::max(0.45f, lsize * 0.022f), rmin.y + 13.0f * q),
                                       text_max_w, lcol, label);
        fcae::detail::DrawDropdownText(mdraw, row_font, 11.5f * q,
                                       ImVec2(text_x, rmin.y + 34.0f * q), text_max_w,
                                       ui_fade_color(IM_COL32(154, 176, 206, 235), reveal), hint);
    } else {
        const float fs = 14.5f * q;
        const ImVec2 ts = aurora_text_size(label, fs, selected);
        const ImU32 lcol = ui_fade_color(selected ? title_col
                                                  : aurora::Mix(aurora::Ink(), title_col, hv), reveal);
        const float ty = std::floor(rmin.y + (rh - ts.y) * 0.5f);
        fcae::detail::DrawDropdownText(mdraw, row_font, fs, ImVec2(text_x, ty),
                                       text_max_w, lcol, label);
        if (selected)
            fcae::detail::DrawDropdownText(mdraw, row_font, fs,
                                           ImVec2(text_x + std::max(0.45f, fs * 0.022f), ty),
                                           text_max_w, lcol, label);
    }
    if (selected && !trailing_delete) {
        const ImVec2 ck(check_x, rmin.y + rh * 0.5f);
        mdraw->AddCircleFilled(ck, 10.0f * q,
            ui_fade_color(IM_COL32(94, 234, 212, 40), reveal), 24);
        mdraw->AddCircle(ck, 10.0f * q,
            ui_fade_color(IM_COL32(94, 234, 212, 180), reveal), 24, 1.2f);
        aurora_glyph(mdraw, AuroraIcon::Check, ck, 12.0f * q,
            ui_fade_color(IM_COL32(190, 246, 235, 255), reveal));
    } else if (radio_style && !trailing_delete) {
        mdraw->AddCircle(ImVec2(check_x, rmin.y + rh * 0.5f), 10.0f * q,
            ui_fade_color(IM_COL32(255, 255, 255, 64), reveal), 24, 1.2f);
    }
    if (trailing_delete) {
        mdraw->AddCircleFilled(del_c, del_r,
            ui_fade_color(aurora::Mix(IM_COL32(255, 255, 255, 16),
                                      IM_COL32(251, 113, 133, 72), del_hv), reveal), 24);
        if (del_hv > 0.01f)
            mdraw->AddCircle(del_c, del_r,
                ui_fade_color(IM_COL32(251, 113, 133, 150), reveal), 24, 1.0f);
        const float xr = 4.6f * q;
        const ImU32 xc = ui_fade_color(
            aurora::Mix(IM_COL32(196, 212, 234, 235), IM_COL32(255, 228, 232, 255), del_hv),
            reveal);
        const float xt = std::max(1.2f, 1.5f * q);
        mdraw->AddLine(ImVec2(del_c.x - xr, del_c.y - xr),
                       ImVec2(del_c.x + xr, del_c.y + xr), xc, xt);
        mdraw->AddLine(ImVec2(del_c.x + xr, del_c.y - xr),
                       ImVec2(del_c.x - xr, del_c.y + xr), xc, xt);
    }
    ImGui::PopID();
    return clicked && !removed;
}

static void aurora_dropdown_end(AuroraDropdown& dd) {
    if (!dd.visible) return;
    ImGui::SetCursorScreenPos(ImVec2(dd.pmax.x - 1.0f, dd.pmax.y - 1.0f));
    ImGui::Dummy(ImVec2(1.0f, 1.0f));
    ImGui::EndPopup();
    dd.visible = false;
}

// Settings -> Firefox: which IP family outgoing requests use. Defaults to
// Dual-Stack; the field and its menu are the same Aurora dropdown the other
// pickers use, with the selected row tinted mint and ticked.
static void render_ip_version_setting() {
    static const char* const ip_labels[3] = { "IPv4", "IPv6", "Dual-Stack" };
    static const int ip_vals[3] = { 4, 6, 10 };
    int ip_cur = 0;
    for (int k = 0; k < 3; ++k)
        if (g_app.ip_version == ip_vals[k]) ip_cur = k;
    ImGui::Spacing();
    fcae::FieldCaption("Outbound IP version");
    ImGui::SetNextItemWidth(-FLT_MIN);
    if (fcae::Combo("##ipver", &ip_cur, ip_labels, 3)) {
        if (g_app.ip_version != ip_vals[ip_cur]) {
            g_app.ip_version = ip_vals[ip_cur];
            save_config();
        }
    }
}

static void aurora_draw_switch(ImDrawList* draw, const ImVec2& center_right, bool on, float anim,
                               float hover, float q) {
    const float w = 50.0f * q;
    const float h = 28.0f * q;
    const float radius = h * 0.5f;
    const ImVec2 tmin(center_right.x - w, center_right.y - radius);
    const ImVec2 tmax(center_right.x, center_right.y + radius);
    // A soft mint halo follows the on position, like the mockup switch glow.
    if (anim > 0.01f)
        draw->AddRectFilled(ImVec2(tmin.x - 2.5f * q, tmin.y - 2.5f * q),
                            ImVec2(tmax.x + 2.5f * q, tmax.y + 2.5f * q),
                            IM_COL32(94, 234, 212, (int)std::lround((8.0f + 14.0f * hover) * anim)),
                            radius + 2.5f * q);
    const ImU32 off = IM_COL32(255, 255, 255, (int)std::lround(28.0f + 10.0f * hover));
    const ImU32 on_col = hover > 0.01f
        ? aurora::Mix(IM_COL32(45, 212, 191, 255), IM_COL32(94, 234, 212, 255), hover)
        : IM_COL32(45, 212, 191, 255);
    draw->AddRectFilled(tmin, tmax, aurora::Mix(off, on_col, anim), radius);
    if (anim > 0.01f)
        draw->AddRectFilled(ImVec2(tmin.x + 1.0f, tmin.y + 1.0f),
                            ImVec2(tmax.x - 1.0f, tmin.y + radius * 0.92f),
                            IM_COL32(255, 255, 255, (int)std::lround(34.0f * anim)),
                            radius, ImDrawFlags_RoundCornersTop);
    draw->AddRect(tmin, tmax,
                  aurora::Mix(IM_COL32(255, 255, 255, 26),
                              IM_COL32(255, 255, 255, 66), anim), radius, 0, 1.0f);
    const float inset = h * 0.14f;
    const float knob_r = radius - inset;
    const float kx = tmin.x + inset + knob_r + (w - 2.0f * (inset + knob_r)) * anim;
    const float ky = center_right.y;
    draw->AddCircleFilled(ImVec2(kx, ky + 1.6f * q), knob_r, IM_COL32(0, 0, 0, 62), 28);
    draw->AddCircleFilled(ImVec2(kx, ky), knob_r,
                          aurora::Mix(IM_COL32(221, 232, 248, 255), IM_COL32(246, 255, 253, 255), anim), 28);
}

// Full-width labelled switch row: label on the left, switch on the right.
static bool aurora_switch_row(const char* id, const char* label, bool* value, const ImVec2& pos,
                              float width, float q, const char* tooltip = nullptr, float row_h = 0.0f) {
    const float h = row_h > 0.0f ? row_h : 44.0f * q;
    ImDrawList* const draw = ImGui::GetWindowDrawList();
    ImGui::SetCursorScreenPos(pos);
    const bool pressed = ImGui::InvisibleButton(id, ImVec2(std::max(1.0f, width), h),
                                                ImGuiButtonFlags_EnableNav);
    const bool hovered = ImGui::IsItemHovered();
    const bool held = ImGui::IsItemActive();
    const bool focused = ImGui::IsItemFocused() && ImGui::GetIO().NavVisible;
    if (hovered) ImGui::SetMouseCursor(ImGuiMouseCursor_Hand);
    if (tooltip) UiText::ItemTooltip("%s", tooltip);
    if (pressed) *value = !*value;
    const ImGuiID seed = ImGui::GetID(id);
    const float hover = aurora_ease(seed ^ 0x9E3779B9u, (hovered || held) ? 1.0f : 0.0f, 18.0f);
    const float active = aurora_ease(seed ^ 0x85EBCA6Bu, *value ? 1.0f : 0.0f, 20.0f);
    if (focused) draw->AddRect(pos, ImVec2(pos.x + width, pos.y + h), IM_COL32(173, 220, 255, 180),
                               h * 0.5f, 0, 1.0f);
    const float label_size = 15.0f * q;
    const ImVec2 ls = aurora_text_size(label, label_size);
    // The switch is 50 q wide and sits on the right edge, so the label gets
    // everything to its left; a long caption ellipsizes rather than running
    // under the switch on a narrow phone column.
    const float label_max = std::max(1.0f, width - 50.0f * q - 12.0f * q);
    const ImU32 label_col = aurora::Mix(IM_COL32(234, 242, 255, 255), IM_COL32(255, 255, 255, 255), hover);
    if (ls.x <= label_max) {
        aurora_text(draw, ImVec2(pos.x, std::floor(pos.y + (h - ls.y) * 0.5f)),
                    label_col, label, label_size);
    } else {
        fcae::detail::DrawDropdownText(draw, ImGui::GetFont(), label_size,
            ImVec2(pos.x, std::floor(pos.y + (h - ls.y) * 0.5f)), label_max, label_col, label);
    }
    aurora_draw_switch(draw, ImVec2(pos.x + width, pos.y + h * 0.5f), *value, active, hover, q);
    return pressed;
}

// Thin 4-5 px track with a glowing knob and a right-aligned mint mono readout.
// The hit target is taller than the track for touch; dragging and the arrow
// keys both work, and the value is written back on the change frame.
static bool aurora_slider_row(const char* id, const char* label, int* value, int v_min, int v_max,
                              const char* format, const ImVec2& pos, float width, float q) {
    const float row_h = 54.0f * q;
    ImDrawList* const draw = ImGui::GetWindowDrawList();
    const float title_size = 14.5f * q;
    const float value_size = 12.5f * q;
    const ImVec2 label_pos(pos.x, pos.y + 3.0f * q);
    char buf[48];
    if (!format) format = "%d";
    snprintf(buf, sizeof(buf), format, *value);
    const ImVec2 vs = aurora_text_size(buf, value_size, true);
    fcae::detail::DrawDropdownText(draw, ImGui::GetFont(), title_size,
        label_pos, std::max(1.0f, width - vs.x - 12.0f * q), aurora::Ink(), label);
    aurora_text(draw, ImVec2(pos.x + width - vs.x, pos.y + 4.0f * q),
                aurora::Mint(), buf, value_size, true);

    const float track_h = 5.0f * q;
    const float track_y = pos.y + 34.0f * q;
    const ImVec2 tmin(pos.x, track_y - track_h * 0.5f);
    const ImVec2 tmax(pos.x + width, track_y + track_h * 0.5f);
    const float radius = track_h * 0.5f;
    const float span = (float)std::max(1, v_max - v_min);
    const float t = std::clamp((float)(*value - v_min) / span, 0.0f, 1.0f);
    draw->AddRectFilled(tmin, tmax, IM_COL32(255, 255, 255, 28), radius);
    const float fill_x = tmin.x + std::max(track_h, (tmax.x - tmin.x) * t);
    if (fill_x > tmin.x + 0.5f) {
        const ImVec2 fmax(fill_x, tmax.y);
        draw->AddRectFilled(tmin, fmax, IM_COL32(45, 212, 191, 240), radius);
        const float blue_w = (fmax.x - tmin.x) * 0.5f;
        if (blue_w > radius * 2.0f)
            draw->AddRectFilledMultiColor(ImVec2(fmax.x - blue_w, tmin.y), fmax,
                IM_COL32(125, 211, 252, 0), IM_COL32(125, 211, 252, 210),
                IM_COL32(125, 211, 252, 210), IM_COL32(125, 211, 252, 0));
    }
    const float kx = tmin.x + (tmax.x - tmin.x) * t;
    const float kr = 7.5f * q;
    draw->AddCircleFilled(ImVec2(kx, track_y + 1.8f * q), kr + 1.5f * q, IM_COL32(0, 0, 0, 74), 24);
    draw->AddCircleFilled(ImVec2(kx, track_y), kr + 3.0f * q, IM_COL32(94, 234, 212, 38), 24);
    draw->AddCircleFilled(ImVec2(kx, track_y), kr, IM_COL32(244, 250, 255, 255), 24);

    // The whole lower half of the row is the grabbable target, including the
    // space around the 5 px track.
    ImGui::SetCursorScreenPos(ImVec2(pos.x, pos.y + 20.0f * q));
    const bool pressed = ImGui::InvisibleButton(id, ImVec2(std::max(1.0f, width), 32.0f * q),
                                                ImGuiButtonFlags_EnableNav);
    (void)pressed;
    ui_touch_horizontal_drag_item();
    if (ImGui::IsItemHovered()) ImGui::SetMouseCursor(ImGuiMouseCursor_Hand);
    if (ImGui::IsItemFocused() && ImGui::GetIO().NavVisible)
        draw->AddRect(ImVec2(pos.x - 4.0f * q, pos.y + 22.0f * q),
                      ImVec2(pos.x + width + 4.0f * q, pos.y + 48.0f * q),
                      IM_COL32(173, 220, 255, 190), 8.0f * q, 0, 1.0f);
    bool changed = false;
    if (ImGui::IsItemActive()) {
        const float mx = ImGui::GetIO().MousePos.x;
        const float nt = std::clamp((mx - tmin.x) / std::max(1.0f, tmax.x - tmin.x), 0.0f, 1.0f);
        const int nv = v_min + (int)std::lround(nt * span);
        if (nv != *value) { *value = nv; changed = true; }
    } else if (ImGui::IsItemFocused()) {
        int delta = 0;
        if (ImGui::IsKeyPressed(ImGuiKey_LeftArrow, true)) delta = -1;
        if (ImGui::IsKeyPressed(ImGuiKey_RightArrow, true)) delta = 1;
        if (delta != 0) {
            const int nv = std::clamp(*value + delta * std::max(1, (v_max - v_min) / 100), v_min, v_max);
            if (nv != *value) { *value = nv; changed = true; }
        }
    }
    return changed;
}

enum class AuroraPillKind { Neutral, Mint, Amber };

static bool aurora_pill_button(const char* id, const char* label, const ImVec2& pos, const ImVec2& size,
                               float q, AuroraPillKind kind = AuroraPillKind::Neutral,
                               bool enabled = true) {
    ImGui::SetCursorScreenPos(pos);
    if (!enabled) ImGui::BeginDisabled();
    const bool pressed = ImGui::InvisibleButton(id, size, ImGuiButtonFlags_EnableNav);
    if (!enabled) ImGui::EndDisabled();
    const bool hovered = enabled && ImGui::IsItemHovered();
    const bool held = enabled && ImGui::IsItemActive();
    const bool focused = enabled && ImGui::IsItemFocused() && ImGui::GetIO().NavVisible;
    if (hovered) ImGui::SetMouseCursor(ImGuiMouseCursor_Hand);
    const ImGuiID seed = ImGui::GetID(id);
    const float hover = aurora_ease(seed ^ 0x27D4EB2Fu, hovered ? 1.0f : 0.0f, 18.0f);
    ImDrawList* const draw = ImGui::GetWindowDrawList();
    const ImVec2 pmin = pos;
    const ImVec2 pmax(pos.x + size.x, pos.y + size.y);
    const float radius = size.y * 0.5f;
    ImU32 fill, edge, ink;
    switch (kind) {
    case AuroraPillKind::Mint:
        fill = IM_COL32(94, 234, 212, (int)std::lround((34.0f + 26.0f * hover) * (held ? 1.25f : 1.0f)));
        edge = IM_COL32(94, 234, 212, (int)std::lround(84.0f + 60.0f * hover));
        ink = IM_COL32(190, 247, 238, 255);
        break;
    case AuroraPillKind::Amber:
        fill = IM_COL32(251, 191, 36, (int)std::lround((33.0f + 26.0f * hover) * (held ? 1.25f : 1.0f)));
        edge = IM_COL32(251, 191, 36, (int)std::lround(88.0f + 60.0f * hover));
        ink = IM_COL32(252, 211, 77, 255);
        break;
    case AuroraPillKind::Neutral:
    default:
        fill = IM_COL32(255, 255, 255, (int)std::lround((14.0f + 14.0f * hover) * (held ? 1.3f : 1.0f)));
        edge = IM_COL32(255, 255, 255, (int)std::lround(26.0f + 34.0f * hover));
        ink = aurora::Mix(aurora::Ink2(), aurora::Ink(), hover);
        break;
    }
    if (!enabled) { fill = aurora::Alpha(fill, aurora::AlphaOf(fill) / 2); ink = aurora::Ink3(); }
    draw->AddRectFilled(pmin, pmax, fill, radius);
    draw->AddRect(pmin, pmax, edge, radius, 0, 1.0f);
    if (focused)
        draw->AddRect(ImVec2(pmin.x - 2.0f, pmin.y - 2.0f), ImVec2(pmax.x + 2.0f, pmax.y + 2.0f),
                      IM_COL32(173, 220, 255, 220), radius + 2.0f, 0, 1.2f);
    const float text_size = std::min(12.5f * q, size.y * 0.55f);
    const ImVec2 ts = aurora_text_size(label, text_size);
    aurora_text(draw, ImVec2(std::floor((pmin.x + pmax.x - ts.x) * 0.5f),
                             std::floor((pmin.y + pmax.y - ts.y) * 0.5f)),
                ink, label, text_size, kind != AuroraPillKind::Neutral);
    return pressed;
}

// Quiet footer action: never a pill, just the label brightening on hover with
// a short underline growing from the centre. Used for Clear / Copy all / Latest.
static bool aurora_text_action(const char* id, const char* label, const ImVec2& pos,
                               const ImVec2& size, float q, bool accent = false,
                               bool enabled = true) {
    ImGui::SetCursorScreenPos(pos);
    if (!enabled) ImGui::BeginDisabled();
    const bool pressed = ImGui::InvisibleButton(id, size, ImGuiButtonFlags_EnableNav);
    if (!enabled) ImGui::EndDisabled();
    const bool hovered = enabled && ImGui::IsItemHovered();
    const bool held = enabled && ImGui::IsItemActive();
    const bool focused = enabled && ImGui::IsItemFocused() && ImGui::GetIO().NavVisible;
    if (hovered) ImGui::SetMouseCursor(ImGuiMouseCursor_Hand);
    const float hover = aurora_ease(ImGui::GetID(id) ^ 0x51ED270Bu, hovered ? 1.0f : 0.0f, 18.0f);
    ImDrawList* const draw = ImGui::GetWindowDrawList();
    const float fs = 12.0f * q;
    const ImVec2 ts = aurora_text_size(label, fs, true);
    const ImU32 base_ink = accent ? IM_COL32(146, 214, 208, 255) : IM_COL32(147, 169, 200, 255);
    const ImU32 hot_ink = accent ? IM_COL32(208, 255, 248, 255) : aurora::Ink();
    ImU32 ink = aurora::Mix(base_ink, hot_ink, hover);
    if (!enabled) ink = aurora::Ink3();
    const float tx = std::floor(pos.x + (size.x - ts.x) * 0.5f);
    const float ty = std::floor(pos.y + (size.y - ts.y) * 0.5f);
    aurora_text(draw, ImVec2(tx, ty), ink, label, fs, true);
    if (hover > 0.01f && enabled) {
        const float uw = ts.x * hover;
        const float uy = ty + ts.y + 1.0f * q;
        const ImU32 line_col = accent ? IM_COL32(94, 234, 212, 255) : IM_COL32(173, 220, 255, 255);
        const float line_a = (accent ? 210.0f : 130.0f) * (held ? 1.2f : 1.0f) * hover;
        draw->AddRectFilled(ImVec2(tx + (ts.x - uw) * 0.5f, uy),
                            ImVec2(tx + (ts.x + uw) * 0.5f, uy + std::max(1.0f, 1.1f * q)),
                            aurora::Alpha(line_col, (int)std::lround(line_a)),
                            std::max(0.5f, 0.55f * q));
    }
    if (focused)
        draw->AddRect(ImVec2(tx - 3.0f * q, ty - 2.0f * q),
                      ImVec2(tx + ts.x + 3.0f * q, ty + ts.y + 2.0f * q),
                      IM_COL32(173, 220, 255, 210), 4.0f * q, 0, 1.1f);
    return pressed;
}

// -- log selection ----------------------------------------------------------
//
// Two helpers, both of them about measuring text the way the row was drawn:
// the character under a pointer position, and the text a selection covers.
// They live beside render_home_summary() because that is the first thing below
// the log page's block in this file.

/// Where the caret sits in `text` for a pointer at `x`, in characters.
///
/// The log rows are monospaced (UiText::code_font()), but not all of them: any
/// log line can carry non-ASCII, and a fallback glyph is not one cell wide. So
/// this bisects on the rendered width of the prefix rather than dividing by the
/// advance, which is a handful of CalcTextSize calls per row and exact.
static int log_caret_for_x(const char* shown, ImFont* font, float size, float x)
{
    if (!shown || !shown[0] || x <= 0.0f)
        return 0;
    const int len = (int)strlen(shown);
    const ImVec2 full = font->CalcTextSizeA(size, FLT_MAX, 0.0f, shown);
    if (x >= full.x)
        return len;
    int lo = 0, hi = len;
    while (lo < hi)
    {
        const int mid = (lo + hi + 1) / 2;
        const ImVec2 part = font->CalcTextSizeA(size, FLT_MAX, 0.0f, shown, shown + mid);
        if (part.x <= x)
            lo = mid;
        else
            hi = mid - 1;
    }
    return lo;
}

/// The last byte boundary at or below `at`, so a slice is never split inside a
/// UTF-8 sequence -- a selection that ended mid-character would print as
/// mojibake when it reached the clipboard.
static size_t log_utf8_floor(const char* text, size_t len, int at)
{
    size_t i = (size_t)std::max(0, std::min(at, (int)len));
    while (i > 0 && i < len && ((unsigned char)text[i] & 0xC0) == 0x80)
        --i;
    return i;
}

/// The text a selection covers, one line per row, newline-terminated.
///
/// Both ends are x positions inside their own row as drawn; a row between the
/// two ends is taken whole. Everything is sliced on UTF-8 boundaries so a
/// selection that stopped mid-character copies a whole character, and it is
/// taken from `raw` rather than from the bidi-reordered string the row was
/// painted with -- the clipboard should hold the log, not the display.
static std::string log_selection_text(const LogSelection& selection,
                                      const std::vector<std::pair<int, std::string>>& rows,
                                      ImFont* font, float size,
                                      const std::vector<int>* visible = nullptr)
{
    if (selection.empty())
        return std::string();
    int r0 = 0, r1 = 0;
    float x0 = 0.0f, x1 = 0.0f;
    selection.ordered(r0, x0, r1, x1);
    // Rows are addressed in the displayed (filtered) order; `visible` maps a
    // displayed row back to its snapshot index, so a selection across a
    // filtered view never pulls in hidden lines.
    const int visible_count = visible ? (int)visible->size() : (int)rows.size();
    std::string picked;
    for (int r = std::max(0, r0); r <= r1 && r < visible_count; r++) {
        const int src = visible ? (*visible)[(size_t)r] : r;
        if (src < 0 || src >= (int)rows.size())
            continue;
        const std::string& raw = rows[(size_t)src].second;
        const std::string shown = raw.empty() ? std::string(" ") : UiText::rtl(raw);
        const int a = (r == r0) ? log_caret_for_x(shown.c_str(), font, size, x0) : 0;
        const int b = (r == r1) ? log_caret_for_x(shown.c_str(), font, size, x1) : (int)shown.size();
        const size_t lo = log_utf8_floor(raw.c_str(), raw.size(), a);
        const size_t hi = log_utf8_floor(raw.c_str(), raw.size(), b);
        if (hi > lo)
            picked.append(raw, lo, hi - lo);
        if (r != r1)
            picked.push_back('\n');
    }
    return picked;
}

float ui_sponsor_card_height(unsigned message_scale) {
    float line = 22.0f, spacing = 4.0f;
    if (ImGui::GetCurrentContext()) {
        if (ImGui::GetFontSize() > 0.0f) line = ImGui::GetFontSize();
        spacing = ImGui::GetStyle().ItemSpacing.y;
    }
    const float scale = (14.0f / 16.0f) * std::clamp((float)(message_scale ? message_scale : 100) / 100.0f, 0.5f, 2.0f);
    return std::max(62.0f, (line + spacing) * 2.0f * scale + 28.0f);
}

// The connection glass field: the exit flag and its two addresses, then the
// round trip, the two rates and the age in a 2x2 grid of rounded tiles -- those
// seven facts and nothing else. The Rust core owns the lookups
// (fcae_fetch_exit_ip runs the HTTPS
// requests on a worker thread); this side paints the shared cache and asks
// for a refresh when the round button is pressed.
static void render_home_metrics_card(const FcaeTelemetry& telem, bool connected) {
    (void)connected; // the Rust cache owns the route state, including starting
    uint64_t exit_ip_generation = 0;
    uint32_t exit_ip_state = FCAE_EXIT_IP_DISCONNECTED;
    char exit_ip4[46] = {};
    char exit_ip6[46] = {};
    char exit_country[4] = {};
    const FcaeStatus exit_ip_status = fcae_poll_exit_ip(
        &exit_ip_generation, &exit_ip_state, g_app.show_disconnected_real_ip,
        exit_ip4, sizeof(exit_ip4), exit_ip6, sizeof(exit_ip6),
        exit_country, sizeof(exit_country));
    (void)exit_ip_generation;
    if (exit_ip_status != FCAE_OK) exit_ip_state = FCAE_EXIT_IP_FAILED;
    const bool hidden_disconnected = exit_ip_state == FCAE_EXIT_IP_DISCONNECTED
        && !g_app.show_disconnected_real_ip;
    const bool has_cached = exit_ip_status == FCAE_OK && !hidden_disconnected
        && (exit_ip4[0] || exit_ip6[0] || exit_country[0]);
    const std::string ip4_text = has_cached && exit_ip4[0] ? std::string(exit_ip4) : std::string("-");
    // Kept whole here: draw_ip_pill measures the real capsule and only
    // shortens when even the smallest readable size cannot fit.
    const std::string ip6_text = has_cached && exit_ip6[0] ? std::string(exit_ip6) : std::string("-");
    const std::string country = has_cached ? RegionUi::upper(exit_country) : std::string();
    const char* cc_text = country.c_str();
    const bool country_code = country.size() == 2
        && cc_text[0] >= 'A' && cc_text[0] <= 'Z'
        && cc_text[1] >= 'A' && cc_text[1] <= 'Z';
    // FCAE-Emoji.ttf maps each supported regional-indicator pair to one
    // private-use glyph; use the shared mapping for the actual flag.
    const char32_t flag_code = country_code
        ? UiBidi::flag_glyph(0x1F1E6 + (cc_text[0] - 'A'), 0x1F1E6 + (cc_text[1] - 'A'))
        : 0;
    // Unknown / missing country: show the white flag emoji (U+1F3F3) rather
    // than a question-mark ornament. The emoji font carries its colour layers.
    std::string flag;
    if (flag_code) UiBidi::append_utf8(flag, flag_code);
    else UiBidi::append_utf8(flag, 0x1F3F3);

    const ImGuiStyle& style = ImGui::GetStyle();
    // The layout is authored against the 22 px base font every host uses; q
    // keeps it proportional if that ever changes.
    const float q = ImGui::GetFontSize() / 22.0f;
    const float width = std::floor(std::max(1.0f, ImGui::GetContentRegionAvail().x));
    const float base_x = ImGui::GetCursorPosX();
    const float card_y = ImGui::GetCursorPosY();
    const ImVec2 card_min = ImGui::GetCursorScreenPos();
    ImDrawList* const draw = ImGui::GetWindowDrawList();
    const bool animations = g_app.ui_animations;

    // One compact card: exit identity (flag, IPv4, IPv6, refresh) and the four
    // live readings, each shown once and as small as they stay readable. Wide
    // pages put the identity beside a single row of readings; narrower pages
    // stack one row of readings under the identity, and only very narrow pages
    // wrap to a 2 x 2 grid.
    const bool side = width >= 760.0f * q;
    const bool tiny = width < 500.0f * q;
    const float pad_x = (width < 480.0f * q ? 10.0f : 12.0f) * q;
    const float pad_y = 8.0f * q;
    const float gap = 10.0f * q;
    // The flag and its refresh button sit stacked in one slim column; the two
    // address capsules take every pixel left over so the addresses stay large.
    const float flag_size = 32.0f * q;
    const float flag_radius = flag_size * 0.32f;
    const float refresh_size = 24.0f * q;
    const float stack_gap = 6.0f * q;
    const float ip_row_h = flag_size + stack_gap + refresh_size;
    const float pill_gap = 4.0f * q;
    const float pill_h = std::floor((ip_row_h - pill_gap) * 0.5f);
    const float tile_gap = 6.0f * q;
    const float grid_gap = side ? 12.0f * q : 8.0f * q;
    const float inner_w = std::max(1.0f, width - pad_x * 2.0f);
    const int tile_cols = tiny ? 2 : 4;
    const int tile_rows = tiny ? 2 : 1;
    // Tall enough for label, value and a small running total when the tile is
    // wide; the four-across phone row keeps just label and value.
    const float tile_h = (side || tiny) ? 50.0f * q : 44.0f * q;
    float ip_block_w = inner_w;
    float grid_w = inner_w;
    ImFont* const code = UiText::code_font();
    if (side) {
        const float min_grid = 4.0f * 92.0f * q + 3.0f * tile_gap;
        ip_block_w = std::clamp(inner_w * 0.42f, 400.0f * q,
            std::max(400.0f * q, inner_w - grid_gap - min_grid));
        grid_w = std::max(1.0f, inner_w - ip_block_w - grid_gap);
    }
    const float tile_w = std::max(1.0f,
        (grid_w - tile_gap * (float)(tile_cols - 1)) / (float)tile_cols);
    const float grid_h = tile_h * (float)tile_rows + tile_gap * (float)(tile_rows - 1);
    const float content_h = side ? std::max(ip_row_h, grid_h) : ip_row_h + grid_gap + grid_h;
    const float card_h = pad_y * 2.0f + content_h;
    const float card_radius = std::min(ui_glass_radius(), 20.0f * q);
    const ImVec2 card_max(card_min.x + width, card_min.y + card_h);
    const ImU32 card_fill = home_panel_fill(true);
    home_panel_background(card_min, card_max, card_radius, true);

    // --- exit flag, IPv4 / IPv6 capsules and refresh ----------------------
    const ImVec2 ip_origin(card_min.x + pad_x,
        card_min.y + pad_y + (side ? (content_h - ip_row_h) * 0.5f : 0.0f));
    const ImVec2 flag_min = ip_origin;
    const ImVec2 flag_max(flag_min.x + flag_size, flag_min.y + flag_size);
    home_glass_backdrop(draw, flag_min, flag_max, flag_radius);
    draw->AddRectFilled(flag_min, flag_max, IM_COL32(34, 165, 198, 80), flag_radius);
    draw->AddRectFilled(flag_min, flag_max, IM_COL32(255, 255, 255, 20), flag_radius);
    draw->AddRect(flag_min, flag_max, IM_COL32(255, 255, 255, 82), flag_radius, 0, 1.0f);
    draw->AddLine(ImVec2(flag_min.x + flag_radius, flag_min.y + 1.5f),
                  ImVec2(flag_max.x - flag_radius, flag_min.y + 1.5f),
                  IM_COL32(255, 255, 255, 72), 1.0f);
    ImFontBaked* const baked_font = ImGui::GetFontBaked();
    const bool flag_supported = !flag.empty()
        && baked_font->FindGlyphNoFallback((ImWchar)(flag_code ? flag_code : 0x1F3F3));
    if (flag_supported) {
        ImGui::PushFont(nullptr, flag_size * 0.56f);
        const ImVec2 fs = ImGui::CalcTextSize(flag.c_str());
        draw->AddText(ImGui::GetFont(), ImGui::GetFontSize(),
            ImVec2(flag_min.x + (flag_size - fs.x) * 0.5f,
                   flag_min.y + (flag_size - fs.y) * 0.5f),
            IM_COL32(246, 251, 255, 255), flag.c_str());
        ImGui::PopFont();
    } else {
        const char* fallback = country_code ? cc_text : "-";
        ImGui::PushFont(nullptr, flag_size * 0.36f);
        const ImVec2 fs = ImGui::CalcTextSize(fallback);
        draw->AddText(ImGui::GetFont(), ImGui::GetFontSize(),
            ImVec2(flag_min.x + (flag_size - fs.x) * 0.5f,
                   flag_min.y + (flag_size - fs.y) * 0.5f),
            IM_COL32(246, 251, 255, 255), fallback);
        ImGui::PopFont();
    }

    const float refresh_x = ip_origin.x + (flag_size - refresh_size) * 0.5f;
    const float refresh_y = ip_origin.y + flag_size + stack_gap;
    const float lines_x = flag_max.x + gap;
    const float lines_w = std::max(1.0f, ip_block_w - flag_size - gap);
    const float pill_top = ip_origin.y;
    auto draw_ip_pill = [&](int row, const char* key, const std::string& address,
                            ImU32 address_col, float address_size, float key_size) {
        const float y = pill_top + (float)row * (pill_h + pill_gap);
        const ImVec2 pmin(lines_x, y);
        const ImVec2 pmax(lines_x + lines_w, y + pill_h);
        const float radius = pill_h * 0.5f;
        // Frosted address capsules: blurred slice, darker glass body, white
        // veil, hairline and a top specular edge.
        home_glass_backdrop(draw, pmin, pmax, radius);
        draw->AddRectFilled(pmin, pmax, IM_COL32(6, 16, 32, 88), radius);
        draw->AddRectFilled(pmin, pmax, IM_COL32(255, 255, 255, 15), radius);
        draw->AddRect(pmin, pmax, IM_COL32(255, 255, 255, 48), radius, 0, 1.0f);
        draw->AddLine(ImVec2(pmin.x + radius, pmin.y + 1.2f),
                      ImVec2(pmax.x - radius, pmin.y + 1.2f),
                      IM_COL32(255, 255, 255, 40), 1.0f);
        draw->PushClipRect(pmin, pmax, true);
        ImGui::PushFont(nullptr, key_size);
        const float key_w = ImGui::CalcTextSize(key).x;
        draw->AddText(ImGui::GetFont(), ImGui::GetFontSize(),
            ImVec2(pmin.x + 12.0f * q, pmin.y + (pill_h - ImGui::GetFontSize()) * 0.5f),
            IM_COL32(140, 164, 196, 255), key);
        ImGui::PopFont();
        const float addr_x = pmin.x + 12.0f * q + key_w + 6.0f * q;
        // Country code chip right-aligned inside the IPv4 capsule: it belongs
        // to the exit identity and leaves the long IPv6 line its full width.
        const bool show_cc = row == 0 && country_code;
        float cc_w = 0.0f;
        if (show_cc) {
            ImGui::PushFont(nullptr, key_size);
            cc_w = ImGui::CalcTextSize(cc_text).x + 12.0f * q;
            ImGui::PopFont();
        }
        const float chip_right = pmax.x - 6.0f * q;
        const float chip_left = chip_right - cc_w;
        if (show_cc) {
            const float chip_h = pill_h * 0.62f;
            const float chip_y = pmin.y + (pill_h - chip_h) * 0.5f;
            const ImVec2 cmin(chip_left, chip_y);
            const ImVec2 cmax(chip_right, chip_y + chip_h);
            const float cr = chip_h * 0.5f;
            draw->AddRectFilled(cmin, cmax, IM_COL32(34, 176, 214, 64), cr);
            draw->AddRectFilled(cmin, cmax, IM_COL32(255, 255, 255, 20), cr);
            draw->AddRect(cmin, cmax, IM_COL32(255, 255, 255, 70), cr, 0, 1.0f);
            ImGui::PushFont(nullptr, key_size);
            const ImVec2 cs = ImGui::CalcTextSize(cc_text);
            draw->AddText(ImGui::GetFont(), ImGui::GetFontSize(),
                ImVec2((cmin.x + cmax.x - cs.x) * 0.5f, (cmin.y + cmax.y - cs.y) * 0.5f),
                IM_COL32(240, 249, 255, 255), cc_text);
            ImGui::PopFont();
        }
        const float avail_w = std::max(1.0f,
            (show_cc ? chip_left - 6.0f * q : pmax.x - 8.0f * q) - addr_x);
        const float min_size = std::max(7.5f * q, address_size * 0.68f);
        // Fitting is cached per pill and recomputed only when the address or
        // its box changes. Measuring the whole address at every 0.25 px step,
        // and copying a candidate string per trimmed byte, ran every frame.
        struct IpFit {
            std::string address, shown;
            float avail = -1.0f, start = -1.0f, size = 0.0f;
        };
        static IpFit fit_cache[2];
        IpFit& cached = fit_cache[row < 2 ? row : 0];
        if (cached.address != address || cached.avail != avail_w || cached.start != address_size) {
            auto measure = [&](const std::string& text, float size) {
                return code->CalcTextSizeA(size, FLT_MAX, 0.0f, text.c_str()).x;
            };
            auto fit_size = [&](const std::string& text, float start_size) {
                const float full_w = measure(text, start_size);
                if (full_w <= avail_w || full_w <= 0.0f) return start_size;
                // Width scales with font size; one proportional step and a
                // small nudge for rounding replace the 0.25 px search.
                float size = std::max(min_size, start_size * avail_w / full_w);
                for (int step = 0; step < 4 && size > min_size && measure(text, size) > avail_w; ++step)
                    size -= 0.25f;
                return size;
            };
            // Show the whole address whenever it fits, shrinking a little first.
            // Only when the line is truly too narrow, shorten the IPv6 middle or,
            // as a last resort, trim the end; never hide a full address that fits.
            std::string fitted = address;
            float fitted_size = fit_size(fitted, address_size);
            if (measure(fitted, fitted_size) > avail_w && row == 1) {
                const std::string shorter = AddressText::shorten_ipv6(address);
                if (shorter != address) {
                    fitted = shorter;
                    fitted_size = fit_size(fitted, address_size);
                }
            }
            if (measure(fitted, fitted_size) > avail_w) {
                const char* const ellipsis = "\xE2\x80\xA6";
                const float ell_w = measure(ellipsis, fitted_size);
                // Drop trailing code points and measure the prefix in place;
                // no temporary string is built per trimmed character.
                size_t len = address.size();
                while (len > 0) {
                    --len;
                    while (len > 0 && ((unsigned char)address[len] & 0xC0) == 0x80) --len;
                    const float w = code->CalcTextSizeA(fitted_size, FLT_MAX, 0.0f,
                        address.c_str(), address.c_str() + len).x;
                    if (w + ell_w <= avail_w) break;
                }
                fitted.assign(address, 0, len);
                fitted += ellipsis;
            }
            cached.address = address;
            cached.shown = std::move(fitted);
            cached.avail = avail_w;
            cached.start = address_size;
            cached.size = fitted_size;
        }
        const std::string& shown = cached.shown;
        const float shown_size = cached.size;
        ImGui::PushFont(code, shown_size);
        draw->AddText(ImGui::GetFont(), ImGui::GetFontSize(),
            ImVec2(addr_x, pmin.y + (pill_h - ImGui::GetFontSize()) * 0.5f),
            address_col, shown.c_str());
        ImGui::PopFont();
        draw->PopClipRect();
    };
    draw_ip_pill(0, "IPv4", ip4_text, IM_COL32(240, 248, 255, 255),
                 15.5f * q, 10.5f * q);
    draw_ip_pill(1, "IPv6", ip6_text, IM_COL32(206, 222, 244, 255),
                 14.0f * q, 10.5f * q);

    // --- the four live figures -------------------------------------------
    // Telemetry publishes rates measured over its own one-second window, so the
    // reading is shown exactly as reported: no extra exponential smoothing can
    // leave the previous value on screen after the tunnel has changed.
    static float tile_hover[4] = {};
    const float dt = std::clamp(ImGui::GetIO().DeltaTime, 0.001f, 0.1f);
    char dl_fmt[32], ul_fmt[32];
    fmt_rate(dl_fmt, sizeof(dl_fmt), telem.rx_bytes_sec);
    fmt_rate(ul_fmt, sizeof(ul_fmt), telem.tx_bytes_sec);
    char dl_total_qty[32], ul_total_qty[32], dl_total[48], ul_total[48];
    fmt_bytes(dl_total_qty, sizeof(dl_total_qty), telem.total_rx);
    fmt_bytes(ul_total_qty, sizeof(ul_total_qty), telem.total_tx);
    snprintf(dl_total, sizeof(dl_total), "Total %s", dl_total_qty);
    snprintf(ul_total, sizeof(ul_total), "Total %s", ul_total_qty);
    auto split_quantity = [](char* text, char* value, size_t value_len,
                             char* unit, size_t unit_len) {
        char* space = std::strchr(text, ' ');
        if (space) {
            *space = '\0';
            snprintf(value, value_len, "%s", text);
            snprintf(unit, unit_len, "%s", space + 1);
        } else {
            snprintf(value, value_len, "%s", text);
            unit[0] = '\0';
        }
    };
    char dl_value[24], dl_unit[16], ul_value[24], ul_unit[16];
    split_quantity(dl_fmt, dl_value, sizeof(dl_value), dl_unit, sizeof(dl_unit));
    split_quantity(ul_fmt, ul_value, sizeof(ul_value), ul_unit, sizeof(ul_unit));

    // A session is connected before its tunnel has answered; a round trip
    // that was tried and got nothing back (UINT32_MAX) reads "-1 ms" in red.
    const bool rtt_failed = (telem.state == FCAE_STATE_CONNECTED && telem.rtt_ms == UINT32_MAX);
    const bool rtt_live = (telem.state == FCAE_STATE_CONNECTED && telem.rtt_ms > 0 && !rtt_failed);
    char ping_value[16] = "--";
    char ping_unit[8] = "";
    if (rtt_failed) {
        snprintf(ping_value, sizeof(ping_value), "-1");
        snprintf(ping_unit, sizeof(ping_unit), "ms");
    } else if (rtt_live) {
        snprintf(ping_value, sizeof(ping_value), "%u", std::max(1u, telem.rtt_ms));
        snprintf(ping_unit, sizeof(ping_unit), "ms");
    }

    char uptime_value[48] = "--";
    if (telem.state == FCAE_STATE_CONNECTED)
        telemetry_format_duration(telem.uptime_secs, uptime_value, sizeof(uptime_value));

    const float grid_x = side ? ip_origin.x + ip_block_w + grid_gap : card_min.x + pad_x;
    const float grid_y = side ? card_min.y + pad_y + (content_h - grid_h) * 0.5f
                              : ip_origin.y + ip_row_h + grid_gap;
    // A hairline separates the exit identity from the readings on wide cards.
    if (side) {
        const float dx = ip_origin.x + ip_block_w + grid_gap * 0.5f;
        draw->AddLine(ImVec2(dx, card_min.y + pad_y),
                      ImVec2(dx, card_max.y - pad_y),
                      IM_COL32(255, 255, 255, 30), 1.0f);
    }

    enum class MetricGlyph { Download, Upload, Ping, Uptime };
    auto draw_glyph = [&](MetricGlyph glyph, ImVec2 c, float size, ImU32 col) {
        const float r = size * 0.5f;
        const float t = std::max(1.2f * q, size * 0.12f);
        switch (glyph) {
        case MetricGlyph::Download:
            draw->AddLine(ImVec2(c.x, c.y - r), ImVec2(c.x, c.y + r), col, t);
            draw->AddLine(ImVec2(c.x - r * 0.65f, c.y + r * 0.35f), ImVec2(c.x, c.y + r), col, t);
            draw->AddLine(ImVec2(c.x + r * 0.65f, c.y + r * 0.35f), ImVec2(c.x, c.y + r), col, t);
            break;
        case MetricGlyph::Upload:
            draw->AddLine(ImVec2(c.x, c.y - r), ImVec2(c.x, c.y + r), col, t);
            draw->AddLine(ImVec2(c.x - r * 0.65f, c.y - r * 0.35f), ImVec2(c.x, c.y - r), col, t);
            draw->AddLine(ImVec2(c.x + r * 0.65f, c.y - r * 0.35f), ImVec2(c.x, c.y - r), col, t);
            break;
        case MetricGlyph::Ping: {
            const ImVec2 pts[] = {
                ImVec2(c.x - r, c.y + r * 0.15f), ImVec2(c.x - r * 0.55f, c.y + r * 0.15f),
                ImVec2(c.x - r * 0.2f, c.y - r * 0.8f), ImVec2(c.x + r * 0.25f, c.y + r * 0.8f),
                ImVec2(c.x + r * 0.55f, c.y + r * 0.15f), ImVec2(c.x + r, c.y + r * 0.15f)
            };
            draw->AddPolyline(pts, 6, col, 0, t);
            break;
        }
        case MetricGlyph::Uptime:
            draw->AddCircle(c, r * 0.92f, col, 20, t);
            draw->AddLine(c, ImVec2(c.x, c.y - r * 0.5f), col, t);
            draw->AddLine(c, ImVec2(c.x + r * 0.42f, c.y + r * 0.2f), col, t);
            break;
        }
    };

    auto with_alpha = [](ImU32 color, int alpha) -> ImU32 {
        const int a = std::clamp(alpha, 0, 255);
        return (color & ~IM_COL32_A_MASK) | ((ImU32)a << IM_COL32_A_SHIFT);
    };

    auto draw_tile = [&](int index, const char* label, const char* value,
                         const char* unit, const char* total, ImU32 accent,
                         ImU32 value_col, MetricGlyph glyph) {
        const int col = index % tile_cols;
        const int row = index / tile_cols;
        const ImVec2 tmin(grid_x + (float)col * (tile_w + tile_gap),
                          grid_y + (float)row * (tile_h + tile_gap));
        const ImVec2 tmax(tmin.x + tile_w, tmin.y + tile_h);
        const float radius = std::clamp(tile_h * 0.26f, 8.0f * q, 12.0f * q);
        const bool hovered = ImGui::IsWindowHovered(ImGuiHoveredFlags_ChildWindows)
            && ImGui::IsMouseHoveringRect(tmin, tmax);
        float& hover = tile_hover[index];
        const float hover_target = hovered ? 1.0f : 0.0f;
        if (animations) {
            hover += (hover_target - hover) * (1.0f - std::exp(-dt * 15.0f));
            if (std::fabs(hover_target - hover) < 0.002f) hover = hover_target;
            else ui_request_redraw();
        } else {
            hover = hover_target;
        }
        // Inset glass tile: a darker translucent wash, faint white veil and
        // hairline, plus a soft accent lift while hovered.
        draw->AddRectFilled(tmin, tmax, IM_COL32(6, 16, 32, 74), radius);
        draw->AddRectFilled(tmin, tmax, IM_COL32(255, 255, 255, (int)(8.0f + 10.0f * hover)), radius);
        draw->AddRect(tmin, tmax, IM_COL32(255, 255, 255, (int)(26.0f + 30.0f * hover)),
                      radius, 0, 1.0f);
        draw->AddLine(ImVec2(tmin.x + radius, tmin.y + 1.2f),
                      ImVec2(tmax.x - radius, tmin.y + 1.2f),
                      IM_COL32(255, 255, 255, (int)(30.0f + 24.0f * hover)), 1.0f);
        if (hover > 0.01f)
            draw->AddRectFilled(tmin, tmax,
                with_alpha(accent, (int)std::lround(14.0f * hover)), radius);
        draw->PushClipRect(tmin, tmax, true);
        const ImU32 glyph_col = accent;
        const ImU32 label_col = IM_COL32(152, 172, 200, 255);
        const ImU32 total_col = IM_COL32(132, 152, 180, 255);
        const float icon_size = 9.5f * q;
        const float label_size = 10.5f * q;
        float value_size = 19.0f * q;
        float unit_size = 10.5f * q;
        const float total_size = 9.5f * q;
        const float unit_gap = 2.5f * q;
        const float label_gap = 3.0f * q;
        const float row_gap = 2.0f * q;
        const float total_gap = 1.5f * q;
        ImGui::PushFont(nullptr, label_size);
        const ImVec2 label_box = ImGui::CalcTextSize(label);
        ImGui::PopFont();
        ImGui::PushFont(nullptr, value_size);
        ImVec2 value_box = ImGui::CalcTextSize(value);
        ImGui::PopFont();
        ImGui::PushFont(nullptr, unit_size);
        ImVec2 unit_box = (unit && unit[0]) ? ImGui::CalcTextSize(unit) : ImVec2(0, 0);
        ImGui::PopFont();
        // Keep the value row inside the tile by scaling the figure and its unit
        // together rather than clipping either.
        const float value_row_max = std::max(1.0f, tile_w - 16.0f * q);
        const float value_row_w0 = value_box.x + ((unit && unit[0]) ? unit_gap + unit_box.x : 0.0f);
        if (value_row_w0 > value_row_max) {
            const float k = std::max(0.68f, value_row_max / value_row_w0);
            value_size *= k;
            unit_size *= k;
            ImGui::PushFont(nullptr, value_size);
            value_box = ImGui::CalcTextSize(value);
            ImGui::PopFont();
            if (unit && unit[0]) {
                ImGui::PushFont(nullptr, unit_size);
                unit_box = ImGui::CalcTextSize(unit);
                ImGui::PopFont();
            }
        }
        // A running total sits on a third centred line; it only appears when
        // the tile has both the height for it and room to write it large
        // enough to read, so all four tiles keep the same line rhythm.
        const char* total_text = nullptr;
        if (tile_h >= 48.0f * q && total && total[0]) {
            ImGui::PushFont(nullptr, total_size);
            const float total_w = ImGui::CalcTextSize(total).x;
            ImGui::PopFont();
            if (total_w <= tile_w - 16.0f * q) total_text = total;
        }
        const float row_h = std::max(icon_size, label_box.y);
        const float total_line = total_text ? (total_gap + total_size * 1.32f) : 0.0f;
        const float block_h = row_h + row_gap + value_box.y + total_line;
        const float top = tmin.y + std::max(0.0f, (tile_h - block_h) * 0.5f);
        // Label row: icon and label as one group, centred in the tile.
        const float label_row_w = icon_size + label_gap + label_box.x;
        const float label_x = tmin.x + std::max(0.0f, (tile_w - label_row_w) * 0.5f);
        draw_glyph(glyph, ImVec2(label_x + icon_size * 0.5f, top + row_h * 0.5f),
                   icon_size * 0.52f, glyph_col);
        ImGui::PushFont(nullptr, label_size);
        draw->AddText(ImGui::GetFont(), ImGui::GetFontSize(),
            ImVec2(label_x + icon_size + label_gap, top + (row_h - label_box.y) * 0.5f),
            label_col, label);
        ImGui::PopFont();
        // Value row: large figure, smaller muted unit on the same baseline.
        const float unit_w = (unit && unit[0]) ? (unit_gap + unit_box.x) : 0.0f;
        const float value_row_w = value_box.x + unit_w;
        const float value_x = tmin.x + std::max(0.0f, (tile_w - value_row_w) * 0.5f);
        const float value_y = top + row_h + row_gap;
        ImGui::PushFont(nullptr, value_size);
        draw->AddText(ImGui::GetFont(), ImGui::GetFontSize(),
            ImVec2(value_x, value_y), value_col, value);
        ImGui::PopFont();
        if (unit && unit[0]) {
            const float unit_y = value_y + (value_box.y - unit_box.y) - 0.5f * q;
            const int base_a = (int)((value_col >> IM_COL32_A_SHIFT) & 0xFFu);
            const ImU32 unit_col = with_alpha(value_col, (int)std::lround(base_a * 0.78f));
            ImGui::PushFont(nullptr, unit_size);
            draw->AddText(ImGui::GetFont(), ImGui::GetFontSize(),
                ImVec2(value_x + value_box.x + unit_gap, unit_y), unit_col, unit);
            ImGui::PopFont();
        }
        if (total_text) {
            ImGui::PushFont(nullptr, total_size);
            const float total_w = ImGui::CalcTextSize(total_text).x;
            draw->AddText(ImGui::GetFont(), ImGui::GetFontSize(),
                ImVec2(tmin.x + std::max(0.0f, (tile_w - total_w) * 0.5f),
                       value_y + value_box.y + total_gap),
                total_col, total_text);
            ImGui::PopFont();
        }
        draw->PopClipRect();
    };

    const ImU32 value_live = IM_COL32(236, 244, 254, 255);
    const ImU32 dim = IM_COL32(128, 144, 168, 255);
    const ImU32 ping_col = rtt_failed ? IM_COL32(248, 113, 113, 255)
                                      : (rtt_live ? value_live : dim);
    const ImU32 uptime_col = telem.state == FCAE_STATE_CONNECTED ? value_live : dim;
    const ImU32 rate_col = telem.state == FCAE_STATE_CONNECTED ? value_live : dim;
    draw_tile(0, "DOWNLOAD", dl_value, dl_unit, dl_total,
              IM_COL32(56, 189, 248, 255), rate_col, MetricGlyph::Download);
    draw_tile(1, "UPLOAD", ul_value, ul_unit, ul_total,
              IM_COL32(167, 139, 250, 255), rate_col, MetricGlyph::Upload);
    draw_tile(2, "PING", ping_value, ping_unit, nullptr,
              IM_COL32(52, 211, 153, 255), ping_col, MetricGlyph::Ping);
    draw_tile(3, "UPTIME", uptime_value, "", nullptr,
              IM_COL32(148, 163, 198, 255), uptime_col, MetricGlyph::Uptime);

    // The refresh control owns its own reserved column at the end of the
    // address block, so it can never crowd the capsules. While the lookup
    // runs, an arc sweeps around it (static when motion is off).
    ImGui::SetCursorScreenPos(ImVec2(refresh_x, refresh_y));
    if (round_icon_button("##exit_ip_refresh", UiIcon::Refresh, false, "",
                          refresh_size, card_fill))
        (void)fcae_refresh_exit_ip();
    if (exit_ip_state == FCAE_EXIT_IP_LOADING) {
        const ImVec2 c(refresh_x + refresh_size * 0.5f, refresh_y + refresh_size * 0.5f);
        const float r = refresh_size * 0.5f + 1.6f * q;
        const float a0 = animations ? (float)(ImGui::GetTime() * 5.2) : 0.0f;
        draw->PathArcTo(c, r, a0, a0 + 1.85f, 18);
        draw->PathStroke(IM_COL32(120, 200, 255, 220), 0, std::max(1.3f, 1.4f * q));
    }

    ImGui::SetCursorPos(ImVec2(base_x, card_y + card_h + style.ItemSpacing.y));
    ImGui::Dummy(ImVec2(0.0f, 0.0f));
}

// Shared sponsor-card metrics: the heading band (accent dot, label, centred
// invitation and the refresh/sound buttons) plus the minimum body height.
// The callers on Home reserve this exact height after the card.
static constexpr float kSponsorHeaderIcon = 34.0f;
static constexpr float kSponsorHeaderPadV = 8.0f;
static float ui_sponsor_header_height(float q) {
    return (kSponsorHeaderIcon + kSponsorHeaderPadV * 2.0f) * q;
}
static float ui_sponsor_content_min_height(float q) {
    return s_sponsor.available
        ? std::max(ui_sponsor_card_height(s_sponsor.message_scale), 138.0f * q)
        : 92.0f * q;
}

static void render_home_summary(const ImVec2& sponsor_origin, float sponsor_width) {
    // Aurora sponsor card: a medium glass sheet with a dark heading band and a
    // campaign body. A campaign fills it with its media and text; with none, a
    // centred link over an aurora wash invites a sponsor and nothing else
    // takes the room.
    const float q = ImGui::GetFontSize() / 22.0f;
    const float card_w = std::floor(std::max(1.0f, sponsor_width));
    const char* sponsor_policy = "https://github.com/FCFlenkchy/FCAE_VPN/blob/main/SPONSOR_POLICY.md";
    const bool sponsor_has_content = s_sponsor.available;
    const char* sponsor_destination = sponsor_has_content ? s_sponsor.destination_url : sponsor_policy;
    const char* sponsor_title = sponsor_has_content ? s_sponsor.title : "Become a sponsor";
    const char* sponsor_message = sponsor_has_content ? s_sponsor.message : "";

    const float icon_scale = std::clamp((float)s_sponsor.icon_scale / 100.0f, 0.5f, 1.6f);
    const float background_scale = std::clamp((float)s_sponsor.background_scale / 100.0f, 0.5f, 1.6f);
    const float title_scale = std::clamp((float)(s_sponsor.title_scale ? s_sponsor.title_scale : 100) / 100.0f, 0.5f, 2.0f);
    constexpr float kSponsorMessageFontRatio = 14.0f / 16.0f;
    const float message_scale = kSponsorMessageFontRatio
        * std::clamp((float)(s_sponsor.message_scale ? s_sponsor.message_scale : 100) / 100.0f, 0.5f, 2.0f);
    constexpr float kSponsorTextInset = 8.0f;
    // One card with its heading built in: a slim row -- accent dot, label,
    // refresh and sound -- sits at the card's top edge, and everything below
    // it belongs to the campaign. No separate strip, panel or outline above or
    // around the card, so its full width and height show the sponsor.
    const float header_icon = kSponsorHeaderIcon * q;
    const float header_pad_v = kSponsorHeaderPadV * q;
    const float header_h = ui_sponsor_header_height(q);
    // With no campaign the invitation lives in the heading band, so the body
    // only needs a short wash instead of a full media-height panel.
    const float content_min_h = ui_sponsor_content_min_height(q);
    const float card_h = header_h + content_min_h;
    const ImVec2 card_min(std::floor(sponsor_origin.x), std::floor(sponsor_origin.y));
    const ImVec2 card_max(card_min.x + card_w, card_min.y + card_h);
    const float card_radius = std::min(ui_glass_radius(), 28.0f * q);
    home_panel_background(card_min, card_max, card_radius, true);
    ImDrawList* const draw = ImGui::GetWindowDrawList();
    static float sponsor_hover = 0.0f;
    const bool card_hovered = ImGui::IsWindowHovered(ImGuiHoveredFlags_ChildWindows)
        && ImGui::IsMouseHoveringRect(card_min, card_max);
    const float sponsor_dt = std::clamp(ImGui::GetIO().DeltaTime, 0.0f, 0.1f);
    const float sponsor_blend = g_app.ui_animations
        ? (1.0f - std::exp(-sponsor_dt * 15.0f)) : 1.0f;
    sponsor_hover += ((card_hovered ? 1.0f : 0.0f) - sponsor_hover) * sponsor_blend;
    if (g_app.ui_animations && std::fabs((card_hovered ? 1.0f : 0.0f) - sponsor_hover) < 0.002f)
        sponsor_hover = card_hovered ? 1.0f : 0.0f;
    if (g_app.ui_animations && std::fabs((card_hovered ? 1.0f : 0.0f) - sponsor_hover) >= 0.002f)
        ui_request_redraw();

    // The heading sits on its own band with a hairline underneath, so a
    // campaign background never shows behind it: the media is clipped to the
    // content area below this line.
    const ImVec2 header_min = card_min;
    const ImVec2 header_max(card_max.x, card_min.y + header_h);
    draw->AddRectFilled(header_min, header_max, IM_COL32(4, 10, 20, 108),
                        card_radius, ImDrawFlags_RoundCornersTop);
    draw->AddLine(ImVec2(card_min.x + 1.0f, header_max.y - 1.0f),
                  ImVec2(card_max.x - 1.0f, header_max.y - 1.0f),
                  IM_COL32(255, 255, 255, 22), 1.0f);

    const float header_mid_y = card_min.y + header_h * 0.5f;
    const float dot_r = 3.8f * q;
    const ImVec2 sdot(card_min.x + 18.0f * q + dot_r, header_mid_y);
    draw->AddCircleFilled(sdot, dot_r * 2.4f, IM_COL32(125, 211, 252, 28), 20);
    draw->AddCircleFilled(sdot, dot_r, aurora::Sky(), 16);
    const float sponsor_label_size = 12.5f * q;
    const char* const sponsor_label = "SPONSORS";
    const ImVec2 sponsor_label_sz = aurora_text_size(sponsor_label, sponsor_label_size, true);
    const float audio_x = card_max.x - 8.0f * q - header_icon;
    const float refresh_x = audio_x - 4.0f * q - header_icon;
    const float header_icon_y = std::floor(card_min.y + (header_h - header_icon) * 0.5f);
    {
        // The invitation sits centred in the heading band, always visible
        // (the core serves the built-in demo card when no campaign is live),
        // and opens the sponsor policy. Its hit area spans the band height
        // so it is a comfortable touch target. On narrow cards the decorative
        // "SPONSORS" caption is dropped before the invitation is allowed to
        // become small.
        const char* const link_label = "Become a sponsor";
        const float label_left = sdot.x + dot_r + 9.0f * q;
        const float link_area_right = refresh_x - 6.0f * q;
        const float link_with_label_left = label_left + sponsor_label_sz.x + 10.0f * q;
        const float link_base = 14.0f * q;
        const float link_min = 9.5f * q;
        const auto fit_link = [&](float area_w) {
            float size = link_base;
            ImVec2 box = aurora_text_size(link_label, size, true);
            if (box.x > area_w && box.x > 0.0f) {
                // Scale once to the band's width instead of stepping 0.25 px.
                size = std::max(link_min, link_base * area_w / box.x);
                box = aurora_text_size(link_label, size, true);
                if (box.x > area_w && box.x > 0.0f) {
                    size = std::max(link_min, size * area_w / box.x);
                    box = aurora_text_size(link_label, size, true);
                }
            }
            return std::pair<float, ImVec2>(size, box);
        };
        const float with_label_w = std::max(1.0f, link_area_right - link_with_label_left);
        const float no_label_w = std::max(1.0f, link_area_right - label_left);
        auto fitted = fit_link(with_label_w);
        float link_size = fitted.first;
        ImVec2 link_box = fitted.second;
        const bool show_label = link_box.x <= with_label_w && link_size >= 11.5f * q;
        if (!show_label) {
            const auto plain = fit_link(no_label_w);
            if (plain.first > link_size) { link_size = plain.first; link_box = plain.second; }
        }
        if (show_label) {
            aurora_text(draw, ImVec2(label_left,
                                     std::floor(header_mid_y - sponsor_label_sz.y * 0.5f)),
                        IM_COL32(169, 196, 232, 255), sponsor_label, sponsor_label_size, true);
        }
        const float link_area_left = show_label ? link_with_label_left : label_left;
        const float link_area_w = std::max(1.0f, link_area_right - link_area_left);
        if (link_box.x > link_area_w && link_box.x > 0.0f) {
            // Last resort on the narrowest cards: allow the invitation below
            // the normal floor rather than hiding it entirely.
            link_size = std::max(7.0f * q, link_size * link_area_w / link_box.x);
            link_box = aurora_text_size(link_label, link_size, true);
        }
        if (link_box.x <= link_area_w) {
            const float band_cx = std::floor(header_min.x + (header_max.x - header_min.x) * 0.5f);
            const float link_x = std::clamp(std::floor(band_cx - link_box.x * 0.5f),
                                            link_area_left, link_area_right - link_box.x);
            ImGui::SetCursorScreenPos(ImVec2(std::floor(link_x - 8.0f * q), header_min.y));
            const bool link_clicked = ImGui::InvisibleButton("##sponsor_become",
                ImVec2(link_box.x + 16.0f * q, header_h), ImGuiButtonFlags_EnableNav);
            const bool link_hovered = ImGui::IsItemHovered();
            const bool link_focused = ImGui::IsItemFocused() && ImGui::GetIO().NavVisible;
            if (link_hovered) ImGui::SetMouseCursor(ImGuiMouseCursor_Hand);
            const float link_h = aurora_ease(ImGui::GetID("##sponsor_become") ^ 0x5F3A9C21u,
                                             link_hovered ? 1.0f : 0.0f, 18.0f);
            const ImU32 lc = IM_COL32(140, 203, 255, (int)std::lround(196.0f + 59.0f * link_h));
            const float ly = std::floor(header_mid_y - link_box.y * 0.5f);
            aurora_text(draw, ImVec2(link_x, ly), lc, link_label, link_size, true);
            const float ul_y = ly + link_box.y - 0.5f * q;
            draw->AddRectFilled(ImVec2(link_x, ul_y),
                                ImVec2(link_x + link_box.x, ul_y + std::max(1.0f, 1.2f * q)),
                                aurora::Alpha(lc, (int)std::lround(120.0f + 100.0f * link_h)));
            if (link_focused)
                draw->AddRect(ImVec2(link_x - 4.0f * q, header_min.y + 2.0f * q),
                              ImVec2(link_x + link_box.x + 4.0f * q, header_max.y - 2.0f * q),
                              IM_COL32(173, 220, 255, 210), 6.0f * q, 0, 1.2f);
            if (link_clicked) open_link(sponsor_policy);
        }
    }
    ImGui::SetCursorScreenPos(ImVec2(refresh_x, header_icon_y));
    if (round_icon_button("##sponsor_refresh", UiIcon::Refresh, false, "",
                          header_icon, home_panel_fill(true))) {
        fcae_sponsor_refresh_manifest_now_async();
        ui_request_redraw();
    }
    const bool audio_enabled = fcae_sponsor_audio_enabled();
    ImGui::SetCursorScreenPos(ImVec2(audio_x, header_icon_y));
    if (round_icon_button("##sponsor_audio", audio_enabled ? UiIcon::SoundOn : UiIcon::SoundOff,
                          audio_enabled,
                          audio_enabled ? "Turn sponsor sound off" : "Turn sponsor sound on",
                          header_icon, home_panel_fill(true))) {
        fcae_sponsor_set_audio_enabled(!audio_enabled);
        ui_request_redraw();
    }
    const ImVec2 content_min(card_min.x, card_min.y + header_h);
    const ImVec2 content_max(card_max.x, card_max.y);
    const ImVec2 content_size(card_w, card_h - header_h);

    if (!sponsor_has_content) {
        // Aurora wash in the body: sky light pooling at the bottom centre.
        draw->PushClipRect(content_min, content_max, true);
        const ImVec2 wash_c((content_min.x + content_max.x) * 0.5f, content_max.y + 26.0f * q);
        const float wash_r = (content_max.x - content_min.x) * 0.62f;
        for (int i = 0; i < 7; ++i) {
            const float t = (float)i / 6.0f;
            draw->AddCircleFilled(wash_c, wash_r * (1.0f - t * 0.72f),
                IM_COL32(125, 211, 252, (int)std::lround(5.0f + 4.0f * sponsor_hover)), 48);
        }
        draw->PopClipRect();
    }

    ImTextureID texture = ImTextureID{};
    ImTextureID background_texture = ImTextureID{};
    if (sponsor_has_content && s_sponsor.width > 0 && s_sponsor.height > 0
            && s_sponsor_loaded_foreground_generation != 0) {
        texture = ui_cached_image_texture(s_sponsor_fg_image, s_sponsor_rgba,
            (int)s_sponsor.width, (int)s_sponsor.height,
            s_sponsor_loaded_foreground_generation & ~kSponsorBackgroundFrameMask, 0, true);
    }
    if (sponsor_has_content && s_sponsor.background_width > 0
            && s_sponsor.background_height > 0
            && s_sponsor_loaded_background_generation != 0) {
        background_texture = ui_cached_image_texture(s_sponsor_bg_image, s_sponsor_background_rgba,
            (int)s_sponsor.background_width, (int)s_sponsor.background_height,
            s_sponsor_loaded_background_generation & ~kSponsorForegroundFrameMask, 1, true);
    }
    if (sponsor_has_content) {
        // The campaign's own surface colour goes over the shared glass in the
        // content area below the heading band; the empty state stays glass.
        const ImVec4 card_color = sponsor_color(s_sponsor.card_color,
            ImVec4(0.08f, 0.13f, 0.22f, 0.78f), s_sponsor.background_color_opacity);
        draw->AddRectFilled(content_min, content_max, ImGui::GetColorU32(card_color),
                            card_radius, ImDrawFlags_RoundCornersBottom);
    }
    if (background_texture) {
        // Stretch the full source to the content area on every frame: no cover
        // crop, aspect-fit bars, or destructive source resize, and nothing
        // behind the heading band.
        draw->PushClipRect(content_min, content_max, true);
        const auto image = UiMedia::stretch(content_min, content_size, background_scale);
        const bool fills_card = image.min.x <= content_min.x && image.min.y <= content_min.y
            && image.max.x >= content_max.x && image.max.y >= content_max.y;
        draw->AddImageRounded(background_texture, image.min, image.max,
            image.uv0, image.uv1,
            ImGui::GetColorU32(ImVec4(1, 1, 1, (float)s_sponsor.background_opacity / 100.0f)),
            fills_card ? card_radius : 0.0f,
            fills_card ? ImDrawFlags_RoundCornersBottom : 0);
        draw->PopClipRect();
    }
    if (texture) {
        // The same complete-image mapping on every platform, including legacy
        // campaigns which requested cover/cropping.
        draw->PushClipRect(content_min, content_max, true);
        const auto image = UiMedia::stretch(content_min, content_size, icon_scale,
            ImVec2((float)s_sponsor.icon_x / 100.0f, (float)s_sponsor.icon_y / 100.0f));
        draw->AddImage(texture, image.min, image.max, image.uv0, image.uv1,
            ImGui::GetColorU32(ImVec4(1, 1, 1, (float)s_sponsor.icon_opacity / 100.0f)));
        draw->PopClipRect();
    }

    // The whole card is the click target; the overlay controls sit above it.
    ImGui::SetCursorScreenPos(card_min);
    ImGui::SetNextItemAllowOverlap();
    ImGui::InvisibleButton("##sponsor_card_touch", ImVec2(card_w, card_h));
    // A sideways swipe on the card changes the sponsor: it is a drag, not a
    // scroll, on every touch host.
    ui_touch_horizontal_drag_item();
    static bool sponsor_dragged = false;
    if (ImGui::IsItemActivated()) sponsor_dragged = false;
    if (ImGui::IsItemActive() && sponsor_has_content && s_sponsor.campaign_count > 1
            && std::abs(ImGui::GetMouseDragDelta(ImGuiMouseButton_Left).x) >= 36.0f)
        sponsor_dragged = true;
    if (ImGui::IsItemDeactivated()) {
        if (sponsor_dragged && ImGui::IsMouseReleased(ImGuiMouseButton_Left)) {
            fcae_sponsor_next();
            ui_request_redraw();
        } else if (ImGui::IsMouseReleased(ImGuiMouseButton_Left) && ImGui::IsItemHovered()
                && !ImGui::IsMouseDragPastThreshold(ImGuiMouseButton_Left)
                && strncmp(sponsor_destination, "https://", 8) == 0) {
            open_link(sponsor_destination);
        }
        sponsor_dragged = false;
    }
    if (ImGui::IsItemHovered()) ImGui::SetMouseCursor(ImGuiMouseCursor_Hand);
    if (ImGui::IsItemHovered(ImGuiHoveredFlags_ForTooltip))
        UiText::Tooltip(sponsor_has_content
            ? (s_sponsor.campaign_count > 1
                ? "Click to open, drag to change sponsor"
                : "Click to open sponsor website")
            : "Open sponsor information");

    if (!sponsor_has_content) {
        // Empty state: only the aurora wash; the invitation lives in the header.
    } else {
        // Fit the two text blocks together inside the card. Long campaigns are
        // reduced together before their positions are resolved.
        SponsorText title, message;
        float fit = 1.0f;
        for (int attempt = 0; attempt < 20; ++attempt) {
            const float title_y = content_size.y * (float)s_sponsor.title_y / 100.0f;
            const float message_y = content_size.y * (float)s_sponsor.message_y / 100.0f;
            title = layout_sponsor_text(sponsor_title, content_size, kSponsorTextInset,
                s_sponsor.title_x, title_y, title_scale * fit);
            message = layout_sponsor_text(sponsor_message, content_size, kSponsorTextInset,
                s_sponsor.message_x, message_y, message_scale * fit);
            if (title.block.y + message.block.y + 2.0f <= content_size.y || fit <= 0.35f) break;
            fit *= 0.9f;
        }
        separate_sponsor_text(title, message, content_size.y, 2.0f);
        // Bound even unusually long, unbroken campaign content to its area.
        draw->PushClipRect(content_min, content_max, true);
        draw_sponsor_text(title, content_min,
            sponsor_color(s_sponsor.title_color, ImVec4(1.0f, 1.0f, 1.0f, 1.0f), s_sponsor.title_opacity));
        draw_sponsor_text(message, content_min,
            sponsor_color(s_sponsor.message_color, ImVec4(0.85f, 0.91f, 1.0f, 1.0f), s_sponsor.message_opacity));
        draw->PopClipRect();
    }

    // The card's own bottom edge, so the page continues under it.
    ImGui::SetCursorScreenPos(ImVec2(card_min.x, card_max.y));
    ImGui::Dummy(ImVec2(card_w, 0.0f));
}

// The protocol and mode card on Home.
//
// Both rows are the same control: a caption, and a button that opens a list.
// The list is the app's own -- `transport_labels()` for the route, the two
// FcaeMode values for the tunnel -- so what Home calls a session is what
// Settings and the engine call it.
/// What the update pill is saying. Polled once per frame by the caller, so that
/// the header can measure the pill before it places it next to the About button.
/// The state is the one both frontends classify (fcae_update), so the two
/// headers cannot disagree about whether a check has run.
struct UpdatePillState
{
    fcae_update::State state = fcae_update::State::Idle;
    char label[40] = "CHECK";
    ImVec4 ink = ImVec4(0.86f, 0.90f, 0.97f, 1.0f);
    ImVec4 fill = ImVec4(0.16f, 0.20f, 0.28f, 1.0f);
    ImVec4 edge = ImVec4(1.0f, 1.0f, 1.0f, 0.16f);
};

static UpdatePillState poll_update_pill()
{
    UpdatePillState pill;
    FcaeUpdateInfo info = {};
    info.struct_size = sizeof(info);
    info.abi_version = FCAE_ABI_VERSION;
    FcaeStatus status = FCAE_OK;
    ui_poll_update(status, info);
    pill.state = fcae_update::classify(status, info);
    const bool was_in_progress = s_update_in_progress;
    s_update_in_progress = (pill.state == fcae_update::State::Busy);

    if (pill.state == fcae_update::State::Busy) {
        // The clock starts when the check does, wherever it was started from.
        // Only the buttons used to set it, so the check the runtime starts on
        // its own at startup was timed from process start and could open on
        // "FAILED" before it had been given its fifteen seconds.
        const auto now = std::chrono::steady_clock::now();
        if (!was_in_progress) s_check_start_time = now;
        const auto elapsed = std::chrono::duration_cast<std::chrono::seconds>(now - s_check_start_time).count();
        if (elapsed > 15) {
            pill.state = fcae_update::State::Failed;
            s_update_error_kind = FCAE_UPDATE_ERROR_NETWORK;
            snprintf(s_update_status, sizeof(s_update_status), "Check timed out (network unreachable?)");
            snprintf(info.status_message, sizeof(info.status_message), "%s", s_update_status);
            info.error_kind = FCAE_UPDATE_ERROR_NETWORK;
        }
    } else if (pill.state != fcae_update::State::Idle) {
        // A finished check, and the pill carries the fields its dialogs print,
        // so pressing it shows what it is saying. It used to read a flag only
        // the old full-width button set, so a check that failed was painted as
        // up to date for as long as that button stayed off screen.
        snprintf(s_update_status, sizeof(s_update_status), "%s", info.status_message);
        snprintf(s_update_raw_body, sizeof(s_update_raw_body), "%s", info.raw_body);
        s_update_error_kind = info.error_kind;
        if (pill.state == fcae_update::State::Available) {
            snprintf(s_update_latest, sizeof(s_update_latest), "%s", info.latest_version);
            snprintf(s_update_notes, sizeof(s_update_notes), "%s", info.release_notes);
            snprintf(s_update_date, sizeof(s_update_date), "%s", info.release_date);
            snprintf(s_update_dl_url, sizeof(s_update_dl_url), "%s", info.download_url);
        }
    }
    // No check has completed -> Idle, and the pill asks for one. It used to claim
    // "up to date" there, on the grounds that a fresh build is current; but that
    // is an answer, and nothing has answered yet. With the automatic check off,
    // the header said LATEST for the whole session and no check had ever run.
    snprintf(pill.label, sizeof(pill.label), "%s", fcae_update::pill_label(pill.state));

    switch (pill.state) {
    case fcae_update::State::Busy:
        pill.ink = ImVec4(0.72f, 0.78f, 0.90f, 1.0f);
        break;
    case fcae_update::State::Available:
        pill.ink = ImVec4(1.0f, 0.86f, 0.60f, 1.0f);
        pill.fill = ImVec4(0.35f, 0.24f, 0.06f, 1.0f);
        pill.edge = ImVec4(0.94f, 0.65f, 0.24f, 0.55f);
        break;
    case fcae_update::State::Failed:
        pill.ink = ImVec4(1.0f, 0.78f, 0.78f, 1.0f);
        pill.fill = ImVec4(0.36f, 0.09f, 0.09f, 1.0f);
        pill.edge = ImVec4(0.89f, 0.29f, 0.29f, 0.55f);
        break;
    case fcae_update::State::Latest:
        // One green for up to date, one amber for a new build, one red for a
        // failed check, one grey for a check in flight, and the neutral fill
        // for no check yet.
        pill.ink = ImVec4(0.42f, 0.85f, 0.60f, 1.0f);
        pill.fill = ImVec4(0.055f, 0.36f, 0.22f, 1.0f);
        pill.edge = ImVec4(0.24f, 0.78f, 0.45f, 0.55f);
        break;
    case fcae_update::State::Idle:
    default:
        break;
    }

    // The pill and the older update button share the same once-per-result
    // observation. Latest is deliberately pill-only, including after an
    // automatic check; Available and Failed open their dialog once.
    observe_update_result(pill.state, info);
    return pill;
}

// Gate-side update poll. The header pill normally polls every painted frame,
// but an idle window paints no frames; this keeps the check moving and wakes
// the window when the pill or its dialogs change.
static bool ui_update_gate_tick(double now) {
    static double next_poll = 0.0;
    static bool last_busy = false;
    static uint64_t last_signature = 0;
    static bool valid = false;
    if (s_update_in_progress != last_busy) {
        last_busy = s_update_in_progress;
        next_poll = now;
    }
    if (now < next_poll) return false;
    next_poll = now + (s_update_in_progress ? 0.25 : 1.0);
    const UpdatePillState pill = poll_update_pill();
    uint64_t h = fnv_value(1469598103934665603ull, pill.state);
    h = fnv_cstr(h, pill.label);
    h = fnv_cstr(h, s_update_status);
    h = fnv_cstr(h, s_update_latest);
    h = fnv_cstr(h, s_update_date);
    h = fnv_cstr(h, s_update_notes);
    h = fnv_cstr(h, s_update_dl_url);
    h = fnv_cstr(h, s_update_raw_body);
    h = fnv_value(h, s_update_error_kind);
    h = fnv_value(h, s_update_in_progress);
    if (valid && h == last_signature) return false;
    last_signature = h;
    valid = true;
    return true;
}

static float update_pill_height(float q)
{
    return 30.0f * q;
}

static float update_pill_width(const UpdatePillState& pill, float q)
{
    const float dot = 7.0f * q;
    const float pad = 11.0f * q;
    const float gap = 6.0f * q;
    return pad * 2.0f + dot + gap + aurora_text_size(pill.label, 12.5f * q, true).x;
}

/// The update state as an Aurora chip beside the About button: a glowing dot,
/// the state word, and a quiet glass capsule. Pressing it keeps the same
/// actions as before (open details, explain a failure, or start a check).
static void draw_update_pill(const UpdatePillState& pill, float q)
{
    const float dot = 7.0f * q;
    const float pad = 11.0f * q;
    const float gap = 6.0f * q;
    const float pill_h = update_pill_height(q);
    const float pill_w = update_pill_width(pill, q);
    const ImVec2 pos = ImGui::GetCursorScreenPos();
    ImGui::InvisibleButton("##update_pill", ImVec2(pill_w, pill_h), ImGuiButtonFlags_EnableNav);
    const bool hovered = ImGui::IsItemHovered();
    const bool held = ImGui::IsItemActive();
    const bool focused = ImGui::IsItemFocused() && ImGui::GetIO().NavVisible;
    if (hovered) ImGui::SetMouseCursor(ImGuiMouseCursor_Hand);
    UiText::ItemTooltip(pill.state == fcae_update::State::Available ? "A newer build is available -- press to view details"
                       : pill.state == fcae_update::State::Failed ? "The last check failed -- press to see why"
                       : pill.state == fcae_update::State::Busy ? "Checking for updates"
                       : pill.state == fcae_update::State::Idle ? "Press to check for updates"
                       : "Up to date -- press to check again");

    ImDrawList* const draw = ImGui::GetWindowDrawList();
    const float r = pill_h * 0.5f;
    const ImVec2 pmax(pos.x + pill_w, pos.y + pill_h);
    bool frosted = false;
    if (fcae_paint::FrostedButtons()) {
        if (fcae_paint::BackdropBlurFn fn = fcae_paint::BackdropBlur())
            frosted = fn(draw, fcae_paint::Rect(pos, pmax), r, 0);
    }
    (void)frosted;
    // Quiet dark glass by default; only the state that needs attention (a new
    // build, a failure) tints the capsule.
    ImU32 fill_top = IM_COL32(255, 255, 255, held ? 16 : (hovered ? 13 : 9));
    ImU32 fill_base = IM_COL32(8, 18, 34, 138);
    ImU32 edge = IM_COL32(255, 255, 255, hovered ? 46 : 26);
    ImU32 dot_col = aurora::Mint();
    ImU32 ink = IM_COL32(216, 230, 247, 255);
    switch (pill.state) {
    case fcae_update::State::Busy:
        dot_col = aurora::Ink2(); ink = aurora::Ink2(); break;
    case fcae_update::State::Available:
        fill_base = IM_COL32(54, 38, 8, 150); fill_top = IM_COL32(251, 191, 36, held ? 30 : (hovered ? 24 : 16));
        edge = IM_COL32(251, 191, 36, hovered ? 96 : 66); dot_col = aurora::AmberHi();
        ink = IM_COL32(253, 230, 160, 255); break;
    case fcae_update::State::Failed:
        fill_base = IM_COL32(52, 16, 24, 150); fill_top = IM_COL32(251, 113, 133, hovered ? 22 : 14);
        edge = IM_COL32(251, 113, 133, hovered ? 92 : 62); dot_col = aurora::Rose();
        ink = IM_COL32(255, 198, 198, 255); break;
    case fcae_update::State::Latest:
    case fcae_update::State::Idle:
    default:
        dot_col = aurora::Mint(); break;
    }
    draw->AddRectFilled(pos, pmax, fill_base, r);
    draw->AddRectFilled(pos, pmax, fill_top, r);
    draw->AddRect(pos, pmax, edge, r, 0, 1.0f);
    draw->AddLine(ImVec2(pos.x + r, pos.y + 1.3f), ImVec2(pmax.x - r, pos.y + 1.3f),
                  IM_COL32(255, 255, 255, hovered ? 34 : 20), 1.0f);
    if (focused)
        draw->AddRect(ImVec2(pos.x - 2.0f, pos.y - 2.0f), ImVec2(pmax.x + 2.0f, pmax.y + 2.0f),
                      IM_COL32(173, 220, 255, 220), r + 2.0f, 0, 1.2f);
    const ImVec2 dc(pos.x + pad + dot * 0.5f, pos.y + pill_h * 0.5f);
    draw->AddCircleFilled(dc, dot * 1.55f, aurora::Alpha(dot_col, 26), 20);
    draw->AddCircleFilled(dc, dot * 0.5f, dot_col, 16);
    const float text_size = 12.5f * q;
    const ImVec2 ts = aurora_text_size(pill.label, text_size, true);
    aurora_text(draw, ImVec2(std::floor(pos.x + pad + dot + gap),
                             std::floor(pos.y + (pill_h - ts.y) * 0.5f)),
                ink, pill.label, text_size, true);

    if (ImGui::IsItemClicked()) {
        if (pill.state == fcae_update::State::Available) {
            s_update_popup_open = true;
            s_update_check_requested = false;
        } else if (pill.state == fcae_update::State::Failed) {
            // A manifest that could not be decoded gets the dialog that quotes
            // what the server actually returned; every other failure gets the
            // one that says why and offers to try again.
            if (s_update_error_kind == FCAE_UPDATE_ERROR_DECODE) s_update_decode_popup_open = true;
            else s_update_error_popup_open = true;
            s_update_check_requested = false;
        } else if (pill.state != fcae_update::State::Busy) {
            ui_update_check_async(g_app.check_prereleases);
            s_update_checked = false;
            s_update_available = false;
            s_check_start_time = std::chrono::steady_clock::now();
            s_update_result_signature.clear();
            // Idle and Latest ask for another check. If that check says Latest,
            // the result remains on the pill and no dialog is opened.
            s_update_check_requested = true;
        }
        ui_request_redraw();
    }
}

// ---------------------------------------------------------------------------
// Aurora Glass Home: hero, exit card, telemetry strip and transport row.
//
// The approved v5 layout: the hero floats straight on the wallpaper (status
// chip, filled circular connect button, optional Stop tunnel ghost pill); the
// exit identity and the four live readings are two separate glass sheets; the
// transport controls are a slim row of pills; the sponsor is a medium card.
// Wide windows place hero + exit in a left column and the rest on the right.
// ---------------------------------------------------------------------------

struct AuroraHeroState {
    bool connected = false;
    bool busy = false;
    bool errored = false;
    bool tun_paused = false;
    bool show_stop = false;
    bool disabled = false;
};

static ImU32 aurora_ramp(float t) {
    t = std::clamp(t, 0.0f, 1.0f);
    // Mostly mint with a sky tail: the lit ring of a connected tunnel reads as
    // "up" in green, while a sliver of sky keeps the Aurora depth.
    if (t < 0.72f) return aurora::Mix(aurora::Mint(), aurora::Sky(), t / 0.72f);
    return aurora::Mix(aurora::Sky(), aurora::Indigo(), (t - 0.72f) / 0.28f);
}

static float render_aurora_hero(const ImVec2& top_center, float q, const AuroraHeroState& st,
                                bool& out_connect, bool& out_tunnel) {
    out_connect = false;
    out_tunnel = false;
    ImDrawList* const draw = ImGui::GetWindowDrawList();
    const float cx = top_center.x;
    float y = top_center.y;
    const bool anim = fcae_paint::AnimationsEnabled();
    const double hero_now = ImGui::GetTime();
    // One slow breath drives the connected dial's halo, rim and glyph so they
    // move together; fixed at mid-travel when motion is off.
    const float calm_breath = anim ? (0.5f + 0.5f * sinf((float)hero_now * 1.7f)) : 0.5f;

    // --- status chip: centred above the disc -------------------------------
    const char* label = st.errored ? "Connection failed"
        : st.busy ? "Connecting"
        : st.connected ? "Connected" : "Disconnected";
    ImU32 chip_ink, chip_bg, chip_edge, chip_dot;
    if (st.errored) {
        chip_ink = IM_COL32(253, 164, 175, 255);
        chip_bg = IM_COL32(251, 113, 133, 28);
        chip_edge = IM_COL32(251, 113, 133, 74);
        chip_dot = aurora::Rose();
    } else if (st.busy) {
        chip_ink = IM_COL32(186, 230, 253, 255);
        chip_bg = IM_COL32(125, 211, 252, 26);
        chip_edge = IM_COL32(125, 211, 252, 72);
        chip_dot = aurora::Sky();
    } else if (st.connected) {
        chip_ink = IM_COL32(155, 248, 235, 255);
        chip_bg = IM_COL32(94, 234, 212, 26);
        chip_edge = IM_COL32(94, 234, 212, 66);
        chip_dot = aurora::Mint();
    } else {
        // Idle: a cool slate chip with a soft frost halo, readable without
        // looking like an error or an active session.
        chip_ink = IM_COL32(206, 222, 244, 255);
        chip_bg = IM_COL32(16, 34, 58, 168);
        chip_edge = IM_COL32(169, 196, 232, 46);
        chip_dot = IM_COL32(176, 198, 228, 255);
    }
    const float chip_h = 35.0f * q;
    const float chip_size = 15.0f * q;
    const float chip_dot_size = 9.0f * q;
    const float chip_pad = 16.0f * q;
    const float chip_gap = 9.0f * q;
    const ImVec2 lab_box = aurora_text_size(label, chip_size, true);
    const float chip_w = chip_pad * 2.0f + chip_dot_size + chip_gap + lab_box.x;
    const ImVec2 cmin(std::floor(cx - chip_w * 0.5f), std::floor(y));
    const ImVec2 cmax(cmin.x + chip_w, cmin.y + chip_h);
    draw->AddRectFilled(cmin, cmax, chip_bg, chip_h * 0.5f);
    draw->AddRect(cmin, cmax, chip_edge, chip_h * 0.5f, 0, 1.0f);
    const ImVec2 cdot(cmin.x + chip_pad + chip_dot_size * 0.5f, cmin.y + chip_h * 0.5f);
    if (st.connected && !st.busy && !st.errored) {
        const float pulse = anim ? (0.5f + 0.5f * sinf((float)ImGui::GetTime() * 2.2f)) : 0.5f;
        draw->AddCircleFilled(cdot, chip_dot_size * 1.05f, aurora::Alpha(chip_dot, 40), 20);
        draw->AddCircleFilled(cdot, chip_dot_size * 1.45f, aurora::Alpha(chip_dot, (int)(10.0f + 14.0f * pulse)), 20);
    } else {
        draw->AddCircleFilled(cdot, chip_dot_size * 1.05f, aurora::Alpha(chip_dot, 30), 20);
    }
    draw->AddCircleFilled(cdot, chip_dot_size * 0.5f, chip_dot, 16);
    aurora_text(draw, ImVec2(cmin.x + chip_pad + chip_dot_size + chip_gap,
                             std::floor(cmin.y + (chip_h - lab_box.y) * 0.5f)),
                chip_ink, label, chip_size, true);
    if (anim && st.connected && !st.busy && !st.errored) ui_request_redraw();
    y += chip_h + 15.0f * q;

    // --- filled circular connect button ------------------------------------
    const float hs = 176.0f * q;
    const float dr = hs * 0.5f;
    const ImVec2 dc(std::floor(cx), std::floor(y + dr));
    const ImGuiID conn_id = ImGui::GetID("##aurora_connect");
    ImGui::SetCursorScreenPos(ImVec2(dc.x - dr, dc.y - dr));
    if (st.disabled) ImGui::BeginDisabled();
    const bool clicked = ImGui::InvisibleButton("##aurora_connect", ImVec2(hs, hs),
                                                ImGuiButtonFlags_EnableNav);
    if (st.disabled) ImGui::EndDisabled();
    const bool hovered = !st.disabled && ImGui::IsItemHovered();
    const bool held = !st.disabled && ImGui::IsItemActive();
    const bool focused = ImGui::IsItemFocused() && ImGui::GetIO().NavVisible;
    if (hovered) ImGui::SetMouseCursor(ImGuiMouseCursor_Hand);
    const float hover = aurora_ease(conn_id ^ 0x51ED270Bu, hovered ? 1.0f : 0.0f, 16.0f);
    const float press = aurora_ease(conn_id ^ 0x2F1B4C6Du, held ? 1.0f : 0.0f, 22.0f);
    // Eased visuals: the disc morphs between the aurora gradient (idle) and
    // the dark glass core (connected/connecting/failed), and the ring grows
    // from its idle arc into the lit connected sweep.
    const bool connected_calm = st.connected && !st.busy && !st.errored;
    const float dark_target = (st.connected || st.busy || st.errored) ? 1.0f : 0.0f;
    const float dark_t = aurora_ease(conn_id ^ 0x8A5CD789u, dark_target, 11.0f);
    const float lit_t = aurora_ease(conn_id ^ 0x91B2C3D4u, connected_calm ? 1.0f : 0.0f, 11.0f);
    // A ripple ring on every state change or press: the visible answer to a
    // connect/disconnect tap and to the session coming up or dropping.
    const int state_code = st.errored ? 3 : st.busy ? 2 : st.connected ? 1 : 0;
    static int s_hero_prev_state = -1;
    static double s_hero_ripple_t = -1.0;
    static ImU32 s_hero_ripple_col = 0;
    if (s_hero_prev_state != state_code) {
        if (s_hero_prev_state != -1 && anim) {
            s_hero_ripple_t = hero_now;
            s_hero_ripple_col = state_code == 3 ? aurora::Rose()
                              : state_code == 2 ? aurora::Sky()
                              : state_code == 1 ? aurora::Mint() : IM_COL32(190, 215, 245, 255);
        }
        s_hero_prev_state = state_code;
    }
    if (clicked && anim) {
        s_hero_ripple_t = hero_now;
        s_hero_ripple_col = connected_calm ? IM_COL32(190, 215, 245, 255) : aurora::Mint();
    }

    // Soft shadow beneath the whole dial, then the ring track.
    draw->AddCircleFilled(ImVec2(dc.x, dc.y + 12.0f * q), dr * 0.80f, IM_COL32(0, 0, 0, 66), 40);
    draw->AddCircleFilled(ImVec2(dc.x, dc.y + 7.0f * q), dr * 0.92f, IM_COL32(0, 0, 0, 44), 40);
    const float ring_r = hs * 0.4798f;
    const float ring_w = 4.4f * q;
    draw->AddCircle(dc, ring_r, IM_COL32(255, 255, 255, 18), 48, ring_w);

    // The ring used to be one thick AddLine per 5-degree segment (plus a
    // second pass for the glow), rebuilt with trig every frame. It now builds
    // its points once and emits a few colour-graded polylines.
    auto draw_ring_arc = [&](float a0, float a1, float thick,
                             ImU32 flat, float grad_mix, int glow_alpha) {
        const float sweep = a1 - a0;
        const int segs = std::clamp((int)std::ceil(std::fabs(sweep) / 6.2831853f * 64.0f), 4, 64);
        ImVec2 pts[65];
        for (int i = 0; i <= segs; ++i) {
            const float ang = a0 + sweep * ((float)i / (float)segs);
            pts[i] = ImVec2(dc.x + cosf(ang) * ring_r, dc.y + sinf(ang) * ring_r);
        }
        auto seg_col = [&](float t) {
            return grad_mix > 0.001f ? aurora::Mix(flat, aurora_ramp(t), grad_mix) : flat;
        };
        if (glow_alpha > 0) {
            draw->AddPolyline(pts, segs + 1, aurora::Alpha(seg_col(0.5f), glow_alpha),
                              0, thick + 8.0f * q);
        }
        const int chunks = std::clamp(segs / 8, 1, 8);
        int start_seg = 0;
        for (int c = 0; c < chunks; ++c) {
            const int end_seg = (c + 1) * segs / chunks;
            const float mid_t = ((float)start_seg + (float)end_seg) * 0.5f / (float)segs;
            draw->AddPolyline(&pts[start_seg], end_seg - start_seg + 1,
                              seg_col(mid_t), 0, thick);
            start_seg = end_seg;
        }
        const float cap_r = thick * 0.5f;
        draw->AddCircleFilled(pts[0], cap_r, seg_col(0.0f), 12);
        draw->AddCircleFilled(pts[segs], cap_r, seg_col(1.0f), 12);
    };

    const float arc_start = -1.57079633f;
    if (st.busy && !st.errored) {
        // Spinning comet while the session is being brought up or torn down.
        const float spin = anim ? (float)hero_now * 3.6f : 0.9f;
        draw_ring_arc(arc_start + spin, arc_start + spin + 2.1f, ring_w,
                      IM_COL32(255, 255, 255, 255), 1.0f, 30);
        draw_ring_arc(arc_start + spin + 2.1f, arc_start + spin + 3.3f, ring_w * 0.8f,
                      IM_COL32(125, 211, 252, 70), 0.0f, 0);
        if (anim) ui_request_redraw();
    } else if (st.errored) {
        draw_ring_arc(arc_start, arc_start + 5.0f, ring_w, aurora::Rose(), 0.0f, 28);
    } else {
        const float sweep = 6.2831853f * (0.669f + 0.112f * lit_t);
        draw_ring_arc(arc_start, arc_start + sweep, ring_w * (0.9f + 0.1f * lit_t),
                      IM_COL32(190, 225, 255, 92), lit_t,
                      (int)std::lround(34.0f * lit_t));
        // A slow breathing halo while the tunnel is up.
        if (anim && lit_t > 0.02f) {
            draw->AddCircle(dc, ring_r + (5.0f + 3.0f * calm_breath) * q,
                            aurora::Alpha(aurora::Mint(), (int)std::lround((8.0f + 14.0f * calm_breath) * lit_t)),
                            48, 1.6f * q);
            // A faint glint eases back and forth along the lit arc, so the
            // ring reads as alive without the busy state's spinning comet.
            const float span = 0.5f;
            const float travel = sweep - span;
            if (travel > 0.05f) {
                const float glide = 0.5f - 0.5f * cosf((float)hero_now * 0.62f);
                const float g0 = arc_start + travel * glide;
                draw_ring_arc(g0, g0 + span, ring_w * 0.85f,
                              aurora::Alpha(IM_COL32(235, 250, 255, 255),
                                            (int)std::lround(58.0f * lit_t)),
                              0.0f, 0);
            }
            ui_request_redraw();
        }
    }

    // --- core disc ---------------------------------------------------------
    const float cr = hs * 0.395f; // 98 / 124 of the dial radius
    const bool dark_core = dark_t > 0.5f;
    if (dark_t < 0.995f) {
        // Idle disc: aurora gradient (mint -> sky -> periwinkle), fading out as
        // the session comes up.
        const int ga = (int)std::lround(255.0f * (1.0f - dark_t));
        draw->AddCircleFilled(dc, cr + 7.0f * q, IM_COL32(99, 102, 241, (int)std::lround(28.0f * (1.0f - dark_t))), 48);
        draw->AddCircleFilled(dc, cr, IM_COL32(56, 189, 248, ga), 48);
        // Deeper teal -> sky -> indigo so the idle dial reads as rich glass
        // instead of a washed pastel. 16 bands at 40 segments instead of 26
        // at 72: the same gradient for roughly a third of the triangles.
        // Idle is deliberately cool (sky -> indigo -> periwinkle) so it never
        // reads as the mint "connected" state at a glance.
        const ImU32 c0 = IM_COL32(56, 189, 248, 255);
        const ImU32 c1 = IM_COL32(99, 102, 241, 255);
        const ImU32 c2 = IM_COL32(139, 124, 246, 255);
        if (dark_t < 0.90f) {
            for (int i = 1; i <= 16; ++i) {
                const float t = (float)i / 16.0f;
                const ImU32 c = t < 0.52f ? aurora::Mix(c0, c1, t / 0.52f)
                                          : aurora::Mix(c1, c2, (t - 0.52f) / 0.48f);
                const float rr = cr * (1.0f - 0.54f * t);
                draw->AddCircleFilled(ImVec2(dc.x + cr * 0.34f * t, dc.y + cr * 0.44f * t),
                                      rr, aurora::Alpha(c, ga), 40);
            }
            draw->AddCircleFilled(ImVec2(dc.x - cr * 0.30f, dc.y - cr * 0.38f), cr * 0.55f,
                                  IM_COL32(255, 255, 255, (int)std::lround(18.0f * (1.0f - dark_t))), 36);
            draw->AddCircle(dc, cr - 0.8f * q, IM_COL32(255, 255, 255, (int)std::lround(78.0f * (1.0f - dark_t))), 48, 1.6f * q);
            draw->PathArcTo(dc, cr - 4.0f * q, -2.55f, -0.78f, 24);
            draw->PathStroke(IM_COL32(255, 255, 255, (int)std::lround(54.0f * (1.0f - dark_t))), 0, 1.5f * q);
        }
    }
    if (dark_t > 0.005f) {
        // Connected / connecting / failed disc: dark glass with a lit rim.
        const ImU32 rim = st.errored ? aurora::Rose() : (st.busy ? aurora::Sky() : aurora::Mint());
        // While a session is simply up, the rim, its outer bloom and the
        // glyph halo breathe slowly; busy and failed keep a steady glow so
        // the motion reads as "calm and alive" only when connected.
        const float calm = connected_calm ? lit_t : 0.0f;
        draw->AddCircleFilled(dc, cr + (5.0f + 2.5f * calm_breath * calm) * q,
                              aurora::Alpha(rim,
                                  (int)std::lround((26.0f + 18.0f * calm_breath * calm) * dark_t)), 48);
        draw->AddCircleFilled(dc, cr, IM_COL32(10, 20, 36, (int)std::lround(236.0f * dark_t)), 48);
        draw->AddCircleFilled(ImVec2(dc.x - cr * 0.26f, dc.y - cr * 0.32f), cr * 0.60f,
                              aurora::Alpha(rim, (int)std::lround((16.0f + 6.0f * calm_breath * calm) * dark_t)), 36);
        draw->AddCircleFilled(ImVec2(dc.x - cr * 0.34f, dc.y - cr * 0.40f), cr * 0.30f,
                              aurora::Alpha(rim, (int)std::lround((10.0f + 5.0f * calm_breath * calm) * dark_t)), 32);
        draw->AddCircle(dc, cr - 0.8f * q,
                        aurora::Alpha(rim, (int)std::lround((112.0f + 32.0f * calm_breath * calm) * dark_t)),
                        48, 1.8f * q);
        draw->PathArcTo(dc, cr - 4.0f * q, -2.55f, -0.78f, 24);
        draw->PathStroke(IM_COL32(255, 255, 255,
                                  (int)std::lround((52.0f + 18.0f * calm_breath * calm) * dark_t)), 0, 1.5f * q);
    }
    if (hover > 0.01f && !st.disabled)
        draw->AddCircleFilled(dc, cr, IM_COL32(255, 255, 255, (int)std::lround(22.0f * hover)), 48);
    if (press > 0.01f)
        draw->AddCircleFilled(dc, cr, IM_COL32(4, 14, 26, (int)std::lround(30.0f * press)), 48);
    if (st.disabled)
        draw->AddCircleFilled(dc, cr, IM_COL32(5, 14, 26, 120), 48);

    ImU32 glyph_col;
    if (st.disabled)
        glyph_col = dark_core ? IM_COL32(130, 155, 180, 170) : IM_COL32(5, 24, 36, 150);
    else if (st.errored) glyph_col = IM_COL32(255, 170, 180, 255);
    else if (st.busy) glyph_col = IM_COL32(186, 230, 253, 235);
    else glyph_col = aurora::Mix(IM_COL32(5, 24, 36, 255), IM_COL32(155, 248, 235, 255), dark_t);
    if (dark_core && !st.disabled)
        draw->AddCircleFilled(dc, 32.0f * q,
            aurora::Alpha(st.errored ? aurora::Rose() : (st.busy ? aurora::Sky() : aurora::Mint()),
                          (int)std::lround((22.0f + (connected_calm ? 14.0f * calm_breath * lit_t : 0.0f)) * dark_t)), 40);
    // Busy keeps the power glyph, with a slow pulse so the dial reads as alive
    // even before the ring spin is noticed. A connected session gets a gentler
    // one, a barely-there swell in time with the rim.
    const float busy_pulse = st.busy && anim ? (0.94f + 0.06f * (0.5f + 0.5f * sinf((float)hero_now * 4.2f))) : 1.0f;
    const float calm_pulse = (connected_calm && anim) ? (1.0f + 0.022f * (calm_breath - 0.5f)) : 1.0f;
    aurora_glyph(draw, AuroraIcon::Power, dc, hs * (44.0f / 124.0f) * busy_pulse * calm_pulse, glyph_col);

    // Ripple: one expanding ring per press or state change.
    if (anim && s_hero_ripple_t > 0.0) {
        const double elapsed = hero_now - s_hero_ripple_t;
        const float life = 0.62f;
        if (elapsed >= 0.0 && elapsed < life) {
            const float t = (float)(elapsed / life);
            const float e = 1.0f - (1.0f - t) * (1.0f - t);
            const float rr = cr + (dr - cr + 12.0f * q) * e;
            draw->AddCircle(dc, rr, aurora::Alpha(s_hero_ripple_col,
                            (int)std::lround(130.0f * (1.0f - t))), 72, 2.4f * q);
            draw->AddCircle(dc, rr * 0.985f, aurora::Alpha(s_hero_ripple_col,
                            (int)std::lround(42.0f * (1.0f - t))), 72, 5.0f * q);
            ui_request_redraw();
        } else if (elapsed >= life) {
            s_hero_ripple_t = -1.0;
        }
    }
    if (focused)
        draw->AddCircle(dc, dr + 3.0f * q, IM_COL32(173, 220, 255, 200), 72, 1.6f * q);
    out_connect = clicked;

    y = dc.y + dr;

    // --- Start/Stop pill, only when a tunnel is up ------------------------
    // It slides and fades in when the session comes up and out when it drops;
    // the height this returns follows the same progress so whatever sits
    // below glides with it instead of jumping a row. The label is just the
    // action: rose for Stop, mint for Start.
    const float stop_t = aurora_ease(conn_id ^ 0x77AA55CCu, st.show_stop ? 1.0f : 0.0f, 14.0f);
    const float stop_slot = 14.0f * q + 40.0f * q;
    if (stop_t > 0.01f) {
        const float fp = std::clamp(stop_t, 0.0f, 1.0f);
        const float eased = 1.0f - (1.0f - fp) * (1.0f - fp);
        const float slide = (1.0f - eased) * 10.0f * q;
        const float pill_top = y + 14.0f * q * fp + slide;
        const char* stop_label = st.tun_paused ? "Start" : "Stop";
        const ImU32 accent = st.tun_paused ? IM_COL32(94, 234, 212, 255)
                                           : IM_COL32(251, 113, 133, 255);
        const ImU32 ink = st.tun_paused ? IM_COL32(178, 251, 239, 255)
                                        : IM_COL32(255, 186, 196, 255);
        const float pill_h = 40.0f * q;
        const float stop_size = 14.5f * q;
        const float stop_pad = std::max(22.0f * q, 34.0f * q);
        const ImVec2 stop_text = aurora_text_size(stop_label, stop_size, true);
        const float pill_w = stop_pad * 2.0f + stop_text.x;
        const ImVec2 smin(std::floor(cx - pill_w * 0.5f), std::floor(pill_top));
        const ImVec2 smax(smin.x + pill_w, smin.y + pill_h);
        bool s_hover = false, s_held = false, s_focus = false, stop_clicked = false;
        float sh = 0.0f;
        if (st.show_stop && fp > 0.5f && !st.disabled) {
            ImGui::SetCursorScreenPos(smin);
            stop_clicked = ImGui::InvisibleButton("##aurora_stop_tunnel",
                ImVec2(pill_w, pill_h), ImGuiButtonFlags_EnableNav);
            s_hover = ImGui::IsItemHovered();
            s_held = ImGui::IsItemActive();
            s_focus = ImGui::IsItemFocused() && ImGui::GetIO().NavVisible;
            if (s_hover) ImGui::SetMouseCursor(ImGuiMouseCursor_Hand);
            sh = aurora_ease(ImGui::GetID("##aurora_stop_tunnel") ^ 0x6C8E9CF5u,
                             s_hover ? 1.0f : 0.0f, 18.0f);
        }
        const float stop_dim = st.disabled ? 0.45f : 1.0f;
        auto pa = [&](int a) { return (int)std::lround((float)a * fp * stop_dim); };
        const float rad = pill_h * 0.5f;
        draw->AddRectFilled(smin, smax,
            aurora::Alpha(accent,
                          pa((int)std::lround((34.0f + 24.0f * sh) * (s_held ? 1.3f : 1.0f)))), rad);
        if (sh > 0.01f)
            draw->AddRectFilled(ImVec2(smin.x + 2.0f, smax.y + 2.0f),
                                ImVec2(smax.x - 2.0f, smax.y + 6.0f * q),
                                aurora::Alpha(accent,
                                              pa((int)std::lround(16.0f * sh))), rad);
        draw->AddRect(smin, smax,
            aurora::Alpha(accent,
                          pa((int)std::lround(92.0f + 58.0f * sh))), rad, 0, 1.0f);
        if (s_focus)
            draw->AddRect(ImVec2(smin.x - 2.0f, smin.y - 2.0f),
                          ImVec2(smax.x + 2.0f, smax.y + 2.0f),
                          IM_COL32(173, 220, 255, 210), rad + 2.0f, 0, 1.2f);
        aurora_text(draw, ImVec2(std::floor(smin.x + (pill_w - stop_text.x) * 0.5f),
                                 std::floor(smin.y + (pill_h - stop_text.y) * 0.5f)),
                    aurora::Alpha(ink, pa(255)), stop_label, stop_size, true);
        if (stop_clicked && !st.disabled) out_tunnel = true;
    }
    return (y + stop_slot * stop_t + 2.0f * q) - top_center.y;
}

// Slim exit card: flag + refresh stacked at the left, IPv4 + IR and the full
// IPv6 on the right. Returns the card height and flags the refresh press.
static float render_home_exit_card(const ImVec2& pos, float width, float q, bool& out_refresh) {
    out_refresh = false;
    ImDrawList* const draw = ImGui::GetWindowDrawList();
    uint64_t exit_ip_generation = 0;
    uint32_t exit_ip_state = FCAE_EXIT_IP_DISCONNECTED;
    char exit_ip4[46] = {};
    char exit_ip6[46] = {};
    char exit_country[4] = {};
    const FcaeStatus exit_ip_status = fcae_poll_exit_ip(
        &exit_ip_generation, &exit_ip_state, g_app.show_disconnected_real_ip,
        exit_ip4, sizeof(exit_ip4), exit_ip6, sizeof(exit_ip6),
        exit_country, sizeof(exit_country));
    (void)exit_ip_generation;
    if (exit_ip_status != FCAE_OK) exit_ip_state = FCAE_EXIT_IP_FAILED;
    const bool hidden_disconnected = exit_ip_state == FCAE_EXIT_IP_DISCONNECTED
        && !g_app.show_disconnected_real_ip;
    const bool has_cached = exit_ip_status == FCAE_OK && !hidden_disconnected
        && (exit_ip4[0] || exit_ip6[0] || exit_country[0]);
    const std::string ip4_text = has_cached && exit_ip4[0] ? std::string(exit_ip4) : std::string("-");
    const std::string ip6_text = has_cached && exit_ip6[0] ? std::string(exit_ip6) : std::string("-");
    const std::string country = has_cached ? RegionUi::upper(exit_country) : std::string();
    const char* cc_text = country.c_str();
    const bool country_code = country.size() == 2
        && cc_text[0] >= 'A' && cc_text[0] <= 'Z'
        && cc_text[1] >= 'A' && cc_text[1] <= 'Z';
    const char32_t flag_code = country_code
        ? UiBidi::flag_glyph(0x1F1E6 + (cc_text[0] - 'A'), 0x1F1E6 + (cc_text[1] - 'A'))
        : 0;
    // Unknown / missing country: show the white flag emoji (U+1F3F3) rather
    // than a question-mark ornament. The emoji font carries its colour layers.
    std::string flag;
    if (flag_code) UiBidi::append_utf8(flag, flag_code);
    else UiBidi::append_utf8(flag, 0x1F3F3);

    const float pad_x = 15.0f * q;
    const float pad_y = 9.0f * q;
    const float flag_size = 42.0f * q;
    const float refresh_size = 32.0f * q;
    const float stack_gap = 5.0f * q;
    const float side_h = flag_size + stack_gap + refresh_size;
    const float card_h = pad_y * 2.0f + side_h;
    const float card_r = 30.0f * q;
    const ImVec2 card_min(std::floor(pos.x), std::floor(pos.y));
    const ImVec2 card_max(card_min.x + width, card_min.y + card_h);
    aurora_panel(card_min, card_max, card_r, true);

    // Flag tile
    const ImVec2 flag_min(card_min.x + pad_x, card_min.y + pad_y);
    const ImVec2 flag_max(flag_min.x + flag_size, flag_min.y + flag_size);
    const float flag_r = flag_size * 0.32f;
    draw->AddRectFilled(flag_min, flag_max, IM_COL32(255, 255, 255, 20), flag_r);
    draw->AddRect(flag_min, flag_max, IM_COL32(255, 255, 255, 34), flag_r, 0, 1.0f);
    draw->AddLine(ImVec2(flag_min.x + flag_r, flag_min.y + 1.0f),
                  ImVec2(flag_max.x - flag_r, flag_min.y + 1.0f),
                  IM_COL32(255, 255, 255, 44), 1.0f);
    ImFontBaked* const baked_font = ImGui::GetFontBaked();
    const bool flag_supported = !flag.empty()
        && baked_font->FindGlyphNoFallback((ImWchar)(flag_code ? flag_code : 0x1F3F3));
    if (flag_supported) {
        const float emoji_size = flag_size * 0.56f;
        const ImVec2 fs = aurora_text_size(flag.c_str(), emoji_size);
        aurora_text(draw, ImVec2(flag_min.x + (flag_size - fs.x) * 0.5f,
                                 flag_min.y + (flag_size - fs.y) * 0.5f),
                    IM_COL32(246, 251, 255, has_cached ? 255 : 170), flag.c_str(), emoji_size);
    } else {
        const char* fallback = country_code ? cc_text : "-";
        const float emoji_size = flag_size * 0.36f;
        const ImVec2 fs = aurora_text_size(fallback, emoji_size);
        aurora_text(draw, ImVec2(flag_min.x + (flag_size - fs.x) * 0.5f,
                                 flag_min.y + (flag_size - fs.y) * 0.5f),
                    IM_COL32(246, 251, 255, 255), fallback, emoji_size);
    }

    // Refresh button under the flag: transparent, icon only.
    const ImVec2 rmin(card_min.x + pad_x + (flag_size - refresh_size) * 0.5f,
                      flag_min.y + flag_size + stack_gap);
    ImGui::SetCursorScreenPos(rmin);
    const bool refresh_clicked = ImGui::InvisibleButton("##exit_ip_refresh",
        ImVec2(refresh_size, refresh_size), ImGuiButtonFlags_EnableNav);
    const bool r_hover = ImGui::IsItemHovered();
    const bool r_focus = ImGui::IsItemFocused() && ImGui::GetIO().NavVisible;
    if (r_hover) ImGui::SetMouseCursor(ImGuiMouseCursor_Hand);
    const ImVec2 rc(rmin.x + refresh_size * 0.5f, rmin.y + refresh_size * 0.5f);
    const float rh = aurora_ease(ImGui::GetID("##exit_ip_refresh") ^ 0x3C6EF372u,
                                 r_hover ? 1.0f : 0.0f, 18.0f);
    if (rh > 0.01f)
        draw->AddCircleFilled(rc, refresh_size * 0.5f, IM_COL32(255, 255, 255, (int)std::lround(20.0f * rh)), 28);
    aurora_glyph(draw, AuroraIcon::Refresh, rc, 16.0f * q,
                 aurora::Mix(IM_COL32(147, 169, 200, 255), aurora::Ink(), rh));
    if (r_focus)
        draw->AddCircle(rc, refresh_size * 0.5f + 1.0f, IM_COL32(173, 220, 255, 200), 28, 1.2f);
    if (exit_ip_state == FCAE_EXIT_IP_LOADING) {
        const float r = refresh_size * 0.5f + 2.0f * q;
        const float a0 = fcae_paint::AnimationsEnabled()
            ? (float)(ImGui::GetTime() * 5.2) : 0.0f;
        draw->PathArcTo(rc, r, a0, a0 + 1.85f, 18);
        draw->PathStroke(IM_COL32(125, 211, 252, 220), 0, std::max(1.4f, 1.6f * q));
    }
    if (refresh_clicked) out_refresh = true;

    // Address rows
    const float lines_x = flag_max.x + 12.0f * q;
    const float lines_right = card_max.x - 14.0f * q;
    const float lines_w = std::max(1.0f, lines_right - lines_x);
    const float row_h = std::floor((side_h - 2.0f * q) * 0.5f);
    auto draw_row = [&](int row, const char* key, const std::string& address,
                        ImU32 address_col, float address_size) {
        const float y = card_min.y + pad_y + (float)row * (row_h + 2.0f * q);
        if (row == 1) {
            const float sep_y = y - 1.0f * q;
            draw->AddLine(ImVec2(lines_x, sep_y), ImVec2(lines_right, sep_y),
                          IM_COL32(255, 255, 255, 18), 1.0f);
        }
        const float key_size = 11.0f * q;
        const float key_w = 34.0f * q;
        const float row_mid = y + row_h * 0.5f;
        const ImVec2 key_box = aurora_text_size(key, key_size, true);
        aurora_text(draw, ImVec2(lines_x, std::floor(row_mid - key_box.y * 0.5f)),
                    aurora::Ink3(), key, key_size, true);
        const float addr_x = lines_x + key_w;
        const bool show_cc = row == 0 && country_code;
        float cc_w = 0.0f;
        if (show_cc) {
            const float cc_size = 11.0f * q;
            const ImVec2 cc_box = aurora_text_size(cc_text, cc_size, true);
            cc_w = cc_box.x + 10.0f * q;
        }
        const float chip_right = lines_right;
        const float chip_left = chip_right - cc_w;
        if (show_cc) {
            const float cc_size = 11.0f * q;
            const float chip_h = 20.0f * q;
            const float chip_y = row_mid - chip_h * 0.5f;
            const ImVec2 cmin(chip_left, chip_y);
            const ImVec2 cmax(chip_right, chip_y + chip_h);
            const float cr = 7.0f * q;
            draw->AddRectFilled(cmin, cmax, IM_COL32(125, 211, 252, 36), cr);
            draw->AddRect(cmin, cmax, IM_COL32(125, 211, 252, 66), cr, 0, 1.0f);
            const ImVec2 cs = aurora_text_size(cc_text, cc_size, true);
            aurora_text(draw, ImVec2(std::floor((cmin.x + cmax.x - cs.x) * 0.5f),
                                     std::floor((cmin.y + cmax.y - cs.y) * 0.5f)),
                        IM_COL32(186, 230, 253, 255), cc_text, cc_size, true);
        }
        const float avail_w = std::max(1.0f,
            (show_cc ? chip_left - 8.0f * q : lines_right) - addr_x);
        ImFont* const code = UiText::code_font();
        auto measure = [&](const std::string& text, float size) {
            if (!code) return ImGui::CalcTextSize(text.c_str()).x;
            ImGui::PushFont(code, size);
            const float w = ImGui::CalcTextSize(text.c_str()).x;
            ImGui::PopFont();
            return w;
        };
        const float min_size = std::max(7.5f * q, address_size * (row == 1 ? 0.54f : 0.68f));
        // Same cache as the other address pills: fitting depends only on the
        // address and the available width, never on the frame.
        struct RowFit {
            std::string address, key, shown;
            float avail = -1.0f, start = -1.0f, size = 0.0f;
        };
        static RowFit row_fit_cache[2];
        RowFit& cached = row_fit_cache[row < 2 ? row : 0];
        const bool cache_hit = cached.address == address && cached.key == key
            && cached.avail == avail_w && cached.start == address_size;
        if (!cache_hit) {
            auto fit_size = [&](const std::string& text, float start_size) {
                const float full_w = measure(text, start_size);
                if (full_w <= avail_w || full_w <= 0.0f) return start_size;
                float size = std::max(min_size, start_size * avail_w / full_w);
                for (int step = 0; step < 4 && size > min_size && measure(text, size) > avail_w; ++step)
                    size -= 0.25f;
                return size;
            };
            std::string fitted = address;
            float fitted_size = fit_size(fitted, address_size);
            if (measure(fitted, fitted_size) > avail_w && row == 1) {
                const std::string shorter = AddressText::shorten_ipv6(address);
                if (shorter != address) {
                    fitted = shorter;
                    fitted_size = fit_size(fitted, address_size);
                }
            }
            if (measure(fitted, fitted_size) > avail_w) {
                const char* const ellipsis = "\xE2\x80\xA6";
                const float ell_w = measure(ellipsis, fitted_size);
                size_t len = address.size();
                while (len > 0) {
                    --len;
                    while (len > 0 && ((unsigned char)address[len] & 0xC0) == 0x80) --len;
                    const std::string prefix(address, 0, len);
                    if (measure(prefix, fitted_size) + ell_w <= avail_w) break;
                }
                fitted.assign(address, 0, len);
                fitted += ellipsis;
            }
            cached.address = address;
            cached.key = key;
            cached.shown = std::move(fitted);
            cached.avail = avail_w;
            cached.start = address_size;
            cached.size = fitted_size;
        }
        const std::string& shown = cached.shown;
        const float shown_size = cached.size;
        const float addr_y = std::floor(row_mid - shown_size * 0.66f);
        draw->PushClipRect(ImVec2(addr_x, y), ImVec2(lines_right, y + row_h), true);
        if (code) ImGui::PushFont(code, shown_size);
        draw->AddText(ImGui::GetFont(), ImGui::GetFontSize(),
                      ImVec2(addr_x, addr_y), address_col, shown.c_str());
        if (code) ImGui::PopFont();
        draw->PopClipRect();
    };
    const ImU32 addr_col = has_cached ? IM_COL32(242, 248, 255, 255) : IM_COL32(108, 128, 158, 255);
    const ImU32 addr6_col = has_cached ? IM_COL32(207, 224, 246, 255) : IM_COL32(108, 128, 158, 255);
    draw_row(0, "IPv4", ip4_text, addr_col, 19.0f * q);
    draw_row(1, "IPv6", ip6_text, addr6_col, 15.5f * q);
    return card_h;
}

// Four-column telemetry strip: Download, Upload, Ping, Uptime.
static float render_home_stats_strip(const ImVec2& pos, float width, float q,
                                     const FcaeTelemetry& telem, bool connected, bool wide) {
    ImDrawList* const draw = ImGui::GetWindowDrawList();
    const float label_size = (wide ? 12.0f : 11.0f) * q;
    const float value_size = (wide ? 30.0f : 20.0f) * q;
    const float unit_size = (wide ? 14.0f : 11.0f) * q;
    const float total_size = (wide ? 13.5f : 12.0f) * q;
    const float icon_size = (wide ? 16.0f : 13.0f) * q;
    const float pad_top = 14.0f * q;
    const float pad_bottom = 12.0f * q;
    const float label_line = label_size * 1.32f;
    const float value_line = value_size * 1.12f;
    const float total_line = total_size * 1.34f;
    const float gap1 = 3.0f * q;
    const float gap2 = 2.0f * q;
    const float card_h = pad_top + label_line + gap1 + value_line + gap2 + total_line + pad_bottom;
    const ImVec2 card_min(std::floor(pos.x), std::floor(pos.y));
    const ImVec2 card_max(card_min.x + width, card_min.y + card_h);
    const float radius = 33.0f * q;
    aurora_panel(card_min, card_max, radius, true);

    // Telemetry already reports a one-second rate window. Render that value
    // directly so a speed change appears on the very next telemetry poll
    // instead of lingering through an exponential tail.
    char dl_fmt[32], ul_fmt[32];
    fmt_rate(dl_fmt, sizeof(dl_fmt), connected ? telem.rx_bytes_sec : 0ULL);
    fmt_rate(ul_fmt, sizeof(ul_fmt), connected ? telem.tx_bytes_sec : 0ULL);
    // Totals are for this session only: they read zero while disconnected and
    // start again from zero on the next connect (the core also resets its
    // counters on Disconnected; zeroing here keeps stale samples hidden).
    char dl_total_qty[32], ul_total_qty[32];
    fmt_bytes(dl_total_qty, sizeof(dl_total_qty), connected ? telem.total_rx : 0ULL);
    fmt_bytes(ul_total_qty, sizeof(ul_total_qty), connected ? telem.total_tx : 0ULL);
    auto split_quantity = [](char* text, char* value, size_t value_len,
                             char* unit, size_t unit_len) {
        char* space = std::strchr(text, ' ');
        if (space) {
            *space = '\0';
            snprintf(value, value_len, "%s", text);
            snprintf(unit, unit_len, "%s", space + 1);
        } else {
            snprintf(value, value_len, "%s", text);
            unit[0] = '\0';
        }
    };
    char dl_value[24], dl_unit[16], ul_value[24], ul_unit[16];
    split_quantity(dl_fmt, dl_value, sizeof(dl_value), dl_unit, sizeof(dl_unit));
    split_quantity(ul_fmt, ul_value, sizeof(ul_value), ul_unit, sizeof(ul_unit));

    const bool rtt_failed = (telem.state == FCAE_STATE_CONNECTED && telem.rtt_ms == UINT32_MAX);
    const bool rtt_live = (telem.state == FCAE_STATE_CONNECTED && telem.rtt_ms > 0 && !rtt_failed);
    char ping_value[16] = "--";
    char ping_unit[8] = "";
    if (rtt_failed) {
        snprintf(ping_value, sizeof(ping_value), "-1");
        snprintf(ping_unit, sizeof(ping_unit), "ms");
    } else if (rtt_live) {
        snprintf(ping_value, sizeof(ping_value), "%u", std::max(1u, telem.rtt_ms));
        snprintf(ping_unit, sizeof(ping_unit), "ms");
    }
    char uptime_value[48] = "--";
    if (telem.state == FCAE_STATE_CONNECTED)
        telemetry_format_duration(telem.uptime_secs, uptime_value, sizeof(uptime_value));

    const ImU32 value_live = aurora::Ink();
    const ImU32 dim = IM_COL32(108, 128, 158, 255);
    const ImU32 rate_col = connected ? value_live : dim;
    const ImU32 ping_col = rtt_failed ? IM_COL32(253, 164, 175, 255) : (rtt_live ? value_live : dim);
    const ImU32 uptime_col = telem.state == FCAE_STATE_CONNECTED ? value_live : dim;
    const float col_w = width / 4.0f;

    // Vertical hairlines between the four cells.
    for (int i = 1; i < 4; ++i) {
        const float lx = std::floor(card_min.x + col_w * (float)i);
        draw->AddLine(ImVec2(lx, card_min.y + 10.0f * q),
                      ImVec2(lx, card_max.y - 10.0f * q),
                      IM_COL32(255, 255, 255, 20), 1.0f);
    }

    auto draw_stat = [&](int index, AuroraIcon glyph, ImU32 accent, const char* label,
                         const char* value, const char* unit, const char* total, ImU32 value_col) {
        const float cell_x = card_min.x + col_w * (float)index;
        const float cell_cx = cell_x + col_w * 0.5f;
        const float inner_w = std::max(1.0f, col_w - 8.0f * q);
        // Label row
        const float lab_y = card_min.y + pad_top;
        const ImVec2 lab_box = aurora_text_size(label, label_size, true);
        const float row_w = icon_size + 5.0f * q + lab_box.x;
        const float row_x = cell_cx - row_w * 0.5f;
        aurora_glyph(draw, glyph, ImVec2(row_x + icon_size * 0.5f, lab_y + label_line * 0.5f),
                     icon_size, aurora::Alpha(accent, connected || index >= 2 ? 255 : 200));
        aurora_text(draw, ImVec2(std::floor(row_x + icon_size + 5.0f * q),
                                 std::floor(lab_y + (label_line - lab_box.y) * 0.5f)),
                    aurora::Ink3(), label, label_size, true);
        // Value row with a smaller unit on the baseline
        float v_size = value_size;
        float u_size = unit_size;
        const ImVec2 unit_box = (unit && unit[0]) ? aurora_text_size(unit, u_size) : ImVec2(0, 0);
        ImVec2 val_box = aurora_text_size(value, v_size, true);
        const float unit_gap = 3.0f * q;
        const float avail = std::max(1.0f, inner_w - 4.0f * q);
        const float row_w0 = val_box.x + ((unit && unit[0]) ? unit_gap + unit_box.x : 0.0f);
        if (row_w0 > avail) {
            const float k = std::max(0.66f, avail / row_w0);
            v_size *= k;
            u_size *= k;
            val_box = aurora_text_size(value, v_size, true);
        }
        const ImVec2 ub = (unit && unit[0]) ? aurora_text_size(unit, u_size) : ImVec2(0, 0);
        const float vrow_y = lab_y + label_line + gap1;
        const float vrow_w = val_box.x + ((unit && unit[0]) ? unit_gap + ub.x : 0.0f);
        const float vx = std::floor(cell_cx - vrow_w * 0.5f);
        aurora_text(draw, ImVec2(vx, vrow_y), value_col, value, v_size, true);
        if (unit && unit[0]) {
            const float unit_y = vrow_y + (val_box.y - ub.y) - 0.5f * q;
            aurora_text(draw, ImVec2(std::floor(vx + val_box.x + unit_gap), unit_y),
                        aurora::Alpha(value_col, 190), unit, u_size);
        }
        if (total && total[0]) {
            const char* t = total;
            ImVec2 tb = aurora_text_size(t, total_size);
            const float ty = vrow_y + value_line + gap2;
            if (tb.x > inner_w) {
                // Keep the total inside the cell by shrinking slightly.
                const float k = std::max(0.7f, inner_w / tb.x);
                aurora_text(draw, ImVec2(std::floor(cell_cx - tb.x * k * 0.5f),
                                         ty + (tb.y - tb.y * k) * 0.5f),
                            aurora::Alpha(aurora::Ink3(), 230), t, total_size * k);
            } else {
                aurora_text(draw, ImVec2(std::floor(cell_cx - tb.x * 0.5f), ty),
                            aurora::Alpha(aurora::Ink3(), 230), t, total_size);
            }
        }
    };
    char dl_total[48], ul_total[48];
    snprintf(dl_total, sizeof(dl_total), "%s total", dl_total_qty);
    snprintf(ul_total, sizeof(ul_total), "%s total", ul_total_qty);
    draw_stat(0, AuroraIcon::Download, aurora::Sky(), "DOWNLOAD", dl_value, dl_unit, dl_total, rate_col);
    draw_stat(1, AuroraIcon::Upload, aurora::Violet(), "UPLOAD", ul_value, ul_unit, ul_total, rate_col);
    draw_stat(2, AuroraIcon::Ping, aurora::Mint(), "PING", ping_value, ping_unit, nullptr, ping_col);
    draw_stat(3, AuroraIcon::Clock, IM_COL32(167, 183, 212, 255), "UPTIME", uptime_value, "", nullptr, uptime_col);
    return card_h;
}

// Slim transport row: Protocol, Info and the PROXY/TUN mode as three glass
// pills. These are real functional controls, kept compact in the Aurora
// vocabulary so the page still reads like the approved design.
static float render_home_transport_row(const ImVec2& pos, float width, float q) {
    ImDrawList* const draw = ImGui::GetWindowDrawList();
    const float h = 44.0f * q;
    const float gap = 8.0f * q;
    const float radius = h * 0.5f;
    const float label_size = 14.0f * q;
    const float icon_size = 18.0f * q;
    const float usable = width - gap * 2.0f;
    const float proto_w = std::floor(usable * 0.40f);
    const float info_w = std::floor(usable * 0.24f);
    const float mode_w = std::max(1.0f, usable - proto_w - info_w);
    const ImVec2 p0(std::floor(pos.x), std::floor(pos.y));
    const ImVec2 p1(p0.x + proto_w, p0.y + h);
    const ImVec2 p2(p1.x + gap, p0.y);
    const ImVec2 p3(p2.x + info_w, p0.y + h);
    const ImVec2 p4(p3.x + gap, p0.y);
    const ImVec2 p5(p4.x + mode_w, p0.y + h);

    auto pill_bg = [&](const ImVec2& a, const ImVec2& b, float hover, float press) {
        const int fill_a = (int)std::lround((14.0f + 12.0f * hover) * (press > 0.5f ? 1.3f : 1.0f));
        draw->AddRectFilled(a, b, IM_COL32(255, 255, 255, fill_a), radius);
        draw->AddRect(a, b, IM_COL32(255, 255, 255, (int)std::lround(28.0f + 30.0f * hover)),
                      radius, 0, 1.0f);
        draw->AddLine(ImVec2(a.x + radius, a.y + 1.2f), ImVec2(b.x - radius, a.y + 1.2f),
                      IM_COL32(255, 255, 255, (int)std::lround(26.0f + 20.0f * hover)), 1.0f);
    };
    auto pill_content = [&](const ImVec2& a, const ImVec2& b, AuroraIcon glyph, const char* text,
                            bool chevron, float hover) {
        const float mid_y = a.y + h * 0.5f;
        const ImVec2 tb = aurora_text_size(text, label_size);
        const float chev_w = chevron ? 16.0f * q : 0.0f;
        const float content_w = icon_size + 7.0f * q + tb.x + chev_w;
        const float sx = std::floor((a.x + b.x) * 0.5f - content_w * 0.5f);
        const ImU32 ink = aurora::Mix(aurora::Ink2(), aurora::Ink(), hover);
        aurora_glyph(draw, glyph, ImVec2(sx + icon_size * 0.5f, mid_y), icon_size,
                     aurora::Alpha(ink, 220));
        aurora_text(draw, ImVec2(std::floor(sx + icon_size + 7.0f * q),
                                 std::floor(mid_y - tb.y * 0.5f)), ink, text, label_size);
        if (chevron)
            aurora_glyph(draw, AuroraIcon::ChevronDown,
                         ImVec2(std::floor(sx + icon_size + 7.0f * q + tb.x + chev_w * 0.5f), mid_y + 1.0f),
                         14.0f * q, aurora::Alpha(ink, 200));
    };

    // Protocol
    ImGui::SetCursorScreenPos(p0);
    const bool proto_click = ImGui::InvisibleButton("##home_protocol_pill",
        ImVec2(proto_w, h), ImGuiButtonFlags_EnableNav);
    const bool proto_hover = ImGui::IsItemHovered();
    const bool proto_held = ImGui::IsItemActive();
    if (proto_hover) ImGui::SetMouseCursor(ImGuiMouseCursor_Hand);
    if (ImGui::IsItemHovered(ImGuiHoveredFlags_ForTooltip))
        UiText::Tooltip("Choose the route and the exits it chains through");
    const float ph = aurora_ease(ImGui::GetID("##home_protocol_pill") ^ 0x9E3779B9u,
                                 proto_hover ? 1.0f : 0.0f, 18.0f);
    pill_bg(p0, p1, ph, proto_held ? 1.0f : 0.0f);
    pill_content(p0, p1, AuroraIcon::Route, "Protocol", false, ph);
    if (ImGui::IsItemFocused() && ImGui::GetIO().NavVisible)
        draw->AddRect(ImVec2(p0.x - 2.0f, p0.y - 2.0f), ImVec2(p1.x + 2.0f, p1.y + 2.0f),
                      IM_COL32(173, 220, 255, 210), radius + 2.0f, 0, 1.2f);
    if (proto_click) { open_protocol_editor(); ui_request_redraw(); }

    // Info
    ImGui::SetCursorScreenPos(p2);
    const bool info_click = ImGui::InvisibleButton("##home_info_pill",
        ImVec2(info_w, h), ImGuiButtonFlags_EnableNav);
    const bool info_hover = ImGui::IsItemHovered();
    const bool info_held = ImGui::IsItemActive();
    if (info_hover) ImGui::SetMouseCursor(ImGuiMouseCursor_Hand);
    if (ImGui::IsItemHovered(ImGuiHoveredFlags_ForTooltip))
        UiText::Tooltip("Connection listeners -- the ports the session opened.");
    const float ih = aurora_ease(ImGui::GetID("##home_info_pill") ^ 0x85EBCA6Bu,
                                 info_hover ? 1.0f : 0.0f, 18.0f);
    pill_bg(p2, p3, ih, info_held ? 1.0f : 0.0f);
    pill_content(p2, p3, AuroraIcon::Globe, "Info", false, ih);
    if (ImGui::IsItemFocused() && ImGui::GetIO().NavVisible)
        draw->AddRect(ImVec2(p2.x - 2.0f, p2.y - 2.0f), ImVec2(p3.x + 2.0f, p3.y + 2.0f),
                      IM_COL32(173, 220, 255, 210), radius + 2.0f, 0, 1.2f);
    if (info_click) { s_connection_info_popup_open = true; ui_request_redraw(); }

    // Mode combo
    const bool tun = (g_app.mode == 1);
    ImGui::SetCursorScreenPos(p4);
    const bool mode_click = ImGui::InvisibleButton("##home_mode_pill",
        ImVec2(mode_w, h), ImGuiButtonFlags_EnableNav);
    const bool mode_hover = ImGui::IsItemHovered();
    const bool mode_held = ImGui::IsItemActive();
    if (mode_hover) ImGui::SetMouseCursor(ImGuiMouseCursor_Hand);
    const float mh = aurora_ease(ImGui::GetID("##home_mode_pill") ^ 0xC2B2AE35u,
                                 mode_hover ? 1.0f : 0.0f, 18.0f);
    pill_bg(p4, p5, mh, mode_held ? 1.0f : 0.0f);
    pill_content(p4, p5, AuroraIcon::Shield, tun ? "TUN" : "PROXY", true, mh);
    if (ImGui::IsItemFocused() && ImGui::GetIO().NavVisible)
        draw->AddRect(ImVec2(p4.x - 2.0f, p4.y - 2.0f), ImVec2(p5.x + 2.0f, p5.y + 2.0f),
                      IM_COL32(173, 220, 255, 210), radius + 2.0f, 0, 1.2f);
    if (mode_click) ImGui::OpenPopup("##home_mode_popup");
    {
        const float menu_w = 300.0f * q;
        const float menu_row = 62.0f * q;
        const float menu_gap = 4.0f * q;
        AuroraDropdown mdd;
        if (aurora_dropdown_begin(mdd, "##home_mode_popup", p4, p5, menu_w, q,
                                  "Connection mode", menu_row * 2.0f + menu_gap,
                                  menu_row, menu_gap)) {
            const int order[2] = { 1, 0 }; // TUN first, then PROXY
            for (int i = 0; i < 2; ++i) {
                const int opt = order[i];
                const bool selected = (g_app.mode == opt);
                const char* const title = opt == 1 ? "TUN" : "PROXY";
                const char* const hint = opt == 1
                    ? "System-wide tunnel for all traffic"
                    : "Local proxy for apps that use one";
                if (aurora_dropdown_row(mdd, title, hint,
                        opt == 1 ? AuroraIcon::Shield : AuroraIcon::Globe, true,
                        selected, menu_row, true)) {
                    if (!selected) {
                        g_app.mode = opt;
                        ui_save_config();
                    }
                    ImGui::CloseCurrentPopup();
                    ui_request_redraw();
                }
            }
            aurora_dropdown_end(mdd);
        }
    }
    return h;
}

// The whole Home page in the Aurora vocabulary. Lays itself out relative to the
// scroll child's cursor and leaves the cursor after the sponsor card.
static void render_home_aurora(const FcaeTelemetry& telem, bool connected, bool busy,
                               bool errored, bool startup, double now) {
    const float q = ImGui::GetFontSize() / 22.0f;
    const ImGuiStyle& style = ImGui::GetStyle();
    const float avail_w = std::max(1.0f, ImGui::GetContentRegionAvail().x);
    const ImVec2 origin = ImGui::GetCursorScreenPos();
    const float art_w = std::min(avail_w, 1040.0f * q);
    const float x0 = std::floor(origin.x + (avail_w - art_w) * 0.5f);
    const bool wide = art_w >= 800.0f * q;

    const bool tun_paused = ui_tun_paused();
#if defined(FCAE_IOS)
    const bool show_tun_control = false;
#else
    const bool show_tun_control = ui_tun_control_visible();
#endif
    AuroraHeroState hero;
    hero.connected = connected;
    hero.busy = busy;
    hero.errored = errored;
    hero.tun_paused = tun_paused;
    hero.show_stop = show_tun_control;
    hero.disabled = startup || ur_account_busy();
#ifdef _WIN32
    hero.disabled |= s_elevation_pending.load(std::memory_order_acquire);
#endif

    bool refresh_clicked = false;
    bool tunnel_clicked = false;
    bool connected_clicked = false;

    if (!wide) {
        float y = origin.y;
        const ImVec2 top_center(x0 + art_w * 0.5f, y);
        const float hero_h = render_aurora_hero(top_center, q, hero, connected_clicked, tunnel_clicked);
        y += hero_h + 8.0f * q;
        const float exit_h = render_home_exit_card(ImVec2(x0, y), art_w, q, refresh_clicked);
        y += exit_h + 10.0f * q;
        const float stats_h = render_home_stats_strip(ImVec2(x0, y), art_w, q, telem, connected, false);
        y += stats_h + 10.0f * q;
        const float transport_h = render_home_transport_row(ImVec2(x0, y), art_w, q);
        y += transport_h + 10.0f * q;
        render_home_summary(ImVec2(x0, y), art_w);
        const float sponsor_h = ui_sponsor_header_height(q) + ui_sponsor_content_min_height(q);
        y += sponsor_h + 14.0f * q;
        ImGui::SetCursorScreenPos(ImVec2(origin.x, y));
        ImGui::Dummy(ImVec2(1.0f, 1.0f));
    } else {
        const float col_gap = 20.0f * q;
        const float left_w = std::clamp(art_w * 0.37f, 340.0f * q, 440.0f * q);
        const float right_x = x0 + left_w + col_gap;
        const float right_w = art_w - left_w - col_gap;
        const float top_y = origin.y + 12.0f * q;

        // Left column: hero centred, exit card directly below it.
        const float hero_h = render_aurora_hero(ImVec2(x0 + left_w * 0.5f, top_y), q, hero,
                                                connected_clicked, tunnel_clicked);
        float left_y = top_y + hero_h + 16.0f * q;
        const float exit_h = render_home_exit_card(ImVec2(x0, left_y), left_w, q, refresh_clicked);
        left_y += exit_h;

        // Right column: telemetry strip, transport pills, medium sponsor card.
        float ry = top_y;
        const float stats_h = render_home_stats_strip(ImVec2(right_x, ry), right_w, q, telem,
                                                      connected, true);
        ry += stats_h + 14.0f * q;
        const float transport_h = render_home_transport_row(ImVec2(right_x, ry), right_w, q);
        ry += transport_h + 14.0f * q;
        render_home_summary(ImVec2(right_x, ry), right_w);
        const float sponsor_h = ui_sponsor_header_height(q) + ui_sponsor_content_min_height(q);
        ry += sponsor_h + 14.0f * q;
        const float bottom = std::max(left_y, ry);
        ImGui::SetCursorScreenPos(ImVec2(origin.x, bottom));
        ImGui::Dummy(ImVec2(1.0f, 1.0f));
    }

    // Shared actions, preserving the tray parity the old controls had.
    if (refresh_clicked) (void)fcae_refresh_exit_ip();
#ifdef _WIN32
    const int tray_action = s_tray_toggle_requested.exchange(0, std::memory_order_acq_rel);
    const bool show_disconnect = connected || busy || tun_paused;
    const bool tray_state_matches = tray_action == 1 ? !show_disconnect && !errored
        : tray_action == 2 ? show_disconnect && !errored
        : tray_action == 3 ? errored : false;
    const bool tray_toggle = tray_state_matches && !hero.disabled;
#else
    const bool tray_toggle = false;
#endif
    if (connected_clicked || tray_toggle) ui_toggle_connection(now);
#ifdef _WIN32
    const int tray_tun_request = s_tray_tun_requested.exchange(0, std::memory_order_acq_rel);
    const bool tray_tun_allowed = show_tun_control && !startup
        && !s_elevation_pending.load(std::memory_order_acquire);
#else
    const int tray_tun_request = 0;
    const bool tray_tun_allowed = false;
#endif
    if (show_tun_control && !tun_paused && (tunnel_clicked || (tray_tun_allowed && tray_tun_request == 1)))
        ui_tun_set_paused(true);
    if (show_tun_control && tun_paused && (tunnel_clicked || (tray_tun_allowed && tray_tun_request == 2)))
        ui_tun_set_paused(false);
    if (g_app.save_status[0]) {
        ImGui::BeginGroup();
        UiText::TextColoredWrapped(ImVec4(0.95f, 0.38f, 0.38f, 1.0f), "%s", g_app.save_status);
        ImGui::EndGroup();
        s_save_status_painted_revision = s_save_status_revision;
    }
    (void)style;
}

// A session's age in the largest two units that mean anything: "42s",
// "30m 47s", "1h 04m", "3d 06h". A tunnel is left up for days, so a counter
// that stops at minutes turns into arithmetic.
void telemetry_format_duration(unsigned long long seconds, char* out, size_t cap)
{
    if (!out || cap == 0)
        return;
    if (seconds >= 365ull * 86400ull)
        snprintf(out, cap, "%lluy %03llud", seconds / (365ull * 86400ull), (seconds / 86400ull) % 365ull);
    else if (seconds >= 86400ull)
        snprintf(out, cap, "%llud %02lluh", seconds / 86400ull, (seconds / 3600ull) % 24ull);
    else if (seconds >= 3600ull)
        snprintf(out, cap, "%lluh %02llum", seconds / 3600ull, (seconds / 60ull) % 60ull);
    else if (seconds >= 60ull)
        snprintf(out, cap, "%llum %02llus", seconds / 60ull, seconds % 60ull);
    else
        snprintf(out, cap, "%llus", seconds);
}

// Set when this process first showed a connected session, so a counter that
// the engine cannot supply still moves.
static double s_session_marked_at = -1.0;

unsigned long long telemetry_uptime_seconds(unsigned long long reported)
{
    // The engine reports the session's own age. A stub, or an engine that has
    // not started counting yet, can report zero while the state already says
    // connected; falling back to how long this process has shown the session
    // keeps the counter honest instead of pinned at zero.
    if (reported > 0)
        return reported;
    if (s_session_marked_at <= 0.0)
        return 0ull;
    const double held = ui_now_seconds() - s_session_marked_at;
    return held > 0.0 ? (unsigned long long)held : 0ull;
}

// What Connect means -- and the whole teardown and bring-up behind it -- is
// decided here, once. `now` is the frame clock for the window during which
// telemetry is polled quickly.
void ui_toggle_connection(double now)
{
    auto& automatic = auto_route_state();
    if (automatic.active.load()) {
        automatic.cancel.store(true);
#if !defined(ANDROID) && !defined(FCAE_IOS)
        // Interrupt an actual desktop session in flight. The worker performs
        // the full stop/drain before it reports cancellation.
        fcae_stop_begin();
#endif
        g_app.add_log(FCAE_LOG_INFO, "[auto] Cancelling after the current attempt finishes");
        ui_request_redraw();
        return;
    }
    const auto state = g_app.ffi_state.load();
    const bool connected = state == FCAE_STATE_CONNECTED || state == FCAE_STATE_RECONNECTING;
    const bool busy = g_app.start_busy.load() || state == FCAE_STATE_PROVISIONING ||
                      state == FCAE_STATE_SCANNING || state == FCAE_STATE_CONNECTING;
    const bool errored = g_app.ffi_state.load() == FCAE_STATE_ERROR;
    // A paused tunnel is still a live session, so the press means "disconnect"
    // (the same rule session_live() applies). This was a constant `false`, which
    // made the press try to start a second session over a paused one.
    const bool tun_paused = ui_tun_paused();
    if (!connected && !busy && !errored && !tun_paused && g_app.auto_route) {
#if !defined(ANDROID) && !defined(FCAE_IOS)
#ifdef _WIN32
        const bool auto_privileged = fcae_windows_process_admin(GetCurrentProcess());
#else
        const bool auto_privileged = fcae_is_privileged();
#endif
        if (g_app.mode == 1 && !auto_privileged && !PlatformAppRouting::uses_macos_ne()) {
            ui_post_connection_error("Auto in TUN mode requires administrator privileges. Restart the application as administrator and retry.");
            return;
        }
#endif
        std::vector<int> candidates;
        // Saved and subscription entries retain their displayed order.
        for (int i = kCoreTransportBase; i < kCoreTransportBase + (int)g_app.core_configs.size(); ++i) candidates.push_back(i);
        for (int i = 0; i < kCoreTransportBase; ++i) candidates.push_back(i);
        // Auto's own sweep: the whole route list, tested while the engine is
        // free and refused while it is not.
        if (!start_protocol_jobs(candidates, true))
            ui_post_connection_error("Auto could not begin testing routes. Stop the current test and try again.");
        else g_app.add_log(FCAE_LOG_INFO, "[auto] Trying routes sequentially");
        return;
    }

        s_telemetry_soon_until = now + 3.0;
#if defined(ANDROID)
        if (connected || busy || errored || tun_paused) {
            android_ui_command("disconnect");
        } else {
            save_config(true);
            android_ui_save_session(true);
        }
#else
        if (connected || busy || errored || tun_paused) {
            g_app.start_busy.store(false);
            // Cut the data plane on this click before thread scheduling can
            // delay it. Full route/DNS/backend cleanup remains asynchronous.
            if (fcae_stop_begin() != FCAE_OK) {
                g_app.add_log(FCAE_LOG_WARN, fcae_last_error());
            }
            std::thread([] {
                if (fcae_stop() != FCAE_OK) {
                    g_app.add_log(FCAE_LOG_WARN, fcae_last_error());
                }
                g_app.ffi_state.store(FCAE_STATE_DISCONNECTED);
                ui_request_redraw();
            }).detach();
        } else if (!g_app.start_busy.load()) {
            fcae_ui_diagnostic(1, (uint32_t(g_app.mode) << 16) | uint32_t(g_app.tun_engine));
            const auto has_hop = [](int transport) {
                return std::find(g_app.chain_transports.begin(), g_app.chain_transports.end(), transport) != g_app.chain_transports.end();
            };
            const bool uses_tor = (g_app.backend == 0 && g_app.protocol == 4) || has_hop(4);
            const bool uses_psi = g_app.backend == 1 || has_hop(5);
            const bool uses_firefox = g_app.backend == 2 || has_hop(10);
            // Every hop above the exit has to hand the one below it a SOCKS5
            // endpoint, and the exit has to answer on a listener the session
            // actually opened. The runtime refuses the session for the same
            // reasons -- this says which switch before anything is torn down.
            // If parsing failed, let runtime validation report the profile
            // error instead of misdiagnosing it as a disabled listener.
            const AppState::CoreConfigEntry* final_entry = g_app.final_core_config();
            const bool core_final = g_app.final_listener_is_core() && final_entry && final_entry->kinds;
            const int final_core = g_app.final_listener_core();
            const std::string core_socks_name =
                std::string(final_core == 5 ? "Mihomo" : final_core == 4 ? "sing-box" : "Xray") + " SOCKS5";
            const std::string core_listener_name = core_socks_name + " or HTTP";
            const bool psi_carrier = !g_app.chain_transports.empty() &&
                (g_app.backend == 1 || std::find(g_app.chain_transports.begin(), g_app.chain_transports.end() - 1, 5) != g_app.chain_transports.end() - 1);
            const bool firefox_carrier = !g_app.chain_transports.empty() &&
                (g_app.backend == 2 || std::find(g_app.chain_transports.begin(), g_app.chain_transports.end() - 1, 10) != g_app.chain_transports.end() - 1);
            bool uses_aether = g_app.backend == 0 && g_app.protocol != 4;
            for (int t : g_app.chain_transports)
                if (t != 4 && t != 5 && t != 10 && t != 11 && !transport_is_core(t)) uses_aether = true;
            const char* disabled = uses_tor && !g_app.tor_socks_enabled ? "Tor SOCKS5" :
                psi_carrier && !g_app.psiphon_socks_enabled ? "Psiphon SOCKS5" :
                firefox_carrier && !g_app.firefox_socks_enabled ? "Firefox SOCKS5" :
                uses_psi && !g_app.psiphon_socks_enabled && !g_app.psiphon_http_enabled ? "Psiphon SOCKS5 or HTTP" :
                uses_psi && g_app.mode == 1 && (g_app.chain_transports.empty() ? g_app.backend == 1 : g_app.chain_transports.back() == 5) && !g_app.psiphon_socks_enabled ? "Psiphon SOCKS5" :
                uses_firefox && !g_app.firefox_socks_enabled && g_app.mode == 1 && g_app.final_listener_is_firefox() ? "Firefox SOCKS5" :
                core_final && g_app.mode == 1 && !g_app.listener_socks_enabled() ? core_socks_name.c_str() :
                core_final && !g_app.listener_socks_enabled() && !g_app.listener_http_enabled() ? core_listener_name.c_str() :
                uses_aether && !g_app.socks_enabled ? "Aether SOCKS5" : nullptr;
            if (disabled) {
                char msg[256];
                snprintf(msg, sizeof(msg), "Cannot start: enable %s for this session.", disabled);
                g_app.add_log(FCAE_LOG_ERROR, msg);
                set_save_status_error("%s", msg);
                ui_post_connection_error(msg);
                return;
            }
            // TUN mode requires admin privileges on Windows
            #ifdef _WIN32
            const bool vpn_privileged=fcae_windows_process_admin(GetCurrentProcess());
#else
            const bool vpn_privileged=fcae_is_privileged();
#endif
            if (g_app.mode == 1 && !vpn_privileged && !PlatformAppRouting::uses_macos_ne()) {
#ifdef _WIN32
                // Save config then relaunch self as administrator.
                // The elevated instance will start fresh — user clicks CONNECT manually.
                //
                // ShellExecuteExW with "runas" does not answer until the user
                // has dealt with the UAC prompt, so it runs on a worker: the
                // window thread stays in its frame loop and neither the
                // handoff window nor the consent dialog freezes the app.
                save_config();
                wchar_t exe_path[MAX_PATH] = {};
                GetModuleFileNameW(NULL, exe_path, MAX_PATH);
                fcae_ui_diagnostic(2, 0);
                // The decision to exit is published here and acted on by
                // the window thread: PostQuitMessage only affects the thread
                // that calls it, so a worker cannot end this process.
                const HWND consent_owner = reinterpret_cast<HWND>(s_ui_window.load());
                s_elevation_pending.store(true, std::memory_order_release);
                RECT bounds = {};
                GetWindowRect(consent_owner, &bounds);
                WINDOWPLACEMENT placement = {};
                placement.length = sizeof(placement);
                int show = SW_SHOWNORMAL;
                if (GetWindowPlacement(consent_owner, &placement) && placement.showCmd == SW_SHOWMAXIMIZED) {
                    show = SW_SHOWMAXIMIZED;
                    bounds = placement.rcNormalPosition;
                    MONITORINFO monitor = {};
                    monitor.cbSize = sizeof(monitor);
                    if (GetMonitorInfoW(MonitorFromWindow(consent_owner, MONITOR_DEFAULTTONEAREST), &monitor))
                        OffsetRect(&bounds, monitor.rcWork.left - monitor.rcMonitor.left,
                                   monitor.rcWork.top - monitor.rcMonitor.top);
                }
                std::thread([exe_path = std::wstring(exe_path), consent_owner, bounds, show] {
                    wchar_t event_name[96];
                    std::swprintf(event_name, 96, L"Local\\FCAE.UI.Ready.%lu",
                                  static_cast<unsigned long>(GetCurrentProcessId()));
                    HANDLE ready = CreateEventW(nullptr, TRUE, FALSE, event_name);
                    if (!ready) {
                        g_app.add_log(FCAE_LOG_ERROR, "[ui] Cannot create elevation handoff event");
                        s_elevation_pending.store(false, std::memory_order_release);
                        ui_request_redraw();
                        return;
                    }
                    SHELLEXECUTEINFOW sei = {};
                    sei.cbSize = sizeof(sei);
                    sei.hwnd = consent_owner;
                    sei.lpVerb = L"runas";
                    sei.lpFile = exe_path.c_str();
                    const auto slash = exe_path.find_last_of(L"\\/");
                    const std::wstring work_dir = slash == std::wstring::npos
                        ? std::wstring() : exe_path.substr(0, slash);
                    sei.lpDirectory = work_dir.empty() ? nullptr : work_dir.c_str();
                    wchar_t handoff_args[192];
                    std::swprintf(handoff_args, 192, L"--fcae-wait-parent %lu --fcae-window %ld %ld %ld %ld %d",
                                  static_cast<unsigned long>(GetCurrentProcessId()), bounds.left, bounds.top,
                                  bounds.right - bounds.left, bounds.bottom - bounds.top, show);
                    sei.lpParameters = handoff_args;
                    sei.nShow = SW_NORMAL;
                    // SEE_MASK_NOASYNC keeps the shell from failing a caller
                    // that is not pumping messages, which this thread is not.
                    sei.fMask = SEE_MASK_NOASYNC | SEE_MASK_NOCLOSEPROCESS;
                    if (ShellExecuteExW(&sei)) {
                        DWORD child_pid = sei.hProcess ? GetProcessId(sei.hProcess) : 0;
                        fcae_ui_diagnostic(3, child_pid);
                        HANDLE waits[] = {ready, sei.hProcess};
                        DWORD wait = WaitForMultipleObjects(sei.hProcess ? 2 : 1, waits, FALSE, 30000);
                        // Some compatibility launchers exit before the real
                        // GUI is ready. The child checks its own token before
                        // it may signal this event; a process launch is not
                        // itself proof that elevation succeeded.
                        if (sei.hProcess && wait==WAIT_OBJECT_0+1)
                            wait=WaitForSingleObject(ready,5000);
                        bool confirmed=wait==WAIT_OBJECT_0;
                        DWORD exit_code = STILL_ACTIVE;
                        if (sei.hProcess && GetExitCodeProcess(sei.hProcess, &exit_code)
                                && exit_code != STILL_ACTIVE) {
                            confirmed = false;
                            fcae_ui_diagnostic(10, exit_code);
                        }
                        if (!confirmed) fcae_ui_diagnostic(11, wait);
                        if (confirmed) {
                            s_elevation_child.store(sei.hProcess, std::memory_order_release);
                            fcae_ui_diagnostic(9, child_pid);
                            s_elevation_handoff_at.store(GetTickCount() | 1u, std::memory_order_relaxed);
                        } else {
                            if (sei.hProcess) CloseHandle(sei.hProcess);
                            g_app.add_log(FCAE_LOG_ERROR, "[ui] Administrator handoff was not confirmed; keeping this window open. The elevated copy did not finish initialization. Check deps/logs.txt (or %LOCALAPPDATA%/FCAE_VPN/logs/logs.txt) and Windows UAC / compatibility policy.");
                            s_elevation_pending.store(false, std::memory_order_release);
                        }
                        ui_request_redraw();
                    } else {
                        // Say what happened rather than leaving TUN silently
                        // "not working": the usual cause is a declined UAC
                        // prompt, where GetLastError() is ERROR_CANCELLED.
                        DWORD err = GetLastError();
                        fcae_ui_diagnostic(4, err);
                        const char* why =
                            err == ERROR_CANCELLED ? "UAC consent was cancelled"
                            : err == ERROR_ACCESS_DENIED ? "access was denied"
                            : err == ERROR_FILE_NOT_FOUND ? "the executable path is missing"
                            : "ShellExecuteExW failed";
                        char msg[192];
                        snprintf(msg, sizeof(msg),
                            "[ui] TUN mode requires Administrator privileges (%s, Win32 error %lu). "
                            "Click CONNECT again, accept the UAC prompt, or restart FCAE VPN "
                            "elevated once and the elevated copy will handle every future start.",
                            why, static_cast<unsigned long>(err));
                        g_app.add_log(FCAE_LOG_ERROR, msg);
                        set_save_status_error(
                            "TUN needs Admin (error %lu) -- click CONNECT to retry UAC",
                            static_cast<unsigned long>(err));
                        s_elevation_pending.store(false, std::memory_order_release);
                        ui_request_redraw();
                    }
                    CloseHandle(ready);
                }).detach();
                ui_handoff_tick();
                return;
#else
                g_app.add_log(FCAE_LOG_ERROR,
                    "[ui] TUN mode requires root privileges on this platform. "
                    "Restart the app with sudo (or as Administrator via pkexec/polkit) and try again.");
                set_save_status_error(
                    "TUN needs root -- restart with sudo");
                ui_post_connection_error("TUN mode requires root privileges. Restart with sudo or an administrator launcher and try again.");
                return;
#endif
            }
            g_app.start_busy.store(true);
            // Snapshot config + own string storage for the worker thread.
            struct Owned {
                std::string noize, peer, path, sni, team, token, email, routes_inline;
                std::string ech_dns, ech_domain, gool_inner, tls_ciphers, api_address, api_host, api_sni, exit_loc;
                std::string tls_groups, tls13_ciphers, tls_key_shares, tls_sigalgs, tls_cert_compression;
                std::string tls_alps, tls_trust_anchors, tls_server_padding;
                std::string handshake_via, nat64, engine_config_dir;
                std::string psi_json, psi_embedded, psi_dir, upstream;
                std::string root, firefox_account, firefox_location, firefox_server;
                std::string dns_server, tor_bridge_lines, psiphon_region;
                // The saved-configs document and the chain hops that
                // reference it are rebuilt on every to_config(), so the
                // worker gets its own copy: the UI thread can open the
                // config editor while a start is in flight.
                std::string core_library, core_ref;
                std::string app_routing;
                std::vector<std::string> chain_refs;
                std::vector<FcaeChainHop> chain_hops;
                FcaeConfig c{};
            };
            // Use unique_ptr with a custom deleter that handles the
            // case where fcae_start throws or the thread is killed.
            auto o = std::unique_ptr<Owned, void(*)(Owned*)>(
                new Owned(),
                [](Owned* p) {
                    g_app.start_busy.store(false);
                    delete p;
                }
            );
            o->noize = g_app.noize_profile;
            o->peer  = g_app.force_peer;
            o->path  = resolve_data_path(g_app.config_path);
            o->sni   = g_app.sni;
            o->team  = g_app.team_name;
            o->token = g_app.access_token;
            o->email = g_app.access_email;
            o->psi_dir = resolve_data_path(g_app.psiphon_data_dir);
            o->upstream = g_app.upstream_proxy;
            o->root = data_dir();
            o->firefox_account = g_app.firefox_account_id;
            o->firefox_location = g_app.firefox_location;
            o->firefox_server = g_app.firefox_server;
            o->ech_dns = g_app.ech_dns;
            o->ech_domain = g_app.ech_domain;
            o->gool_inner = g_app.gool_inner;
            o->tls_ciphers = g_app.tls_ciphers;
            o->api_address = g_app.api_address;
            o->api_host = g_app.api_host;
            o->api_sni = g_app.api_sni;
            o->exit_loc = g_app.exit_loc;
            o->tls_groups = g_app.tls_groups;
            o->tls13_ciphers = g_app.tls13_ciphers;
            o->tls_key_shares = g_app.tls_key_shares;
            o->tls_sigalgs = g_app.tls_sigalgs;
            o->tls_cert_compression = g_app.tls_cert_compression;
            o->tls_alps = g_app.tls_alps;
            o->tls_trust_anchors = g_app.tls_trust_anchors;
            o->tls_server_padding = g_app.tls_server_padding;
            o->handshake_via = g_app.handshake_via;
            o->nat64 = g_app.nat64;
            // The engine probes pluggable transports in this folder, so it has
            // to exist before the session starts: the engine silently falls
            // back to the system temp dir when it does not.
            if (g_app.engine_config_dir[0]) {
                o->engine_config_dir = resolve_data_path(g_app.engine_config_dir);
                make_dir(o->engine_config_dir, true);
            }
            o->c = g_app.to_config();
            o->routes_inline = o->c.routing.rules_inline ? o->c.routing.rules_inline : "";
            // These three still point at g_app's own mutable buffers after
            // to_config(); the settings page can rewrite them while the worker
            // is starting, so the worker gets its own copies beside the rest.
            o->dns_server = g_app.dns_server_built;
            o->tor_bridge_lines = g_app.tor_bridge_lines;
            o->psiphon_region = g_app.psiphon_region;
#if !defined(FCAE_IOS)
            o->app_routing = PlatformAppRouting::connection_policy();
#endif
            // to_config() built the JSON (with the server-entry fields
            // merged in) into a g_app buffer; snapshot it, and read the
            // embedded server entry list, so fcae_start only ever sees
            // pointers owned by this worker.
            o->psi_json = g_app.psiphon_config_json_built;
            {
                // Auto-load psiphon_servers.txt
                // from the data folder when it exists and has
                // content: the drop-in bundled-entries slot. Put entries
                // you are ENTITLED to distribute there (your own servers
                // or Psiphon-Labs provisioning) — never entries extracted
                // from other clients; redistributing the Psiphon
                // network's server addresses unprovisioned is what gets
                // repositories taken down.
                std::string bundled = join_path(data_dir(), "psiphon_servers.txt");
                if (FILE* f = open_cfg(bundled, "rb")) {
                    char chunk[16384];
                    size_t n;
                    while ((n = fread(chunk, 1, sizeof(chunk), f)) > 0)
                        o->psi_embedded.append(chunk, n);
                    fclose(f);
                    if (!o->psi_embedded.empty()) {
                        g_app.add_log(3, ("[ui] psiphon embedded server list: " +
                                          std::to_string(o->psi_embedded.size()) +
                                          " bytes from " + bundled).c_str());
                    }
                }
                if (o->psi_embedded.empty()) {
                    g_app.add_log(3,
                        "[ui] psiphon has no embedded server entries; the core will "
                        "fall back to its built-in legacy public remote server list");
                }
            }
            o->c.obfuscation.noize_profile = o->noize.c_str();
            o->c.force_peer                = o->peer.empty() ? nullptr : o->peer.c_str();
            o->c.config_path               = o->path.c_str();
            o->c.data_dir                  = o->root.c_str();
            o->c.firefox.account_id         = o->firefox_account.empty() ? nullptr : o->firefox_account.c_str();
            o->c.firefox.location           = o->firefox_location.empty() ? nullptr : o->firefox_location.c_str();
            o->c.firefox.server             = o->firefox_server.empty() ? nullptr : o->firefox_server.c_str();
            o->c.dns.sni                   = o->sni.empty() ? nullptr : o->sni.c_str();
            o->c.zero_trust.team_name      = o->team.empty() ? nullptr : o->team.c_str();
            o->c.zero_trust.access_token   = o->token.empty() ? nullptr : o->token.c_str();
            o->c.zero_trust.access_email   = o->email.empty() ? nullptr : o->email.c_str();
            o->c.routing.rules_inline      = o->routes_inline.empty() ? nullptr : o->routes_inline.c_str();
            o->c.dns.server                = o->dns_server.empty() ? nullptr : o->dns_server.c_str();
            o->c.tor.bridge_lines          = o->tor_bridge_lines.empty() ? nullptr : o->tor_bridge_lines.c_str();
            o->c.psiphon.egress_region     = o->psiphon_region.empty() ? nullptr : o->psiphon_region.c_str();
            o->c.aether.ech_dns            = o->ech_dns.empty() ? nullptr : o->ech_dns.c_str();
            o->c.aether.ech_domain         = o->ech_domain.empty() ? nullptr : o->ech_domain.c_str();
            o->c.aether.gool_inner         = o->gool_inner.empty() ? nullptr : o->gool_inner.c_str();
            o->c.aether.tls_ciphers        = o->tls_ciphers.empty() ? nullptr : o->tls_ciphers.c_str();
            o->c.aether.api_address        = o->api_address.empty() ? nullptr : o->api_address.c_str();
            o->c.aether.api_host           = o->api_host.empty() ? nullptr : o->api_host.c_str();
            o->c.aether.api_sni            = o->api_sni.empty() ? nullptr : o->api_sni.c_str();
            o->c.aether.exit_loc           = o->exit_loc.empty() ? nullptr : o->exit_loc.c_str();
            o->c.dns.tls_groups            = o->tls_groups.empty() ? nullptr : o->tls_groups.c_str();
            o->c.aether.tls13_ciphers      = o->tls13_ciphers.empty() ? nullptr : o->tls13_ciphers.c_str();
            o->c.aether.tls_key_shares     = o->tls_key_shares.empty() ? nullptr : o->tls_key_shares.c_str();
            o->c.aether.tls_sigalgs        = o->tls_sigalgs.empty() ? nullptr : o->tls_sigalgs.c_str();
            o->c.aether.tls_cert_compression = o->tls_cert_compression.empty() ? nullptr : o->tls_cert_compression.c_str();
            o->c.aether.tls_alps           = o->tls_alps.empty() ? nullptr : o->tls_alps.c_str();
            o->c.aether.tls_trust_anchors  = o->tls_trust_anchors.empty() ? nullptr : o->tls_trust_anchors.c_str();
            o->c.aether.tls_server_padding = o->tls_server_padding.empty() ? nullptr : o->tls_server_padding.c_str();
            o->c.aether.handshake_via     = o->handshake_via.empty() ? nullptr : o->handshake_via.c_str();
            o->c.aether.nat64             = o->nat64.empty() ? nullptr : o->nat64.c_str();
            o->c.aether.config_dir        = o->engine_config_dir.empty() ? nullptr : o->engine_config_dir.c_str();
            o->c.aether.insecure          = g_app.aether_insecure;
            o->c.psiphon.config_json          = o->psi_json.c_str();
            o->c.psiphon.data_root_dir        = o->psi_dir.empty() ? nullptr : o->psi_dir.c_str();
            o->c.upstream_proxy               = o->upstream.empty() ? nullptr : o->upstream.c_str();
            o->c.psiphon.embedded_server_list =
                o->psi_embedded.empty() ? nullptr : o->psi_embedded.c_str();
            o->core_library = g_app.core_library_built;
            o->core_ref = g_app.core_ref_built;
            o->chain_refs = g_app.chain_core_refs_built;
            o->chain_hops = g_app.chain_hops_built;
            o->c.core.library = o->core_library.empty() ? nullptr : o->core_library.c_str();
            o->c.core.config_ref = o->core_ref.empty() ? nullptr : o->core_ref.c_str();
            {
                // Re-point each saved-config hop at the snapshot's own copy
                // of its reference, in the order they were built.
                size_t ref = 0;
                for (FcaeChainHop& hop : o->chain_hops) {
                    hop.config_ref = hop.config_ref && ref < o->chain_refs.size()
                        ? o->chain_refs[ref++].c_str() : nullptr;
                }
            }
            o->c.chain.hops = o->chain_hops.empty() ? nullptr : o->chain_hops.data();
            auto* raw = o.release(); // transfer ownership to the thread
            std::thread([raw] {
                // Wrap in a unique_ptr again so the custom deleter
                // fires on scope exit (even if fcae_start throws).
                std::unique_ptr<Owned, void(*)(Owned*)> guard(
                    raw, [](Owned* p) {
                        g_app.start_busy.store(false);
                        delete p;
                    }
                );
                // Every failure mode now has a specific, user-facing
                // reason instead of a bare false.
#if defined(FCAE_IOS)
                const auto start_status = fcae_start(&guard->c);
#else
                const auto start_status = fcae_start_with_app_routing(&guard->c, guard->app_routing.c_str());
#endif
                if (start_status != FCAE_OK) {
                    const char* error = fcae_last_error();
                    const std::string detail = error && error[0] ? error : "The connection could not be started.";
                    g_app.add_log(FCAE_LOG_ERROR, detail.c_str());
                    ui_post_connection_error(detail.c_str());
                }
            }).detach();
        }
#endif
}

// Runs on the UI thread. Failed attempts are drained before the worker hands
// a winner back. A changed configuration or cancellation rejects the winner.
static void ui_auto_route_tick() {
    auto& state = auto_route_state();
    if (!state.active.load()) return;
    const int result = state.result.load();
    if (result == -2) return;
    const bool cancelled = state.cancel.load() || result == -3;
    state.active.store(false);
    g_app.start_busy.store(false);
    if (cancelled) {
#if !defined(ANDROID) && !defined(FCAE_IOS)
        // Establish the engine stop barrier before another Connect can run;
        // a detached late stop could otherwise kill the next session.
        fcae_stop();
#endif
        g_app.add_log(FCAE_LOG_INFO, "[auto] Cancelled");
    } else if (result < 0) {
        ui_post_connection_error("Auto could not find a route that passed the connection check.");
    } else if (!g_app.auto_route || state.signature != config_signature(false)) {
#if !defined(ANDROID) && !defined(FCAE_IOS)
        fcae_stop_begin();
        fcae_stop();
#endif
        ui_post_connection_error("Settings changed while Auto was testing. Connect again to test the new route.");
    } else {
        apply_transport(result);
#if defined(ANDROID) || defined(FCAE_IOS)
        // Mobile VPN services own the TUN lifecycle; the checked proxy cannot
        // be transferred into that process, so it has to start the winner.
        g_app.add_log(FCAE_LOG_INFO, "[auto] Route passed; starting the selected session");
        ui_toggle_connection(ui_now_seconds());
#else
        // Desktop FFI kept the exact tested route running; no redial.
        g_app.add_log(FCAE_LOG_INFO, "[auto] Retained the first route that passed");
#endif
        g_app.auto_route = true;
        save_config(true);
    }
    ui_request_redraw();
}

static void settings_section_title(const char* title, ImU32 dot_col = aurora::Mint()) {
    // Aurora group eyebrow: a small glowing dot, then a letter-spaced quiet
    // label. No hairline: the glass sheet below is the group.
    const ImVec2 pos = ImGui::GetCursorScreenPos();
    ImDrawList* const draw = ImGui::GetWindowDrawList();
    const float q = ImGui::GetFontSize() / 22.0f;
    const float size = 10.0f * q;
    const ImVec2 text = aurora_text_size(title, size, true);
    const float dot_r = 2.2f * q;
    const float mid_y = pos.y + std::ceil(text.y * 0.5f);
    const ImVec2 dc(pos.x + 4.0f * q + dot_r, mid_y);
    draw->AddCircleFilled(dc, dot_r * 2.6f, aurora::Alpha(dot_col, 44), 16);
    draw->AddCircleFilled(dc, dot_r, dot_col, 16);
    const float text_x = dc.x + dot_r + 7.0f * q;
    aurora_text(draw, ImVec2(text_x, pos.y), IM_COL32(147, 169, 200, 255), title, size, true);
    ImGui::SetCursorScreenPos(ImVec2(pos.x, pos.y + std::ceil(text.y) + 7.0f * q));
    ImGui::Dummy(ImVec2(0, 0));
}

// Apply a translation and alpha to every draw list in a window subtree once
// the page has been built for this frame. Child scroll views have draw lists
// of their own, so the whole tree is walked: the incoming page can genuinely
// slide and fade instead of being covered by a dark veil.
static void aurora_transform_window_tree(ImGuiWindow* root, float dx, float dy, float alpha) {
    if (!root) return;
    ImGuiContext& g = *GImGui;
    for (int wi = 0; wi < g.Windows.Size; ++wi) {
        ImGuiWindow* w = g.Windows[wi];
        if (!w || !w->Active || !w->DrawList) continue;
        bool mine = false;
        for (ImGuiWindow* p = w; p; p = p->ParentWindow) {
            if (p == root) { mine = true; break; }
        }
        if (!mine) continue;
        ImDrawList* dl = w->DrawList;
        const int n = dl->VtxBuffer.Size;
        if (n <= 0) continue;
        const ImU32 a255 = (ImU32)std::lround(std::clamp(alpha, 0.0f, 1.0f) * 255.0f);
        for (int i = 0; i < n; ++i) {
            ImDrawVert& v = dl->VtxBuffer[i];
            v.pos.x += dx;
            v.pos.y += dy;
            const ImU32 a = (v.col >> IM_COL32_A_SHIFT) & 0xFFu;
            const ImU32 na = (a * a255 + 127u) / 255u;
            v.col = (v.col & ~IM_COL32_A_MASK) | (na << IM_COL32_A_SHIFT);
        }
        fcae_dialog_detail::transform_draw_list_clips(dl, ImVec2(0.0f, 0.0f), 1.0f, dx, dy);
    }
}

// Page heading: a bold title with a quiet caption beside it (the current
// section on Settings, the live line count on Logs).
// A horizontal rail of pill chips (Settings sections, Logs levels). The labels
// shrink slightly when the rail is narrower than the row so every chip stays
// on screen without scrolling.
static bool aurora_chip_rail(const char* const* items, int count, int* selected,
                             float x, float width, float q, const int* counts = nullptr) {
    // Larger, easier-to-hit row switcher: 34-unit chips with a 13-unit bold
    // label and generous padding. On a narrow rail the label, padding and gap
    // step down together so every chip still fits without scrolling. One mint
    // indicator slides between chips with a fixed-duration ease; nothing else
    // changes size or position, so the row never flinches on a switch.
    const float h = 34.0f * q;
    const float fs_base = 13.0f * q;
    const float pad_base = 15.0f * q;
    const float gap_base = 6.0f * q;
    const ImVec2 base = ImGui::GetCursorScreenPos();
    ImDrawList* const draw = ImGui::GetWindowDrawList();
    if (count > 8) count = 8;
    char labels[8][64];
    const char* shown[8] = {};
    for (int i = 0; i < count; ++i) {
        if (counts) snprintf(labels[i], sizeof(labels[i]), "%s %d", items[i], counts[i]);
        else snprintf(labels[i], sizeof(labels[i]), "%s", items[i]);
        shown[i] = labels[i];
    }
    auto measure_all = [&](float size, float pad, float gap) {
        float t = 0.0f;
        for (int i = 0; i < count; ++i)
            t += aurora_text_size(shown[i], size, true).x + pad * 2.0f + (i ? gap : 0.0f);
        return t;
    };
    float fs = fs_base, pad = pad_base, gap = gap_base;
    float full_w = measure_all(fs, pad, gap);
    if (full_w > width && full_w > 0.0f) {
        const float k = width / full_w;
        fs = std::max(10.0f * q, fs_base * k);
        pad = std::max(9.0f * q, pad_base * k);
        gap = std::max(4.0f * q, gap_base * k);
        const float fitted_w = measure_all(fs, pad, gap);
        if (fitted_w > width) fs = std::max(8.0f * q, fs * width / fitted_w);
        const float corrected_w = measure_all(fs, pad, gap);
        if (corrected_w > width) fs = fs * width / corrected_w;
    }
    float rect_x[8] = {}, rect_w[8] = {};
    ImVec2 text_sz[8];
    {
        float xcur = base.x;
        for (int i = 0; i < count; ++i) {
            const ImVec2 ts = aurora_text_size(shown[i], fs, true);
            text_sz[i] = ts;
            rect_x[i] = xcur;
            rect_w[i] = ts.x + pad * 2.0f;
            xcur += rect_w[i] + gap;
        }
    }
    // The rail ID comes from the selected-state address: Settings and Logs each
    // own one static variable, so their indicators animate independently.
    const ImGuiID rail_id = ImGui::GetID((const void*)selected);
    ImGuiStorage* const store = ImGui::GetStateStorage();
    const ImGuiID kFromX = rail_id ^ 0x3C6EF372u;
    const ImGuiID kFromW = rail_id ^ 0xA54FF53Au;
    const ImGuiID kToX   = rail_id ^ 0x510E527Fu;
    const ImGuiID kToW   = rail_id ^ 0x9B05688Cu;
    const ImGuiID kT     = rail_id ^ 0x1F83D9ABu;
    const ImGuiID kSel   = rail_id ^ 0x5BE0CD19u;

    bool hovered_i[8] = {}, held_i[8] = {}, focused_i[8] = {};
    float hv[8] = {};
    int clicked = -1;
    for (int i = 0; i < count; ++i) {
        ImGui::SetCursorScreenPos(ImVec2(rect_x[i], base.y));
        ImGui::PushID(i);
        const ImGuiID seed = ImGui::GetID("##chip");
        const bool pressed = ImGui::InvisibleButton("##chip_btn", ImVec2(rect_w[i], h), ImGuiButtonFlags_EnableNav);
        hovered_i[i] = ImGui::IsItemHovered();
        held_i[i] = ImGui::IsItemActive();
        focused_i[i] = ImGui::IsItemFocused() && ImGui::GetIO().NavVisible;
        if (pressed && selected && *selected != i) clicked = i;
        if (hovered_i[i]) ImGui::SetMouseCursor(ImGuiMouseCursor_Hand);
        ImGui::PopID();
        hv[i] = aurora_ease(seed ^ 0x6C8E9CF5u, (hovered_i[i] || held_i[i]) ? 1.0f : 0.0f, 17.0f);
    }
    if (clicked >= 0) *selected = clicked;
    const int sel = selected ? std::clamp(*selected, 0, std::max(0, count - 1)) : 0;
    // Indicator state: interpolate from the previous pill rect to the new
    // chip's rect. A click mid-slide retargets from the currently drawn rect,
    // avoiding jumps; animations off snaps straight to the target.
    float from_x = store->GetFloat(kFromX, rect_x[sel]);
    float from_w = store->GetFloat(kFromW, rect_w[sel]);
    float to_x = store->GetFloat(kToX, rect_x[sel]);
    float to_w = store->GetFloat(kToW, rect_w[sel]);
    float t = store->GetFloat(kT, 1.0f);
    int stored_sel = (int)std::lround(store->GetFloat(kSel, (float)sel));
    auto ease_at = [](float u) {
        const float c = std::clamp(u, 0.0f, 1.0f);
        return c * c * (3.0f - 2.0f * c);
    };
    // The current drawn rect is the hand-off point for a new move. A chip's
    // rect can also change without a selection change (log counts change the
    // label widths), so a settled indicator retargets smoothly instead of
    // sitting at the old width or jumping to the new one.
    const float prev_e = ease_at(t);
    const float drawn_x = from_x + (to_x - from_x) * prev_e;
    const float drawn_w = from_w + (to_w - from_w) * prev_e;
    const bool target_moved = std::fabs(rect_x[sel] - to_x) > 0.5f
        || std::fabs(rect_w[sel] - to_w) > 0.5f;
    if (!fcae_paint::AnimationsEnabled()) {
        from_x = to_x = rect_x[sel];
        from_w = to_w = rect_w[sel];
        t = 1.0f;
        stored_sel = sel;
    } else if (stored_sel != sel || (t >= 1.0f && target_moved)) {
        from_x = drawn_x;
        from_w = drawn_w;
        to_x = rect_x[sel];
        to_w = rect_w[sel];
        t = 0.0f;
        stored_sel = sel;
        ui_request_redraw();
    } else if (t < 1.0f) {
        // Mid-flight target change (a count ticked while moving): keep the
        // current from-rect and progress, only update the destination.
        const float dt = std::clamp(ImGui::GetIO().DeltaTime, 0.0f, 0.1f);
        to_x = rect_x[sel];
        to_w = rect_w[sel];
        t = std::min(1.0f, t + dt / 0.22f);
        ui_request_redraw();
    }
    const float e = ease_at(t);
    const float cur_x = from_x + (to_x - from_x) * e;
    const float cur_w = from_w + (to_w - from_w) * e;
    store->SetFloat(kFromX, from_x);
    store->SetFloat(kFromW, from_w);
    store->SetFloat(kToX, to_x);
    store->SetFloat(kToW, to_w);
    store->SetFloat(kT, t);
    store->SetFloat(kSel, (float)sel);

    // Inactive chips first, then the sliding mint pill, then all labels.
    const float r = h * 0.5f;
    for (int i = 0; i < count; ++i) {
        const ImVec2 pmin(rect_x[i], base.y), pmax(rect_x[i] + rect_w[i], base.y + h);
        const int idle_a = (int)std::lround(14.0f + 16.0f * hv[i] + (held_i[i] ? 6.0f : 0.0f));
        draw->AddRectFilled(pmin, pmax, IM_COL32(255, 255, 255, idle_a), r);
        draw->AddRect(pmin, pmax,
                      IM_COL32(255, 255, 255, (int)std::lround(26.0f + 22.0f * hv[i])), r, 0, 1.0f);
    }
    const ImVec2 ip_min(cur_x, base.y), ip_max(cur_x + cur_w, base.y + h);
    draw->AddRectFilled(ImVec2(ip_min.x + 2.0f * q, ip_min.y + 2.0f * q),
                        ImVec2(ip_max.x - 2.0f * q, ip_max.y + 2.0f * q),
                        IM_COL32(94, 234, 212, 22), r);
    draw->AddRectFilled(ip_min, ip_max, IM_COL32(94, 234, 212, 44), r);
    draw->AddRectFilled(ip_min, ImVec2(ip_max.x, ip_min.y + h * 0.55f),
                        IM_COL32(125, 211, 252, 28), r, ImDrawFlags_RoundCornersTop);
    draw->AddRect(ip_min, ip_max, IM_COL32(94, 234, 212, 112), r, 0, 1.0f);
    if (ip_max.x - ip_min.x > 24.0f)
        draw->AddRectFilled(ImVec2(ip_min.x + r, ip_min.y + 1.2f * q),
                            ImVec2(ip_max.x - r, ip_min.y + 2.0f * q),
                            IM_COL32(255, 255, 255, 70));
    for (int i = 0; i < count; ++i) {
        const ImVec2 pmin(rect_x[i], base.y), pmax(rect_x[i] + rect_w[i], base.y + h);
        const float ov = std::max(0.0f, std::min(pmax.x, ip_max.x) - std::max(pmin.x, ip_min.x));
        const float cover = rect_w[i] > 0.0f ? std::clamp(ov / rect_w[i], 0.0f, 1.0f) : 0.0f;
        const ImU32 ink = aurora::Mix(
            aurora::Mix(aurora::Ink2(), aurora::Ink(), hv[i]),
            IM_COL32(239, 255, 251, 255), cover);
        aurora_text(draw, ImVec2(std::floor(rect_x[i] + (rect_w[i] - text_sz[i].x) * 0.5f),
                                 std::floor(base.y + (h - text_sz[i].y) * 0.5f)),
                    ink, shown[i], fs, true);
        if (focused_i[i])
            draw->AddRect(ImVec2(pmin.x - 2.0f, pmin.y - 2.0f), ImVec2(pmax.x + 2.0f, pmax.y + 2.0f),
                          IM_COL32(173, 220, 255, 210), r + 2.0f, 0, 1.2f);
    }
    if (clicked >= 0) ui_request_redraw();
    ImGui::SetCursorScreenPos(ImVec2(base.x, base.y + h + 9.0f * q));
    ImGui::Dummy(ImVec2(0, 0));
    return h + 9.0f * q;
}

void render_ui() {
    fcae_dialog_detail::begin_frame();
    if (ui_runtime_ready()) ui_sync_core_test_results();
    const ImGuiIO& io = ImGui::GetIO();
    const float q = ImGui::GetFontSize() / 22.0f;
    const bool narrow = io.DisplaySize.x < 720.0f * q;

    ImGui::SetNextWindowPos(ImVec2(0, 0), ImGuiCond_Always);
    ImGui::SetNextWindowSize(io.DisplaySize, ImGuiCond_Always);
    ImGui::PushStyleVar(ImGuiStyleVar_WindowPadding, ImVec2(narrow ? 12.0f : 20.0f, io.DisplaySize.y < 500.0f ? 10.0f : (narrow ? 18.0f : 20.0f)));
    ImGui::PushStyleVar(ImGuiStyleVar_WindowRounding, 0.0f);
    ImGui::Begin("##FCAE", nullptr,
        ImGuiWindowFlags_NoTitleBar | ImGuiWindowFlags_NoResize |
        ImGuiWindowFlags_NoMove     | ImGuiWindowFlags_NoCollapse |
        ImGuiWindowFlags_NoBringToFrontOnFocus | ImGuiWindowFlags_HorizontalScrollbar);

    // Throttle telemetry FFI (~4 Hz while live, 1 Hz when idle) — the same
    // poll the render gate (ui_should_render) uses, so it never double-polls.
    const double now = ui_now_seconds();
    ui_poll_telemetry(now);
    const FcaeTelemetry& telem = g_app.telem;

    FcaeState cur = (FcaeState)telem.state;
    bool connected  = (cur == FCAE_STATE_CONNECTED || cur == FCAE_STATE_RECONNECTING);
    bool busy       = (cur == FCAE_STATE_PROVISIONING || cur == FCAE_STATE_SCANNING
                       || cur == FCAE_STATE_CONNECTING || cur == FCAE_STATE_RECONNECTING)
                      || g_app.start_busy.load();
    bool errored    = (cur == FCAE_STATE_ERROR);
    // Until the runtime reports Ready the window paints these fields as
    // defaults; the state label and the engine-dependent buttons say so
    // instead of pretending we're already connected (or usable).
    const bool startup = (s_runtime_init.load(std::memory_order_acquire) != RuntimeInitState::Ready);

    // Mark the moment a session first shows as connected, whether the engine
    // reports an age or not.
    if (connected && s_session_marked_at <= 0.0)
        s_session_marked_at = now;
    else if (!connected && !busy)
        s_session_marked_at = -1.0;

    {
        ImGui::PushStyleVar(ImGuiStyleVar_FrameRounding, 8.0f);
        ImGui::PushStyleVar(ImGuiStyleVar_FramePadding, ImVec2(14, 10));

        UpdatePillState pill = poll_update_pill();
        const ImVec2 header_origin = ImGui::GetCursorScreenPos();
        const float header_width = ImGui::GetContentRegionAvail().x;
        // The Aurora page is capped at a 1040-unit artboard and centred, so
        // wide desktop windows keep the same balance as the design board.
        const float art_w = std::min(header_width, 1040.0f * q);
        const float header_x = header_origin.x + (header_width - art_w) * 0.5f;
        const float row_h = 40.0f * q;
        const float mark_size = 36.0f * q;
        const float about_size = 30.0f * q;
        const float pill_w = update_pill_width(pill, q);
        const float pill_h = update_pill_height(q);
        char build_text[128];
        snprintf(build_text, sizeof(build_text), "%s \xC2\xB7 %s", fcae_display_version(),
                 build_is_prerelease() ? "pre-release" : "release");
        ImDrawList* header_draw = ImGui::GetWindowDrawList();

        // The title row sits straight on the wallpaper: no capsule behind the
        // brand. The app's own mark is kept as the real icon.
        const float mark_y = std::floor(header_origin.y + (row_h - mark_size) * 0.5f);
        const ImTextureID logo = ui_logo_texture();
        if (logo) {
            header_draw->AddImage(logo, ImVec2(header_x, mark_y),
                                  ImVec2(header_x + mark_size, mark_y + mark_size));
        } else {
            header_draw->AddRectFilled(ImVec2(header_x, mark_y),
                                       ImVec2(header_x + mark_size, mark_y + mark_size),
                                       IM_COL32(103, 232, 249, 255), 11.0f * q);
            aurora_text(header_draw, ImVec2(header_x + mark_size * 0.30f, mark_y + mark_size * 0.12f),
                        IM_COL32(6, 16, 28, 255), "F", 18.0f * q, true);
        }
        const float brand_x = header_x + mark_size + 9.0f * q;
        const float title_size = 20.0f * q;
        const float sub_size = 11.0f * q;
        const ImVec2 title_box = aurora_text_size("FCAE VPN", title_size, true);
        const ImVec2 sub_box = aurora_text_size(build_text, sub_size);
        const float brand_total = title_box.y + 1.0f * q + sub_box.y;
        const float brand_top = std::floor(header_origin.y + (row_h - brand_total) * 0.5f);
        aurora_text(header_draw, ImVec2(brand_x, brand_top), aurora::Ink(), "FCAE VPN", title_size, true);
        aurora_text(header_draw, ImVec2(brand_x, brand_top + title_box.y + 1.0f * q),
                    build_is_prerelease() ? aurora::AmberHi() : aurora::Ink2(), build_text, sub_size);

        const float about_x = header_x + art_w - about_size;
        ImGui::SetCursorScreenPos(ImVec2(about_x - 6.0f * q - pill_w,
                                         std::floor(header_origin.y + (row_h - pill_h) * 0.5f)));
        draw_update_pill(pill, q);
        ImGui::SetCursorScreenPos(ImVec2(about_x, std::floor(header_origin.y + (row_h - about_size) * 0.5f)));
        if (round_icon_button("##about_btn", UiIcon::Info, false, "About FCAE VPN", about_size))
            s_about_popup_open = true;
        fcae_paint::BackdropTint() = 0;
        ImGui::SetCursorScreenPos(ImVec2(header_origin.x, header_origin.y + row_h +
                                 (io.DisplaySize.y < 500.0f ? 4.0f * q : 10.0f * q)));

        {
            if (s_update_popup_open) {
                ImGui::OpenPopup("##update_popup");
                s_update_popup_open = false;
            }
            if (fcae_dialog_sheet("##update_popup", ImVec2(520.0f, 0.0f))) {
                ImGui::Text("Update Available");
                ImGui::Spacing();
                ImGui::Text("Current: %s  (%s)", fcae_display_version(),
                            build_is_prerelease() ? "pre-release" : "release");
                ImGui::Text("Latest:  %s", s_update_latest);
                if (s_update_date[0]) {
                    ImGui::Text("Date: %s", s_update_date);
                }
                ImGui::Spacing();
                if (s_update_notes[0]) {
                    ImGui::Text("Notes:");
                    UiText::TextWrapped("%s", s_update_notes);
                }
                ImGui::Spacing();
                if (s_update_dl_url[0]) {
                    const std::string url = s_update_dl_url;
                    const bool looks_safe = update_download_url_is_safe(url.c_str());
                    if (looks_safe) {
                        ImGui::Text("Download:");
                        // Give a long release URL its own full-width lines.
                        bool hovered = false;
                        if (UiText::TextLinkWrapped(url.c_str(), &hovered))
                            open_link(url.c_str());
                        if (hovered) UiText::Tooltip("%s", url.c_str());
                    } else {
                        ImGui::TextWrapped("Download: %s", s_update_dl_url);
                    }
                    ImGui::Spacing();
                    if (fcae::Button("Open")) {
                        if (!looks_safe)
                            g_app.add_log(FCAE_LOG_WARN,
                                "[ui] refusing to open an update URL that is not one of this app's releases");
                        else
                            open_link(url.c_str());
                    }
                }
                ImGui::SameLine();
                if (fcae::Button("Close"))
                    ImGui::CloseCurrentPopup();
                ImGui::EndPopup();
            }

            if (s_update_decode_popup_open) {
                ImGui::OpenPopup("##update_decode_popup");
                s_update_decode_popup_open = false;
            }
            // Prose dialog: the release notes wrap, so a fixed readable width
            // is right here. 600 leaves the raw-response box the room 560 gave
            // it under the old outer padding.
            if (fcae_dialog("##update_decode_popup", ImVec2(600.0f, 0.0f))) {
                ImGui::TextColored(ImVec4(0.95f, 0.3f, 0.3f, 1.0f), "JSON DECODING FAILED");
                ImGui::Spacing();
                ImGui::TextWrapped("The update manifest could not be decoded, so no version could be compared.");
                static const char kPrefix[] = "Update check failed: ";
                const char* detail = s_update_status;
                if (strncmp(detail, kPrefix, sizeof(kPrefix) - 1) == 0) detail += sizeof(kPrefix) - 1;
                UiText::TextWrapped("%s", detail);
                ImGui::Spacing();
                ImGui::Text("Raw response:");
                if (s_update_raw_body[0]) {
                    UiText::InputTextMultiline("##update_raw_body", s_update_raw_body,
                        sizeof(s_update_raw_body), ImVec2(-FLT_MIN, 220), ImGuiInputTextFlags_ReadOnly);
                } else {
                    ImGui::TextDisabled("(empty body)");
                }
                ImGui::Spacing();
                if (fcae::Button("Copy"))
                    ImGui::SetClipboardText(s_update_raw_body);
                ImGui::SameLine();
                if (fcae::Button("Close"))
                    ImGui::CloseCurrentPopup();
                ImGui::EndPopup();
            }

            if (s_update_error_popup_open) {
                ImGui::OpenPopup("##update_error_popup");
                s_update_error_popup_open = false;
            }
            // Prose dialog: see above.
            if (fcae_dialog_sheet("##update_error_popup", ImVec2(460.0f, 0.0f))) {
                ImGui::TextColored(ImVec4(0.95f, 0.3f, 0.3f, 1.0f), "Update Check Failed");
                ImGui::Spacing();
                UiText::TextWrapped("%s", s_update_status[0]
                    ? s_update_status : "The update check could not be completed.");
                ImGui::Spacing();
                if (fcae::Button("Retry")) {
                    ImGui::CloseCurrentPopup();
                    ui_update_check_async(g_app.check_prereleases);
                    s_update_checked = false;
                    s_update_available = false;
                    s_check_start_time = std::chrono::steady_clock::now();
                    s_update_result_signature.clear();
                    // Retry is a check somebody asked for. Available and a new
                    // failure open their dialog; a Latest answer stays on the pill.
                    s_update_check_requested = true;
                }
                ImGui::SameLine();
                if (fcae::Button("Close"))
                    ImGui::CloseCurrentPopup();
                ImGui::EndPopup();
            }

        }


        // Connection errors remain visible until acknowledged, on every page.
        if (ui_connection_error_pending() && !ImGui::IsPopupOpen("##connection_error"))
            ImGui::OpenPopup("##connection_error");
        // The rose-tinted surface and border colour a failed connection has
        // always had; fcae_dialog shapes it into a card on desktop and a
        // full-screen sheet on a phone.
        ImGui::PushStyleColor(ImGuiCol_PopupBg, ImVec4(0.075f, 0.065f, 0.09f, 1.0f));
        ImGui::PushStyleColor(ImGuiCol_Border, ImVec4(0.63f, 0.29f, 0.33f, 1.0f));
        if (fcae_dialog_sheet("##connection_error", ImVec2(460.0f, 0.0f))) {
            // The other frontend may have acknowledged it while ImGui was idle.
            if (!ui_connection_error_pending()) ImGui::CloseCurrentPopup();
            ImGui::TextColored(ImVec4(1.0f, 0.42f, 0.42f, 1.0f), "Connection error");
            ImGui::Spacing();
            ImGui::TextWrapped("The connection encountered a problem.");
            ImGui::Spacing();
            const float available_width = std::max(1.0f, ImGui::GetContentRegionAvail().x);
            const float text_height = ImGui::CalcTextSize(ui_connection_error_message(), nullptr, false, available_width).y;
            const float detail_limit = std::max(ImGui::GetTextLineHeight(), std::min(160.0f, io.DisplaySize.y * 0.25f));
            const float detail_height = std::clamp(text_height + 2.0f, ImGui::GetTextLineHeight(), detail_limit);
            ImGui::BeginChild("##connection_error_detail", ImVec2(0, detail_height), ImGuiChildFlags_None);
            ImGui::PushStyleColor(ImGuiCol_Text, ImVec4(1.0f, 0.72f, 0.72f, 1.0f));
            UiText::TextWrapped("%s", ui_connection_error_message());
            ImGui::PopStyleColor();
            ImGui::EndChild();
            ImGui::TextDisabled("See Logs for more information.");
            ImGui::Spacing();
            ImGui::PushStyleColor(ImGuiCol_Button, ImVec4(0.45f, 0.20f, 0.24f, 1.0f));
            ImGui::PushStyleColor(ImGuiCol_ButtonHovered, ImVec4(0.57f, 0.26f, 0.31f, 1.0f));
            ImGui::PushStyleColor(ImGuiCol_ButtonActive, ImVec4(0.68f, 0.32f, 0.36f, 1.0f));
            if (fcae::Button("Close", ImVec2(std::min(100.0f, ImGui::GetContentRegionAvail().x), 0))) {
                ui_dismiss_connection_error();
                ImGui::CloseCurrentPopup();
            }
            ImGui::PopStyleColor(3);
            ImGui::EndPopup();
        }
        ImGui::PopStyleColor(2);



        // (The update button lives on the Home page's metric strip.)


        {
            static bool gram_copied = false;
            if (s_about_popup_open) {
                ImGui::OpenPopup("##about_popup");
                s_about_popup_open = false;
                gram_copied = false;
            }
            if (fcae_dialog("##about_popup",
                    ImVec2(680.0f, ImGui::GetTextLineHeightWithSpacing() * 21.0f), nullptr,
                    ImGuiWindowFlags_NoTitleBar | ImGuiWindowFlags_NoScrollbar)) {
                const float footer_height = ImGui::GetFrameHeightWithSpacing();
                ImGui::PushStyleVar(ImGuiStyleVar_FramePadding, ImVec2(14.0f, 7.0f));
                ImGui::PushStyleColor(ImGuiCol_Text, ImVec4(1, 1, 1, 1));
                ImGui::TextUnformatted("About");
                ImGui::Spacing();
                if (ImGui::BeginChild("##about_content", ImVec2(0, -footer_height))) {
                    auto link = [](const char* label, const char* url) {
                        bool hovered = false;
                        if (UiText::TextLinkWrapped(label, &hovered)) open_link(url);
                        if (hovered) UiText::Tooltip("%s", url);
                    };
                    auto inline_link = [&](const char* prefix, const char* label, const char* url) {
                        ImGui::TextWrapped("%s", prefix);
                        const float width = ImGui::CalcTextSize(label).x;
                        const float right = ImGui::GetWindowPos().x + ImGui::GetWindowContentRegionMax().x;
                        if (ImGui::GetItemRectMax().x + ImGui::GetStyle().ItemSpacing.x + width <= right)
                            ImGui::SameLine();
                        link(label, url);
                    };
                    auto colored_button = [](const char* label, const ImVec4& color, const ImVec2& size) {
                        ImGui::PushStyleColor(ImGuiCol_Button, color);
                        ImGui::PushStyleColor(ImGuiCol_ButtonHovered, ImVec4(
                            std::min(color.x + 0.08f, 1.0f), std::min(color.y + 0.08f, 1.0f),
                            std::min(color.z + 0.08f, 1.0f), 1.0f));
                        ImGui::PushStyleColor(ImGuiCol_ButtonActive,
                            ImVec4(color.x * 0.8f, color.y * 0.8f, color.z * 0.8f, 1.0f));
                        const bool pressed = fcae::Button(label, size);
                        ImGui::PopStyleColor(3);
                        return pressed;
                    };
                    ImGui::TextUnformatted("FCAE VPN");
                    ImGui::TextColored(build_is_prerelease()
                        ? ImVec4(240 / 255.0f, 180 / 255.0f, 41 / 255.0f, 1.0f)
                        : ImVec4(138 / 255.0f, 147 / 255.0f, 166 / 255.0f, 1.0f),
                        "%s  |  %s", fcae_display_version(),
                        build_is_prerelease() ? "pre-release" : "release");
                    ImGui::Spacing();
                    for (const CommunityLink& community : kCommunityLinks) {
                        ImGui::PushID(community.url);
                        inline_link(community.label, community.shown, community.url);
                        ImGui::PopID();
                    }
                    ImGui::Spacing();
                    inline_link(build_is_prerelease() ? "Pre-released under the" : "Released under the",
                                "LICENSE", kLinkLicense.c_str());
                    inline_link("Credits are listed in the", "GitHub repository", kLinkCredits.c_str());
                    ImGui::Spacing();
                    ImGui::Spacing();
                    const float gap = 8.0f;
                    const float button_width = std::max(1.0f, (ImGui::GetContentRegionAvail().x - gap) * 0.5f);
                    const float min_button_width = std::max(ImGui::CalcTextSize("Telegram").x,
                        ImGui::CalcTextSize("GitHub").x) + ImGui::GetStyle().FramePadding.x * 2.0f;
                    const bool button_row = button_width >= min_button_width;
                    const ImVec2 button_size(button_row ? button_width : -1.0f, 0);
                    if (colored_button("Telegram##about", ImVec4(34 / 255.0f, 158 / 255.0f, 217 / 255.0f, 1), button_size))
                        open_link(kLinkTelegram);
                    if (button_row) ImGui::SameLine(0, gap);
                    if (colored_button("GitHub##about", ImVec4(52 / 255.0f, 52 / 255.0f, 74 / 255.0f, 1), button_size))
                        open_link(kLinkGithub);
                    ImGui::Spacing();
                    ImGui::Spacing();
                    ImGui::TextWrapped("Support the developer with GRAM (The Open Network):");
                    ImGui::TextWrapped("%s", kGramAddress);
                    if (colored_button("Copy GRAM address", ImVec4(0, 136 / 255.0f, 204 / 255.0f, 1), ImVec2(-1, 0))) {
                        ImGui::SetClipboardText(kGramAddress);
                        gram_copied = true;
                    }
                    if (gram_copied)
                        ImGui::TextColored(ImVec4(0.3f, 0.9f, 0.4f, 1), "GRAM address copied");
                }
                ImGui::EndChild();
                ImGui::PopStyleColor();
                ImGui::PopStyleVar();
                if (fcae::Button("Close")) ImGui::CloseCurrentPopup();
                ImGui::EndPopup();
            }
        }

        ImGui::PopStyleVar(2);
    }

    if (s_connection_info_popup_open) {
        ImGui::OpenPopup("##connection_info_popup");
        s_connection_info_popup_open = false;
    }
    // Sized to the widest line this dialog can show rather than to a fixed 480.
    // Both shapes are represented: the live-core line ("SOCKS5 127.0.0.1:1819 |
    // LAN: 192.168.100.100:1819", the longest case) and the settings fallback.
    float connection_info_w = 480.0f;
    {
        static const char* const kWidest[] = {
            // The live listener lines, which are the structural content of this
            // dialog and must not wrap.
            "    HTTPS 127.0.0.1:65535 | LAN: 255.255.255.255:65535",
            "    SOCKS5 127.0.0.1:65535 | LAN: 255.255.255.255:65535",
            "1_ ROUTE HOP - sing-box",
            // The settings fallback, one endpoint per line.
            "sing-box local: SOCKS5 127.0.0.1:65535",
        };
        connection_info_w = dialog_width_for(kWidest,
            (int)(sizeof(kWidest) / sizeof(kWidest[0])), 480.0f).x;
    }
    if (fcae_dialog_sheet("##connection_info_popup", ImVec2(connection_info_w, 0.0f))) {
        // What the live cores are listening on, asked of the cores themselves.
        // The settings hold one port for a session that may run several
        // instances (a chained hop, a native config with more than one
        // inbound), so they are what the popup falls back to, not what it
        // shows when the cores can answer.
        static char live_listeners[4096] = {};
        static uint32_t live_len = 0;
        if (connected) {
            uint32_t needed = fcae_live_listeners(live_listeners, (uint32_t)sizeof(live_listeners));
            live_len = needed < sizeof(live_listeners) ? needed : 0;
            live_listeners[live_len] = '\0';
        } else {
            live_len = 0;
            live_listeners[0] = '\0';
        }
        // `core|position|name|protocol|port|scope;...`, grouped per instance:
        // one header naming the instance and one line per inbound it answers on.
        // The records arrive in route order and `position` counts across every
        // core in it, so a route of several hops reads 1_, 2_, 3_ whatever cores
        // they run. A listener bound to loopback alone offers no LAN address,
        // because a chained hop serves only the hop below it.
        struct LiveListener {
            std::string proto;
            std::string port;
            bool any;
        };
        struct LiveGroup {
            std::string core;
            /// The instance's place in the route, counted across every core the
            /// route runs: the exit is 1, each hop above it the next number.
            std::string position;
            /// The name the session started the instance under.
            std::string label;
            std::vector<LiveListener> lines;
        };
        std::vector<LiveGroup> live_groups;
        for (const char* cursor = live_listeners; *cursor; ) {
            const char* end = strchr(cursor, ';');
            const size_t len = end ? (size_t)(end - cursor) : strlen(cursor);
            const char* bars[5] = {};
            const char* at = cursor;
            for (int slot = 0; slot < 5; ++slot) {
                const size_t room = len - (size_t)(at - cursor);
                const char* bar = (const char*)memchr(at, '|', room);
                if (!bar) break;
                bars[slot] = bar;
                at = bar + 1;
            }
            if (bars[4]) {
                auto field = [&](int index) {
                    const char* start = index == 0 ? cursor : bars[index - 1] + 1;
                    const char* stop = index < 5 ? bars[index] : cursor + len;
                    return std::string(start, (size_t)(stop - start));
                };
                LiveListener listener{field(3), field(4), field(5) == "any"};
                for (auto& c : listener.proto) c = (char)toupper((unsigned char)c);
                // The app calls its own listener SOCKS5 everywhere else, so a
                // core's `socks` inbound is named the same way here.
                if (listener.proto == "SOCKS") listener.proto = "SOCKS5";
                const std::string core = field(0);
                const std::string position = field(1);
                if (live_groups.empty() || live_groups.back().core != core
                        || live_groups.back().position != position) {
                    live_groups.push_back(LiveGroup{core, position, field(2), {}});
                }
                live_groups.back().lines.push_back(std::move(listener));
            }
            if (!end) break;
            cursor = end + 1;
        }

        ImGui::TextUnformatted("Connection info");
        ImGui::Spacing();
        ImGui::PushStyleVar(ImGuiStyleVar_FrameRounding, 6.0f);
        ImGui::PushStyleColor(ImGuiCol_Text, ImVec4(0.25f, 0.85f, 0.45f, 1.0f));
        // The pane is exactly as tall as the rows it printed.
        //
        // This was a flat 190 px, then "ten text lines" when the font doubled --
        // but the content is variable: one endpoint per listener the session
        // actually opened, plus a header and a line per inbound for every live
        // core instance. A count can only be right for one shape of session, and
        // a wrong one either clips the last rows or leaves a gap under them.
        // AutoResizeY makes the pane measure its own content instead: the height
        // follows what was drawn, and the width still fills the dialog.
        const float body_max_height = std::max(ImGui::GetTextLineHeightWithSpacing(),
            modal_size(10000.0f, 10000.0f).y - ImGui::GetCursorPosY()
            - ImGui::GetFrameHeightWithSpacing() - ImGui::GetStyle().WindowPadding.y * 2.0f);
        ImGui::SetNextWindowSizeConstraints(ImVec2(0.0f, 0.0f), ImVec2(FLT_MAX, body_max_height));
        ImGui::BeginChild("##connection_info_body", ImVec2(0, 0),
                          ImGuiChildFlags_Borders | ImGuiChildFlags_AutoResizeY);

        if (connected) {
            const char* lip = telem.lan_ip;
            const bool share = telem.lan_enabled && lip[0] && strcmp(lip, "127.0.0.1") != 0;
            auto endpoint = [&](const char* backend, const char* kind, unsigned port) {
                if (!port) return;
                if (share)
                    ImGui::TextWrapped("%s local: %s 127.0.0.1:%u | %s LAN: %s %s:%u", backend, kind, port, backend, kind, lip, port);
                else
                    ImGui::TextWrapped("%s local: %s 127.0.0.1:%u", backend, kind, port);
            };
            const int final_backend = !g_app.chain_transports.empty()
                ? transport_carrier(g_app.chain_transports.back()) : telem.backend;
            const char* final_name = final_backend == FCAE_BACKEND_URNETWORK ? "URnetwork" : final_backend == FCAE_BACKEND_FIREFOX ? "Firefox"
                : final_backend == FCAE_BACKEND_PSIPHON ? "Psiphon"
                : final_backend == FCAE_BACKEND_SINGBOX ? "sing-box"
                : final_backend == FCAE_BACKEND_XRAY ? "Xray" : final_backend == FCAE_BACKEND_MIHOMO ? "Mihomo" : "Aether";
            // A saved config is named by the user, so show that name.
            const AppState::CoreConfigEntry* final_core =
                g_app.chain_transports.empty() ? g_app.core_config_at(
                    g_app.core_selected >= 0 ? kCoreTransportBase + g_app.core_selected : -1)
                : g_app.core_config_at(g_app.chain_transports.back());
            if (final_core && !final_core->name.empty()) final_name = final_core->name.c_str();
            // Tor answers on its own listeners whenever it is anywhere in the
            // route — the protocol, or any hop of the chain.
            const bool tor_in_route = g_app.protocol == 4
                || std::find(g_app.chain_transports.begin(), g_app.chain_transports.end(), 4)
                       != g_app.chain_transports.end();
            // The core the route ends in answers for itself below, so its
            // settings' single port is never printed *instead* of what the
            // session is actually serving. A hop's listeners are additional:
            // only the exit may stand in for its own settings line.
            const char* exit_core = final_backend == FCAE_BACKEND_XRAY ? "Xray"
                : final_backend == FCAE_BACKEND_SINGBOX ? "sing-box" : final_backend == FCAE_BACKEND_MIHOMO ? "Mihomo" : nullptr;
            // The exit is the last instance of its core that started, so the
            // user's own name for its saved config belongs to the last group.
            size_t exit_group = live_groups.size();
            bool core_reports = false;
            if (exit_core) {
                for (size_t i = 0; i < live_groups.size(); ++i) {
                    if (live_groups[i].core != exit_core) continue;
                    core_reports = true;
                    exit_group = i;
                }
            }
            if (final_backend != FCAE_BACKEND_PSIPHON && !core_reports) {
                if (g_app.protocol != 4 && g_app.listener_socks_enabled())
                    endpoint(final_name, "SOCKS5",
                             g_app.listener_socks_port() ? g_app.listener_socks_port() : g_app.default_listener_socks_port());
                if (g_app.protocol != 4 && g_app.listener_http_enabled())
                    endpoint(final_name, "HTTP", g_app.listener_http_port());
            }
            // Tor listens on ports of its own wherever it sits in the route, so
            // a core that answers for its listeners never speaks for Tor's.
            if (g_app.tor_http_enabled && tor_in_route)
                endpoint("Tor", "HTTP", g_app.tor_http_port);
            if (tor_in_route)
                endpoint("Tor", "SOCKS5", g_app.tor_socks_port ? g_app.tor_socks_port : 1821);
            if (final_backend == FCAE_BACKEND_PSIPHON) {
                endpoint("Psiphon", "SOCKS5", fcae_psiphon_socks_port());
                endpoint("Psiphon", "HTTP", fcae_psiphon_http_port());
            }
            // Every live core instance, in route order: the header is the
            // instance's place in the route and the name the user gave the saved
            // config it runs -- `1_ Home` -- and the protocol is the core's name
            // for the inbound, never a guess made from the settings. The name
            // comes from the session that started the instance, which is what
            // knows which saved config each hop runs.
            for (size_t i = 0; i < live_groups.size(); ++i) {
                const LiveGroup& group = live_groups[i];
                const char* named = (i == exit_group && final_core && !final_core->name.empty())
                    ? final_core->name.c_str() : group.label.c_str();
                if (*named)
                    ImGui::TextWrapped("%s_ %s", group.position.c_str(), UiText::rtl(named));
                else
                    ImGui::TextWrapped("%s_", group.position.c_str());
                for (const LiveListener& line : group.lines) {
                    if (share && line.any)
                        ImGui::TextWrapped("    %s 127.0.0.1:%s | LAN: %s:%s",
                            line.proto.c_str(), line.port.c_str(), lip, line.port.c_str());
                    else
                        ImGui::TextWrapped("    %s 127.0.0.1:%s",
                            line.proto.c_str(), line.port.c_str());
                }
            }
        }
        ImGui::EndChild();
        ImGui::PopStyleColor();
        ImGui::PopStyleVar();
        ImGui::Spacing();
        if (fcae::Button("Close"))
            ImGui::CloseCurrentPopup();
        ImGui::EndPopup();
    }

    // The hairline divides the header from a page that starts straight under
    // it. On Home the action row is what sits there instead, and a line between
    // the row and the numbers below it is a stray line: both are panels, and
    // the gap is the divider, the same as between the strip and the card under
    // it. The space the line took stays, so nothing below moves.
    ImGui::Spacing();

    // Compact icon-and-label navigation: Settings, Home, Logs.
    int& main_page = s_main_page;
    const ImGuiStyle& page_style = ImGui::GetStyle();
    const float nav_height = std::max(68.0f, 74.0f * q);
    const float nav_y = ImGui::GetWindowContentRegionMax().y - nav_height;
    const float page_height = std::max(1.0f, nav_y - ImGui::GetCursorPosY()
                                       - page_style.ItemSpacing.y);
    const bool animations = g_app.ui_animations;
    const ImVec2 page_origin = ImGui::GetCursorScreenPos();
    const float page_width = std::max(1.0f, ImGui::GetContentRegionAvail().x);
    ImGui::BeginChild("##main_page_content", ImVec2(0, page_height), ImGuiChildFlags_None,
                      ImGuiWindowFlags_NoScrollbar | ImGuiWindowFlags_NoScrollWithMouse);
    ImGuiWindow* const page_content_window = ImGui::GetCurrentWindow();

    // Switching pages slides and fades the incoming content in the direction
    // of the tab change. The timer restarts only when the page really changes;
    // motion off leaves the page at rest with no transform at all.
    if (s_page_shown != main_page) {
        s_page_dir = (s_page_shown >= 0 && main_page < s_page_shown) ? -1.0f : 1.0f;
        s_page_shown = main_page;
        s_page_fade = animations ? 0.0f : 1.0f;
    }
    if (animations && s_page_fade < 1.0f) {
        s_page_fade = std::min(1.0f, s_page_fade + std::clamp(ImGui::GetIO().DeltaTime, 0.0f, 0.1f) / 0.24f);
    }

    if (main_page == 1) {
            ImGui::BeginChild("##home_scroll", ImVec2(0, 0), ImGuiChildFlags_None,
                              ImGuiWindowFlags_NoScrollbar);
            render_home_aurora(telem, connected, busy, errored, startup, now);
            ImGui::EndChild();
        }

        if (main_page == 0) {
            int& settings_page_cat = s_settings_category;
            static const char* const settings_page_cats[] = {
                "App Settings", "TUN", "Aether", "Psiphon", "Cores",
            };
            const ImVec2 set_col_origin = ImGui::GetCursorScreenPos();
            const float set_col_avail = std::max(1.0f, ImGui::GetContentRegionAvail().x);
            const float set_pane_w = std::min(set_col_avail, 720.0f);
            const float set_pane_x = set_col_origin.x + (set_col_avail - set_pane_w) * 0.5f;
            if (settings_page_cat < 0 || settings_page_cat >= IM_ARRAYSIZE(settings_page_cats))
                settings_page_cat = 0;
            ImGui::SetCursorScreenPos(ImVec2(set_pane_x, ImGui::GetCursorScreenPos().y));
            aurora_chip_rail(settings_page_cats, IM_ARRAYSIZE(settings_page_cats),
                             &settings_page_cat, set_pane_x, set_pane_w, q);
            // The settings page is one frosted glass sheet like the Home card:
            // the scroll view is inset inside the pane and controls borrow the
            // same glass tint for their frosted backdrops.
            const ImVec2 set_area_min = ImGui::GetCursorScreenPos();
            const ImVec2 set_area_avail = ImGui::GetContentRegionAvail();
            const float set_glass_pad = 10.0f;
            home_panel_background(ImVec2(set_pane_x, set_area_min.y),
                ImVec2(set_pane_x + set_pane_w, set_area_min.y + set_area_avail.y),
                0.0f, true);
            ImGui::SetCursorScreenPos(ImVec2(set_pane_x + set_glass_pad,
                                             set_area_min.y + set_glass_pad));
            ImGui::PushStyleVar(ImGuiStyleVar_WindowPadding, ImVec2(10, 8));
            fcae_paint::BackdropTint() = home_panel_fill(true);
            ImGui::BeginChild("##settings_scroll",
                              ImVec2(set_pane_w - set_glass_pad * 2.0f,
                                     std::max(1.0f, set_area_avail.y - set_glass_pad * 2.0f)),
                              ImGuiChildFlags_AlwaysUseWindowPadding,
                              ImGuiWindowFlags_AlwaysVerticalScrollbar);
            int& settings_category = s_settings_category;
            int& aether_settings_section = s_aether_settings_section;
            static const char* const aether_settings_sections[] = {
                "Aether", "Routes", "Tor", "Zero Trust", "Obfuscation", "Scanner",
            };
            static const char* const settings_categories[] = {
                "App Settings", "TUN", "Aether", "Psiphon", "Cores",
            };
            if (settings_category < 0 || settings_category >= IM_ARRAYSIZE(settings_categories))
                settings_category = 0;
            // A new category starts at its top; keeping the previous scroll
            // offset made the panel jump mid-content for a frame on every switch.
            if (s_settings_scroll_cat != settings_category) {
                s_settings_scroll_cat = settings_category;
                ImGui::SetScrollY(0.0f);
            }
            ImGui::Spacing();

            // Settings blocks: every category lays its controls on the same
            // rounded glass list, with captions above fields so a long label
            // or a phone-width column never pushes a control off the edge.
            const float row_w = std::max(1.0f, ImGui::GetContentRegionAvail().x);
            ImDrawList* const sdraw = ImGui::GetWindowDrawList();
            const float list_radius = 18.0f * q;
            const float row_pad = 14.0f * q;
            const float sw_h = 44.0f * q;
            const float sl_h = 54.0f * q;
            auto list_draw = [&](const ImVec2& p, float h) {
                sdraw->AddRectFilled(p, ImVec2(p.x + row_w, p.y + h), IM_COL32(255, 255, 255, 12), list_radius);
                sdraw->AddRect(p, ImVec2(p.x + row_w, p.y + h), IM_COL32(255, 255, 255, 24), list_radius, 0, 1.0f);
            };
            auto hairline = [&](const ImVec2& p, float y) {
                sdraw->AddRectFilled(ImVec2(p.x + row_pad, p.y + y),
                                     ImVec2(p.x + row_w - row_pad, p.y + y + 1.0f),
                                     IM_COL32(255, 255, 255, 18));
            };
            auto end_block = [&](const ImVec2& p, float h) {
                ImGui::SetCursorScreenPos(ImVec2(p.x, p.y + h + 10.0f * q));
                ImGui::Dummy(ImVec2(0, 0));
            };
            // Content-sized glass sheet: content is drawn on a second channel
            // and the panel is painted on the first once its height is known.
            auto glass_begin = [&]() -> ImVec2 {
                sdraw->ChannelsSplit(2);
                sdraw->ChannelsSetCurrent(1);
                return ImGui::GetCursorScreenPos();
            };
            auto glass_end = [&](const ImVec2& p, float bottom) {
                const float h = std::max(row_pad * 2.0f, bottom - p.y + row_pad);
                sdraw->ChannelsSetCurrent(0);
                list_draw(p, h);
                sdraw->ChannelsMerge();
                ImGui::SetCursorScreenPos(ImVec2(p.x, p.y + h + 10.0f * q));
                ImGui::Dummy(ImVec2(0, 0));
            };
            auto s_label = [&](const ImVec2& p, float y, const char* text,
                               ImU32 col = IM_COL32(173, 194, 222, 255)) -> float {
                const float ss = 12.5f * q;
                const ImVec2 ts = aurora_text_size(text, ss, true);
                aurora_text(sdraw, ImVec2(p.x + row_pad, std::floor(y)), col, text, ss, true);
                return y + ts.y + 5.0f * q;
            };
            auto s_input = [&](const ImVec2& p, float& y, const char* label, const char* id,
                               const char* hint, char* buf, size_t cap) -> bool {
                y = s_label(p, y, label);
                ImGui::SetCursorScreenPos(ImVec2(p.x + row_pad, y));
                ImGui::PushItemWidth(row_w - row_pad * 2.0f);
                const bool ch = hint ? UiText::InputTextWithHint(id, hint, buf, cap)
                                     : UiText::InputText(id, buf, cap);
                ImGui::PopItemWidth();
                y = ImGui::GetCursorScreenPos().y + 2.0f * q;
                return ch;
            };
            auto s_switch = [&](const ImVec2& p, float& y, const char* id, const char* label,
                                bool* val, const char* tip = nullptr) -> bool {
                const bool ch = aurora_switch_row(id, label, val, ImVec2(p.x + row_pad, y),
                                                  row_w - row_pad * 2.0f, q, tip, sw_h);
                y += sw_h;
                return ch;
            };
            auto s_combo = [&](const ImVec2& p, float& y, const char* label, const char* id,
                               int* idx, const char* const* items, int n) -> bool {
                y = s_label(p, y, label);
                ImGui::SetCursorScreenPos(ImVec2(p.x + row_pad, y));
                ImGui::PushItemWidth(row_w - row_pad * 2.0f);
                const bool ch = fcae::Combo(id, idx, items, n);
                ImGui::PopItemWidth();
                y = ImGui::GetCursorScreenPos().y + 2.0f * q;
                return ch;
            };
            auto s_hairline = [&](const ImVec2& p, float& y) {
                y += 3.0f * q;
                hairline(p, y - p.y);
                y += 4.0f * q;
            };
            auto wrapped_note = [&](float x, float y, float w, ImU32 col, const char* text) -> float {
                if (!text || !*text) return y;
                ImGui::SetCursorScreenPos(ImVec2(x, y));
                ImGui::PushStyleColor(ImGuiCol_Text, col);
                ImGui::PushTextWrapPos(x + w);
                ImGui::TextUnformatted(text);
                ImGui::PopTextWrapPos();
                ImGui::PopStyleColor();
                return ImGui::GetCursorScreenPos().y;
            };
            auto s_nav_row = [&](const ImVec2& p, float y, const char* id, const char* title,
                                 const char* hint, AuroraIcon icon, float h) -> bool {
                ImGui::SetCursorScreenPos(ImVec2(p.x, y));
                ImGui::PushID(id);
                const bool clicked = ImGui::InvisibleButton("##nav", ImVec2(row_w, h),
                                                            ImGuiButtonFlags_EnableNav);
                const bool hov = ImGui::IsItemHovered();
                const bool foc = ImGui::IsItemFocused();
                if (hov) ImGui::SetMouseCursor(ImGuiMouseCursor_Hand);
                const float hv = aurora_ease(ImGui::GetID(id) ^ 0x7F4A7C15u,
                                             hov ? 1.0f : 0.0f, 18.0f);
                if (hv > 0.01f)
                    sdraw->AddRectFilled(ImVec2(p.x + 6.0f * q, y + 4.0f * q),
                                         ImVec2(p.x + row_w - 6.0f * q, y + h - 4.0f * q),
                                         IM_COL32(255, 255, 255, (int)std::lround(12.0f * hv)),
                                         12.0f * q);
                if (foc && ImGui::GetIO().NavVisible)
                    sdraw->AddRect(ImVec2(p.x + 5.0f * q, y + 3.0f * q),
                                   ImVec2(p.x + row_w - 5.0f * q, y + h - 3.0f * q),
                                   IM_COL32(173, 220, 255, 200), 13.0f * q, 0, 1.2f);
                const ImVec2 ic(p.x + row_pad + 17.0f * q, y + h * 0.5f);
                sdraw->AddCircleFilled(ic, 17.0f * q,
                    aurora::Mix(IM_COL32(255, 255, 255, 20), IM_COL32(94, 234, 212, 44), hv), 32);
                if (hv > 0.01f || foc)
                    sdraw->AddCircle(ic, 17.0f * q,
                        aurora::Mix(IM_COL32(255, 255, 255, 34), IM_COL32(94, 234, 212, 150), hv),
                        32, 1.0f);
                aurora_glyph(sdraw, icon, ic, 18.0f * q,
                             aurora::Mix(aurora::Ink2(), IM_COL32(190, 246, 235, 255), hv));
                const float tx = p.x + row_pad + 44.0f * q;
                const float right = p.x + row_w - row_pad - 20.0f * q;
                const float max_w = std::max(1.0f, right - tx);
                ImFont* const font = ImGui::GetFont();
                const float ts = 15.0f * q;
                fcae::detail::DrawDropdownText(sdraw, font, ts, ImVec2(tx, y + h * 0.5f - 18.0f * q),
                                               max_w, aurora::Ink(), title);
                fcae::detail::DrawDropdownText(sdraw, font, 11.5f * q,
                                               ImVec2(tx, y + h * 0.5f + 4.0f * q),
                                               max_w, IM_COL32(154, 176, 206, 235), hint);
                aurora_glyph(sdraw, AuroraIcon::ChevronRight,
                             ImVec2(p.x + row_w - row_pad - 8.0f * q, y + h * 0.5f),
                             12.0f * q,
                             aurora::Mix(aurora::Ink3(), aurora::Mint(), hv));
                ImGui::PopID();
                return clicked;
            };

            if (settings_category == 0) {
                settings_section_title("Appearance", aurora::Mint());
    #if defined(ANDROID)
                android_ui_render_controls();
    #endif
                {
                    // The built-in choices, then the pictures the user added --
                    // each with a button that deletes it -- then the entry that
                    // opens the system's file picker to add another. The row
                    // opens the list in a popup.
                    const ImGuiStyle& bg_style = ImGui::GetStyle();
                    const bool bg_custom = background_custom_active();
                    const bool bg_none = !bg_custom && strcmp(g_app.background_mode, "none") == 0;
                    const std::string bg_preview = bg_custom ? g_app.background_image
                        : bg_none ? "None" : "Mountain";
                    const auto bg_choose = [](const char* mode, const std::string& image) {
                        snprintf(g_app.background_mode, sizeof(g_app.background_mode), "%s", mode);
                        g_app.background_image = image;
                        s_background_note.clear();
                        save_config();
                    };
                    const float bg_delete_w = ImGui::CalcTextSize("X").x + bg_style.FramePadding.x * 2.0f;
                    float bg_list_w = 160.0f;
                    for (const std::string& name : g_app.background_images)
                        bg_list_w = std::max(bg_list_w, ImGui::CalcTextSize(name.c_str()).x + bg_delete_w
                            + bg_style.ItemSpacing.x * 2.0f + bg_style.WindowPadding.x * 2.0f);
                    bg_list_w = std::min(bg_list_w, std::max(160.0f, ImGui::GetIO().DisplaySize.x * 0.9f));
                    int bg_delete = -1;
                    const float blur_slider_h = g_app.ui_blur ? sl_h : 0.0f;
                    const float total = sl_h + 46.0f * q + sl_h + sw_h + blur_slider_h + sw_h + sl_h + sl_h;
                    const ImVec2 p = ImGui::GetCursorScreenPos();
                    list_draw(p, total);
                    float y = p.y;
                    // Whole-interface zoom: scales text, rows, padding and icons
                    // together so phones and high-DPI desktops can be read at a
                    // comfortable size without changing the 22-unit layout.
                    if (aurora_slider_row("##sld_zoom", "UI zoom", &g_app.ui_scale_percent, 75, 200, "%d%%",
                                          ImVec2(p.x + row_pad, y), row_w - row_pad * 2.0f, q)) {
                        save_config();
                        ui_request_redraw();
                    }
                    y += sl_h;
                    hairline(p, y - p.y);
                    // Background image row: label, live thumbnail, value, chevron.
                    {
                        const float rh = 46.0f * q;
                        ImGui::SetCursorScreenPos(ImVec2(p.x, y));
                        if (ImGui::InvisibleButton("##bg_row", ImVec2(row_w, rh), ImGuiButtonFlags_EnableNav))
                            ImGui::OpenPopup("##bg_row_popup");
                        const bool hov = ImGui::IsItemHovered();
                        if (hov) ImGui::SetMouseCursor(ImGuiMouseCursor_Hand);
                        const float label_size = 14.5f * q;
                        const ImVec2 ls = aurora_text_size("Background image", label_size);
                        aurora_text(sdraw, ImVec2(p.x + row_pad, std::floor(y + (rh - ls.y) * 0.5f)),
                                    aurora::Ink(), "Background image", label_size);
                        const float tw = 27.0f * q, th = 18.0f * q;
                        const float chev = 11.0f * q;
                        const float cx = p.x + row_w - row_pad - chev;
                        const float ty = std::floor(y + (rh - th) * 0.5f);
                        const ImVec2 v0(cx - 7.0f * q - tw, ty), v1(cx - 7.0f * q, ty + th);
                        if (!bg_none) {
                            sdraw->AddRectFilled(v0, v1, IM_COL32(28, 58, 86, 255), 5.0f * q);
                            sdraw->AddRectFilledMultiColor(v0, ImVec2(v1.x, v0.y + th * 0.55f),
                                IM_COL32(64, 120, 150, 255), IM_COL32(64, 120, 150, 255),
                                IM_COL32(24, 50, 76, 255), IM_COL32(24, 50, 76, 255));
                            sdraw->AddRect(v0, v1, IM_COL32(255, 255, 255, 56), 5.0f * q, 0, 1.0f);
                        } else {
                            sdraw->AddRectFilled(v0, v1, IM_COL32(255, 255, 255, 16), 5.0f * q);
                            sdraw->AddRect(v0, v1, IM_COL32(255, 255, 255, 40), 5.0f * q, 0, 1.0f);
                        }
                        const float val_size = 12.0f * q;
                        const std::string bg_rtl = UiText::rtl(bg_preview);
                        const char* vp = bg_rtl.c_str();
                        const ImVec2 vs = aurora_text_size(vp, val_size, true);
                        const float vx = std::max(p.x + row_pad + ls.x + 8.0f * q, v0.x - 7.0f * q - vs.x);
                        aurora_text(sdraw, ImVec2(vx, std::floor(y + (rh - vs.y) * 0.5f)),
                                    hov ? aurora::Ink() : aurora::Ink2(), vp, val_size, true);
                        aurora_glyph(sdraw, AuroraIcon::ChevronDown, ImVec2(cx + chev * 0.5f, y + rh * 0.5f),
                                     chev, aurora::Ink3());
#if defined(FCAE_IOS)
                        const int bg_add_count = 2;
#else
                        const int bg_add_count = 1;
#endif
                        const int bg_img_count = (int)g_app.background_images.size();
                        const int bg_row_count = 2 + bg_img_count + bg_add_count;
                        const float bg_row_h = 40.0f * q;
                        const float bg_row_gap = 4.0f * q;
                        const float bg_sep_h = 10.0f * q;
                        const float bg_body_h = (float)bg_row_count * bg_row_h
                            + (float)(bg_row_count - 1) * bg_row_gap + bg_sep_h;
                        AuroraDropdown bdd;
                        if (aurora_dropdown_begin(bdd, "##bg_row_popup",
                                ImVec2(p.x, y), ImVec2(p.x + row_w, y + rh),
                                bg_list_w, q, "Background image", bg_body_h,
                                bg_row_h, bg_row_gap)) {
                            if (aurora_dropdown_row(bdd, "Mountain", nullptr,
                                    AuroraIcon::Route, false, !bg_custom && !bg_none)) {
                                bg_choose("mountain", {});
                                ImGui::CloseCurrentPopup();
                                ui_request_redraw();
                            }
                            if (aurora_dropdown_row(bdd, "None", nullptr,
                                    AuroraIcon::Route, false, bg_none)) {
                                bg_choose("none", {});
                                ImGui::CloseCurrentPopup();
                                ui_request_redraw();
                            }
                            for (int bi = 0; bi < bg_img_count; ++bi) {
                                const std::string& name = g_app.background_images[(size_t)bi];
                                const std::string rtl_name = UiText::rtl(name);
                                bool del = false;
                                if (aurora_dropdown_row(bdd, rtl_name.c_str(), nullptr,
                                        AuroraIcon::Route, false,
                                        bg_custom && name == g_app.background_image,
                                        bg_row_h, false, true, &del)) {
                                    bg_choose("image", name);
                                    ImGui::CloseCurrentPopup();
                                    ui_request_redraw();
                                }
                                if (del) bg_delete = bi;
                            }
                            bdd.draw->AddRectFilled(
                                ImVec2(bdd.pmin.x + bdd.menu_pad + 10.0f * q,
                                       bdd.cursor_y + 2.0f * q),
                                ImVec2(bdd.pmax.x - bdd.menu_pad - 10.0f * q,
                                       bdd.cursor_y + 3.0f * q),
                                ui_fade_color(IM_COL32(255, 255, 255, 22), bdd.reveal));
                            bdd.cursor_y += bg_sep_h;
#if defined(FCAE_IOS)
                            if (aurora_dropdown_row(bdd, "+ Add from Photos...", nullptr,
                                    AuroraIcon::Download, false, false)) {
                                s_background_note.clear();
                                background_pick_request(false);
                                ImGui::CloseCurrentPopup();
                                ui_request_redraw();
                            }
                            if (aurora_dropdown_row(bdd, "+ Add from Files...", nullptr,
                                    AuroraIcon::Download, false, false)) {
                                s_background_note.clear();
                                background_pick_request(true);
                                ImGui::CloseCurrentPopup();
                                ui_request_redraw();
                            }
#else
                            if (aurora_dropdown_row(bdd, "+ Add image...", nullptr,
                                    AuroraIcon::Download, false, false)) {
                                s_background_note.clear();
                                background_pick_request();
                                ImGui::CloseCurrentPopup();
                                ui_request_redraw();
                            }
#endif
                            aurora_dropdown_end(bdd);
                        }
                        y += rh;
                    }
                    if (bg_delete >= 0) background_remove_image((size_t)bg_delete);
                    if (!s_background_note.empty())
                        UiText::TextColoredWrapped(ImVec4(1.0f, 0.45f, 0.40f, 1.0f), "%s", s_background_note.c_str());
                    hairline(p, y - p.y);
                    if (aurora_slider_row("##sld_dim", "Image darkness", &g_app.background_dim, 0, 100, "%d%%",
                                          ImVec2(p.x + row_pad, y), row_w - row_pad * 2.0f, q))
                        save_config();
                    y += sl_h;
                    hairline(p, y - p.y);
                    if (aurora_switch_row("##sw_blur", "Blur", &g_app.ui_blur,
                                          ImVec2(p.x + row_pad, y), row_w - row_pad * 2.0f, q, nullptr, sw_h)) {
                        save_config();
                        ui_request_redraw();
                    }
                    y += sw_h;
                    if (g_app.ui_blur) {
                        hairline(p, y - p.y);
                        if (aurora_slider_row("##sld_blur", "Blur opacity", &g_app.ui_blur_opacity, 0, 100, "%d%%",
                                              ImVec2(p.x + row_pad, y), row_w - row_pad * 2.0f, q))
                            save_config();
                        y += sl_h;
                    }
                    hairline(p, y - p.y);
                    if (aurora_switch_row("##sw_anim", "Animations", &g_app.ui_animations,
                                          ImVec2(p.x + row_pad, y), row_w - row_pad * 2.0f, q,
                                          "Ease switch knobs, control hovers, card readings and page changes.\nOff snaps every transition instantly.",
                                          sw_h)) {
                        save_config();
                        ui_request_redraw();
                    }
                    y += sw_h;
                    hairline(p, y - p.y);
                    if (aurora_slider_row("##sld_uibg", "UI background opacity", &g_app.ui_background_opacity, 0, 100, "%d%%",
                                          ImVec2(p.x + row_pad, y), row_w - row_pad * 2.0f, q))
                        save_config();
                    y += sl_h;
                    hairline(p, y - p.y);
                    if (aurora_slider_row("##sld_workers", "Test workers", &g_app.test_workers, 0, 32, "%d",
                                          ImVec2(p.x + row_pad, y), row_w - row_pad * 2.0f, q))
                        save_config();
                    y += sl_h;
                    end_block(p, y - p.y);
                }

                settings_section_title("Updates", aurora::Sky());
                {
                    const float total = sw_h * 2.0f + 44.0f * q;
                    const ImVec2 p = ImGui::GetCursorScreenPos();
                    list_draw(p, total);
                    float y = p.y;
                    if (aurora_switch_row("##sw_autoupd", "Auto update check", &g_app.auto_update_check,
                                          ImVec2(p.x + row_pad, y), row_w - row_pad * 2.0f, q, nullptr, sw_h))
                        save_config();
                    y += sw_h;
                    hairline(p, y - p.y);
                    if (aurora_switch_row("##sw_pre", "Also check for pre-releases", &g_app.check_prereleases,
                                          ImVec2(p.x + row_pad, y), row_w - row_pad * 2.0f, q, nullptr, sw_h)) {
                        save_config();
                        ui_update_channel_changed();
                    }
                    y += sw_h;
                    hairline(p, y - p.y);
                    {
                        const float rh = 44.0f * q;
                        const float label_size = 14.5f * q;
                        const ImVec2 ls = aurora_text_size("Check for Updates", label_size);
                        aurora_text(sdraw, ImVec2(p.x + row_pad, std::floor(y + (rh - ls.y) * 0.5f)),
                                    aurora::Ink(), "Check for Updates", label_size);
                        const float pw = aurora_text_size("Check now", 12.0f * q, true).x + 26.0f * q;
                        const float ph = 25.0f * q;
                        const ImVec2 pp(p.x + row_w - row_pad - pw, std::floor(y + (rh - ph) * 0.5f));
                        if (aurora_pill_button("##btn_check_now", "Check now", pp, ImVec2(pw, ph), q,
                                               AuroraPillKind::Mint, !s_update_in_progress)) {
                            // Same reset as the header pill: discard the old
                            // answer so this check is painted, not the last one.
                            ui_update_check_async(g_app.check_prereleases);
                            s_update_checked = false;
                            s_update_available = false;
                            s_check_start_time = std::chrono::steady_clock::now();
                            s_update_result_signature.clear();
                            s_update_check_requested = true;
                            ui_request_redraw();
                        }
                        y += rh;
                    }
                    end_block(p, y - p.y);
                }

                settings_section_title("Privacy & shared", aurora::Violet());
                {
#if defined(FCAE_IOS)
                    const float log_file_row_h = 0.0f; // no logs.txt file on iOS
#else
                    const float log_file_row_h = 52.0f * q;
#endif
                    const float total = sw_h * 3.0f + log_file_row_h;
                    const ImVec2 p = ImGui::GetCursorScreenPos();
                    list_draw(p, total);
                    float y = p.y;
                    if (aurora_switch_row("##sw_realip", "Show real IP while disconnected", &g_app.show_disconnected_real_ip,
                                          ImVec2(p.x + row_pad, y), row_w - row_pad * 2.0f, q, nullptr, sw_h)) {
                        save_config();
                        if (g_app.show_disconnected_real_ip) (void)fcae_refresh_exit_ip();
                    }
                    y += sw_h;
                    hairline(p, y - p.y);
                    if (aurora_switch_row("##sw_lan", "LAN Sharing", &g_app.lan_sharing,
                                          ImVec2(p.x + row_pad, y), row_w - row_pad * 2.0f, q, nullptr, sw_h))
                        save_config();
                    y += sw_h;
                    hairline(p, y - p.y);
                    bool logging_enabled = g_app.logging_enabled.load(std::memory_order_relaxed);
                    if (aurora_switch_row("##sw_logging", "Enable logging", &logging_enabled,
                                          ImVec2(p.x + row_pad, y), row_w - row_pad * 2.0f, q, nullptr, sw_h))
                        g_app.logging_enabled.store(logging_enabled, std::memory_order_relaxed);
                    y += sw_h;
                    hairline(p, y - p.y);
#if !defined(FCAE_IOS)
                    {
                        // Opens the core's logs.txt (same file the Logs page
                        // mirrors, with the same timestamps). On Android the
                        // file is handed to the share sheet so it is reachable
                        // without a file manager.
                        const float rh = 52.0f * q;
                        const float label_size = 14.5f * q;
                        const ImVec2 ls = aurora_text_size("Latest log file", label_size);
                        aurora_text(sdraw, ImVec2(p.x + row_pad, std::floor(y + (rh - ls.y) * 0.5f)),
                                    aurora::Ink(), "Latest log file", label_size);
                        const float ph = 25.0f * q;
                        const float bw = aurora_text_size("Open", 10.5f * q, true).x + 22.0f * q;
                        if (aurora_pill_button("##log_file_open", "Open",
                                               ImVec2(p.x + row_w - row_pad - bw, std::floor(y + (rh - ph) * 0.5f)),
                                               ImVec2(bw, ph), q, AuroraPillKind::Neutral)) {
                            open_latest_log_file();
                        }
                        y += rh;
                        hairline(p, y - p.y);
                    }
#endif
                    end_block(p, y - p.y);
                }
                settings_section_title("Upstream Proxy", aurora::Sky());
                {
                    const ImVec2 p = glass_begin();
                    float y = p.y + row_pad;
                    const float fx = p.x + row_pad;
                    const float fw = row_w - row_pad * 2.0f;
                    y = s_label(p, y, "Proxy URL");
                    ImGui::SetCursorScreenPos(ImVec2(fx, y));
                    ImGui::PushItemWidth(fw);
                    // The hint is a placeholder, not a value: it is drawn only while
                    // the field is empty. What was here passed the hint as the
                    // *contents* of an always-visible label, so the field looked
                    // filled with a URL the app had never been given.
                    UiText::InputTextWithHint("##upstream_proxy", "socks5://host:port or http://host:port",
                                             g_app.upstream_proxy, sizeof(g_app.upstream_proxy));
                    ImGui::PopItemWidth();
                    y = ImGui::GetCursorScreenPos().y + 2.0f * q;
                {
                    // The normalised URL and the message kept from it are the same
                    // size, so the copy below cannot truncate; a smaller message
                    // buffer would silently cut a long diagnostic in half (and GCC
                    // flags exactly that with -Wformat-truncation).
                    constexpr std::size_t kProxyUrlCap = 2048;
                    static char checked[sizeof(g_app.upstream_proxy)] = {1};
                    static char proxy_err[kProxyUrlCap];
                    if (strcmp(checked, g_app.upstream_proxy) != 0) {
                        char canonical[kProxyUrlCap];
                        proxy_err[0] = 0;
                        // An empty field is not an invalid proxy: it means no
                        // proxy is configured. Handing "" to the normaliser made
                        // it answer with a diagnostic that was never meant to be
                        // read -- a line of undecodable bytes sat under the field
                        // on every fresh settings page.
                        if (g_app.upstream_proxy[0]
                            && !fcae_normalize_upstream_proxy(g_app.upstream_proxy, canonical, sizeof(canonical)))
                            snprintf(proxy_err, sizeof(proxy_err), "%s", canonical);
                        memcpy(checked, g_app.upstream_proxy, sizeof(checked));
                    }
                    if (proxy_err[0])
                        y = wrapped_note(fx, y, fw, aurora::Rose(), proxy_err) + 2.0f * q;
                }
                    glass_end(p, y);
                }
            }
            if (settings_category == 1) {
                settings_section_title("TUN Settings", aurora::Sky());
                const uint32_t te_n = fcae_tun_engine_count();
                std::vector<FcaeTunEngineInfo> tei(te_n);
                std::vector<const char*> te_names(te_n);
                for (uint32_t i = 0; i < te_n; ++i) {
                    memset(&tei[i], 0, sizeof(tei[i]));
                    tei[i].struct_size = sizeof(tei[i]);
                    tei[i].abi_version = FCAE_ABI_VERSION;
                    te_names[i] = fcae_tun_engine_info(i, &tei[i]) == FCAE_OK ? tei[i].display_name : "?";
                }
                int te_sel = (g_app.tun_engine >= 0 && g_app.tun_engine < (int)te_n) ? g_app.tun_engine : 0;
                const char* t2s_logs[] = { "Silent", "Error", "Warn", "Info", "Debug" };
                int t2s_pos = g_app.t2s_log > 0 ? g_app.t2s_log - 1 : 0;
                if (t2s_pos > 4) t2s_pos = 4;
                {
                    const ImVec2 p = glass_begin();
                    float y = p.y + row_pad;
                    const float fx = p.x + row_pad;
                    const float fw = row_w - row_pad * 2.0f;
                    if (s_combo(p, y, "TUN engine", "##tun_engine", &te_sel, te_names.data(), (int)te_n)) {
                        g_app.tun_engine = te_sel;
                        fcae_ui_diagnostic(0, uint32_t(te_sel));
                    }
                    if (te_sel < (int)te_n && !tei[te_sel].available && tei[te_sel].unavailable_reason[0])
                        y = wrapped_note(fx, y, fw, aurora::Amber(), tei[te_sel].unavailable_reason) + 4.0f * q;
                    s_hairline(p, y);
                    s_input(p, y, "TUN MTU (bytes)", "##tun_mtu", "1280..9000",
                            g_app.tun_mtu, sizeof(g_app.tun_mtu));
                    if (g_app.parsed_tun_mtu() == 0xffffffffu)
                        y = wrapped_note(fx, y, fw, aurora::Rose(), "MTU: 1280..9000 bytes.") + 4.0f * q;
                    s_hairline(p, y);
                    s_switch(p, y, "##sw_excl_private", "Exclude private IPs",
                             &g_app.tun_exclude_private,
                             "Keeps traffic to your own network -- printers, routers, other machines at home -- off the tunnel.");
                    s_hairline(p, y);
                    if (s_combo(p, y, "TUN engine log", "##tun_engine_log", &t2s_pos, t2s_logs, 5))
                        g_app.t2s_log = t2s_pos + 1;
                    if (ImGui::IsItemHovered(ImGuiHoveredFlags_DelayShort))
                        UiText::Tooltip("Independent of proxy-core logging. A native TUN engine that attaches to the same already-running core may still share that core's logger.");
                    s_hairline(p, y);
                    s_input(p, y, "TUN DNS (IPv4)", "##tun_dns4",
                            "IPv4 DNS — e.g. 1.1.1.1,1.0.0.1", g_app.tun_dns4, sizeof(g_app.tun_dns4));
                    s_input(p, y, "TUN DNS (IPv6)", "##tun_dns6",
                            "IPv6 DNS — e.g. 2606:4700:4700::1111", g_app.tun_dns6, sizeof(g_app.tun_dns6));
#if !defined(ANDROID)
                    s_hairline(p, y);
                    if (s_switch(p, y, "##sw_dns_firewall", "DNS firewall", &g_app.dns_firewall,
                                 "Answers DNS only through the tunnel, so a look-up cannot leave around it and say where you are going."))
                        save_config();
#endif
#if defined(_WIN32)
                    s_hairline(p, y);
                    s_switch(p, y, "##sw_leak_guard", "Leak guard", &g_app.tun_leak_guard);
#endif
                    glass_end(p, y);
                }
                // Split tunnelling keeps its own app picker and destination
                // editor; they draw their own controls full width.
                settings_section_title("Split tunneling", aurora::Violet());
                {
                    const ImVec2 p = glass_begin();
                    const float inner_w = row_w - row_pad * 2.0f;
                    ImGui::SetCursorScreenPos(ImVec2(p.x + row_pad, p.y + row_pad));
    #if defined(ANDROID)
                    android_ui_render_routing(inner_w);
    #else
                    PlatformAppRouting::routing(inner_w);
    #endif
                    glass_end(p, ImGui::GetCursorScreenPos().y);
                }
                if (g_app.tun_engine == 0) {
                    settings_section_title("tun2socks TCP settings", aurora::Mint());
                    const ImVec2 p = glass_begin();
                    float y = p.y + row_pad;
                    const float fx = p.x + row_pad;
                    const float fw = row_w - row_pad * 2.0f;
                    s_input(p, y, "TCP send buffer (bytes)", "##tun_tcp_sndbuf", "4096..4194304",
                            g_app.tun_tcp_sndbuf, sizeof(g_app.tun_tcp_sndbuf));
                    s_input(p, y, "TCP receive buffer (bytes)", "##tun_tcp_rcvbuf", "4096..4194304",
                            g_app.tun_tcp_rcvbuf, sizeof(g_app.tun_tcp_rcvbuf));
                    if (!fcae_parse_tcp_buffer_size(g_app.tun_tcp_sndbuf) || !fcae_parse_tcp_buffer_size(g_app.tun_tcp_rcvbuf))
                        y = wrapped_note(fx, y, fw, aurora::Rose(), "Buffers: 4096..4194304 bytes.") + 4.0f * q;
                    s_hairline(p, y);
                    s_switch(p, y, "##sw_tcp_autotune", "TCP auto-tuning", &g_app.tun_tcp_auto_tuning);
                    glass_end(p, y);
                }
            }
            if (settings_category == 2) {
                settings_section_title("Aether settings", aurora::Sky());
                {
                    const ImVec2 p = glass_begin();
                    float y = p.y + row_pad;
                    s_combo(p, y, "Aether section", "##aether_section", &aether_settings_section,
                            aether_settings_sections, IM_ARRAYSIZE(aether_settings_sections));
                    glass_end(p, y);
                }
                if (aether_settings_section == 0) {
                    {
                        const ImVec2 p = glass_begin();
                        float y = p.y + row_pad;
                        const float fx = p.x + row_pad;
                        const float fw = row_w - row_pad * 2.0f;
                        ImGui::SetCursorScreenPos(ImVec2(fx, y));
                        listener_row("Aether SOCKS5", &g_app.socks_enabled, &g_app.socks_port, 1, 65535, fw);
                        y = ImGui::GetCursorScreenPos().y;
                        ImGui::SetCursorScreenPos(ImVec2(fx, y));
                        listener_row("Aether HTTP", &g_app.http_enabled, &g_app.http_port, 1, 65535, fw);
                        y = ImGui::GetCursorScreenPos().y;
                        s_hairline(p, y);
                        s_switch(p, y, "##sw_ech", "ECH", &g_app.ech_enabled,
                                 "Encrypted Client Hello: hides the name of the site being reached from anything on the path.");
                        if (g_app.ech_enabled) {
                            s_input(p, y, "ECH resolver", "##ech_dns",
                                    "udp://1.1.1.1 | tcp:// | https:// DoH", g_app.ech_dns, sizeof(g_app.ech_dns));
                            s_input(p, y, "ECH domain", "##ech_domain", "cloudflare-ech.com",
                                    g_app.ech_domain, sizeof(g_app.ech_domain));
                        }
                        s_hairline(p, y);
                        s_switch(p, y, "##sw_quick_reconnect", "Quick Reconnect", &g_app.quick_reconnect);
                        if (g_app.protocol == 6) {
                            s_hairline(p, y);
                            s_input(p, y, "Inner WireGuard endpoint", "##gool_inner", "auto (ip:port)",
                                    g_app.gool_inner, sizeof(g_app.gool_inner));
                        }
                        s_hairline(p, y);
                        s_input(p, y, "Force peer (optional)", "##force_peer", "ip:port",
                                g_app.force_peer, sizeof(g_app.force_peer));
                        glass_end(p, y);
                    }
                    {
                        const ImVec2 p = glass_begin();
                        float y = p.y + row_pad;
                        const char* sysprofiles[] = { "Auto", "Low", "Medium", "High" };
                        s_combo(p, y, "Performance profile", "##sys_profile", &g_app.sys_profile, sysprofiles, 4);
                        s_hairline(p, y);
                        // Verbosity of the Aether engine, not the UI log pane.
                        const char* engine_logs[] = { "Off", "Error", "Warn", "Info", "Debug", "Trace" };
                        s_combo(p, y, "Aether engine log level", "##engine_log", &g_app.engine_log, engine_logs, 6);
                        s_hairline(p, y);
                        s_input(p, y, "Handshake Route (aether v2.5)", "##handshake_via",
                                "Region (DE) or proxy URL -- empty: straight out",
                                g_app.handshake_via, sizeof(g_app.handshake_via));
                        if (ImGui::IsItemHovered(ImGuiHoveredFlags_ForTooltip))
                            UiText::Tooltip("Dials the outer handshake through Psiphon in that region (--handshake-via DE), or hands the HTTP/3 connection to a proxy. Needs MASQUE, gool or mim, IPv4 gateways, and no upstream proxy.");
                        s_hairline(p, y);
                        s_input(p, y, "NAT64", "##nat64", "auto | off | GB,US | 2a00:1098:2b::1:0:0/96",
                                g_app.nat64, sizeof(g_app.nat64));
                        if (ImGui::IsItemHovered(ImGuiHoveredFlags_ForTooltip))
                            UiText::Tooltip("How IPv4-only destinations are reached over IPv6. Empty or auto lets the engine pick, off disables NAT64, a country code uses one of that country's prefixes, and a /96 prefix is used as given.");
                        s_hairline(p, y);
                        s_input(p, y, "Engine Working Folder", "##engine_config_dir",
                                "empty: the app's data folder",
                                g_app.engine_config_dir, sizeof(g_app.engine_config_dir));
                        if (ImGui::IsItemHovered(ImGuiHoveredFlags_ForTooltip))
                            UiText::Tooltip("Where the engine unpacks and runs the pluggable transports it probes. A relative path resolves against the app's data folder.");
                        s_hairline(p, y);
                        s_switch(p, y, "##sw_aether_insecure", "Skip certificate verification",
                                 &g_app.aether_insecure,
                                 "The engine accepts any certificate and any web answer. Only for a network that intercepts TLS on purpose -- anyone on the path can then read the session.");
                        if (g_app.aether_insecure)
                            y = wrapped_note(p.x + row_pad, y, row_w - row_pad * 2.0f, aurora::Rose(),
                                             "Certificates are not verified while this is on.") + 4.0f * q;
                        glass_end(p, y);
                    }
                }
                if (aether_settings_section == 1) {
                    const ImVec2 p = glass_begin();
                    float y = p.y + row_pad;
                    y = s_label(p, y, "Inline Routing Rules (Aether only)");
                    const float fw = row_w - row_pad * 2.0f;
                    const float rules_height = std::max(ImGui::GetTextLineHeightWithSpacing() * 6.0f,
                                                        ImGui::GetContentRegionAvail().y * 0.55f);
                    ImGui::SetCursorScreenPos(ImVec2(p.x + row_pad, y));
                    ImGui::PushItemWidth(fw);
                    UiText::InputTextMultilineWithHint("##routes_inline",
                        "[direct] domain.com,ip:1.2.3.4\n[block] ads.example,10.0.0.0/8\nRules: domain, IP, CIDR, port:3000-3010",
                        g_app.routes_inline, sizeof(g_app.routes_inline), ImVec2(fw, rules_height),
                        ImGuiInputTextFlags_AllowTabInput | ImGuiInputTextFlags_WordWrap);
                    ImGui::PopItemWidth();
                    y = ImGui::GetCursorScreenPos().y;
                    glass_end(p, y);
                }
                if (aether_settings_section == 2) {
                    settings_section_title("Aether Tor", aurora::Violet());
                    {
                        const ImVec2 p = glass_begin();
                        float y = p.y + row_pad;
                        const float fx = p.x + row_pad;
                        const float fw = row_w - row_pad * 2.0f;
                        ImU16 tor_socks_port = (ImU16)g_app.tor_socks_port;
                        ImU16 tor_http_port  = (ImU16)g_app.tor_http_port;
                        ImGui::SetCursorScreenPos(ImVec2(fx, y));
                        listener_row("Tor SOCKS5", &g_app.tor_socks_enabled, &tor_socks_port, 0, 65535, fw);
                        y = ImGui::GetCursorScreenPos().y;
                        ImGui::SetCursorScreenPos(ImVec2(fx, y));
                        listener_row("Tor HTTP", &g_app.tor_http_enabled, &tor_http_port, 0, 65535, fw);
                        y = ImGui::GetCursorScreenPos().y;
                        g_app.tor_socks_port = tor_socks_port;
                        g_app.tor_http_port  = tor_http_port;
                        if (g_app.tor_http_enabled && g_app.tor_http_port == 0) g_app.tor_http_port = 1822;
                        s_hairline(p, y);
                        const char* tor_bridges[] = { "No bridges", "obfs4", "snowflake", "Custom lines" };
                        s_combo(p, y, "Bridges", "##tor_bridges", &g_app.tor_bridges, tor_bridges, 4);
                        y = s_label(p, y, "Custom bridge lines (optional)");
                        ImGui::SetCursorScreenPos(ImVec2(fx, y));
                        ImGui::PushItemWidth(fw);
                        UiText::InputTextMultiline("##tor_bridge_lines", g_app.tor_bridge_lines,
                                                  sizeof(g_app.tor_bridge_lines), ImVec2(fw, 80.0f * q));
                        ImGui::PopItemWidth();
                        y = ImGui::GetCursorScreenPos().y;
                        glass_end(p, y);
                    }
                }
                if (aether_settings_section == 3) {
                    settings_section_title("Cloudflare Zero Trust (Teams)", aurora::Amber());
                    const ImVec2 p = glass_begin();
                    float y = p.y + row_pad;
                    s_input(p, y, "Team", "##team_name", "team-name", g_app.team_name, sizeof(g_app.team_name));
                    s_hairline(p, y);
                    y = s_label(p, y, "Authentication (choose one)");
                    s_input(p, y, "Access token", "##access_token", "JWT token from enrolment page",
                            g_app.access_token, sizeof(g_app.access_token));
                    s_hairline(p, y);
                    y = s_label(p, y, "--- or Service Token ---");
                    s_input(p, y, "Client ID", "##access_client_id", "Client ID",
                            g_app.access_client_id, sizeof(g_app.access_client_id));
                    s_input(p, y, "Client Secret", "##access_client_secret", "Client Secret",
                            g_app.access_client_secret, sizeof(g_app.access_client_secret));
                    s_hairline(p, y);
                    y = s_label(p, y, "--- or Email OTP ---");
                    s_input(p, y, "Email", "##access_email", "user@example.com",
                            g_app.access_email, sizeof(g_app.access_email));
                    glass_end(p, y);
                }
                if (aether_settings_section == 4) {
                    settings_section_title("Noize", aurora::Mint());
                    {
                        const ImVec2 p = glass_begin();
                        float y = p.y + row_pad;
                        const float fx = p.x + row_pad;
                        const float fw = row_w - row_pad * 2.0f;
                        const char* profiles[] = { "off", "light", "balanced", "aggressive", "firewall", "gfw" };
                        const int kNoizeCount = IM_ARRAYSIZE(profiles);
                        int idx = 2; // balanced
                        for (int i = 0; i < kNoizeCount; i++)
                            if (strcmp(g_app.noize_profile, profiles[i]) == 0) { idx = i; break; }
                        if (s_combo(p, y, "Profile", "##noize_profile", &idx, profiles, kNoizeCount))
                            snprintf(g_app.noize_profile, sizeof(g_app.noize_profile), "%s", profiles[idx]);
                        s_hairline(p, y);
                        s_switch(p, y, "##sw_fragment", "TLS Fragmentation", &g_app.fragment_enabled);
                        if (g_app.fragment_enabled) {
                            if (aurora_slider_row("##frag_min_size", "Chunk Min (B)", &g_app.frag_min_size, 8, 64, "%d",
                                                  ImVec2(fx, y), fw, q))
                                save_config();
                            y += 54.0f * q;
                            if (aurora_slider_row("##frag_max_size", "Chunk Max (B)", &g_app.frag_max_size, 16, 128, "%d",
                                                  ImVec2(fx, y), fw, q))
                                save_config();
                            y += 54.0f * q;
                            if (aurora_slider_row("##frag_min_delay", "Delay Min (ms)", &g_app.frag_min_delay, 0, 20, "%d",
                                                  ImVec2(fx, y), fw, q))
                                save_config();
                            y += 54.0f * q;
                            if (aurora_slider_row("##frag_max_delay", "Delay Max (ms)", &g_app.frag_max_delay, 1, 50, "%d",
                                                  ImVec2(fx, y), fw, q))
                                save_config();
                            y += 54.0f * q;
                            s_switch(p, y, "##sw_frag_sni", "Split inside SNI", &g_app.fragment_sni);
                        }
                        glass_end(p, y);
                    }
                    settings_section_title("TLS Fingerprint", aurora::Sky());
                    {
                        const ImVec2 p = glass_begin();
                        float y = p.y + row_pad;
                        s_switch(p, y, "##sw_tls_verify", "Verify Aether TLS certificates", &g_app.tls_verify);
                        s_switch(p, y, "##sw_no_grease", "Disable GREASE", &g_app.disable_grease);
                        s_switch(p, y, "##sw_grease_sigalgs", "Enable GREASE signature algorithms", &g_app.enable_grease_sigalgs);
                        s_switch(p, y, "##sw_ech_grease", "Enable ECH GREASE", &g_app.enable_ech_grease);
                        s_switch(p, y, "##sw_no_ocsp", "Disable OCSP stapling", &g_app.disable_ocsp_stapling);
                        s_switch(p, y, "##sw_no_sct", "Disable SCT", &g_app.disable_sct);
                        s_switch(p, y, "##sw_no_tickets", "Disable session tickets", &g_app.disable_session_ticket);
                        s_switch(p, y, "##sw_no_perm", "Disable extension permutation", &g_app.disable_extension_permutation);
                        s_hairline(p, y);
                        s_input(p, y, "TLS 1.2 ciphers", "##tls_ciphers", "TLS 1.2 ciphers (default: Chrome's)",
                                g_app.tls_ciphers, sizeof(g_app.tls_ciphers));
                        s_input(p, y, "TLS 1.3 ciphers", "##tls13_ciphers", "TLS 1.3 ciphers",
                                g_app.tls13_ciphers, sizeof(g_app.tls13_ciphers));
                        s_input(p, y, "TLS groups", "##tls_groups", "TLS groups",
                                g_app.tls_groups, sizeof(g_app.tls_groups));
                        s_input(p, y, "TLS key-share groups", "##tls_key_shares", "TLS key-share groups",
                                g_app.tls_key_shares, sizeof(g_app.tls_key_shares));
                        s_input(p, y, "TLS signature algorithms", "##tls_sigalgs", "TLS signature algorithms",
                                g_app.tls_sigalgs, sizeof(g_app.tls_sigalgs));
                        s_input(p, y, "Certificate compression", "##tls_cert_compression",
                                "Certificate compression (zlib:brotli:zstd)",
                                g_app.tls_cert_compression, sizeof(g_app.tls_cert_compression));
                        s_input(p, y, "ALPS mode", "##tls_alps", "ALPS mode (new or old)",
                                g_app.tls_alps, sizeof(g_app.tls_alps));
                        s_input(p, y, "Trust-anchor OIDs", "##tls_trust_anchors", "Trust-anchor OIDs",
                                g_app.tls_trust_anchors, sizeof(g_app.tls_trust_anchors));
                        s_input(p, y, "Server padding", "##tls_server_padding", "Server padding (0-65535)",
                                g_app.tls_server_padding, sizeof(g_app.tls_server_padding));
                        glass_end(p, y);
                    }
                }
                if (aether_settings_section == 5) {
                    settings_section_title("Scanner", aurora::Amber());
                    {
                        const ImVec2 p = glass_begin();
                        float y = p.y + row_pad;
                        const char* modes[] = { "Turbo", "Balanced", "Thorough", "Verified", "Ironclad" };
                        if (g_app.scan_mode > 4) g_app.scan_mode = 1;
                        s_combo(p, y, "Scan mode", "##scan_mode", &g_app.scan_mode, modes, 5);
                        s_hairline(p, y);
                        s_input(p, y, "MASQUE SNI", "##sni", "SNI", g_app.sni, sizeof(g_app.sni));
                        glass_end(p, y);
                    }
                    settings_section_title("WARP API", aurora::Sky());
                    {
                        const ImVec2 p = glass_begin();
                        float y = p.y + row_pad;
                        s_input(p, y, "Address", "##api_address", "Address (default: built-in)",
                                g_app.api_address, sizeof(g_app.api_address));
                        s_input(p, y, "HTTP host", "##api_host", "HTTP host (optional)",
                                g_app.api_host, sizeof(g_app.api_host));
                        s_input(p, y, "TLS SNI", "##api_sni", "TLS SNI (optional)",
                                g_app.api_sni, sizeof(g_app.api_sni));
                        glass_end(p, y);
                    }
                    settings_section_title("Exit Countries", aurora::Mint());
                    {
                        const ImVec2 p = glass_begin();
                        float y = p.y + row_pad;
                        s_input(p, y, "Exit Countries", "##exit_loc",
                                "any (DE,SE accepts / !IR,RU refuses)", g_app.exit_loc, sizeof(g_app.exit_loc));
                        glass_end(p, y);
                    }
                }
            }
            if (settings_category == 3) {
                settings_section_title("Psiphon settings", aurora::Sky());
                const ImVec2 p = glass_begin();
                float y = p.y + row_pad;
                const float fx = p.x + row_pad;
                const float fw = row_w - row_pad * 2.0f;
                // Region selection with human-readable country names and dynamic discovery
                {
                    const std::vector<std::string>& codes = ui_psiphon_regions();
                    std::string wanted = g_app.psiphon_region;
                    for (auto& ch : wanted) ch = (char)toupper((unsigned char)ch);
                    int sel = 0;
                    for (size_t i = 0; i < codes.size(); ++i) {
                        if (codes[i] == wanted) { sel = (int)i; break; }
                    }
                    // Labels are rebuilt only when the code list changes, not
                    // on every frame of the Settings page.
                    static std::vector<std::string> cached_codes;
                    static std::vector<std::string> label_strs;
                    static std::vector<const char*> labels;
                    if (cached_codes != codes) {
                        cached_codes = codes;
                        label_strs.clear();
                        label_strs.reserve(codes.size());
                        for (const auto& c : codes)
                            label_strs.push_back(UiText::rtl(RegionUi::psiphon_label(c)));
                        labels.clear();
                        labels.reserve(label_strs.size());
                        for (const auto& s : label_strs)
                            labels.push_back(s.c_str());
                    }
                    if (s_combo(p, y, "Psiphon region", "##psiphon_region", &sel,
                                labels.data(), (int)labels.size())) {
                        snprintf(g_app.psiphon_region, sizeof(g_app.psiphon_region),
                                 "%s", codes[(size_t)sel].c_str());
                        save_config();
                    }
                }
                // Transport picker. Auto lets tunnel-core try its full default
                // set; every other entry restricts it to exactly one protocol.
                // Labels are display forms (-OSSH dropped from the meek/conjure
                // names, INPROXY-WEBRTC- shortened to INPROXY-) so nothing
                // ellipsizes; the config carries the verbatim constants.
                // Indexes match merge_psiphon_transport in ui_render.h.
                {
                    static const char* kTransports[] = {
                        "Auto", "SSH", "OSSH", "TLS-OSSH", "SHADOWSOCKS-OSSH",
                        "QUIC-OSSH", "UNFRONTED-MEEK", "UNFRONTED-MEEK-HTTPS",
                        "UNFRONTED-MEEK-TICKET", "FRONTED-MEEK",
                        "FRONTED-MEEK-HTTP", "FRONTED-MEEK-QUIC",
                        "CONJURE", "INPROXY-SSH", "INPROXY-OSSH",
                        "INPROXY-TLS-OSSH", "INPROXY-SHADOWSOCKS",
                        "INPROXY-QUIC-OSSH",
                        "INPROXY-UNFRONTED-MEEK",
                        "INPROXY-UNFRONTED-HTTPS",
                        "INPROXY-UNFRONTED-TICKET",
                        "INPROXY-FRONTED-MEEK",
                        "INPROXY-FRONTED-HTTP",
                        "INPROXY-FRONTED-QUIC",
                    };
                    s_combo(p, y, "Psiphon transport", "##psiphon_transport",
                            &g_app.psiphon_transport, kTransports, IM_ARRAYSIZE(kTransports));
                }
                s_hairline(p, y);
                {
                    ImU16 socks_port = (ImU16)g_app.psiphon_socks_port;
                    ImU16 http_port  = (ImU16)g_app.psiphon_http_port;
                    ImGui::SetCursorScreenPos(ImVec2(fx, y));
                    listener_row("Psiphon SOCKS5", &g_app.psiphon_socks_enabled, &socks_port, 1, 65535, fw);
                    y = ImGui::GetCursorScreenPos().y;
                    ImGui::SetCursorScreenPos(ImVec2(fx, y));
                    listener_row("Psiphon HTTP", &g_app.psiphon_http_enabled, &http_port, 1, 65535, fw);
                    y = ImGui::GetCursorScreenPos().y;
                    g_app.psiphon_socks_port = socks_port;
                    g_app.psiphon_http_port  = http_port;
                }
                glass_end(p, y);
            }
            if (settings_category == 4) {
                settings_section_title("Protocol cores", aurora::Mint());
                const ImVec2 p = glass_begin();
                float y = p.y + row_pad * 0.5f;
                const float nav_h = 66.0f * q;
                bool open_firefox = false, open_ur = false, open_cores = false;
                open_firefox = s_nav_row(p, y, "##cores_firefox", "Firefox IP Protection",
                    "Firefox accounts, outbound IP version and transport", AuroraIcon::Globe, nav_h);
                y += nav_h;
                hairline(p, y - p.y);
                y += 2.0f * q;
                open_ur = s_nav_row(p, y, "##cores_urnetwork", "URnetwork",
                    "Transport, log level and ports", AuroraIcon::Route, nav_h);
                y += nav_h;
                hairline(p, y - p.y);
                y += 2.0f * q;
                open_cores = s_nav_row(p, y, "##cores_profiles", "Xray · sing-box · Mihomo",
                    "Saved profiles, subscriptions and configuration tests", AuroraIcon::Shield, nav_h);
                y += nav_h + row_pad * 0.5f;
                glass_end(p, y);
                if (open_firefox) open_firefox_settings();
                if (open_ur) open_urnetwork_settings();
                if (open_cores) open_core_configs();
            }
            ImGui::EndChild();
            ImGui::PopStyleVar();
            fcae_paint::BackdropTint() = 0;
            ImGui::SetCursorScreenPos(ImVec2(set_area_min.x, set_area_min.y + set_area_avail.y));
            ImGui::Dummy(ImVec2(0.0f, 0.0f));
        }

        s_log_scroll_pending = false;
        if (main_page == 2) {
            // Header row and the filter chip rail sit above the log sheet.
            {
                if (!s_log_selection.pressed) g_app.sync_logs(s_logs_revision, s_logs_snapshot, &s_log_times);
                int fcount[5] = {};
                for (const auto& e : s_logs_snapshot) {
                    ++fcount[0];
                    switch (e.first) {
                        case 1: ++fcount[3]; break;
                        case 2: ++fcount[2]; break;
                        case 3: ++fcount[1]; break;
                        default: ++fcount[4]; break;
                    }
                }
                const ImVec2 lcol = ImGui::GetCursorScreenPos();
                const float lavail = std::max(1.0f, ImGui::GetContentRegionAvail().x);
                ImGui::SetCursorScreenPos(ImVec2(lcol.x, ImGui::GetCursorScreenPos().y));
                static const char* const log_filter_names[] = { "All", "Info", "Warn", "Error", "Debug" };
                aurora_chip_rail(log_filter_names, 5, &s_log_filter, lcol.x, lavail, q, fcount);
            }
            // The logs page is one frosted sheet like Home and Settings: the
            // toolbar, rows and footer sit inset on the shared glass pane.
            const ImVec2 log_area_min = ImGui::GetCursorScreenPos();
            const ImVec2 log_area_avail = ImGui::GetContentRegionAvail();
            const float log_glass_pad = 10.0f;
            home_panel_background(log_area_min,
                ImVec2(log_area_min.x + log_area_avail.x, log_area_min.y + log_area_avail.y),
                0.0f, true);
            ImGui::SetCursorScreenPos(ImVec2(log_area_min.x + log_glass_pad,
                                             log_area_min.y + log_glass_pad));
            ImGui::PushStyleVar(ImGuiStyleVar_WindowPadding, ImVec2(8, 6));
            fcae_paint::BackdropTint() = home_panel_fill(true);
            ImGui::BeginChild("##logs_scroll",
                              ImVec2(0, std::max(1.0f, log_area_avail.y - log_glass_pad * 2.0f)),
                              ImGuiChildFlags_AlwaysUseWindowPadding,
                              ImGuiWindowFlags_NoScrollbar | ImGuiWindowFlags_NoScrollWithMouse);
            bool& follow_tail = s_log_follow_tail;
            static bool manual_scroll_last_frame = false;
            static uint64_t rendered_revision = 0;
            // Toolbar row: follow switch on the left and the copy confirmation
            // fading in at the right. It sits straight on the sheet with no
            // backing rectangle of its own.
            const float log_band_h = 36.0f * q;
            {
                const ImVec2 bmin = ImGui::GetCursorScreenPos();
                const float bw = std::max(1.0f, ImGui::GetContentRegionAvail().x);
                ImDrawList* const bd = ImGui::GetWindowDrawList();
                ImGui::SetCursorScreenPos(ImVec2(bmin.x + 4.0f * q,
                    bmin.y + std::floor((log_band_h - ImGui::GetFrameHeight()) * 0.5f)));
                if (fcae::Switch("Auto scroll", &g_app.auto_scroll, 0.82f))
                    follow_tail = g_app.auto_scroll;
                const float copied = g_app.copy_status_alpha(!animations);
                if (copied > 0.0f) {
                    const float cs = 10.5f * q;
                    const ImVec2 cb = aurora_text_size(g_app.copy_status, cs);
                    aurora_text(bd, ImVec2(bmin.x + bw - 10.0f * q - cb.x,
                                           std::floor(bmin.y + (log_band_h - cb.y) * 0.5f)),
                                aurora::Alpha(aurora::Mint(), (int)std::lround(255.0f * copied)),
                                g_app.copy_status, cs);
                    ui_request_redraw();
                }
                ImGui::SetCursorScreenPos(ImVec2(bmin.x, bmin.y + log_band_h));
                ImGui::Dummy(ImVec2(0, 0));
            }

            // Reserve a real footer below the log rows so the Latest control
            // never covers the newest lines, including on short desktop windows.
            const float log_footer_h = 40.0f * q;
            const float log_height = std::max(1.0f, ImGui::GetContentRegionAvail().y
                - log_footer_h - ImGui::GetStyle().ItemSpacing.y);
            ImGui::PushStyleVar(ImGuiStyleVar_WindowPadding, ImVec2(8.0f * q, 6.0f * q));
            ImGui::BeginChild("##log", ImVec2(0, log_height), ImGuiChildFlags_AlwaysUseWindowPadding,
                              ImGuiWindowFlags_HorizontalScrollbar | ImGuiWindowFlags_AlwaysVerticalScrollbar);

            // Take a thread-safe snapshot of the logs for rendering.
            // This avoids a data race with the FFI callback thread which
            // calls add_log() concurrently.
            auto& revision = s_logs_revision;
            auto& logs_snapshot = s_logs_snapshot;
            // A press owns a stable snapshot until release. A ring-buffer
            // eviction during that gesture must never retarget the row being
            // copied to a different log line.
            if (!s_log_selection.pressed) {
                const uint64_t old_revision = revision;
                g_app.sync_logs(revision, logs_snapshot, &s_log_times);
                // Index-based selection is no longer trustworthy after any
                // buffer mutation; clear it rather than highlight/copy a new row.
                if (old_revision != ~0ULL && revision != old_revision)
                    s_log_selection.clear();
            }
            // The footer states what the panel holds and whether it is live, so
            // it has to be measured from the same snapshot the rows come from.
            const size_t log_total = logs_snapshot.size();

            // Displayed rows in the current filter, mapped back to snapshot
            // indices. Selection is stored in this displayed order. The map
            // only depends on the snapshot revision and the filter, so it is
            // rebuilt when either changes, not on every frame.
            static std::vector<int> s_log_visible;
            static uint64_t s_log_visible_revision = ~0ULL;
            static int s_log_visible_filter = -1;
            if (s_log_visible_revision != revision || s_log_visible_filter != s_log_filter) {
                s_log_visible_revision = revision;
                s_log_visible_filter = s_log_filter;
                s_log_visible.clear();
                s_log_visible.reserve(logs_snapshot.size());
                for (int li = 0; li < (int)logs_snapshot.size(); ++li) {
                    const int lv = logs_snapshot[(size_t)li].first;
                    const bool keep = s_log_filter == 0
                        || (s_log_filter == 1 && lv == 3)
                        || (s_log_filter == 2 && lv == 2)
                        || (s_log_filter == 3 && lv == 1)
                        || (s_log_filter == 4 && (lv == 0 || lv >= 4));
                    if (keep) s_log_visible.push_back(li);
                }
            }

            // The widest line in the buffer. Every row is made that wide, so
            // the panel has something to scroll to sideways and shows the
            // scrollbar that goes with it: ImGui sizes a child's content from
            // the items submitted to it, and rows that spanned only the visible
            // width left a long line running off the edge with no bar and no
            // way to reach its end. Measured once per change of the buffer or
            // of the font, not once per frame -- the buffer is a couple of
            // hundred lines and the answer only moves when a line does.
            static uint64_t wide_revision = ~0ULL;
            static ImFont* wide_font = nullptr;
            static float wide_size = 0.0f;
            static float wide_px = 0.0f;
            ImFont* const wide_font_now = ImGui::GetFont();
            const float wide_size_now = ImGui::GetFontSize();
            if (revision != wide_revision || wide_font_now != wide_font || wide_size_now != wide_size) {
                wide_revision = revision;
                wide_font = wide_font_now;
                wide_size = wide_size_now;
                wide_px = 0.0f;
                for (const auto& entry : logs_snapshot) {
                    const std::string shown = entry.second.empty() ? std::string(" ") : UiText::rtl(entry.second);
                    wide_px = ImMax(wide_px,
                        wide_font_now->CalcTextSizeA(wide_size_now, FLT_MAX, 0.0f, shown.c_str()).x);
                }
            }

            // Clicking the panel where a row is not (below the last line, or
            // to the right of a short one, outside the text) drops the
            // selection, as a text control does. Inside the rows the press
            // belongs to the gesture.
            if (ImGui::IsWindowHovered() && ImGui::IsMouseClicked(0) && !ImGui::IsAnyItemHovered())
                s_log_selection.clear();

            // Ctrl+C copies the selection; Ctrl+A takes the whole buffer, which
            // is what selects everything in any other text control.
            {
                const ImGuiIO& kio = ImGui::GetIO();
                const bool ctrl = kio.KeyCtrl || kio.KeySuper;
                if (ImGui::IsWindowFocused(ImGuiFocusedFlags_ChildWindows) && ctrl && !s_log_selection.empty()) {
                    if (ImGui::IsKeyPressed(ImGuiKey_C, false)) {
                        const std::string picked = log_selection_text(
                            s_log_selection, logs_snapshot, ImGui::GetFont(), ImGui::GetFontSize(), &s_log_visible);
                        if (!picked.empty()) {
                            ImGui::SetClipboardText(picked.c_str());
                            g_app.note_copy("Selection copied");
                            ui_request_redraw();
                        }
                    }
                }
                if (ImGui::IsWindowFocused(ImGuiFocusedFlags_ChildWindows) && ctrl
                    && ImGui::IsKeyPressed(ImGuiKey_A, false) && !s_log_visible.empty()) {
                    s_log_selection.anchor_row = 0;
                    s_log_selection.anchor_x = 0.0f;
                    s_log_selection.focus_row = (int)s_log_visible.size() - 1;
                    s_log_selection.focus_x = FLT_MAX;
                    s_log_selection.dragging = false;
                    s_log_selection.pressed = false;
                }
            }

            const bool manual_scroll =
#if defined(ANDROID)
                android_ui_is_scrolling() ||
#endif
                (ImGui::IsWindowHovered() &&
                    (ImGui::GetIO().MouseWheel != 0.0f || ImGui::IsMouseDragging(0))) ||
                (ImGui::IsWindowFocused() &&
                    (ImGui::IsKeyPressed(ImGuiKey_PageUp) || ImGui::IsKeyPressed(ImGuiKey_PageDown) ||
                     ImGui::IsKeyPressed(ImGuiKey_Home) || ImGui::IsKeyPressed(ImGuiKey_End) ||
                     ImGui::IsKeyPressed(ImGuiKey_UpArrow) || ImGui::IsKeyPressed(ImGuiKey_DownArrow)));
            if (manual_scroll || manual_scroll_last_frame) {
                follow_tail = ImGui::GetScrollY() >= ImGui::GetScrollMaxY() - 4.0f;
            }
            manual_scroll_last_frame = manual_scroll;
            const bool should_scroll = g_app.auto_scroll && follow_tail && !manual_scroll &&
                !ImGui::IsMouseDown(0) && !ImGui::IsPopupOpen(nullptr, ImGuiPopupFlags_AnyPopupId);
            if (manual_scroll || (should_scroll &&
                (revision != rendered_revision || ImGui::GetScrollY() < ImGui::GetScrollMaxY() - 1.0f))) {
                s_log_scroll_pending = true;
            }
            rendered_revision = revision;

            if (s_log_filter_seen != s_log_filter) {
                s_log_filter_seen = s_log_filter;
                s_log_selection.clear();
            }
            const float log_row_font_size = ImGui::GetFontSize();
            const float ts_scale = 0.86f;
            char ts_sample[32];
            aurora_log_time(1700000000123ULL, ts_sample, sizeof(ts_sample));
            ImGui::PushFont(nullptr, log_row_font_size * ts_scale);
            const float ts_w = ImGui::CalcTextSize(ts_sample).x;
            const float lv_w = ImGui::CalcTextSize("DEBUG").x;
            ImGui::PopFont();
            const float col_gap = 8.0f * q;
            const float prefix_w = ts_w + col_gap + lv_w + col_gap;
            ImGuiListClipper clipper;
            clipper.Begin((int)s_log_visible.size());
            // SetScrollHereY must refer to the actual final row, not whichever
            // row the clipper last happened to render in the old viewport.
            if (should_scroll && !s_log_visible.empty())
                clipper.IncludeItemByIndex((int)s_log_visible.size() - 1);
            while (clipper.Step()) {
                for (int vi = clipper.DisplayStart; vi < clipper.DisplayEnd; vi++) {
                    const int i = s_log_visible[(size_t)vi];
                    auto& [lvl, msg] = logs_snapshot[(size_t)i];
                    ImVec4 c;
                    switch (lvl) {
                        case 1:  c = ImVec4(1.00f, 0.64f, 0.69f, 1.0f); break;  // error: soft rose
                        case 2:  c = ImVec4(0.99f, 0.91f, 0.71f, 1.0f); break;  // warn: pale amber
                        case 3:  c = ImVec4(0.78f, 0.85f, 0.93f, 1.0f); break;  // info
                        default: c = ImVec4(0.72f, 0.80f, 0.90f, 1.0f); break;  // debug
                    }
                    // The row is a Selectable rather than plain text, which is
                    // what makes it selectable at all: on a desktop a drag
                    // sweeps it, on a phone a press-and-hold does, and the
                    // keyboard reaches it. It paints no background of its own
                    // (the highlight below is the visible part), so the panel
                    // keeps its colour.
                    ImGui::PushStyleColor(ImGuiCol_Text, c);
                    ImGui::PushID(i);
                    // rtl() returns a borrowed pointer for lines without RTL
                    // text; keeping it as a pointer avoids copying (and
                    // allocating) every visible line on every frame.
                    const char* const shown = msg.empty() ? " " : UiText::rtl(msg);
                    ImFont* const row_font = ImGui::GetFont();
                    const float row_size = ImGui::GetFontSize();
                    const float row_h = ImGui::GetTextLineHeight();
                    const ImVec2 row_min = ImGui::GetCursorScreenPos();
                    // The selectable has to span the panel's width, not just
                    // the text's: a drag that starts to the right of a short
                    // line and moves up still has to extend the selection. It
                    // spans the widest line as well, which is what gives the
                    // panel its sideways scroll.
                    const float row_span = ImMax(ImMax(ImGui::GetContentRegionAvail().x, 1.0f), wide_px + prefix_w);
                    ImGui::PushStyleColor(ImGuiCol_Header, IM_COL32(0, 0, 0, 0));
                    // The row answers the pointer, because it is a control now:
                    // a click on it copies the line.
                    ImGui::PushStyleColor(ImGuiCol_HeaderHovered, IM_COL32(94, 234, 212, 30));
                    ImGui::PushStyleColor(ImGuiCol_HeaderActive, IM_COL32(94, 234, 212, 58));
                    ImGui::Selectable("##row", false, ImGuiSelectableFlags_AllowOverlap,
                                      ImVec2(row_span, row_h));
                    ImGui::PopStyleColor(3);
                    const bool row_hovered = ImGui::IsItemHovered();
                    const bool row_active = ImGui::IsItemActive();
                    const ImGuiIO& lio = ImGui::GetIO();

                    // The row is its own copy control: a press that does not
                    // travel takes the line when it is released. There is no
                    // separate mark to aim at, which is the whole point on a
                    // phone, where a finger has no resting pointer to aim with.
                    if (row_hovered) ImGui::SetMouseCursor(ImGuiMouseCursor_Hand);

                    // The pointer position inside the row's message column (the
                    // timestamp and level sit before it). The character lookup
                    // is only needed for a double click, not for every visible
                    // row on every frame.
                    const float caret_x = lio.MousePos.x - (row_min.x + prefix_w);

                    // A warning row carries a soft amber wash from the left
                    // edge fading out to the right.
                    ImDrawList* const rd = ImGui::GetWindowDrawList();
                    if (lvl == 2) {
                        rd->AddRectFilledMultiColor(ImVec2(row_min.x, row_min.y),
                            ImVec2(row_min.x + row_span, row_min.y + row_h),
                            IM_COL32(251, 191, 36, 26), IM_COL32(251, 191, 36, 0),
                            IM_COL32(251, 191, 36, 0), IM_COL32(251, 191, 36, 26));
                    }
                    // The selection, painted behind the glyphs of this row. One
                    // rectangle per row: the ends are stored as x positions in
                    // their own row, so a row between the two ends is selected
                    // from its left edge to its right one, and the two rows the
                    // gesture ended on keep the exact character it stopped at.
                    if (!s_log_selection.empty())
                    {
                        int r0 = 0, r1 = 0;
                        float x0 = 0.0f, x1 = 0.0f;
                        s_log_selection.ordered(r0, x0, r1, x1);
                        if (vi >= r0 && vi <= r1)
                        {
                            const ImVec2 text_w = row_font->CalcTextSizeA(
                                row_size, FLT_MAX, 0.0f, shown);
                            float sel_a = (vi == r0) ? x0 : 0.0f;
                            float sel_b = (vi == r1) ? x1 : text_w.x;
                            sel_a = ImClamp(sel_a, 0.0f, text_w.x);
                            sel_b = ImClamp(sel_b, 0.0f, text_w.x);
                            if (sel_b > sel_a)
                                rd->AddRectFilled(
                                    ImVec2(row_min.x + prefix_w + sel_a, row_min.y),
                                    ImVec2(row_min.x + prefix_w + sel_b, row_min.y + row_h),
                                    IM_COL32(94, 234, 212, 96), 2.0f);
                        }
                    }

                    // Fixed columns: timestamp, level, message. The message is
                    // drawn rather than emitted as an item, because the
                    // Selectable above owns the row's hit area and two
                    // overlapping items would each eat half the drag.
                    {
                        const float sub_size = row_size * ts_scale;
                        char ts_text[32];
                        aurora_log_time(i < (int)s_log_times.size() ? s_log_times[(size_t)i] : 0ULL,
                                        ts_text, sizeof(ts_text));
                        ImFont* const sub_font = ImGui::GetFont();
                        const ImVec2 sub_ts = sub_font->CalcTextSizeA(sub_size, FLT_MAX, 0.0f, ts_text);
                        const float sub_y = std::floor(row_min.y + (row_h - sub_ts.y) * 0.5f);
                        rd->AddText(sub_font, sub_size, ImVec2(row_min.x, sub_y),
                                    IM_COL32(95, 116, 146, 255), ts_text);
                        const char* lv_txt = lvl == 1 ? "ERROR" : lvl == 2 ? "WARN"
                                           : lvl == 3 ? "INFO" : "DEBUG";
                        const ImU32 lv_col = lvl == 1 ? IM_COL32(253, 164, 175, 255)
                                           : lvl == 2 ? IM_COL32(252, 211, 77, 255)
                                           : lvl == 3 ? IM_COL32(125, 211, 252, 255)
                                                      : IM_COL32(127, 147, 176, 255);
                        const float lv_x = row_min.x + ts_w + col_gap;
                        rd->AddText(sub_font, sub_size, ImVec2(lv_x, sub_y), lv_col, lv_txt);
                        rd->AddText(sub_font, sub_size,
                                    ImVec2(lv_x + std::max(0.45f, sub_size * 0.022f), sub_y), lv_col, lv_txt);
                        rd->AddText(row_font, row_size, ImVec2(row_min.x + prefix_w, row_min.y),
                                    ImGui::GetColorU32(c), shown);
                    }

                    // A press on a row is the start of a selection; while the
                    // button is down, whichever row is under the pointer is its
                    // moving end. `pressed` keeps the press from being restarted
                    // by the next row in the same frame.
                    if (row_hovered && ImGui::IsMouseClicked(0) && !s_log_selection.pressed) {
                        s_log_selection.begin(vi, caret_x);
                        s_log_selection.pressed = true;
                        s_log_selection.dragging = false;
                        s_log_word_taken = false;
                    }
                    if (s_log_selection.pressed && (row_hovered || row_active)) {
                        s_log_selection.extend(vi, caret_x);
                        if (ImFabs(caret_x - s_log_selection.anchor_x) > 1.0f
                            || vi != s_log_selection.anchor_row)
                            s_log_selection.dragging = true;
                    }
                    if (row_hovered && ImGui::IsMouseDoubleClicked(0)) {
                        // A double click on a word takes the word, as in any
                        // text control. The word is found from the caret.
                        const size_t shown_len = strlen(shown);
                        const int caret = log_caret_for_x(shown, row_font, row_size, caret_x);
                        const size_t at = log_utf8_floor(shown, shown_len, caret);
                        size_t lo = at, hi = at;
                        const auto word = [](char ch) {
                            const unsigned char u = (unsigned char)ch;
                            return !(u == ' ' || u == '\t' || u == ':' || u == ',' || u == '='
                                     || u == '/' || u == '(' || u == ')' || u == '"'
                                     || u == '\'' || u == '[' || u == ']');
                        };
                        while (lo > 0 && word(shown[lo - 1])) --lo;
                        while (hi < shown_len && word(shown[hi])) ++hi;
                        if (hi > lo) {
                            const std::string word_text(shown + lo, hi - lo);
                            ImGui::SetClipboardText(word_text.c_str());
                            g_app.note_copy("Word copied");
                            s_log_word_taken = true;
                        }
                    }
                    if (ImGui::BeginPopupContextItem("log_ctx")) {
                        if (ImGui::MenuItem("Copy line")) {
                            ImGui::SetClipboardText(msg.c_str());
                            g_app.note_copy("Line copied");
                        }
                        if (ImGui::MenuItem("Copy all")) {
                            std::string all = g_app.logs_as_text();
                            ImGui::SetClipboardText(all.c_str());
                            g_app.note_copy("Copied!");
                        }
                        ImGui::EndPopup();
                    }
                    ImGui::PopID();
                    ImGui::PopStyleColor();
                    if (should_scroll && vi == (int)s_log_visible.size() - 1)
                        ImGui::SetScrollHereY(1.0f);
                }
            }
            // Ending the gesture, decided once for the panel rather than once
            // per row: the button can come up anywhere, including outside the
            // window, and the rows that are not on screen this frame still have
            // to be part of what gets copied.
            if (s_log_selection.pressed && !ImGui::IsMouseDown(0)) {
                s_log_selection.pressed = false;
                const ImGuiIO& pointer_io = ImGui::GetIO();
                const int row = s_log_selection.anchor_row;
                const bool on_row = row >= 0 && row < (int)s_log_visible.size();
                // A press that did not travel is a click on a line, and a click
                // on a line copies it: the line is what a reader takes out of a
                // log, so the gesture that takes it is the one they already
                // make. Held for half a second it becomes a selection of the
                // whole row instead, which stays marked and copies on release.
                if (!s_log_selection.dragging && !s_log_word_taken && on_row &&
                    pointer_io.MouseDragMaxDistanceSqr[0] < 64.0f) {
                    if (pointer_io.MouseDownDurationPrev[0] < 0.55f) {
                        const std::string& line = logs_snapshot[(size_t)s_log_visible[(size_t)row]].second;
                        if (!line.empty()) {
                            ImGui::SetClipboardText(line.c_str());
                            g_app.note_copy("Line copied");
                            ui_request_redraw();
                        }
                        s_log_selection.clear();
                    } else {
                        s_log_selection.focus_row = row;
                        s_log_selection.anchor_x = 0.0f;
                        s_log_selection.focus_x = FLT_MAX;
                        s_log_selection.dragging = true;
                    }
                }
                s_log_word_taken = false;
                if (s_log_selection.dragging) {
                    const std::string picked = log_selection_text(
                        s_log_selection, logs_snapshot, ImGui::GetFont(), ImGui::GetFontSize(), &s_log_visible);
                    int r0 = 0, r1 = 0;
                    float x0 = 0.0f, x1 = 0.0f;
                    s_log_selection.ordered(r0, x0, r1, x1);
                    if (!picked.empty()) {
                        ImGui::SetClipboardText(picked.c_str());
                        g_app.note_copy(r1 == r0 ? "Line copied" : "%d lines copied", r1 - r0 + 1);
                        ui_request_redraw();
                    }
                }
                s_log_selection.dragging = false;
            }
            ImGui::EndChild();
            ImGui::PopStyleVar();
            // Fixed footer, below and outside the scrolled/clipped log rows.
            // It used to hold one unlabelled button called "Latest", which said
            // nothing about what the panel was showing and looked like a page
            // tab that had lost its siblings. The footer places the count on
            // the left, what the panel is following beside it, and the jump
            // back to the tail on the right -- a real action, so it
            // is only a target when the view has actually been scrolled away.
            ImGui::BeginChild("##log_footer", ImVec2(0, log_footer_h), ImGuiChildFlags_None);
            {
                const bool at_tail = follow_tail && g_app.auto_scroll;
                const float fq = q;
                const ImVec2 fmin = ImGui::GetCursorScreenPos();
                const float fw = std::max(1.0f, ImGui::GetContentRegionAvail().x);
                const float fh = log_footer_h;
                ImDrawList* const fd = ImGui::GetWindowDrawList();
                // Only a faint hairline separates the footer from the rows;
                // the actions themselves are plain text, not pills.
                fd->AddRectFilled(fmin, ImVec2(fmin.x + fw, fmin.y + 1.0f), IM_COL32(255, 255, 255, 16));
                const float ph = 30.0f * fq;
                const float gap = 4.0f * fq;
                auto action_w = [&](const char* label) {
                    return aurora_text_size(label, 12.0f * fq, true).x + 18.0f * fq;
                };
                const float w_latest = action_w("Latest");
                const float w_copy = action_w("Copy all");
                const float w_clear = action_w("Clear");
                float px = fmin.x + 2.0f * fq;
                const float py = std::floor(fmin.y + (fh - ph) * 0.5f);
                if (aurora_text_action("##log_clearall", "Clear", ImVec2(px, py), ImVec2(w_clear, ph), fq)) {
                    g_app.clear_logs(); follow_tail = true; s_log_scroll_pending = true;
                }
                px += w_clear + gap;
                if (aurora_text_action("##log_copyall", "Copy all", ImVec2(px, py), ImVec2(w_copy, ph), fq)) {
                    std::string all = g_app.logs_as_text();
                    ImGui::SetClipboardText(all.c_str());
                    g_app.note_copy("Copied!");
                }
                const float latest_x = fmin.x + fw - 2.0f * fq - w_latest;
                if (aurora_text_action("##logs_latest", "Latest", ImVec2(latest_x, py), ImVec2(w_latest, ph), fq, true)) {
                    g_app.auto_scroll = true; follow_tail = true;
                    manual_scroll_last_frame = false; s_log_scroll_pending = true;
                }
                ImGui::SetCursorScreenPos(ImVec2(fmin.x, fmin.y + fh));
                ImGui::Dummy(ImVec2(0, 0));
            }
            ImGui::EndChild();
            ImGui::EndChild();
            ImGui::PopStyleVar();
            fcae_paint::BackdropTint() = 0;
            ImGui::SetCursorScreenPos(ImVec2(log_area_min.x, log_area_min.y + log_area_avail.y));
            ImGui::Dummy(ImVec2(0.0f, 0.0f));
        }

    if (animations && s_page_fade < 1.0f) {
        const float u = std::clamp(s_page_fade, 0.0f, 1.0f);
        const float eased = u * u * (3.0f - 2.0f * u);
        const float dx = (1.0f - eased) * 24.0f * q * s_page_dir;
        const float dy = (1.0f - eased) * 5.0f * q;
        aurora_transform_window_tree(page_content_window, dx, dy, 0.30f + 0.70f * eased);
        if (s_page_fade < 1.0f) ui_request_redraw();
    }
    ImGui::EndChild();

    // The content pane ends above the fixed bottom navigation row, so each
    // page gets the full remaining width and height without the nav covering it.
    ImGui::SetCursorPosY(nav_y);
    ImGui::SetCursorPosX(ImGui::GetWindowContentRegionMin().x);
    const ImVec2 nav_left = ImGui::GetCursorScreenPos();
    const float available_width = ImGui::GetContentRegionAvail().x;
    const float nav_width_all = std::min(360.0f * q, available_width * 0.96f);
    const ImVec2 nav_origin(nav_left.x + (available_width - nav_width_all) * 0.5f, nav_left.y);
    ImDrawList* nav_draw = ImGui::GetWindowDrawList();
    const float nav_gap = 5.0f * q;
    const float nav_width = std::max(1.0f, (nav_width_all - nav_gap * 4.0f) / 3.0f);
    const ImVec2 nav_end(nav_origin.x + nav_width_all, nav_origin.y + nav_height);
    const float nav_radius = nav_height * 0.5f;
    // Aurora dock: dark glass capsule, blurred wallpaper beneath, hairline rim
    // and a specular top edge.
    home_glass_backdrop(nav_draw, nav_origin, nav_end, nav_radius);
    nav_draw->AddRectFilled(nav_origin, nav_end, IM_COL32(14, 27, 48, 198), nav_radius);
    nav_draw->AddRectFilled(nav_origin, nav_end, IM_COL32(255, 255, 255, 8), nav_radius);
    nav_draw->AddRect(nav_origin, nav_end, IM_COL32(255, 255, 255, 36), nav_radius, 0, 1.0f);
    if (nav_height > 20.0f)
        nav_draw->AddRectFilled(ImVec2(nav_origin.x + nav_radius, nav_origin.y + 1.4f),
                                ImVec2(nav_end.x - nav_radius, nav_origin.y + 2.2f),
                                IM_COL32(255, 255, 255, 42));
    // The selection pill glides with a fixed-duration ease-in-out curve rather
    // than an exponential chase: it always starts and stops at zero velocity,
    // so rapid page switches never look flaky or overshoot. Animations off
    // snaps it to the target.
    if (!s_nav_sel_init) {
        s_nav_sel = s_nav_from = s_nav_to = (float)main_page;
        s_nav_sel_init = true;
    }
    if (s_nav_to != (float)main_page) {
        s_nav_from = s_nav_sel;
        s_nav_to = (float)main_page;
        s_nav_t = animations ? 0.0f : 1.0f;
    }
    if (animations && s_nav_t < 1.0f) {
        const float dt = std::clamp(ImGui::GetIO().DeltaTime, 0.0f, 0.1f);
        s_nav_t = std::min(1.0f, s_nav_t + dt / 0.28f);
        const float tt = s_nav_t;
        const float e = tt < 0.5f ? 4.0f * tt * tt * tt
                                  : 1.0f - std::pow(-2.0f * tt + 2.0f, 3.0f) * 0.5f;
        s_nav_sel = s_nav_from + (s_nav_to - s_nav_from) * e;
        if (s_nav_t >= 1.0f) s_nav_sel = s_nav_to;
        ui_request_redraw();
    } else {
        s_nav_sel = (float)main_page;
    }
    {
        const float pill_x = nav_origin.x + nav_gap + s_nav_sel * (nav_width + nav_gap);
        const ImVec2 pmin(pill_x, nav_origin.y + nav_gap);
        const ImVec2 pmax(pill_x + nav_width, nav_end.y - nav_gap);
        const float pr = (pmax.y - pmin.y) * 0.5f;
        // Soft mint glow below the selected pill.
        nav_draw->AddRectFilled(ImVec2(pmin.x + 4.0f * q, pmin.y + 3.0f * q),
                                ImVec2(pmax.x - 4.0f * q, pmax.y + 4.0f * q),
                                IM_COL32(94, 234, 212, 22), pr);
        nav_draw->AddRectFilled(pmin, pmax, IM_COL32(94, 234, 212, 40), pr);
        // Top-half gradient lift.
        nav_draw->AddRectFilled(pmin, ImVec2(pmax.x, pmin.y + (pmax.y - pmin.y) * 0.55f),
                                IM_COL32(94, 234, 212, 22), pr, ImDrawFlags_RoundCornersTop);
        nav_draw->AddRect(pmin, pmax, IM_COL32(94, 234, 212, 92), pr, 0, 1.0f);
        if (pmax.x - pmin.x > 24.0f)
            nav_draw->AddRectFilled(ImVec2(pmin.x + pr, pmin.y + 1.4f),
                                    ImVec2(pmax.x - pr, pmin.y + 2.1f),
                                    IM_COL32(255, 255, 255, 64));
    }
    const float nav_dt = std::clamp(ImGui::GetIO().DeltaTime, 0.0f, 0.1f);
    const float nav_hover_blend = animations ? (1.0f - std::exp(-nav_dt * 18.0f)) : 1.0f;
    ImGui::SetCursorScreenPos(ImVec2(nav_origin.x + nav_gap, nav_origin.y + nav_gap));
    auto nav_button = [&](const char* label, int page) {
        const bool selected = main_page == page;
        const ImVec2 size(nav_width, std::max(1.0f, nav_height - nav_gap * 2.0f));
        const bool pressed = ImGui::InvisibleButton(label, size, ImGuiButtonFlags_EnableNav);
        const bool hovered = ImGui::IsItemHovered();
        const bool held = ImGui::IsItemActive();
        const bool focused = ImGui::IsItemFocused() && ImGui::GetIO().NavVisible;
        const ImVec2 min = ImGui::GetItemRectMin(), max = ImGui::GetItemRectMax();
        float& hv = s_nav_hover[page];
        const float htarget = (hovered || held) ? 1.0f : 0.0f;
        if (animations) {
            hv += (htarget - hv) * nav_hover_blend;
            if (std::fabs(htarget - hv) < 0.002f) hv = htarget;
            else ui_request_redraw();
        } else {
            hv = htarget;
        }
        const float sel_cover = std::clamp(1.0f - std::fabs(s_nav_sel - (float)page), 0.0f, 1.0f);
        if (!selected && hv > 0.01f && sel_cover < 0.5f)
            nav_draw->AddRectFilled(min, max,
                IM_COL32(255, 255, 255, (int)std::lround(16.0f * hv)), (max.y - min.y) * 0.5f);
        if (focused)
            nav_draw->AddRect(ImVec2(min.x - 1.0f, min.y - 1.0f),
                              ImVec2(max.x + 1.0f, max.y + 1.0f),
                              IM_COL32(208, 235, 255, 220), (max.y - min.y) * 0.5f, 0, 1.2f);
        const float icon_size = 23.0f * q;
        const float label_size = 13.5f * q;
        const ImVec2 text_size = aurora_text_size(label, label_size);
        const float inner_width = std::max(1.0f, nav_width - 8.0f * q);
        float draw_label_size = label_size;
        if (text_size.x > inner_width && text_size.x > 0.0f)
            draw_label_size = label_size * std::max(0.72f, inner_width / text_size.x);
        const ImVec2 ts = aurora_text_size(label, draw_label_size);
        const float gap = 2.5f * q;
        const float block_h = icon_size + gap + ts.y;
        const float top = min.y + std::floor((size.y - block_h) * 0.5f);
        const float cx = (min.x + max.x) * 0.5f;
        const ImU32 ink = aurora::Mix(IM_COL32(147, 167, 196, 255),
                                      IM_COL32(242, 255, 252, 255), std::max(sel_cover, hv * 0.6f));
        const ImU32 glyph_ink = aurora::Mix(ink, aurora::Mint(),
                                            selected ? 1.0f : std::max(sel_cover, hv * 0.5f));
        const AuroraIcon glyph = page == 1 ? AuroraIcon::Home
            : page == 0 ? AuroraIcon::Settings : AuroraIcon::Logs;
        aurora_glyph(nav_draw, glyph, ImVec2(cx, top + icon_size * 0.5f), icon_size, glyph_ink);
        aurora_text(nav_draw, ImVec2(std::floor(cx - ts.x * 0.5f), top + icon_size + gap),
                    ink, label, draw_label_size, selected);
        if (pressed && main_page != page) { main_page = page; ui_request_redraw(); }
    };
    nav_button("Settings", 0);
    ImGui::SameLine(0, nav_gap);
    nav_button("Home", 1);
    ImGui::SameLine(0, nav_gap);
    nav_button("Logs", 2);

#if defined(ANDROID)
    android_ui_render_app_picker();
#else
    PlatformAppRouting::picker();
#endif
    render_protocol_editor();
    s_firefox_captcha_embedded = false;
    render_core_configs();
    render_firefox_settings();
    render_urnetwork_settings();
    render_firefox_add_account();
    render_firefox_code_prompt();
    render_firefox_captcha_popup();
    fcae_dialog_detail::finish_frame();

    ImGui::PopStyleVar(2);
    ImGui::End();
#if !defined(ANDROID) && !defined(__IPHONE_OS_VERSION_MIN_REQUIRED) && !defined(FCAE_IOS)
    static ImGuiHorizontalDrag horizontal_drag;
    if (horizontal_drag.update()) ui_request_redraw();
#endif
}

#if defined(ANDROID)
void ui_release_view() {
    fcae_sponsor_set_ui_active(false);
    // The view is gone (rather than merely hidden), so its retained sponsor
    // still is disposable too. Encoded disk cache and active sessions survive;
    // the sponsor service hydrates the media again when a view returns.
    fcae_sponsor_release_media();
    std::vector<uint8_t>{}.swap(s_sponsor_rgba);
    std::vector<uint8_t>{}.swap(s_sponsor_background_rgba);
    s_sponsor_loaded_foreground_generation = 0;
    s_sponsor_loaded_background_generation = 0;
    s_sponsor_fg_image = {};
    s_sponsor_bg_image = {};
    background_forget_pixels();
    mountain_forget_pixels();
    s_about_popup_open = false;
    s_connection_info_popup_open = false;
    s_update_popup_open = false;
    s_update_decode_popup_open = false;
    s_update_error_popup_open = false;
    std::vector<char>{}.swap(s_core_text_buf);
    s_core_editor_open = s_core_configs_popup_open = false;
    s_core_editor_fresh = false;
    s_core_editor_row = -1;
    s_core_name_buf[0] = s_core_status[0] = 0;
    std::vector<int>{}.swap(s_chain_draft);
    s_protocol_editor_popup_open = false;
    s_firefox_settings_popup_open = s_firefox_settings_visible = false;
    s_firefox_add_popup_open = s_firefox_code_popup_open = false;
    s_firefox_add_should_close = s_firefox_code_should_close = false;
    std::vector<uint8_t>{}.swap(s_firefox_captcha_rgba);
    s_firefox_captcha_width = s_firefox_captcha_height = 0;
    s_firefox_captcha_image = {};
    g_app.firefox_captcha_id = 0;
    decltype(s_logs_snapshot){}.swap(s_logs_snapshot);
    s_logs_revision = ~0ULL;
    // The next view opens on Home, on the first settings category, with the
    // log at its newest line: what a new process shows.
    s_main_page = 1;
    s_settings_category = s_aether_settings_section = 0;
    s_settings_scroll_cat = -1;
    s_log_follow_tail = true;
    s_page_shown = -1;
    s_page_fade = 1.0f;
    s_page_dir = 0.0f;
    s_nav_sel = s_nav_from = s_nav_to = 1.0f;
    s_nav_t = 1.0f;
    s_nav_sel_init = false;
    for (float& hv : s_nav_hover) hv = 0.0f;
    fcae::detail::ResetComboState();
    // The next surface must paint immediately: forget the idle fingerprint and
    // any animation-cadence gate left over from the destroyed view.
    s_idle_signature_valid = false;
    s_anim_frame_requested.store(false, std::memory_order_relaxed);
    s_last_paint_at = 0.0;
    ui_request_redraw();
}
#endif
