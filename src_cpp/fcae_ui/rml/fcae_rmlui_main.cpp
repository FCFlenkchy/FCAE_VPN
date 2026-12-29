// FCAE VPN -- RmlUi host.
//
// This is the entry point for the RmlUi variant of the interface. It owns an
// RmlUi context for the window, loads the compiled-in documents, and
// drives the same application state the Dear ImGui build drives.
//
// The renderer is intentionally small and complete: RmlUi's RenderInterface is
// a leaf, so a backend (OpenGL, Metal, D3D11) only has to supply the eleven
// entry points below. This file implements the parts that are engine
// independent (document lifetime, the three pages, the page switch) and leaves
// the geometry submission to fcae_rmlui_render_*(), which each platform
// frontend provides.
//
// Anything the interface needs from the engine goes through fcae.h, exactly as
// ui_render.cpp does, so a change to a setting on the RmlUi page is stored by
// the same code as a change on the Dear ImGui page.

#include "RmlUi/Core.h"
#include "RmlUi/Core/ElementUtilities.h"
#include "RmlUi/Core/TextInputHandler.h"

#include "fcae.h"
#if defined(ANDROID)
#include "android_ui.h"
#elif defined(FCAE_IOS)
#include "Platform.h"
#define fcae_get_telemetry ios_telemetry
#define fcae_tun_paused ios_tun_paused
#define fcae_pause_tun ios_tun_control
#define fcae_resume_tun ios_tun_control
#endif

extern "C" void fcae_ui_diagnostic(uint32_t event, uint32_t value);
#include "ui_render.h"
#include "fcae_rmlui_host.h"
#include "fcae_rmlui_documents.h"
#include "fcae_ui_layer.h"
#include "fcae_rmlui_settings.h"
#include "fcae_rmlui_update.h"
#include "fcae_rmlui_bidi.h"
#include "ui_cjk_font.h"
#include "fcae_ui/shared/region_labels.h"

#include <algorithm>
#include <chrono>
#include <ctime>
#include <cctype>
#include <cmath>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <set>
#include <unordered_map>
#include <atomic>
#include <mutex>
#include <thread>
#include <utility>
#include <vector>
#if defined(_WIN32)
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#endif

namespace fcae_rmlui {

// Seconds since the layer started. Used for one-sample-a-second cadences, so
// it is monotonic and never jumps with a system clock change.
double Now();

} // namespace fcae_rmlui

namespace {

// Defined further down; Pages::Show() binds every page it loads.
class SettingsBinder;
class TextCommitter;
struct Binding;
void ResetRateCounters();

// The definitions are below Pages; these are the only members it calls.
void BindDocument(Rml::ElementDocument* document, bool fresh);
// Drops every per-document binding table; Pages::Close calls it before the
// cached documents are destroyed.
void ResetSettingsBindings();

// ---------------------------------------------------------------------------
// Settings the three pages change. These are the values the engine is told
// about; the documents only display and edit them.
// ---------------------------------------------------------------------------
struct UiState
{
    bool connected = false;
    bool tun_running = true;   // the secondary control below the ring
    int page = 1; // 0 = settings, 1 = home, 2 = logs
    bool auto_update = true;
    bool pre_releases = false;
    bool lan_sharing = false;
    bool logging = true;
    int ip_version = 0; // 0 = IPv4, 1 = IPv6, 2 = dual stack
    std::string upstream_proxy;
    /// What the sponsor card does when it is pressed, in words, for the hint on
    /// it: an advertisement on this page opens a website, and nothing on the
    /// card says that. Written by UpdateSponsorCard() because it depends on
    /// whether there is more than one campaign to swipe between.
    std::string sponsor_hint;
};

UiState g_state;

// The hero hexagon's drag-to-spin state, shared by the page listener's event
// handler and the file-scope UpdateHomeControls writer: the press, the turn
// it has taken, the spring that brings it home, and the click a real drag
// swallowed.
bool g_hex_down = false;
bool g_hex_dragged = false;
bool g_hex_tun_session = true;
bool g_hex_spin = false;
bool g_hex_drag_consumed = false;
// Alternates press-a / press-b on every portal press: RmlUi only starts an
// animation when the computed rule changes, so two identical keyframes let
// each press replay the ripple even though the class was never removed.
bool g_hex_press_phase = false;
double g_hex_angle = 0.0;
double g_hex_vel = 0.0;
double g_hex_last_t = 0.0;
double g_hex_last_a = 0.0;
double g_hex_cx = 0.0;
double g_hex_cy = 0.0;
float g_hex_down_x = 0.0f;
float g_hex_down_y = 0.0f;

// The connection facts as plain text, kept for "Copy details" in the dialog.
std::string g_info_copy_text;

// How many physical pixels one design unit is on this display, taken from the
// context at the top of every frame (the frontend sets it next to the context's
// dimensions). The stylesheet is written in `dp`, which RmlUi multiplies by
// this; a length this file measures from the laid-out document is already in
// physical pixels and is written in `px`. The two must not be confused: a wheel
// notch travels 120 design units, a slider's width is whatever its track is.
float g_pixel_ratio = 1.0f;

// Defined with the rest of the page updates below; the click handler needs it.
void UpdateHomeControls(Rml::ElementDocument* document);
void UpdateConnectionInfo(Rml::ElementDocument* document, bool open);
static std::set<std::string> s_protocol_groups_open;
void BuildProtocolMenu(Rml::ElementDocument* document);
void BuildModeMenu(Rml::ElementDocument* document);
void BuildTransportDialog(Rml::ElementDocument* document);
void UpdateTransportLine(Rml::ElementDocument* document);

/// Starts a core-config batch over the rows it measures -- the same helper the
/// Dear ImGui page uses, so the two layers cannot drift apart.
bool start_core_batch(std::vector<fcae_core_test::Config> jobs,
                      const std::vector<int64_t>& rows);

/// Pins the panel to its last line. The panel is rebuilt whole whenever a line
/// arrives, which resets the scroll offset, so this is also the only thing that
/// has to run for a live page: the rebuild puts the newest line at the bottom
/// and the offset follows it.
void ScrollLogToTail(Rml::Element* panel);

/// Where the pointer last was, in physical pixels.
///
/// RmlUi keeps the mouse position to itself (Context has the hover element and
/// the interaction state, and no position), so the hint follows the pointer
/// through the events the document already receives: every move carries
/// `mouse_x`/`mouse_y`, and a pointer that has stopped moving is still at the
/// last place it moved to. A touch move arrives here too -- RmlUi turns one into
/// a mouse move -- which is why the hint can be dismissed by a press anywhere
/// without needing a second source of position.
class PointerTracker : public Rml::EventListener
{
public:
    void ProcessEvent(Rml::Event& event) override
    {
        position.x = event.GetParameter("mouse_x", position.x);
        position.y = event.GetParameter("mouse_y", position.y);
        seen = true;
    }
    Rml::Vector2f position{0.0f, 0.0f};
    bool seen = false;
};

static PointerTracker g_pointer_tracker;

// Refresh is deliberately a separate listener: it only asks the shared Rust
// cache for a new lookup and never performs network I/O in the UI process.
class ExitIpRefresh : public Rml::EventListener
{
public:
    void ProcessEvent(Rml::Event& event) override
    {
        (void)fcae_refresh_exit_ip();
        event.StopPropagation();
        ui_request_redraw();
    }
};
static ExitIpRefresh g_exit_ip_refresh;

/// The application's tooltip, for the several things on these pages that are
/// explained by a sentence somewhere else: the `.note` spans under a setting,
/// the `title` an element has carried since the markup was written (RmlUi
/// ignores `title` entirely -- it has no tooltip at all), a `data-hint` put on a
/// control whose label does not say what it does, and the sponsor card.
///
/// Declared here because every page's update calls it, the way they call
/// UpdateTransportLine(); defined with the page updates below.
void TickHint(Rml::ElementDocument* document, double now);


// Defined with the binder below; the page handler above calls it so that a
// control drawn from AppState (the slider's fill) is redrawn whenever the page
// changes, not only when a document is first loaded.
void RefreshBindings();
void UpdateScrim(Rml::ElementDocument* document);

// Defined with the rest of the page updates below; the click handler needs it.
void UpdateHomeControls(Rml::ElementDocument* document);
void UpdateConnectionInfo(Rml::ElementDocument* document, bool open);
void BuildProtocolMenu(Rml::ElementDocument* document);
void BuildModeMenu(Rml::ElementDocument* document);
void BuildTransportDialog(Rml::ElementDocument* document);
void UpdateTransportLine(Rml::ElementDocument* document);

/// Pins the panel to its last line. The panel is rebuilt whole whenever a line
/// arrives, which resets the scroll offset, so this is also the only thing that
/// has to run for a live page: the rebuild puts the newest line at the bottom
/// and the offset follows it.
void ScrollLogToTail(Rml::Element* panel);

// Defined with the binder below; the page handler above calls it so that a
// control drawn from AppState (the slider's fill) is redrawn whenever the page
// changes, not only when a document is first loaded.
void RefreshBindings();
void UpdateScrim(Rml::ElementDocument* document);
void UpdateLogFollow(Rml::ElementDocument* document);
void ScrollLogToTail(Rml::Element* panel);

// Whether the view is pinned to the newest line. A setting says what should
// happen when a line arrives (`g_app.auto_scroll`); this says where the view
// actually is, and a wheel or a drag that moves it up clears it -- the same
// distinction the Dear ImGui page draws between its switch and its "following"
// word, so the two pages cannot disagree about what is on screen.
bool s_log_follow = true;

// Set by a wheel over the log, cleared once the frame has looked at where the
// panel ended up. RmlUi scrolls a box while it dispatches the event, so the
// offset read inside the listener can be the one from before the notch; the
// reading that matters is the one after layout, which is where this is used.
bool s_log_wheel = false;
// How many frames the wheel has been waiting for the panel to move. RmlUi scrolls
// smoothly, so the notch's travel arrives over the next few updates rather than
// during the event; this is the patience, not the state.
int s_log_wheel_frames = 0;
void SyncLogFollow(Rml::ElementDocument* document);

// ---------------------------------------------------------------------------
// Element lookup cache.
//
// RmlUi resolves an id with a breadth-first walk of the whole document
// (ElementUtilities::GetElementById builds a queue on every call) and a
// selector by parsing it and recursing over the tree. The pages are large --
// Settings alone declares 270 ids -- and the per-frame writers ask for the
// same handful of elements sixty times a second, so every id and selector is
// resolved once per document and remembered here. RmlUi keeps a cached page's
// static elements alive for the life of the document, and everything C++
// builds (protocol rows, account lists, log lines) carries data-* attributes
// instead of ids, so a remembered pointer stays valid until the document is
// reloaded. InvalidateDocumentLookup() runs at that moment and Close() drops
// every slot.
// ---------------------------------------------------------------------------
uint64_t LookupHash(const char* text)
{
    uint64_t hash = 1469598103934665603ull;
    for (const unsigned char* p = (const unsigned char*)text; *p; ++p) {
        hash ^= *p;
        hash *= 1099511628211ull;
    }
    return hash;
}

struct DocumentLookup
{
    Rml::ElementDocument* document = nullptr;
    std::unordered_map<uint64_t, Rml::Element*> ids;
    std::unordered_map<uint64_t, Rml::Element*> selectors;
    std::vector<Rml::Element*> surfaces;
    bool surfaces_resolved = false;

    void Clear()
    {
        ids.clear();
        selectors.clear();
        surfaces.clear();
        surfaces_resolved = false;
    }
};

// The three cached pages, plus one spare while a page is being replaced.
constexpr size_t kDocumentLookupSlots = 4;
std::vector<DocumentLookup> g_document_lookups;

DocumentLookup& LookupFor(Rml::ElementDocument* document)
{
    for (DocumentLookup& slot : g_document_lookups)
        if (slot.document == document)
            return slot;
    if (g_document_lookups.size() >= kDocumentLookupSlots)
        g_document_lookups.erase(g_document_lookups.begin());
    g_document_lookups.emplace_back();
    g_document_lookups.back().document = document;
    return g_document_lookups.back();
}

void InvalidateDocumentLookup(Rml::ElementDocument* document)
{
    for (DocumentLookup& slot : g_document_lookups)
        if (slot.document == document)
            slot.Clear();
}

void ClearDocumentLookups()
{
    g_document_lookups.clear();
}

// A missing element is cached as nullptr: a page that does not carry an id
// should not pay a full walk for it every frame either.
Rml::Element* ById(Rml::ElementDocument* document, const char* id)
{
    if (!document || !id)
        return nullptr;
    DocumentLookup& lookup = LookupFor(document);
    const uint64_t key = LookupHash(id);
    const auto found = lookup.ids.find(key);
    if (found != lookup.ids.end())
        return found->second;
    Rml::Element* element = document->GetElementById(id);
    lookup.ids.emplace(key, element);
    return element;
}

Rml::Element* ById(Rml::ElementDocument* document, const std::string& id)
{
    return ById(document, id.c_str());
}

Rml::Element* BySelector(Rml::ElementDocument* document, const char* selector)
{
    if (!document || !selector)
        return nullptr;
    DocumentLookup& lookup = LookupFor(document);
    const uint64_t key = LookupHash(selector);
    const auto found = lookup.selectors.find(key);
    if (found != lookup.selectors.end())
        return found->second;
    Rml::Element* element = document->QuerySelector(selector);
    lookup.selectors.emplace(key, element);
    return element;
}

// The glass surfaces UpdateScrim() tints. Resolved once per document: the
// selector used to be parsed and matched over the whole tree whenever the
// wallpaper setting moved.
const std::vector<Rml::Element*>& ScrimSurfaces(Rml::ElementDocument* document)
{
    DocumentLookup& lookup = LookupFor(document);
    if (!lookup.surfaces_resolved) {
        Rml::ElementList found;
        document->QuerySelectorAll(found, ".card, #sponsor-card, #wedge, #log-panel");
        lookup.surfaces.assign(found.begin(), found.end());
        lookup.surfaces_resolved = true;
    }
    return lookup.surfaces;
}

const char* PageDocument(int page)
{
    switch (page)
    {
    case 0: return "settings.rml";
    case 2: return "logs.rml";
    default: return "home.rml";
    }
}

// The nav row's order is a layout choice; the page a button opens is fixed by
// its id. Mapping by DOM position silently swapped pages the moment the order
// changed -- Home opened Settings and Settings opened Home -- which is exactly
// what reordering the dock to Settings / Home / Logs would have hit.
int NavPage(const Rml::Element* element)
{
    if (!element) return -1;
    const Rml::String id = element->GetId();
    if (id == "nav-settings") return 0;
    if (id == "nav-home") return 1;
    if (id == "nav-logs") return 2;
    return -1;
}

// ---------------------------------------------------------------------------
// Bottom-dock selection capsule.
//
// Each tab document carries its own #nav-capsule drawn behind the buttons.
// Switching tabs places it, without a transition, on the slot of the tab
// being left and then glides it to the incoming tab's button with the
// design's 320 ms quintic-out. Geometry is read from the buttons themselves,
// so the dock stays exact at every width instead of hard-coding offsets.
// ---------------------------------------------------------------------------
struct NavCapsuleSlot
{
    bool valid = false;
    float left = 0.0f, top = 0.0f, width = 0.0f, height = 0.0f;
};

struct NavCapsuleState
{
    Rml::ElementDocument* document = nullptr;
    Rml::Element* capsule = nullptr;
    Rml::Element* nav = nullptr;
    int pending_from = -1;
    // 0 synced - 1 waiting to place on the tab being left - 2 placed there,
    // glide next tick - 3 place the target at once.
    int phase = 0;
    NavCapsuleSlot origin;
    int viewport_w = -1, viewport_h = -1;
};

NavCapsuleState g_nav_capsule;

void NavCapsuleReset()
{
    g_nav_capsule = NavCapsuleState{};
}

NavCapsuleSlot NavCapsuleGeometry(int page)
{
    NavCapsuleSlot slot;
    if (!g_nav_capsule.document || !g_nav_capsule.nav || page < 0 || page > 2)
        return slot;
    const char* id = page == 0 ? "nav-settings" : page == 2 ? "nav-logs" : "nav-home";
    Rml::Element* button = g_nav_capsule.document->GetElementById(id);
    if (!button)
        return slot;
    const Rml::Vector2f size = button->GetBox().GetSize(Rml::BoxArea::Border);
    if (!(size.x > 1.0f && size.y > 1.0f))
        return slot;
    const Rml::Vector2f nav_origin = g_nav_capsule.nav->GetAbsoluteOffset(Rml::BoxArea::Border);
    const Rml::Vector2f button_origin = button->GetAbsoluteOffset(Rml::BoxArea::Border);
    const Rml::Box& nav_box = g_nav_capsule.nav->GetBox();
    // Absolute left/top resolve from the containing block's padding box.
    slot.left = button_origin.x - nav_origin.x - nav_box.GetEdge(Rml::BoxArea::Border, Rml::BoxEdge::Left);
    slot.top = button_origin.y - nav_origin.y - nav_box.GetEdge(Rml::BoxArea::Border, Rml::BoxEdge::Top);
    slot.width = size.x;
    slot.height = size.y;
    slot.valid = true;
    return slot;
}

// Layout properties set inline do not run CSS transitions (RmlUi starts those
// on a definition change), so the capsule's motion is driven through RmlUi's
// own property animation API: it interpolates left/width and keeps them laid
// out each frame. A 10 ms constant animation is how a running glide is
// cancelled when the capsule has to jump (tab switched mid-flight).
void NavCapsuleSnap(const NavCapsuleSlot& slot)
{
    Rml::Element* capsule = g_nav_capsule.capsule;
    if (!capsule || !slot.valid)
        return;
    capsule->SetClass("ready", true);
    Rml::Property left(slot.left, Rml::Unit::PX);
    Rml::Property width(slot.width, Rml::Unit::PX);
    const Rml::Tween linear(Rml::Tween::Linear, Rml::Tween::Out);
    capsule->Animate(Rml::PropertyId::Left, left, 0.01f, linear, 1, false, 0.0f, &left);
    capsule->Animate(Rml::PropertyId::Width, width, 0.01f, linear, 1, false, 0.0f, &width);
    capsule->SetProperty(Rml::PropertyId::Left, left);
    capsule->SetProperty(Rml::PropertyId::Width, width);
    capsule->SetProperty(Rml::PropertyId::Top, Rml::Property(slot.top, Rml::Unit::PX));
    capsule->SetProperty(Rml::PropertyId::Height, Rml::Property(slot.height, Rml::Unit::PX));
}

void NavCapsuleGlide(const NavCapsuleSlot& from, const NavCapsuleSlot& to)
{
    Rml::Element* capsule = g_nav_capsule.capsule;
    if (!capsule || !from.valid || !to.valid)
        return;
    capsule->SetClass("ready", true);
    Rml::Property start_left(from.left, Rml::Unit::PX);
    Rml::Property start_width(from.width, Rml::Unit::PX);
    const Rml::Tween tween(Rml::Tween::Quintic, Rml::Tween::Out);
    capsule->Animate(Rml::PropertyId::Left, Rml::Property(to.left, Rml::Unit::PX), 0.32f, tween, 1, false, 0.0f, &start_left);
    capsule->Animate(Rml::PropertyId::Width, Rml::Property(to.width, Rml::Unit::PX), 0.32f, tween, 1, false, 0.0f, &start_width);
    capsule->SetProperty(Rml::PropertyId::Top, Rml::Property(to.top, Rml::Unit::PX));
    capsule->SetProperty(Rml::PropertyId::Height, Rml::Property(to.height, Rml::Unit::PX));
}

void NavCapsuleAdopt(Rml::ElementDocument* document)
{
    if (g_nav_capsule.document == document)
        return;
    NavCapsuleReset();
    if (!document)
        return;
    g_nav_capsule.document = document;
    g_nav_capsule.capsule = ById(document, "nav-capsule");
    if (g_nav_capsule.capsule)
        g_nav_capsule.nav = g_nav_capsule.capsule->GetParentNode();
    g_nav_capsule.phase = 3;
}

void NavCapsuleOnShow(Rml::ElementDocument* document, int from_page, int page)
{
    NavCapsuleAdopt(document);
    g_nav_capsule.pending_from = from_page;
    g_nav_capsule.phase = (from_page >= 0 && from_page != page) ? 1 : 3;
}

// Before RmlUi's update: place the capsule. A cached document still has the
// boxes of its last layout, so the origin is set in the frame of the switch
// and the glide starts on the very next update.
void NavCapsuleTick(Rml::ElementDocument* document, int page, const Rml::Vector2i& viewport)
{
    NavCapsuleAdopt(document);
    NavCapsuleState& state = g_nav_capsule;
    if (!document || !state.capsule || !state.nav)
        return;
    if (viewport.x != state.viewport_w || viewport.y != state.viewport_h)
    {
        state.viewport_w = viewport.x;
        state.viewport_h = viewport.y;
        // A resize re-lays out in Context::Update(), which has not run yet:
        // the boxes read here are the previous viewport's. Snap after the
        // update instead of placing the capsule from stale geometry.
        if (state.phase == 0)
            state.phase = 4;
    }
    switch (state.phase)
    {
    case 1:
        if (const NavCapsuleSlot origin = NavCapsuleGeometry(state.pending_from); origin.valid)
        {
            NavCapsuleSnap(origin);
            state.origin = origin;
            state.phase = 2;
        }
        break;
    case 2:
        if (const NavCapsuleSlot target = NavCapsuleGeometry(page); target.valid)
        {
            NavCapsuleGlide(state.origin, target);
            state.phase = 0;
        }
        break;
    case 3:
        if (const NavCapsuleSlot target = NavCapsuleGeometry(page); target.valid)
        {
            NavCapsuleSnap(target);
            state.phase = 0;
        }
        break;
    default:
        break;
    }
}

// After the update: a freshly loaded document only has button boxes once
// RmlUi has laid it out, so the origin slot is placed here on that first frame.
void NavCapsuleAfterUpdate()
{
    NavCapsuleState& state = g_nav_capsule;
    if (state.phase == 4 && state.capsule)
    {
        // Resized: the layout just ran, so the boxes are this viewport's.
        if (const NavCapsuleSlot target = NavCapsuleGeometry(g_state.page); target.valid)
        {
            NavCapsuleSnap(target);
            state.phase = 0;
        }
        return;
    }
    if (state.phase != 1 || !state.capsule)
        return;
    if (const NavCapsuleSlot origin = NavCapsuleGeometry(state.pending_from); origin.valid)
    {
        NavCapsuleSnap(origin);
        state.origin = origin;
        state.phase = 2;
    }
}

// The document currently on screen. Pages keeps one parsed document per tab
// alive and swaps between them, so this is the active one.
static Rml::ElementDocument* g_active_document = nullptr;

// ---------------------------------------------------------------------------
// Document switching. One parsed document per tab is kept for the lifetime of
// the host; the navigation bar swaps which one is on screen.
// ---------------------------------------------------------------------------
// A press on the footer's button scrolls the log body back to its last line.
class LogJump : public Rml::EventListener
{
public:
    void ProcessEvent(Rml::Event&) override
    {
        Rml::ElementDocument* document = g_active_document;
        if (!document)
            return;
        // The jump is the one press that both moves the view and re-arms the
        // setting: a person who presses it wants the live tail back, not one
        // scroll to the bottom followed by a page that stops following again.
        g_app.auto_scroll = true;
        s_log_follow = true;
        s_log_wheel = false;
        if (Rml::Element* panel = ById(document, "log-panel"))
            ScrollLogToTail(panel);
        UpdateLogFollow(document);
        ui_request_redraw();
    }
};

/// A producer that tags its lines writes `[tag] message`; the tag is a
/// source, not part of the message. Split it off for display only: the
/// stored text stays untouched, so copy/export and the ImGui page see the
/// original line. No `[tag]` prefix means no source, ever -- the column
/// is omitted rather than filled with a guess.
inline void LogSplitSource(const std::string& text, std::string& source, std::string& display)
{
    source.clear();
    display = text;
    if (text.size() < 3 || text.front() != '[')
        return;
    const size_t close = text.find(']', 1);
    if (close == std::string::npos || close < 2 || close > 32)
        return;
    for (size_t i = 1; i < close; ++i) {
        const char c = text[i];
        if (!(std::isalnum(static_cast<unsigned char>(c)) || c == '-' || c == '_' || c == '.'))
            return;
    }
    source = text.substr(1, close - 1);
    size_t start = close + 1;
    if (start < text.size() && text[start] == ' ')
        ++start;
    display = text.substr(start);
}

// Text selection in the RmlUi log, so the reader can take a line and keep it.
//
// RmlUi selects text only inside a form control: an <input> or a <textarea>.
// Its Element has no selection model at all, and `user-select` is not one of its
// properties, so a log drawn as ordinary markup -- which is the right way to
// draw a list of a thousand lines -- cannot be swept with the pointer no matter
// what the stylesheet says.
//
// So this is the same model the Dear ImGui page uses, written once for the same
// three inputs: a press, a drag and a release. The two ends are a row and a
// character inside it, the highlight is a rectangle positioned over each
// affected row, and the text reaching the clipboard is the part of the buffer
// between the two ends. It works identically with a mouse and with a finger --
// a touch drag arrives as mousedown/ mousemove/mouseup on RmlUi's input path,
// which is exactly the sequence a desktop produces.
class LogSelection : public Rml::EventListener
{
public:
    /// The rows as last written by UpdateLogs(), so a selection can be turned
    /// back into text without walking the document. The selection reads the
    /// displayed message -- the source prefix stripped -- because that is what
    /// the caret measures against; the stored text stays the source for
    /// everything else.
    void SetLines(const std::vector<LogLine>* lines) { rows = lines; }

    /// The message as displayed for row `index` (source prefix stripped).
    std::string DisplayText(int index) const
    {
        if (!rows || index < 0 || index >= (int)rows->size())
            return std::string();
        std::string source, display;
        LogSplitSource((*rows)[(size_t)index].text, source, display);
        return display;
    }

    void Collect(Rml::Element* panel)
    {
        this->panel = panel;
        if (panel)
        {
            panel->AddEventListener("mousedown", this);
            panel->AddEventListener("mouseover", this);
            panel->AddEventListener("mousemove", this);
            if (auto* owner = panel->GetOwnerDocument()) owner->AddEventListener("mouseup", this);
        }
        Clear();
    }

    void ProcessEvent(Rml::Event& event) override
    {
        if (!panel)
            return;
        if (event.GetType() == "mouseup") { Finish(); return; }
        Rml::Element* row = RowUnder(event);
        if (!row)
        {
            // A press on the padding, below the last line, drops the selection
            // the way a click outside the text does in any text control.
            if (event.GetType() == "mousedown")
                Clear();
            return;
        }
        const int index = IndexOf(row);
        if (index < 0)
            return;

        if (event.GetType() == "mousedown")
        {
            Rml::Element* clicked = event.GetTargetElement();
            if (clicked && clicked->GetTagName() == "scrollbar")
                return;
            host_button_down = true;
            Begin(index, Caret(row, XInside(event, row)));
            press_time = std::chrono::steady_clock::now();
            press_x = event.GetParameter("mouse_x", 0.0f);
            press_y = event.GetParameter("mouse_y", 0.0f);
            moved = false;
            dragging = true;
            Apply();
            return;
        }
        if (dragging) {
            const float dx = event.GetParameter("mouse_x", 0.0f) - press_x;
            const float dy = event.GetParameter("mouse_y", 0.0f) - press_y;
            if (dx*dx + dy*dy > 64.0f) moved = true;
        }
        if (dragging && (index != focus_row || Caret(row, XInside(event, row)) != focus_col))
        {
            Extend(index, Caret(row, XInside(event, row)));
            Apply();
        }
    }

    /// Ends the gesture and takes what it covered.
    ///
    /// A release over the panel arrives as an event. A release *outside* it
    /// arrives at no element of this document at all, so the host calls Tick()
    /// once a frame as well and this is idempotent between them.
    ///
    /// It cannot simply be driven from Tick(): the host's signal for "the
    /// button is down" is Context::IsMouseInteracting(), which stays true
    /// while the pointer merely hovers a row. A drag that ended over the lines
    /// it was selecting -- every drag that works -- never looked finished, so
    /// nothing was ever copied.
    void Tick(bool pointer_down)
    {
        if (pointer_down)
        {
            host_button_down = true;
            return;
        }
        // Nothing to end if no press was ever seen here: the pointer can be
        // "not interacting" simply because it is nowhere near the panel.
        if (!host_button_down)
            return;
        host_button_down = false;
        Finish();
    }

private:
    void Finish()
    {
        if (!dragging)
            return;
        dragging = false;
        host_button_down = false;
        const auto elapsed = std::chrono::steady_clock::now() - press_time;
        const bool on_row = rows && anchor_row >= 0 && anchor_row < (int)rows->size();
        if (!moved && on_row) {
            // A press that did not travel is a click on a line, and a click on
            // a line copies it: the line is what a reader takes out of a log,
            // so the gesture that takes it is the one they already make. Held
            // for half a second it also leaves the row selected, so it stays
            // marked after the release.
            const std::string line = DisplayText(anchor_row);
            if (!line.empty()) {
                fcae_rmlui::CopyToClipboard(line.c_str());
                g_app.note_copy("Line copied");
            }
            if (elapsed >= std::chrono::milliseconds(550)) {
                anchor_col = 0;
                focus_row = anchor_row;
                focus_col = CharacterCount(line);
                Apply();
            } else {
                Clear();
            }
            return;
        }
        if (focus_row == anchor_row && focus_col == anchor_col) {
            Clear();
            return;
        }
        Apply();
        std::string picked = Selected();
        // Do not copy a trailing empty line after a range ending at row start.
        while (!picked.empty() && picked.back() == '\n') picked.pop_back();
        if (!picked.empty()) {
            fcae_rmlui::CopyToClipboard(picked.c_str());
            const int count = std::abs(focus_row - anchor_row) + 1;
            g_app.note_copy(count == 1 ? "Line copied" : "%d lines copied", count);
        }
    }

public:

    bool dragging = false;
    /// A press the host has reported and no release yet, so the fallback in
    /// Tick() does not answer to the very press that started the selection.
    bool host_button_down = false;
    int anchor_row = -1, anchor_col = 0;
    int focus_row = -1, focus_col = 0;
private:
    void Clear()
    {
        anchor_row = focus_row = -1;
        anchor_col = focus_col = 0;
        dragging = false;
        host_button_down = false;
        if (!panel)
            return;
        Rml::ElementList rows;
        PanelRows(panel, rows);
        for (Rml::Element* row : rows)
        {
            Rml::ElementList marks;
            row->GetElementsByClassName(marks, "sel-mark");
            for (Rml::Element* stale : marks)
                row->RemoveChild(stale);
        }
    }

    void Begin(int row, int column) { anchor_row = focus_row = row; anchor_col = focus_col = column; }
    void Extend(int row, int column) { focus_row = row; focus_col = column; }

    static bool OrBefore(int row_a, int col_a, int row_b, int col_b)
    {
        return row_a < row_b || (row_a == row_b && col_a <= col_b);
    }

    /// The x of a character column within a row, measured the same way the
    /// caret was: the text element's left edge plus the width of the prefix.
    float ColumnX(Rml::Element* row, int column) const
    {
        Rml::Element* text = TextOf(row);
        if (!text)
            return 0.0f;
        const float left = text->GetAbsoluteOffset(Rml::BoxArea::Border).x
            - row->GetAbsoluteOffset(Rml::BoxArea::Border).x;
        const int index = IndexOf(row);
        if (!rows || index < 0 || index >= (int)rows->size()) return left;
        const std::string content = DisplayText(index);
        const size_t upto = ByteFloor(content, column);
        return left + (float)Rml::ElementUtilities::GetStringWidth(
            text, Rml::StringView(content.c_str(), content.c_str() + upto));
    }

    static Rml::Element* TextOf(Rml::Element* row)
    {
        Rml::ElementList kids;
        row->GetElementsByClassName(kids, "log-text");
        return kids.empty() ? nullptr : kids[0];
    }

    /// The rows of the panel, in the order they are drawn. A log line is the
    /// only div directly under the panel; the level tag and the message inside
    /// one are spans, so the class lookup alone cannot over-collect.
    /// The pool rotates rows with relative `top` offsets, so document order
    /// is not draw order: sort by the laid-out position instead, which is
    /// what a reader's eye (and the pointer) follows.
    static void PanelRows(Rml::Element* panel, Rml::ElementList& out)
    {
        out.clear();
        Rml::ElementList lines;
        panel->GetElementsByClassName(lines, "log-line");
        for (Rml::Element* line : lines)
            if (line->GetParentNode() == panel)
                out.push_back(line);
        std::stable_sort(out.begin(), out.end(), [](Rml::Element* a, Rml::Element* b) {
            return a->GetAbsoluteOffset(Rml::BoxArea::Border).y < b->GetAbsoluteOffset(Rml::BoxArea::Border).y;
        });
    }

    /// Paints the selection: whole rows between the two ends, and the two rows
    /// the gesture really started and stopped on covered only from the
    /// character it stopped at, so the highlight does not lie about what will
    /// be copied. The mark is an element positioned over the line -- RmlUi has
    /// no text-selection paint of its own to lean on.
    void Apply()
    {
        if (!panel)
            return;
        const bool forward = OrBefore(anchor_row, anchor_col, focus_row, focus_col);
        const int first = forward ? anchor_row : focus_row;
        const int last = forward ? focus_row : anchor_row;
        const int first_col = forward ? anchor_col : focus_col;
        const int last_col = forward ? focus_col : anchor_col;

        Rml::ElementDocument* document = panel->GetOwnerDocument();
        if (!document)
            return;
        Rml::ElementList rows;
        PanelRows(panel, rows);
        for (Rml::Element* row : rows)
        {
            // One marker per row, replaced in place: rows are rebuilt whenever
            // a line arrives, so they cannot be cached across frames.
            Rml::ElementList marks;
            row->GetElementsByClassName(marks, "sel-mark");
            for (Rml::Element* stale : marks)
                row->RemoveChild(stale);

            const int index = IndexOf(row);
            if (index < first || index > last)
                continue;
            const float from = (index == first) ? ColumnX(row, first_col) : 0.0f;
            const float to = (index == last) ? ColumnX(row, last_col) : ColumnX(row, 1000000);
            if (to <= from)
                continue;
            Rml::ElementPtr mark = document->CreateElement("div");
            if (!mark)
                continue;
            Rml::Element* placed = mark.get();
            placed->SetClass("sel-mark", true);
            placed->SetProperty(Rml::PropertyId::Left, Rml::Property(from, Rml::Unit::PX));
            placed->SetProperty(Rml::PropertyId::Width, Rml::Property(to - from, Rml::Unit::PX));
            row->AppendChild(std::move(mark));
        }
    }

    /// The text the selection covers, one line per row, each newline-terminated.
    std::string Selected() const
    {
        if (!rows || anchor_row < 0 || focus_row < 0)
            return std::string();
        const bool forward = OrBefore(anchor_row, anchor_col, focus_row, focus_col);
        const int first = forward ? anchor_row : focus_row;
        const int last = forward ? focus_row : anchor_row;
        const int first_col = forward ? anchor_col : focus_col;
        const int last_col = forward ? focus_col : anchor_col;
        std::string picked;
        for (int row = std::max(0, first); row <= last && row < (int)rows->size(); row++)
        {
            const std::string line = DisplayText(row);
            const size_t from = (row == first) ? ByteFloor(line, first_col) : 0;
            const size_t to = (row == last) ? ByteFloor(line, last_col) : line.size();
            if (to > from)
                picked.append(line, from, to - from);
            if (row != last)
                picked.push_back('\n');
        }
        return picked;
    }

    /// The byte boundary at or below a character column, so a slice never falls
    /// inside a UTF-8 sequence and the clipboard gets whole characters.
    static size_t ByteFloor(const std::string& text, int column)
    {
        size_t byte = 0;
        int seen = 0;
        while (byte < text.size() && seen < column)
        {
            const unsigned char c = (unsigned char)text[byte];
            byte += (c < 0x80) ? 1 : (c < 0xE0) ? 2 : (c < 0xF0) ? 3 : 4;
            seen++;
        }
        return std::min(byte, text.size());
    }

    Rml::Element* RowUnder(Rml::Event& event)
    {
        Rml::Element* element = event.GetTargetElement();
        while (element && element != panel)
        {
            if (element->GetClassNames().find("log-line") != Rml::String::npos)
                return element;
            element = element->GetParentNode();
        }
        return nullptr;
    }

    int IndexOf(Rml::Element* row) const
    {
        if (!panel || !row)
            return -1;
        Rml::ElementList rows;
        PanelRows(panel, rows);
        for (int i = 0; i < (int)rows.size(); i++)
            if (rows[i] == row)
                return i;
        return -1;
    }

    /// Where the pointer is, across the row, in the row's own coordinates.
    static float XInside(Rml::Event& event, Rml::Element* row)
    {
        const float x = event.GetParameter("mouse_x", 0.0f);
        Rml::Vector2f origin = row->GetAbsoluteOffset(Rml::BoxArea::Border);
        return x - origin.x;
    }

    /// The character under `x` in a row, by measuring the line's prefix: exact
    /// for any font, and it is the same measurement RmlUi laid the glyphs out
    /// with, so the caret lands where the pointer looks like it is pointing.
    int Caret(Rml::Element* row, float x) const
    {
        if (x <= 0.0f)
            return 0;
        Rml::Element* text = TextOf(row);
        if (!text)
            return 0;
        // The text element's own left edge, not the row's: the level tag sits
        // between them, and it is as wide as the glyph in it.
        const float left = text->GetAbsoluteOffset(Rml::BoxArea::Border).x
            - row->GetAbsoluteOffset(Rml::BoxArea::Border).x;
        const int index = IndexOf(row);
        if (!rows || index < 0 || index >= (int)rows->size()) return 0;
        const std::string content = DisplayText(index);
        const float local = x - left;
        if (local <= 0.0f)
            return 0;
        int best = 0;
        float best_w = -1.0f;
        for (int i = 0, end = CharacterCount(content); i <= end; i++)
        {
            const size_t byte = ByteFloor(content, i);
            const float width = (float)Rml::ElementUtilities::GetStringWidth(
                text, Rml::StringView(content.c_str(), content.c_str() + byte));
            if (width <= local && width > best_w)
            {
                best_w = width;
                best = i;
            }
        }
        return best;
    }

    static int CharacterCount(const std::string& text) {
        int n = 0;
        for (unsigned char c : text) if ((c & 0xc0) != 0x80) ++n;
        return n;
    }
    std::chrono::steady_clock::time_point press_time{};
    float press_x = 0, press_y = 0;
    bool moved = false;
    Rml::Element* panel = nullptr;
    const std::vector<LogLine>* rows = nullptr;
};

// Clear and copy, the two actions the toolbar offers on the log buffer.
//
// They were buttons in the markup with no listener attached: pressing either
// one did nothing at all. The buffer lives in AppState, so both go through the
// same two calls the Dear ImGui page makes (g_app.clear_logs() and
// logs_as_text()), which is why the two layers can no longer disagree about
// what clearing or copying means.
/// The follow switch, and the two presses that return the view to the tail.
///
/// "Following" is a setting and a state, and they are not the same thing: the
/// switch says whether new lines pull the view along, and the view is at the
/// tail or it is not. Scrolling away turns the state off without touching the
/// setting, which is what the Dear ImGui page does -- the two agree because
/// both read `g_app.auto_scroll` and both re-pin the panel when it is on.
class LogActions : public Rml::EventListener
{
public:
    void ProcessEvent(Rml::Event& event) override
    {
        // A wheel over the log body is the one gesture that takes the view off
        // the tail: the panel scrolls itself, and this only records where it
        // ended up, so the caption and the jump agree with what is on screen.
        if (event.GetType() == "wheel" || event.GetType() == "mousescroll")
        {
            // Where the panel lands is read after layout, in SyncLogFollow():
            // the scroll RmlUi applies for this notch may come after this call,
            // and a reading taken now would be the position it is leaving.
            s_log_wheel = true;
            s_log_wheel_frames = 0;
            return;
        }
        Rml::Element* target = event.GetTargetElement();
        Rml::Element* button = target;
        while (button && button->GetId() != "log-clear" && button->GetId() != "log-copy"
               && button->GetId() != "auto-scroll")
            button = button->GetParentNode();
        if (!button)
            return;
        if (button->GetId() == "auto-scroll")
        {
            g_app.auto_scroll = !g_app.auto_scroll;
            ui_save_config();
            UpdateLogFollow(document);
            event.StopPropagation();
            ui_request_redraw();
            return;
        }
        if (button->GetId() == "log-clear")
        {
            g_app.clear_logs();
            event.StopPropagation();
            ui_request_redraw();
            return;
        }
        const std::string text = g_app.logs_as_text();
        if (text.empty())
            return;
        fcae_rmlui::CopyToClipboard(text.c_str());
        g_app.note_copy("Copied!");
        event.StopPropagation();
        ui_request_redraw();
    }

    Rml::ElementDocument* document = nullptr;
};

// One listener for the whole picker: the presets, every chip, every x, and the
// add button. The markup is rebuilt whenever the list changes, so the handler is
// attached to the container elements, which outlive their children.
void UpdateBackgroundPicker(Rml::ElementDocument* document);

class BackgroundPicker : public Rml::EventListener
{
public:
    void Collect(Rml::ElementDocument* document)
    {
        document_ = document;
        for (const char* id : { "background-preset", "background-images", "background-add" })
            if (Rml::Element* element = ById(document, id))
                element->AddEventListener(id == Rml::String("background-preset") ? "change" : "click", this);
    }

    void ProcessEvent(Rml::Event& event) override
    {
        Rml::Element* clicked = event.GetTargetElement();
        if (!clicked || !document_)
            return;
        if (event.GetType() == "change" && clicked->GetId() == "background-preset") {
            if (auto* select = dynamic_cast<Rml::ElementFormControl*>(clicked)) {
                const Rml::String value = select->GetValue();
                if (value == "p0") ui_background_choose_preset(0);
                else if (value == "p1") ui_background_choose_preset(1);
                else if (value.size() > 1 && value[0] == 'i') ui_background_choose_image(std::atoi(value.c_str()+1));
                Refresh();
            }
            return;
        }

        // A chip's x first: it sits inside the chip that would otherwise take
        // the press and select the picture.
        for (Rml::Element* hit = clicked; hit; hit = hit->GetParentNode())
        {
            const Rml::String remove = hit->GetAttribute<Rml::String>("data-remove", "");
            if (!remove.empty())
            {
                ui_background_remove_image(std::atoi(remove.c_str()));
                Refresh();
                return;
            }
            const Rml::String pick = hit->GetAttribute<Rml::String>("data-pick", "");
            if (!pick.empty())
            {
                ui_background_choose_image(std::atoi(pick.c_str()));
                Refresh();
                return;
            }
        }

        if (Rml::Element* add = document_->GetElementById("background-add"))
        {
            for (Rml::Element* hit = clicked; hit; hit = hit->GetParentNode())
                if (hit == add)
                {
                    ui_background_add_image();
                    return;
                }
        }
    }

    /// Redraw the picker from the setting, and the scrim with it: choosing "none"
    /// changes what is under the page, so the darkness has to be recomputed.
    void Refresh()
    {
        if (!document_) return;
        UpdateBackgroundPicker(document_);
        UpdateScrim(document_);
        RefreshBindings();
        ui_request_redraw();
    }

private:
    Rml::ElementDocument* document_ = nullptr;
};

// A single shared notice is rendered on any document; dismissal is shared
// with ImGui, so changing pages or layers does not reopen the same episode.
class ConnectionErrorDialog : public Rml::EventListener {
public:
    void Wire(Rml::ElementDocument* document) {
        overlay = ById(document, "connection-error-overlay");
        close = ById(document, "connection-error-close");
        head_close = ById(document, "connection-error-x");
        detail = ById(document, "connection-error-detail");
        visible = false;
        if (overlay) {
            overlay->AddEventListener("click", this);
            overlay->AddEventListener("keydown", this);
        }
    }
    void Sync() {
        if (!overlay || !close || !detail) return;
        const bool show = ui_connection_error_pending();
        overlay->SetClass("hidden", !show);
        if (show) {
            Rml::String escaped;
            for (const char* p = ui_connection_error_message(); *p; ++p) {
                if (*p == '&') escaped += "&amp;";
                else if (*p == '<') escaped += "&lt;";
                else if (*p == '>') escaped += "&gt;";
                else escaped += *p;
            }
            if (detail->GetInnerRML() != escaped) detail->SetInnerRML(escaped);
            if (!visible) close->Focus(true);
        }
        visible = show;
    }
    void ProcessEvent(Rml::Event& event) override {
        if (event.GetType() == "keydown") {
            const int key = event.GetParameter<int>("key_identifier", 0);
            if (key == Rml::Input::KI_ESCAPE) { ui_dismiss_connection_error(); Sync(); }
            else if (key == Rml::Input::KI_TAB && close) close->Focus(true);
            else return;
        } else {
            Rml::Element* hit = event.GetTargetElement();
            while (hit && hit != close && hit != head_close && hit != overlay) hit = hit->GetParentNode();
            if (hit == close || hit == head_close) { ui_dismiss_connection_error(); Sync(); }
        }
        event.StopPropagation();
    }
private:
    Rml::Element *overlay = nullptr, *close = nullptr, *head_close = nullptr, *detail = nullptr;
    bool visible = false;
};

// The update dialog: Available and Failed results get a dialog once for each
// completed check. Latest is pill-only, for both automatic and requested checks.
// The observation is shared by every page, so changing documents cannot reopen
// or lose the result accidentally.
class UpdateDialog : public Rml::EventListener {
public:
    void Wire(Rml::ElementDocument* document) {
        overlay = ById(document, "update-overlay");
        dialog = ById(document, "update-dialog");
        title = ById(document, "update-dialog-title");
        detail = ById(document, "update-dialog-detail");
        raw = ById(document, "update-dialog-raw");
        open_button = ById(document, "update-dialog-open");
        retry_button = ById(document, "update-dialog-retry");
        close_button = ById(document, "update-dialog-close");
        head_close = ById(document, "update-dialog-x");
        if (overlay) {
            overlay->AddEventListener("click", this);
            overlay->AddEventListener("keydown", this);
        }
        // Pages are replaced as the user navigates. Reattach an already open
        // dialog to the new document instead of leaving a hidden overlay behind.
        if (visible && has_result && overlay) Show(last_state, last_info);
    }

    // A check somebody asked for is in flight (or about to be). Clearing the
    // observation makes an identical answer from this new check a fresh result.
    void Request() { requested = true; observed_result.clear(); }
    bool Requested() const { return requested; }
    void Answered() { requested = false; }

    // Observe every poll, including automatic checks. A result is opened once;
    // Latest never opens one, and an already-dismissed result stays dismissed.
    bool Observe(fcae_update::State state, const FcaeUpdateInfo& info) {
        if (state == fcae_update::State::Busy || state == fcae_update::State::Idle) {
            observed_result.clear();
            return false;
        }
        const std::string signature = fcae_update::result_signature(state, info);
        const bool fresh_result = signature != observed_result;
        observed_result = signature;
        if (!fcae_update::dialog_for(state)) {
            requested = false;
            return false;
        }
        if (fresh_result || requested) {
            requested = false;
            Show(state, info);
            return true;
        }
        return false;
    }

    void Show(fcae_update::State state, const FcaeUpdateInfo& info) {
        const bool available = state == fcae_update::State::Available;
        const bool failed = state == fcae_update::State::Failed;
        // This guard is intentional even though Observe also filters: Latest
        // must never auto-open a dialog from any future caller.
        if (!fcae_update::dialog_for(state)) return;
        if (!overlay || !title || !detail) return;
        requested = false;
        last_state = state;
        last_info = info;
        has_result = true;
        observed_result = fcae_update::result_signature(state, info);
        title->SetClass("failed", failed);
        // The design draws the Available and Failed frames at different fixed
        // sizes; the classes let the stylesheet pick the box per result.
        if (dialog) {
            dialog->SetClass("available", available);
            dialog->SetClass("failed", failed);
        }
        SetText(title, available ? "Update Available" : "Update Check Failed");
        SetText(detail, Detail(available, info));
        // A manifest that could not be decoded gets the response the server
        // actually sent; every other failure gets the sentence alone.
        const bool decode = failed && info.error_kind == FCAE_UPDATE_ERROR_DECODE && info.raw_body[0];
        if (raw) {
            raw->SetClass("hidden", !decode);
            if (decode) SetText(raw, info.raw_body);
        }
        if (open_button) open_button->SetClass("hidden", !available);
        if (retry_button) retry_button->SetClass("hidden", !failed);
        visible = true;
        overlay->SetClass("hidden", false);
        if (close_button) close_button->Focus(true);
    }

    void Hide() {
        visible = false;
        if (overlay) overlay->SetClass("hidden", true);
    }

    bool Open() const { return visible && has_result; }

    void ProcessEvent(Rml::Event& event) override {
        if (event.GetType() == "keydown") {
            const int key = event.GetParameter<int>("key_identifier", 0);
            if (key == Rml::Input::KI_ESCAPE) Hide();
            else if (key == Rml::Input::KI_TAB && close_button) close_button->Focus(true);
            else return;
        } else {
            Rml::Element* clicked = event.GetTargetElement();
            Rml::Element* hit = clicked;
            while (hit && hit != close_button && hit != head_close && hit != open_button && hit != retry_button && hit != overlay)
                hit = hit->GetParentNode();
            if (hit == close_button || hit == head_close) {
                Hide();
            } else if (hit == open_button) {
                Hide();
                ui_open_update_download();
                ui_request_redraw();
            } else if (hit == retry_button) {
                Hide();
                fcae_check_update_async(FCAE_VERSION, g_app.check_prereleases);
                // Retry starts a new check. Available or another failure opens
                // once; Latest is shown only on the pill.
                Request();
                ui_request_redraw();
            } else if (hit == overlay) {
                // A press on the panel's own body is not a press on the scrim.
                for (Rml::Element* walk = clicked; walk && walk != overlay; walk = walk->GetParentNode())
                    if (walk == dialog) return;
                Hide();
            } else {
                return;
            }
        }
        event.StopPropagation();
    }

private:
    // RML text: the three characters that mean something to the parser are
    // escaped, and a newline becomes a line break.
    static void SetText(Rml::Element* element, const std::string& text) {
        Rml::String escaped;
        for (char ch : text) {
            if (ch == '&') escaped += "&amp;";
            else if (ch == '<') escaped += "&lt;";
            else if (ch == '>') escaped += "&gt;";
            else if (ch == '\n') escaped += "<br/>";
            else if (ch != '\r') escaped += ch;
        }
        if (element->GetInnerRML() != escaped) element->SetInnerRML(escaped);
    }

    static std::string Detail(bool available, const FcaeUpdateInfo& info) {
        std::string text;
        if (available) {
            text += std::string("Current: ") + fcae_display_version();
            text += std::string("\nLatest: ") + info.latest_version;
            if (info.release_date[0]) text += std::string("\nDate: ") + info.release_date;
            if (info.status_message[0]) text += std::string("\n\n") + info.status_message;
            if (info.release_notes[0]) text += std::string("\n\nNotes:\n") + info.release_notes;
        } else if (info.error_kind == FCAE_UPDATE_ERROR_DECODE) {
            text = "The update manifest could not be decoded, so no version could be compared.";
            if (info.status_message[0]) text += std::string("\n") + info.status_message;
            text += "\n\nRaw response:";
        } else {
            text = info.status_message[0] ? info.status_message
                                          : "The update check could not be completed.";
        }
        return text;
    }

    Rml::Element *overlay = nullptr, *dialog = nullptr, *title = nullptr, *detail = nullptr,
                *raw = nullptr, *open_button = nullptr, *retry_button = nullptr, *close_button = nullptr,
                *head_close = nullptr;
    bool visible = false;
    bool requested = false;
    bool has_result = false;
    fcae_update::State last_state = fcae_update::State::Idle;
    FcaeUpdateInfo last_info{};
    std::string observed_result;
};

void UpdateBrandColour(Rml::ElementDocument* document) {
    Rml::Element* brand = ById(document, "app-name");
    if (!brand) return;
    // Connection state is reported by the status panel, not by recolouring
    // the brand. Keep the header consistent with the ImGui layer.
    constexpr const char* color = "#c2d1e8";
    if (brand->GetAttribute<Rml::String>("data-state-color", "") != color) {
        brand->SetProperty("color", color);
        brand->SetAttribute("data-state-color", color);
    }
}

// Destination rules use the same persisted policy and validator as ImGui.
// Editing is transactional: a failed validation never replaces saved rules.
class DestinationSettings : public Rml::EventListener {
    Rml::ElementDocument* doc = nullptr;
    int editing = -1;
    std::string original;
    std::string get(const char* id) const {
        auto* e=dynamic_cast<Rml::ElementFormControl*>(ById(doc, id));
        return e ? e->GetValue().c_str() : "";
    }
    void set(const char* id, const std::string& value) {
        if (auto* e=dynamic_cast<Rml::ElementFormControl*>(ById(doc, id)))
            if (e->GetValue() != value) e->SetValue(value);
    }
    static void write_text(Rml::Element* e, const std::string& text) {
        if (e && e->GetInnerRML() != text) e->SetInnerRML(text);
    }
    static std::string escape(const std::string& value) {
        std::string out; for(char c:value) { if(c=='&')out+="&amp;"; else if(c=='<')out+="&lt;"; else if(c=='>')out+="&gt;"; else out+=c; } return out;
    }
    static std::vector<std::string> rows() {
        std::vector<std::string> out; std::string text=g_app.destination_rows; size_t at=0;
        while(at<text.size()) { auto end=text.find('\n',at); if(end==std::string::npos)end=text.size(); out.push_back(text.substr(at,end-at)); at=end+1; }
        return out;
    }
    void message(const std::string& value) { write_text(ById(doc, "destination-message"), escape(value)); }
    void reset() { editing=-1; original.clear(); set("destination-target",""); set("destination-ports",""); if(auto* e=ById(doc, "destination-save"))e->SetInnerRML("<span>Add rule</span>"); if(auto* e=ById(doc, "destination-cancel"))e->SetClass("hidden",true); }
    void draw() {
        auto* list=ById(doc, "destination-rules"); if(!list)return;
        std::string html; auto values=rows();
        for(size_t i=0;i<values.size();++i) {
            auto a=values[i].find('|'), b=a==std::string::npos?a:values[i].find('|',a+1), c=b==std::string::npos?b:values[i].find('|',b+1);
            std::string label="Invalid saved rule";
            if(c!=std::string::npos) {
                auto target=values[i].substr(c+1), ports=values[i].substr(b+1,c-b-1), proto=values[i].substr(a+1,b-a-1);
                if(target.empty())target="All destinations";
                if(ports.empty())ports="all ports";
                if(proto=="both")proto="TCP + UDP"; else if(proto=="tcp")proto="TCP"; else if(proto=="udp")proto="UDP";
                label=target+" · "+ports+" · "+proto;
            }
            html+="<div class=\"destination-row\"><div class=\"destination-label\">"+escape(label)+"</div><div class=\"destination-actions\"><button data-destination-edit=\""+std::to_string(i)+"\"><span>Edit</span></button><button data-destination-remove=\""+std::to_string(i)+"\"><span>Remove</span></button></div></div>";
        }
        if(html.empty())html="<span class=\"note\">No destination rules.</span>";
        // Wiring runs on every visit to the cached page; rewriting identical
        // markup dirtied layout and relaid the whole settings document out.
        write_text(list, html);
    }
public:
    void Wire(Rml::ElementDocument* document) {
        doc=document; editing=-1; original.clear(); if(!ById(doc, "destination-mode"))return;
        set("destination-mode",std::to_string(g_app.destination_mode));
        for(const char* id:{"destination-open","destination-close","destination-mode-save","destination-save","destination-cancel","destination-rules"}) if(auto* e=ById(doc, id))e->AddEventListener("click",this);
        if(auto* e=ById(doc, "destination-kind"))e->AddEventListener("change",this);
        if(!fcae_destination_routing_available())message("Destination routing is unavailable in this build; Off remains available.");
        draw();
    }
    void ProcessEvent(Rml::Event& ev) override {
        auto* clicked=ev.GetTargetElement(); if(!clicked)return;
        auto id=clicked->GetId();
        if(id=="destination-kind") {
            if(auto* row=ById(doc, "destination-target-row")) row->SetClass("hidden", get("destination-kind")=="port");
            return;
        }
        if(id=="destination-open") {
            reset(); set("destination-mode",std::to_string(g_app.destination_mode)); if(auto* row=ById(doc, "destination-target-row"))row->SetClass("hidden",get("destination-kind")=="port"); draw();
            message(fcae_destination_routing_available()?"":"Destination routing is unavailable in this build; Off remains available.");
            ById(doc, "destination-overlay")->SetClass("hidden",false);
        } else if(id=="destination-close") {
            reset(); ById(doc, "destination-overlay")->SetClass("hidden",true);
        } else if(id=="destination-mode-save") {
            const auto value=get("destination-mode"); int mode=value=="1"?1:value=="2"?2:0; int old=g_app.destination_mode;
            char error[1024]={};
            if(mode && !fcae_destination_routing_available())message("Destination routing is unavailable; Off remains available.");
            else {g_app.destination_mode=mode; if(mode && fcae_destination_rules_validate(g_app.destination_policy_json().c_str(),error,sizeof(error))!=FCAE_OK) {g_app.destination_mode=old; message(error);} else {ui_save_config(); message("Mode saved.");}}
            set("destination-mode",std::to_string(g_app.destination_mode));
        } else if(id=="destination-cancel") { reset(); message(""); }
        else if(id=="destination-save") {
            if(!fcae_destination_routing_available()) {message("Destination routing is unavailable in this build."); return;}
            auto kind=get("destination-kind"), proto=get("destination-protocol"), target=get("destination-target"), ports=get("destination-ports");
            auto safe=[](const std::string& value){for(unsigned char c:value)if(c<' '||c=='|'||c==127)return false;return true;};
            if((kind!="ip"&&kind!="domain"&&kind!="port") || (proto!="both"&&proto!="tcp"&&proto!="udp") || !safe(target)||!safe(ports)){message("Invalid characters in rule.");return;}
            auto all=rows(); if(editing>=0 && ((size_t)editing>=all.size() || all[(size_t)editing]!=original)){message("Rule changed; select Edit again.");return;}
            auto row=kind+"|"+proto+"|"+ports+"|"+(kind=="port"?"":target);
            if(editing<0)all.push_back(row);else all[(size_t)editing]=row;
            std::string next;for(const auto& value:all)next+=value+"\n";
            if(next.size()>=sizeof(g_app.destination_rows)){message("Destination storage is full.");return;}
            std::string old=g_app.destination_rows; snprintf(g_app.destination_rows,sizeof(g_app.destination_rows),"%s",next.c_str()); char error[1024]={};
            if(fcae_destination_rules_validate(g_app.destination_policy_json().c_str(),error,sizeof(error))!=FCAE_OK){snprintf(g_app.destination_rows,sizeof(g_app.destination_rows),"%s",old.c_str());message(error);}
            else {ui_save_config();reset();message("Rule saved.");draw();}
        } else {
            for(auto* e=clicked;e && e->GetId()!="destination-rules";e=e->GetParentNode()) {
                bool edit=e->HasAttribute("data-destination-edit"), remove=e->HasAttribute("data-destination-remove"); if(!edit&&!remove)continue;
                if(!fcae_destination_routing_available()){message("Destination routing is unavailable in this build.");break;}
                int index=e->GetAttribute<int>(edit?"data-destination-edit":"data-destination-remove",-1);auto all=rows();if(index<0||(size_t)index>=all.size())break;
                if(remove){all.erase(all.begin()+index);std::string next;for(auto& row:all)next+=row+"\n";snprintf(g_app.destination_rows,sizeof(g_app.destination_rows),"%s",next.c_str());ui_save_config();reset();message("Rule removed.");draw();}
                else {auto row=all[(size_t)index];auto a=row.find('|'), b=a==std::string::npos?a:row.find('|',a+1), c=b==std::string::npos?b:row.find('|',b+1);if(c==std::string::npos){message("Invalid saved rule.");break;} editing=index;original=row;set("destination-kind",row.substr(0,a));set("destination-protocol",row.substr(a+1,b-a-1));set("destination-ports",row.substr(b+1,c-b-1));set("destination-target",row.substr(c+1));if(auto* save=ById(doc, "destination-save"))save->SetInnerRML("<span>Save rule</span>");if(auto* cancel=ById(doc, "destination-cancel"))cancel->SetClass("hidden",false);if(auto* target=ById(doc, "destination-target-row"))target->SetClass("hidden",get("destination-kind")=="port");message("");}
                break;
            }
        }
        ev.StopPropagation();
    }
};

// Suppress programmatic select rebuild events: only user changes are commits.
bool g_rebuilding_psiphon_regions = false;

// Delete whole characters on ordinary Backspace/Delete in both single-line
// and multiline native RmlUi editors: an emoji with its selectors, tones and
// joiner parts goes in one press, not only its last code point. The logical
// value and undo / change events remain owned by the original control.
class EmojiEditorKeys final : public Rml::EventListener {
    // RmlUi exposes sorted selection endpoints, not its anchor or caret.
    // Retain them only while the observed selection and value still match.
    Rml::Element* owner = nullptr;
    Rml::String tracked_value;
    int anchor = 0, caret = 0, visual_edge = -1;
public:
    void ProcessEvent(Rml::Event& event) override {
        const int key=event.GetParameter<int>("key_identifier",0);
        if ((key!=Rml::Input::KI_BACK && key!=Rml::Input::KI_DELETE &&
             key!=Rml::Input::KI_LEFT && key!=Rml::Input::KI_RIGHT) ||
            event.GetParameter<int>("ctrl_key",0) || event.GetParameter<int>("alt_key",0) ||
            event.GetParameter<int>("meta_key",0)) { owner=nullptr; return; }
        const bool shift=event.GetParameter<int>("shift_key",0)!=0;
        if(shift && key!=Rml::Input::KI_LEFT && key!=Rml::Input::KI_RIGHT) {owner=nullptr;return;}
        auto* input=dynamic_cast<Rml::ElementFormControlInput*>(event.GetTargetElement());
        auto* textarea=dynamic_cast<Rml::ElementFormControlTextArea*>(event.GetTargetElement());
        if (!input && !textarea) return;
        int start=0,end=0;
        if (input) input->GetSelection(&start,&end,nullptr); else textarea->GetSelection(&start,&end,nullptr);
        const auto value=input ? input->GetValue() : textarea->GetValue();
        const bool tracked=owner==event.GetTargetElement() && tracked_value==value &&
            std::min(anchor,caret)==start && std::max(anchor,caret)==end;
        if(!tracked) {owner=nullptr; anchor=start;caret=end;}
        if(start!=end && (!shift || !tracked)) {owner=nullptr;return;}
        const char* begin=value.data(); const char* finish=begin+value.size();
        std::vector<UiBidi::Char> spans;
        if (key==Rml::Input::KI_LEFT || key==Rml::Input::KI_RIGHT) {
            // Resolve the current hard line, retaining global character offsets.
            // Soft-wrapped visual lines still require native layout integration.
            const char* cursor=begin;
            for(int n=0;n<caret && cursor<finish;++n) UiBidi::next_char(cursor,finish);
            const char* line=cursor;
            while(line>begin && line[-1]!='\n') --line;
            const char* line_end=cursor;
            while(line_end<finish && *line_end!='\n') ++line_end;
            if (!UiBidi::has_rtl(line,line_end) && !UiBidi::has_flag(line,line_end) &&
                !UiBidi::has_emoji_sequence(line,line_end) && !UiBidi::has_shaping_script(line,line_end)) return;
            const int base=UiBidi::paragraph(line,line_end,spans,[](char32_t){return true;});
            const auto offset=[&](int bytes) {
                const char* at=begin; const char* stop=line+bytes;int n=0;
                while(at<stop) {UiBidi::next_char(at,stop);++n;}return n;
            };
            std::vector<int> order, edges;
            UiBidi::visual_order(spans,0,(int)spans.size(),base,order);
            int prior_begin=-1,prior_end=-1;
            for(int i:order) {
                const auto& span=spans[(size_t)i];
                if (!span.code || (span.begin==prior_begin && span.end==prior_end)) continue;
                prior_begin=span.begin;prior_end=span.end;
                const bool rtl=(span.level&1)!=0;
                const int first=offset(rtl?span.end:span.begin),last=offset(rtl?span.begin:span.end);
                if(edges.empty() || edges.back()!=first)edges.push_back(first);
                if(edges.back()!=last)edges.push_back(last);
            }
            int index=-1;
            if(tracked && visual_edge>=0 && visual_edge<(int)edges.size() && edges[(size_t)visual_edge]==caret)
                index=visual_edge;
            else {
                const auto at=std::find(edges.begin(),edges.end(),caret);
                if(at!=edges.end())index=(int)(at-edges.begin());
            }
            if(index>=0) {
                const int pos=index+(key==Rml::Input::KI_LEFT?-1:1);
                if(pos>=0 && pos<(int)edges.size()) {
                    caret=edges[(size_t)pos];
                    if (!shift) anchor=caret;
                    if(input)input->SetSelectionRange(anchor,caret);
                    else textarea->SetSelectionRange(anchor,caret);
                    owner=event.GetTargetElement();tracked_value=value;visual_edge=pos;
                }
                if(pos>=0 && pos<(int)edges.size()) {event.StopPropagation();return;}
            }
            owner=nullptr;
            return;
        }
        owner=nullptr;
        const auto offset=[&](int bytes) {
            const char* at=begin;const char* stop=begin+bytes;int n=0;
            while(at<stop) {UiBidi::next_char(at,stop);++n;}return n;
        };
        const char* caret_at=begin;
        for(int n=0;n<start && caret_at<finish;++n) UiBidi::next_char(caret_at,finish);
        int from=0,to=0;
        if(UiBidi::grapheme_delete_range(begin,finish,(int)(caret_at-begin),
                                         key==Rml::Input::KI_DELETE,from,to)) {
            if(input)input->SetSelectionRange(offset(from),offset(to));
            else textarea->SetSelectionRange(offset(from),offset(to));
        }
    }
};
static EmojiEditorKeys g_emoji_editor_keys;

// Escape (and Android's Back key, which the host forwards as Escape while the
// soft keyboard is up) releases a focused text field first, then closes the
// topmost dialog. Keyboard/phone navigation has to work the same way on every
// page, so it lives on the document's capture phase beside the emoji keys.
class BackKeys final : public Rml::EventListener
{
public:
    void ProcessEvent(Rml::Event& event) override
    {
        if (event.GetType() != "keydown") return;
        if (event.GetParameter<int>("key_identifier", 0) != Rml::Input::KI_ESCAPE) return;
        if (fcae_rmlui::Back()) event.StopPropagation();
    }
};
static BackKeys g_back_keys;

class Pages : public Rml::EventListener
{
    DestinationSettings destination_settings;
    bool ur_auth_waiting = false;
    bool fx_auth_waiting = false;
    uint64_t fx_dismissed_captcha = 0;
    std::vector<std::string> app_route_rendered_ids, fx_rendered_ids, ur_rendered_ids;
    int app_route_last_mode = -1;
    std::string fx_last_location = "\001", fx_location_html, ur_region_html, psiphon_region_html;
    int ur_last_transport = -1;
    std::string ur_last_region = "\001";
public:
    bool Initialise(Rml::Context* context, const std::string& directory)
    {
        this->context = context;
        this->directory = directory;
        return Show(g_state.page);
    }

    bool Show(int page)
    {
        if (page < 0 || page > 2) page = 1;
        // Asking for the page that is already on screen changes nothing.
        if (document && pages[page] == document)
            return true;
        const int previous_page = document ? g_state.page : -1;
        if (previous_page == 1 && page != 1)
            // A mid-flight ease belongs to a document that is going behind
            // the new one; restarting it on the next visit from the last
            // written value, not from a stale ease.
            ResetRateCounters();
        fx_last_location = ur_last_region = "\001";
        if (document)
        {
            // The page being left keeps its DOM but goes behind the new one.
            // Cancel any outstanding selection gesture before it leaves, and
            // put its page-local overlays back to their closed state so a tab
            // never comes back with a stale dialog over it.
            log_selection.Collect(nullptr);
            for (const char* id : {"transport-overlay", "info-overlay",
                                   "destination-overlay", "app-route-overlay", "core-config-overlay",
                                   "fx-captcha-overlay", "fx-verify-overlay", "fx-login-overlay", "fx-overlay",
                                   "ur-verify-overlay", "ur-login-overlay", "ur-overlay"})
                if (Rml::Element* overlay = ById(document, id))
                    overlay->SetClass("hidden", true);
            info_open = false;
            document->Hide();
            document = nullptr;
            g_active_document = nullptr;
        }

        g_state.page = page;
        // Every list starts shut when a page comes forward, so the state that
        // tracks which one is open cannot name a list that is not showing.
        menu_open.clear();
        transport_open = false;
        nav_order.clear();
        Rml::ElementDocument*& cached = pages[page];
        const bool fresh = !cached;
        if (!cached)
        {
            cached = context->LoadDocument(directory + "/" + PageDocument(page));
            // A fresh document can land on the address the last closed one
            // held; its elements are new, so nothing remembered may survive.
            InvalidateDocumentLookup(cached);
            // These strings mirror what a cached document's selects already
            // hold. Clearing them on every visit made the first frame back
            // rebuild the whole Psiphon region list (hundreds of options) and
            // relayout the page for nothing; only a reloaded document starts
            // from different markup.
            // These mirror selects that live in settings.rml only. Clearing
            // them whenever any page loaded made opening Logs wipe Settings'
            // cache, so the next visit rebuilt the Psiphon list for nothing.
            if (page == 0)
            {
                fx_location_html.clear(); ur_region_html.clear(); psiphon_region_html.clear();
            }
        }
        if (!cached)
            return false;
        document = cached;
        // GetDocument(0) is the active page everywhere else; with three cached
        // documents in the context the active one is kept at the back, where
        // the hidden documents are skipped by rendering and hit testing.
        document->PushToBack();
        document->Show();
        g_active_document = document;
        NavCapsuleOnShow(document, previous_page, page);
        document->SetClass("high-contrast", g_app.high_contrast);
        document->AddEventListener("keydown", &g_emoji_editor_keys, true);
        document->AddEventListener("keydown", &g_back_keys, true);
        // Where the pointer is, for the hint: see PointerTracker.
        g_pointer_tracker.seen = false;
        document->AddEventListener("mousemove", &g_pointer_tracker);
        WireNavigation();
        WireHomeControls();
        WireSponsorControls();
        WireConnectionInfo();
        error_dialog.Wire(document);
        update_dialog.Wire(document);
        WireLogFooter();
        background_picker.Collect(document);
        // Every page is bound the same way: the documents say what they edit,
        // fcae_rmlui_settings.h says where that lives. A cached page keeps the
        // controls and bindings it was born with, so only a freshly loaded
        // document rebuilds them.
        BindDocument(document, fresh);
        // Every page draws the same backdrop, so it is the same darkness.
        UpdateScrim(document);
        WireSettingsScroll();
        destination_settings.Wire(document);
        for(const char* id:{"app-route-open","app-route-close","app-route-apply","app-route-refresh","app-route-add","app-route-list","app-route-tile","app-route-widgets"})if(auto* e=ById(document, id))e->AddEventListener("click",this);
#if defined(FCAE_IOS) || defined(__IPHONE_OS_VERSION_MIN_REQUIRED)
        if(auto* e=ById(document, "app-route-manual"))e->SetClass("hidden",false);
#endif
        for(const char* id:{"fx-open","fx-close","fx-add","fx-signup","fx-continue","fx-captcha-continue","fx-login-cancel","fx-verify-cancel","fx-captcha-close","fx-location-save","fx-login","fx-verify","fx-resend","fx-cancel-verification","fx-captcha-submit","fx-accounts"})if(auto* e=ById(document, id))e->AddEventListener("click",this);
        for (const char* id : {"ur-open","ur-close","ur-save","ur-refresh","ur-add","ur-signup","ur-continue","ur-login-cancel","ur-verify-cancel","ur-login","ur-code-login","ur-verify","ur-resend","ur-accounts"})
            if(auto* e=ById(document, id))e->AddEventListener("click",this);
        if (auto* save=ById(document, "firefox-relay-save")) {
            save->AddEventListener("click",this);
            std::string value;
            if (ui_firefox_relay_get(value)) {
                if(auto* input=dynamic_cast<Rml::ElementFormControl*>(ById(document, "firefox-relay-url")))input->SetValue(value);
            } else if(auto* message=ById(document, "firefox-relay-message")) message->SetInnerRML("Could not load the relay URL.");
        }
        for (const char* id : {"core-config-open", "core-config-close", "core-test-all", "core-config-list", "core-config-overlay", "core-tab-saved", "core-tab-listeners", "core-add", "core-editor-save", "core-editor-cancel", "core-paste", "core-import", "core-import-submit", "core-import-cancel", "core-group-save", "core-group-remove", "core-group-confirm-remove", "core-group-confirm-cancel"})
            if (Rml::Element* e = ById(document, id)) e->AddEventListener("click", this);
        return true;
    }

    Rml::ElementDocument* Get() const { return document; }

    LogSelection& LogSelectionHost() { return log_selection; }

    void SetCorePage(const char* page) {
        for (const char* id : {"core-test-all", "core-add", "core-paste", "core-import"})
            if (auto* e=ById(document, id)) e->SetClass("hidden", Rml::String(page)!="core-library-page");
        for (const char* id : {"core-library-page", "core-listeners-page", "core-editor-page", "core-import-page"})
            if (auto* e=ById(document, id)) e->SetClass("hidden", Rml::String(id)!=page);
        if (auto* e=ById(document, "core-tab-saved")) e->SetClass("selected", Rml::String(page)=="core-library-page");
        if (auto* e=ById(document, "core-tab-listeners")) e->SetClass("selected", Rml::String(page)=="core-listeners-page");
    }
    void OpenCoreEditor(int row) {
        core_editor_row=row;
        core_editor_original = row >= 0 && (size_t)row < g_app.core_configs.size() ? g_app.core_configs[(size_t)row] : AppState::CoreConfigEntry{};
        auto set=[&](const char* id, const std::string& value) {
            if (auto* e=dynamic_cast<Rml::ElementFormControl*>(ById(document, id))) e->SetValue(value);
        };
        set("core-editor-name", core_editor_original.name);
        set("core-editor-backend", std::to_string(core_editor_original.backend));
        set("core-editor-text", core_editor_original.text);
        if (auto* e=ById(document, "core-editor-error")) e->SetInnerRML("");
        SetCorePage("core-editor-page");
    }
    void SaveCoreEditor() {
        auto get=[&](const char* id) -> std::string {
            auto* e=dynamic_cast<Rml::ElementFormControl*>(ById(document, id));
            return e ? std::string(e->GetValue().c_str()) : std::string();
        };
        std::string error;
        if (core_editor_row >= 0 && ((size_t)core_editor_row >= g_app.core_configs.size() ||
             g_app.core_configs[(size_t)core_editor_row].text != core_editor_original.text ||
             g_app.core_configs[(size_t)core_editor_row].name != core_editor_original.name ||
             g_app.core_configs[(size_t)core_editor_row].backend != core_editor_original.backend))
            error = "The config changed; reopen the editor.";
        else {
            const std::string value=get("core-editor-backend");
            const int backend=value=="2" ? 2 : value=="1" ? 1 : 0;
            if (ui_core_save(core_editor_row, get("core-editor-name"), backend, get("core-editor-text"), error)) {
                SetCorePage("core-library-page"); return;
            }
        }
        Rml::String safe;
        for (char c : error) { if (c=='&') safe+="&amp;"; else if (c=='<') safe+="&lt;"; else if (c=='>') safe+="&gt;"; else safe+=c; }
        if (auto* e=ById(document, "core-editor-error")) e->SetInnerRML(safe);
    }
    // Key by group name rather than row index: removing an earlier group must
    // never transfer its expanded state to a different subscription.
    std::set<std::string> expanded_core_groups;
    int core_editor_row = -1;
    AppState::CoreConfigEntry core_editor_original;
    int core_group_row = -1;
    AppState::CoreGroupEntry core_group_original;
    void OpenCoreGroup(int row) {
        core_group_row=row;
        core_group_original=row>=0 && (size_t)row<g_app.core_groups.size() ? g_app.core_groups[(size_t)row] : AppState::CoreGroupEntry{};
        for (const auto& field : {std::pair<const char*,std::string>{"core-import-url",core_group_original.url},
                                  {"core-import-name",core_group_original.name}})
            if (auto* e=dynamic_cast<Rml::ElementFormControl*>(ById(document, field.first))) e->SetValue(field.second);
        if (auto* e=ById(document, "core-import-error")) e->SetInnerRML("");
        if (auto* e=ById(document, "core-group-confirm")) e->SetClass("hidden",true);
        for (const char* id : {"core-group-save","core-group-remove"})
            if (auto* e=ById(document, id)) e->SetClass("hidden",row<0);
        if (auto* e=ById(document, "core-import-submit")) e->SetInnerRML(row<0?"<span>Import</span>":"<span>Refresh</span>");
        SetCorePage("core-import-page");
    }
    bool CoreGroupUnchanged() const {
        return core_group_row>=0 && (size_t)core_group_row<g_app.core_groups.size() &&
            g_app.core_groups[(size_t)core_group_row].name==core_group_original.name &&
            g_app.core_groups[(size_t)core_group_row].url==core_group_original.url;
    }
    void GroupError(const std::string& error) {
        Rml::String safe;
        for (char c:error) { if(c=='&') safe+="&amp;"; else if(c=='<') safe+="&lt;"; else if(c=='>') safe+="&gt;"; else safe+=c; }
        if (auto* e=ById(document, "core-import-error")) e->SetInnerRML(safe);
    }

    void SyncCoreTests() {
        if (!document) return;
        ui_core_import_tick();
        auto* overlay = ById(document, "core-config-overlay");
        auto* list = ById(document, "core-config-list");
        if (!overlay || !list || overlay->IsClassSet("hidden")) return;
        for (auto it=expanded_core_groups.begin(); it!=expanded_core_groups.end();) {
            const bool still_exists=std::any_of(g_app.core_groups.begin(),g_app.core_groups.end(),
                [&](const auto& group){ return group.name==*it; });
            if (!still_exists) it=expanded_core_groups.erase(it); else ++it;
        }
        Rml::String markup;
        auto append_row = [&](size_t i) {
            const auto& entry = g_app.core_configs[i];
            Rml::String name;
            for (char ch : entry.name) {
                if (ch=='&') name += "&amp;"; else if (ch=='<') name += "&lt;";
                else if (ch=='>') name += "&gt;"; else name += ch;
            }
            fcae_core_test::Result result;
            bool tested=fcae_core_test::get({AppState::core_backend_id(entry.backend), entry.text}, result);
            if (!tested && entry.last_test_ms >= -1) { result.ms = entry.last_test_ms; tested = true; }
            // -2 is "this row is being tested and has no number yet": it shows
            // nothing, so the press is visible and the old number is not
            // mistaken for the one on its way.
            if (tested && result.ms < -1) tested = false;
            const char* tag=entry.backend==2 ? "Mihomo" : entry.backend==1 ? "sing-box" : "xray";
            markup += "<div class=\"core-config-row\"><div class=\"core-config-heading\"><span class=\"core-config-name\">" + name + "</span><span class=\"core-config-tag\">" + tag + "</span>";
            if (tested) {
                // A failed test prints "-1ms" in the slot a figure goes in, in
                // the failure colour: the row carries its answer where the eye
                // looks for one, and the error below it says why.
                if (result.ms == -1)
                    markup += "<span class=\"core-config-result failed\">-1ms</span>";
                else if (result.ms >= 0)
                    markup += "<span class=\"core-config-result\">" + Rml::String(std::to_string(result.ms)) + "ms</span>";
            }
            const Rml::String index=std::to_string(i);
            markup += "</div><div class=\"core-config-row-actions\">";
            markup += "<button data-core-test=\"" + index + "\"><span>Test</span></button>";
            markup += "<button data-core-edit=\"" + index + "\"><span>Edit</span></button>";
            markup += "<button data-core-remove=\"" + index + "\"><span>Remove</span></button>";
            markup += "</div>";
            if (tested && !result.error.empty()) {
                markup += "<div class=\"dialog-hint\">";
                for (char ch : result.error) {
                    if (ch=='&') markup += "&amp;"; else if (ch=='<') markup += "&lt;";
                    else if (ch=='>') markup += "&gt;"; else markup += ch;
                }
                markup += "</div>";
            }
            markup += "</div>";
        };
        for (size_t i=0; i<g_app.core_configs.size(); ++i)
            if (g_app.core_configs[i].group < 0 || (size_t)g_app.core_configs[i].group >= g_app.core_groups.size()) append_row(i);
        for (size_t group=0; group<g_app.core_groups.size(); ++group) {
            const auto& item=g_app.core_groups[group];
            Rml::String name;
            for(char ch:item.name) { if(ch=='&') name+="&amp;"; else if(ch=='<') name+="&lt;"; else if(ch=='>') name+="&gt;"; else name+=ch; }
            int count=0; for(const auto& entry:g_app.core_configs) if(entry.group==(int)group) ++count;
            const Rml::String index=std::to_string(group);
            const bool open=expanded_core_groups.count(item.name)!=0;
            markup += "<div class=\"core-group\">";
            // A group with nothing in it has nothing to test.
            const bool can_test=count>0;
            markup += "<div class=\"core-group-header\"><button class=\"core-group-toggle\" data-group-toggle=\""+index+"\" aria-expanded=\""+(open?"true":"false")+"\"><span class=\"core-group-chevron\">"+(open?"v":">")+"</span><span class=\"core-group-name\">"+name+"</span><span class=\"core-group-count\">"+std::to_string(count)+(count==1?" config":" configs")+"</span></button>";
            markup += "<div class=\"core-group-actions\"><button data-group-test=\""+index+"\""+
                (can_test ? "" : " disabled=\"disabled\"")+"><span>Test</span></button> ";
            markup += "<button data-group-refresh=\""+index+"\"><span>Refresh</span></button> <button data-group-edit=\""+index+"\"><span>Edit</span></button></div></div>";
            if (open) {
                for(size_t i=0; i<g_app.core_configs.size(); ++i) if(g_app.core_configs[i].group==(int)group) append_row(i);
                if (!count) markup += "<div class=\"dialog-hint\">No configs. Refresh to fetch them.</div>";
            }
            markup += "</div>";
        }
        if (markup.empty()) markup = "<div class=\"dialog-hint\">No configs found.</div>";
        if (list->GetInnerRML()!=markup) list->SetInnerRML(markup);
        if (auto* status=ById(document, "core-test-status")) {
            // No "Testing..." here either: a running batch greys its own
            // buttons (see test_gated below), and a line of text saying the same
            // thing a second time is what this replaces. What is left is the
            // import status, which has nowhere else to appear.
            Rml::String value = ui_core_import_status();
            Rml::String escaped;
            for (char ch : value) { if (ch=='&') escaped+="&amp;"; else if (ch=='<') escaped+="&lt;"; else if (ch=='>') escaped+="&gt;"; else escaped+=ch; }
            value = escaped;
            if (status->GetInnerRML()!=value) status->SetInnerRML(value);
            auto* library=ById(document, "core-library-page");
            status->SetClass("hidden", value.empty() || !library || library->IsClassSet("hidden"));
        }
    }


    /// Whether the connection-details dialog is open. The dialog belongs to the
    /// page, so its state does too, and the free function that fills it asks
    /// here instead of keeping a second copy of the flag.
    bool InfoOpen() const { return info_open; }
    void SyncErrorDialog() { error_dialog.Sync(); }
    UpdateDialog& UpdateDialogHost() { return update_dialog; }

    void SyncAppRouting() {
        if(!document)return;
        auto* overlay=ById(document, "app-route-overlay");
        if(!overlay||overlay->IsClassSet("hidden"))return;
        auto state=ui_app_routing_snapshot();
        auto esc=[](const std::string& v){std::string o;for(char c:v){if(c=='&')o+="&amp;";else if(c=='<')o+="&lt;";else if(c=='>')o+="&gt;";else o+=c;}return o;};
        if(auto* draft=ById(document, "app-route-draft")) draft->SetClass("hidden", !state.draft_only);
        if(auto* controls=ById(document, "app-route-android"))controls->SetClass("hidden",!state.android_controls);
        if(auto* e=ById(document, "app-route-tile"))e->SetInnerRML(state.tile?"<span>Quick Settings tile: On</span>":"<span>Quick Settings tile: Off</span>");
        if(auto* e=ById(document, "app-route-widgets"))e->SetInnerRML(state.widgets?"<span>Home-screen widgets: On</span>":"<span>Home-screen widgets: Off</span>");
        if(auto* mode=dynamic_cast<Rml::ElementFormControl*>(ById(document, "app-route-mode")))if(app_route_last_mode!=state.mode){mode->SetValue(std::to_string(state.mode));app_route_last_mode=state.mode;}
        if(auto* message=ById(document, "app-route-message")){std::string text=state.loading?"Loading applications...":!state.loaded?"Loading saved policy...":!state.editable?"App routing enforcement is unavailable on this platform.":state.message;auto safe=esc(text);if(message->GetInnerRML()!=safe)message->SetInnerRML(safe);}
        auto* input=dynamic_cast<Rml::ElementFormControl*>(ById(document, "app-route-search"));std::string query=input?input->GetValue().c_str():"";for(char& c:query)if(c>='A'&&c<='Z')c+='a'-'A';
        std::string html;size_t shown=0;std::vector<std::string> ids(state.apps.size());
        for(size_t i=0;i<state.apps.size();++i){const auto& app=state.apps[i];std::string key=app.search+"\n"+app.id;for(char& c:key)if(c>='A'&&c<='Z')c+='a'-'A';if(!query.empty()&&key.find(query)==std::string::npos)continue;if(shown++>=200)break;ids[i]=app.id;html+="<div class=\"ur-account\"><span>"+esc(app.label.empty()?app.id:app.label)+"</span><button data-app-toggle=\""+std::to_string(i)+"\""+(state.editable?"":" disabled=\"disabled\"")+"><span>"+(app.selected?"Selected":"Select")+"</span></button></div>";}
        if(shown>200)html+="<span class=\"dialog-hint\">More results: refine your search.</span>";
        if(html.empty()&&!state.loading)html="<span class=\"dialog-hint\">No matching apps.</span>";
        if(auto* list=ById(document, "app-route-list"))if(list->GetInnerRML()!=html){list->SetInnerRML(html);app_route_rendered_ids=std::move(ids);}
    }

    void SyncPsiphonRegions() {
        if(!document) return;
        if (auto* select=dynamic_cast<Rml::ElementFormControlSelect*>(ById(document, "psiphon-regions"))) {
                std::string html;
                const auto escape=[](const std::string& value) { std::string result; for(char c:value) {
                    if(c=='&')result+="&amp;"; else if(c=='<')result+="&lt;"; else if(c=='>')result+="&gt;";
                    else if(c=='\"')result+="&quot;"; else result+=c; } return result; };
                for(const auto& code:ui_psiphon_regions())
                    html += "<option value=\""+escape(code)+"\">"+escape(RegionUi::psiphon_label(code))+"</option>";
                if(psiphon_region_html!=html) {
                    const std::string saved=RegionUi::upper(g_app.psiphon_region);
                    g_rebuilding_psiphon_regions=true;
                    select->RemoveAll(); select->SetInnerRML(html); psiphon_region_html=html; select->SetValue(saved);
                    g_rebuilding_psiphon_regions=false;
                }
                else if(select->GetValue()!=RegionUi::upper(g_app.psiphon_region)) select->SetValue(RegionUi::upper(g_app.psiphon_region));
            }
    }

    void SyncFirefox() {
        if(!document)return;
        auto* overlay=ById(document, "fx-overlay");
        if(!overlay||overlay->IsClassSet("hidden"))return;
        auto state=ui_firefox_snapshot();
        auto esc=[](const std::string& v){std::string o;for(char c:v){if(c=='&')o+="&amp;";else if(c=='<')o+="&lt;";else if(c=='>')o+="&gt;";else if(c=='\"')o+="&quot;";else o+=c;}return o;};
        if(fx_auth_waiting && !state.busy) {
            if(state.verification || state.unblock){ById(document, "fx-login-overlay")->SetClass("hidden",true);ById(document, "fx-verify-overlay")->SetClass("hidden",false);}
            else if(state.completed){ById(document, "fx-login-overlay")->SetClass("hidden",true);ById(document, "fx-verify-overlay")->SetClass("hidden",true);}
            fx_auth_waiting=false;
        }
        if(auto* e=ById(document, "fx-continue"))e->SetClass("hidden",!state.verification&&!state.unblock);
        if(auto* e=ById(document, "fx-captcha-continue"))e->SetClass("hidden",!state.captcha);
        for(const char* id:{"fx-status","fx-login-status","fx-verify-status","fx-captcha-status"})if(auto* e=ById(document, id)){auto text=esc(state.busy?"Working...":state.status);if(e->GetInnerRML()!=text)e->SetInnerRML(text);}
        if(auto* e=ById(document, "fx-code"))e->SetClass("hidden",state.email_link);
        if(auto* e=ById(document, "fx-resend"))e->SetClass("hidden",state.email_link||state.totp);
        if(auto* e=ById(document, "fx-verify-help"))e->SetInnerRML(state.email_link?"Open the confirmation link emailed by Mozilla, then continue.":state.totp?"Enter the code from your authenticator app.":state.unblock?"Enter the unblock code Mozilla emailed you.":"Enter the verification code Mozilla emailed you.");
        if(auto* accounts=ById(document, "fx-accounts")){
            std::string html;std::vector<std::string> ids;for(size_t i=0;i<state.accounts.size();++i){const auto& a=state.accounts[i];ids.push_back(a.id);html+="<div class=\"ur-account\"><span>"+esc(a.email.empty()?a.id:a.email)+"</span><div class=\"dialog-hint\">Usage: "+esc(a.usage.empty()?"Unavailable":a.usage)+"</div> ";html+=a.id==state.selected?"<span>Selected</span> ":"<button data-fx-select=\""+std::to_string(i)+"\"><span>Use</span></button> ";html+="<button data-fx-remove=\""+std::to_string(i)+"\"><span>Remove</span></button></div>";}if(html.empty())html="<span class=\"dialog-hint\">No saved Firefox accounts.</span>";if(accounts->GetInnerRML()!=html){accounts->SetInnerRML(html);fx_rendered_ids=std::move(ids);}
        }
        if(auto* location=dynamic_cast<Rml::ElementFormControlSelect*>(ById(document, "fx-location"))){std::string html;for(const auto& item:state.locations)html+="<option value=\""+esc(item.first)+"\">"+esc(RegionUi::display(item.first,item.second))+"</option>";if(!state.location.empty() && std::none_of(state.locations.begin(),state.locations.end(),[&](const auto& item){return item.first==state.location;}))html+="<option value=\""+esc(state.location)+"\">"+esc(state.location)+" (saved location)</option>";if(html.empty())html="<option value=\"\">Auto</option>";if(fx_location_html!=html){location->RemoveAll();location->SetInnerRML(html);fx_location_html=html;fx_last_location="\001";}if(fx_last_location!=state.location){location->SetValue(state.location);fx_last_location=state.location;}}
        auto* captcha=ById(document, "fx-captcha-overlay");if(state.captcha && state.captcha!=fx_dismissed_captcha){captcha->SetClass("hidden",false);if(auto* image=ById(document, "fx-captcha-image")){std::string html="<img src=\"fcae://firefox-captcha-"+std::to_string(state.captcha)+"\" />";if(image->GetInnerRML()!=html)image->SetInnerRML(html);}}else captcha->SetClass("hidden",true);
    }

    void SyncUr() {
        auto* overlay=document ? ById(document, "ur-overlay") : nullptr;
        if(!overlay || overlay->IsClassSet("hidden")) return;
        const auto state=ui_ur_snapshot();
        if(ur_auth_waiting && !state.busy) {
            if(state.verify) {ById(document, "ur-login-overlay")->SetClass("hidden",true);ById(document, "ur-verify-overlay")->SetClass("hidden",false);ur_auth_waiting=false;}
            else if(state.status=="Done.") {ById(document, "ur-login-overlay")->SetClass("hidden",true);ById(document, "ur-verify-overlay")->SetClass("hidden",true);ur_auth_waiting=false;}
            else ur_auth_waiting=false;
        }
        auto esc=[](const std::string& value){std::string out; for(char c:value){if(c=='&')out+="&amp;";else if(c=='<')out+="&lt;";else if(c=='>')out+="&gt;";else if(c=='\"')out+="&quot;";else out+=c;}return out;};
        if(auto* e=ById(document, "ur-continue"))e->SetClass("hidden",!state.verify);
        if(auto* status=ById(document, "ur-status")) {
            std::string text=state.busy?"Working...":state.status;
            if(state.verify) text += " Enter the email verification code.";
            const auto safe=esc(text); if(status->GetInnerRML()!=safe)status->SetInnerRML(safe);
        }
        for(const char* id:{"ur-login-status","ur-verify-status"})if(auto* status=ById(document, id)){const auto text=esc(state.busy?"Working...":state.status);if(status->GetInnerRML()!=text)status->SetInnerRML(text);}
        if(auto* accounts=ById(document, "ur-accounts")) {
            std::string html; std::vector<std::string> ids;
            for(size_t i=0;i<state.accounts.size();++i) {
                const auto& account=state.accounts[i]; ids.push_back(account.id); bool selected=account.id==state.selected;
                html+="<div class=\"ur-account\"><span>"+esc(account.email.empty()?"URnetwork account":account.email)+"</span><div class=\"dialog-hint\">Usage: "+esc(account.usage.empty()?"Unavailable":account.usage)+"</div> <button data-ur-usage=\""+std::to_string(i)+"\"><span>Refresh usage</span></button> ";
                if(!selected)html+="<button data-ur-select=\""+std::to_string(i)+"\"><span>Use</span></button> "; else html+="<span>Selected</span> ";
                html+="<button data-ur-remove=\""+std::to_string(i)+"\"><span>Remove</span></button></div>";
            }
            if(html.empty())html="<span class=\"dialog-hint\">No accounts saved.</span>";
            if(accounts->GetInnerRML()!=html){accounts->SetInnerRML(html);ur_rendered_ids=std::move(ids);}
        }
        if(auto* region=dynamic_cast<Rml::ElementFormControlSelect*>(ById(document, "ur-region"))) {
            std::string html="<option value=\"\">Auto</option>";
            for(const auto& item:state.regions)if(!item.first.empty())html+="<option value=\""+esc(item.first)+"\">"+esc(RegionUi::display(item.first,item.second))+"</option>";
            if(!state.region.empty() && std::none_of(state.regions.begin(),state.regions.end(),[&](const auto& item){return item.first==state.region;}))
                html+="<option value=\""+esc(state.region)+"\">"+esc(state.region)+" (saved location)</option>";
            if(ur_region_html!=html) { region->RemoveAll(); region->SetInnerRML(html); ur_region_html=html; ur_last_region="\001"; }
            if(ur_last_region!=state.region) {region->SetValue(state.region);ur_last_region=state.region;}
        }
        if(ur_last_transport!=state.transport) {
            if(auto* tr=dynamic_cast<Rml::ElementFormControl*>(ById(document, "ur-transport"))) {
                const char* modes[]={"auto","h1","h3","dns","dnspump"};tr->SetValue(modes[std::clamp(state.transport,0,4)]);
            }
            ur_last_transport=state.transport;
        }
        for(const char* id:{"ur-save","ur-refresh","ur-login","ur-code-login","ur-verify","ur-resend"})if(auto* button=ById(document, id)) {
            if(state.busy)button->SetAttribute("disabled","disabled");else button->RemoveAttribute("disabled");
        }
    }


    // Used by Shutdown(): the document must outlive nothing.
    void Close()
    {
        log_selection.Collect(nullptr);
        NavCapsuleReset();
        ResetRateCounters();
        ResetSettingsBindings();
        for (Rml::ElementDocument*& cached : pages)
        {
            if (cached)
            {
                cached->Close();
                cached = nullptr;
            }
        }
        document = nullptr;
        g_active_document = nullptr;
        ClearDocumentLookups();
        nav_order.clear();
    }

private:
    // Every page carries the same three nav buttons; clicking one asks for the
    // page it names.
    void WireNavigation()
    {
        Rml::ElementList buttons;
        document->GetElementsByClassName(buttons, "nav-button");
        for (int i = 0; i < (int)buttons.size(); i++)
        {
            buttons[i]->AddEventListener("click", this);
            buttons[i]->AddEventListener("keydown", this);
            nav_order.push_back(buttons[i]);
        }
    }

    /// The three buttons on the sponsor row, doing what the Dear ImGui row's
    /// three do: check for updates, refresh the manifest, and toggle the
    /// sponsor's audio.
    void WireSponsorControls()
    {
        sponsor_controls.clear();
        if (Rml::Element* audio = ById(document, "sponsor-audio"))
        {
            audio->AddEventListener("click", this);
            sponsor_controls.push_back(audio);
        }
        // The two inner targets first, the card last: a press on the link or
        // the artwork reaches them before it reaches the card around them. The
        // card itself is a target too, so the whole strip answers a press the
        // way the Dear ImGui card does ("Click to open").
        for (const char* id : { "sponsor-cta", "sponsor-body", "sponsor-card" }) {
            if (Rml::Element* control = ById(document, id)) {
                control->AddEventListener("click", this);
                sponsor_controls.push_back(control);
            }
        }
        // The pill beside the numbers is a button too.
        if (Rml::Element* pill = ById(document, "update-pill"))
        {
            pill->AddEventListener("click", this);
            sponsor_controls.push_back(pill);
        }
        // Settings -> Connection -> "Check for updates" runs the same check.
        if (Rml::Element* check = ById(document, "update-check"))
        {
            check->AddEventListener("click", this);
            sponsor_controls.push_back(check);
        }
        UpdateSponsorAudio();
    }

    // The logs page's three buttons. On every other page the lookups miss and
    // the listener keeps null pointers, which is what the press already checks
    // for.
    void WireLogFooter()
    {
        log_jump_button = nullptr;
        log_jump_button = ById(document, "log-jump");
        if (log_jump_button)
            log_jump_button->AddEventListener("click", &log_jump);
        // The wheel listener goes on with the other log controls, because the
        // wheel is one of them: it is how the view leaves the tail.
        // Both names, because a window sends `mousescroll` (that is the event
        // Context::ProcessMouseWheel fires) while a test or a page-level handler
        // sends `wheel`; the log cares about the gesture, not its spelling.
        if (Rml::Element* panel = ById(document, "log-panel"))
        {
            panel->AddEventListener("wheel", &log_action);
            panel->AddEventListener("mousescroll", &log_action);
        }
        // The copy mark the rows carry. A press on it takes the whole line, and
        // nothing else on the panel listens for it: the selection listener
        // ignores a press that starts on the mark, so the two gestures cannot
        // both claim one press.
        if (Rml::Element* panel = ById(document, "log-panel"))
            panel->AddEventListener("click", &log_action);
        log_actions.clear();
        for (const char* id : { "log-clear", "log-copy", "auto-scroll" })
            if (Rml::Element* button = ById(document, id))
            {
                button->AddEventListener("click", &log_action);
                log_actions.push_back(button);
            }
        log_action.document = document;
    }

    /// The list a field owns. `menu_open` holds the *field's* id, because that
    /// is what a press reports; the elements are named `-menu`. Comparing the
    /// two names directly is how the first version of this hid both lists every
    /// time one was opened.
    static const char* MenuIdFor(const Rml::String& field_id)
    {
        if (field_id == "mode-combo") return "mode-menu";
        return "";
    }

    /// Show only the list that belongs to `id`, hiding the other. An empty `id`
    /// hides both.
    void ShowMenu(const Rml::String& id)
    {
        for (const char* field_id : { "mode-combo" })
        {
            Rml::Element* menu = ById(document, MenuIdFor(field_id));
            if (!menu)
                continue;
            const bool open = (Rml::String(field_id) == id);
            menu->SetClass("hidden", !open);
            if (Rml::Element* field = ById(document, field_id))
                field->SetClass("open", open);
            if (!open)
                continue;
            // The popup is as tall as its rows: a caption and two rows, one of
            // which wraps its explanation on a phone. A fixed height here was
            // needed by the editor's scrollable route list, not by this list,
            // and would clip the wrapped row.
            menu->SetProperty("height", "auto");
        }
        menu_open = id;
    }

    void ShowTransportDialog(bool open)
    {
        transport_open = open;
        if (transport_overlay)
            transport_overlay->SetClass("hidden", !open);
        if (open)
            BuildTransportDialog(document);
    }

    void UpdateSponsorAudio()
    {
        if (Rml::Element* audio = ById(document, "sponsor-audio"))
        {
            const bool enabled = fcae_sponsor_audio_enabled();
            audio->SetClass("on", enabled);
            audio->SetClass("off", !enabled);
        }
    }

    // The action row: the primary button connects and disconnects, the one
    // beside it starts and stops the tunnel.
    void WireHomeControls()
    {
        for (const char* id : { "exit-ip-refresh" })
            if (Rml::Element* button = ById(document, id))
                button->AddEventListener("click", &g_exit_ip_refresh);

        // The hero's hexagon: one control for the whole session. Its click
        // runs the verb, and the document watches the press so a drag can
        // turn the shape before the verb ever fires.
        control_elements.clear();
        g_hex_down = false;
        g_hex_dragged = false;
        g_hex_spin = false;
        g_hex_drag_consumed = false;
        g_hex_angle = 0.0;
        g_hex_vel = 0.0;
        if (Rml::Element* hex = ById(document, "connect-hex"))
        {
            hex->AddEventListener("click", this);
            hex->AddEventListener("keydown", this);
            control_elements.push_back(hex);
        }
        if (Rml::Element* stop_hex = ById(document, "tun-stop"))
        {
            stop_hex->AddEventListener("click", this);
            document->AddEventListener("mousedown", this);
            document->AddEventListener("mousemove", this);
            document->AddEventListener("mouseup", this);
        }

        // The two buttons that open the editor, and everything inside it. The
        // lists are rebuilt from markup whenever the dialog opens, so the
        // listener goes on each list and on the dialog itself: a row is a new
        // element every rebuild, and a click on an element with no listener
        // goes nowhere at all.
        combos.clear();
        for (const char* id : { "protocol-button", "route-card", "mode-combo" })
            if (Rml::Element* element = ById(document, id))
            {
                element->AddEventListener("click", this);
                combos.push_back(element);
            }
        for (const char* id : { "transport-overlay", "transport-dialog", "transport-close",
                                "transport-done", "chain-add", "chain-list", "protocol-list",
                                "mode-combo", "mode-menu" })
            if (Rml::Element* element = ById(document, id))
                element->AddEventListener("click", this);
        if (auto* list = ById(document, "protocol-list"))
            list->AddEventListener("keydown", this);
        transport_overlay = ById(document, "transport-overlay");
        transport_open = false;
        // The dialog starts hidden in the markup; ShowTransportDialog(true)
        // builds its rows the moment it is opened. Rebuilding them on every
        // tab switch dirtied layout for a panel nobody could see.
        ShowTransportDialog(false);
        // The mode list lives inside that dialog's markup, but the dropdown is
        // pressed on its own: the first press on TUN/PROXY opened an empty
        // popup unless the protocol editor had been opened first. Fill it once
        // on bind too.
        BuildModeMenu(document);
        ShowMenu(menu_open);
    }

    /// The Info button and the dialog it opens.
    ///
    /// The Dear ImGui page has had this button since the dialog existed, and it
    /// prints the listeners the session actually opened -- which is the only
    /// place those ports are written down. This layer had nothing, so the one
    /// page a person looks at could not answer "what port is my SOCKS proxy on".
    void WireConnectionInfo()
    {
        info_button = ById(document, "connection-info");
        if (info_button)
            info_button->AddEventListener("click", this);
        info_close = ById(document, "info-close");
        if (info_close)
            info_close->AddEventListener("click", this);
        info_copy_button = ById(document, "info-copy");
        if (info_copy_button)
            info_copy_button->AddEventListener("click", this);
        info_logs_button = ById(document, "info-logs");
        if (info_logs_button)
            info_logs_button->AddEventListener("click", this);
        info_close_footer = ById(document, "info-close-footer");
        if (info_close_footer)
            info_close_footer->AddEventListener("click", this);
        // The scrim closes the dialog too: a panel that covers the page and
        // cannot be dismissed by pressing beside it is a trap on a small window.
        info_overlay = ById(document, "info-overlay");
        if (info_overlay)
            info_overlay->AddEventListener("click", this);
        UpdateConnectionInfo(document, info_open);
    }

    void WireSettingsScroll()
    {
        scroll_viewport = ById(document, "settings");
        if (auto* category = ById(document, "settings-category")) category->AddEventListener("change", this);
        if (auto* section = ById(document, "aether-section")) section->AddEventListener("change", this);
        if (auto* provider = ById(document, "core-provider")) provider->AddEventListener("change", this);
        // The visible sidebar tabs, Aether chips and Core provider tabs are
        // plain elements: they only change the hidden selects when their click
        // reaches ProcessEvent, and the selects themselves are off-screen on
        // desktop and in the horizontal chip rows.
        for (const char* prefix : { "subnav-", "achip-", "core-provider-" })
            for (int i = 0; i < 8; ++i)
                if (auto* element = ById(document, std::string(prefix) + std::to_string(i)))
                    element->AddEventListener("click", this);
        UpdateSettingsNavigation();
    }

    void UpdateSettingsNavigation()
    {
        if (!document) return;
        auto* category = dynamic_cast<Rml::ElementFormControl*>(ById(document, "settings-category"));
        auto* section = dynamic_cast<Rml::ElementFormControl*>(ById(document, "aether-section"));
        auto* provider_select = dynamic_cast<Rml::ElementFormControl*>(ById(document, "core-provider"));
        if (!category || !section) return;
        const int selected = std::atoi(category->GetValue().c_str());
        const int subsection = std::atoi(section->GetValue().c_str());
        const int provider = provider_select ? std::atoi(provider_select->GetValue().c_str()) : 0;
        const bool core_selected = selected == 4;
        // The provider tabs and the Aether section chips live under the Core
        // section: the tabs only when Core is open, the chips only for Aether.
        if (auto* nav = ById(document, "core-navigation")) nav->SetClass("hidden", !core_selected);
        if (auto* nav = ById(document, "aether-navigation")) nav->SetClass("hidden", !(core_selected && provider == 0));
        for (int i = 0; i < 7; ++i)
            if (auto* element = ById(document, "settings-" + std::to_string(i))) element->SetClass("hidden", i != selected);
        for (int i = 0; i < 7; ++i)
            if (auto* element = ById(document, "subnav-" + std::to_string(i)))
                element->SetClass("selected", i == selected);
        for (int i = 0; i < 5; ++i)
            if (auto* element = ById(document, "core-provider-" + std::to_string(i)))
                element->SetClass("selected", i == provider);
        for (int i = 0; i < 5; ++i)
            if (auto* element = ById(document, "core-panel-" + std::to_string(i)))
                element->SetClass("hidden", !core_selected || i != provider);
        for (int i = 0; i < 6; ++i)
            if (auto* element = ById(document, "achip-" + std::to_string(i))) element->SetClass("selected", i == subsection);
        // The Zero Trust card lives in the Aether grid's right column so the
        // default view matches the approved layout. Its own chip focuses it
        // alone instead of hiding the grid that contains it.
        const bool zero_focus = subsection == 3;
        for (int i = 0; i < 6; ++i)
        {
            if (i == 0 || i == 3) continue;
            if (auto* element = ById(document, "aether-" + std::to_string(i)))
                element->SetClass("hidden", i != subsection);
        }
        if (auto* group = ById(document, "aether-0"))
        {
            group->SetClass("hidden", subsection != 0 && !zero_focus);
            group->SetClass("zero-focus", zero_focus);
        }
        if (auto* zero = ById(document, "aether-3"))
            zero->SetClass("hidden", !(subsection == 0 || zero_focus));
        if (auto* sub = BySelector(document, ".page-head .page-sub")) {
            static const char* const page_subs[7] = {
                "Appearance — changes apply instantly.",
                "Connection — how FCAE reaches the internet.",
                "Transport — engines, DNS and tunnel buffers.",
                "Routing — inline rules, tunnels and bridges.",
                "Core — engines, listeners and provider accounts.",
                "Diagnostics — tests, logging and troubleshooting.",
                "About — version, credits and community."
            };
            const char* copy = (selected >= 0 && selected < 7) ? page_subs[selected] : page_subs[0];
            if (sub->GetInnerRML() != copy) sub->SetInnerRML(copy);
        }
        if (scroll_viewport) scroll_viewport->SetScrollTop(0.0f);
    }

    /// The hexagon's press, move, and release: turn the shape under the
    /// cursor while the button is held, and hand the spring its starting
    /// velocity on release.
    void HexSpinEvent(Rml::Event& event)
    {
        Rml::Element* hex = control_elements.empty() ? nullptr : control_elements[0];
        if (!hex) return;
        const Rml::String type = event.GetType();

        if (type == "mousedown")
        {
            Rml::Element* hit = event.GetTargetElement();
            while (hit && hit != hex) hit = hit->GetParentNode();
            if (hit != hex) return;
            if (hex->IsClassSet("working")) return; // the auto-spin owns it
            if (event.GetParameter<int>("button", -1) != 0) return; // left button only
            g_hex_down = true;
            g_hex_dragged = false;
            g_hex_drag_consumed = false;
            // The ripple runs from the press class rather than :active, which
            // RmlUi drops on mouse-up -- half-way through the 620 ms ring.
            g_hex_press_phase = !g_hex_press_phase;
            hex->SetClass("press-a", !g_hex_press_phase);
            hex->SetClass("press-b", g_hex_press_phase);
            g_hex_vel = 0.0;
            g_hex_last_t = fcae_rmlui::Now();
            g_hex_cx = hex->GetAbsoluteLeft() + hex->GetBox().GetSize().x * 0.5f;
            g_hex_cy = hex->GetAbsoluteTop() + hex->GetBox().GetSize().y * 0.5f;
            g_hex_down_x = event.GetParameter<float>("mouse_x", 0.0f);
            g_hex_down_y = event.GetParameter<float>("mouse_y", 0.0f);
            g_hex_last_a = std::atan2(g_hex_down_y - g_hex_cy, g_hex_down_x - g_hex_cx);
            return;
        }

        if (!g_hex_down) return;
        const float px = event.GetParameter<float>("mouse_x", 0.0f);
        const float py = event.GetParameter<float>("mouse_y", 0.0f);

        if (type == "mousemove")
        {
            if (hex->IsClassSet("working")) return; // handed to the auto-spin
            if (!g_hex_dragged)
            {
                const float dx = px - g_hex_down_x;
                const float dy = py - g_hex_down_y;
                if (dx * dx + dy * dy <= 49.0f) return; // 7px: a press, not a turn
                g_hex_dragged = true;
                g_hex_spin = false; // the drag takes the spring over
            }
            constexpr double kPi = 3.14159265358979323846;
            double a = std::atan2(py - g_hex_cy, px - g_hex_cx);
            double d = a - g_hex_last_a;
            while (d > kPi) d -= 2.0 * kPi;
            while (d < -kPi) d += 2.0 * kPi;
            const double now = fcae_rmlui::Now();
            const double dt = now - g_hex_last_t;
            g_hex_last_a = a;
            g_hex_last_t = now;
            g_hex_angle += d * 180.0 / kPi;
            if (dt > 0.001 && dt < 0.25)
                g_hex_vel = g_hex_vel * 0.5 + (d * 180.0 / kPi) / dt * 0.5;
            if (Rml::Element* shape = ById(document, "hex-shape"))
            {
                char buf[48];
                std::snprintf(buf, sizeof(buf), "rotate(%.1fdeg)", g_hex_angle);
                shape->SetProperty("transform", buf);
            }
            ui_request_redraw();
            return;
        }

        if (type == "mouseup")
        {
            g_hex_down = false;
            if (g_hex_dragged)
            {
                g_hex_spin = true;
                g_hex_last_t = fcae_rmlui::Now();
                // A release over the hexagon is followed by a click, and that
                // click must not press the button a spin has already answered.
                Rml::Element* hit = event.GetTargetElement();
                while (hit && hit != hex) hit = hit->GetParentNode();
                g_hex_drag_consumed = (hit == hex);
            }
            return;
        }
    }

    void ProcessEvent(Rml::Event& event) override
    {
        if (event.GetType() == "change") {
            UpdateSettingsNavigation();
            return;
        }
        // The FigCraft subnav, Aether chip row and Core provider tabs drive the
        // hidden selects the old combo boxes did: set the value, then switch.
        if (event.GetType() == "click") {
            Rml::Element* target = event.GetTargetElement();
            std::string tid;
            for (Rml::Element* hit = target; hit && tid.empty(); hit = hit->GetParentNode()) {
                const std::string id = hit->GetId();
                if (id.rfind("subnav-", 0) == 0 || id.rfind("achip-", 0) == 0 || id.rfind("core-provider-", 0) == 0)
                    tid = id;
            }
            const bool is_sub = tid.rfind("subnav-", 0) == 0;
            const bool is_chip = tid.rfind("achip-", 0) == 0;
            const bool is_core = tid.rfind("core-provider-", 0) == 0;
            if (is_sub || is_chip || is_core) {
                const int index = std::atoi(tid.c_str() + (is_sub ? 7 : is_chip ? 6 : 14));
                const char* select_id = is_sub ? "settings-category" : is_chip ? "aether-section" : "core-provider";
                auto* select = dynamic_cast<Rml::ElementFormControl*>(ById(document, select_id));
                if (select) {
                    select->SetValue(std::to_string(index));
                    UpdateSettingsNavigation();
                }
                event.StopPropagation();
                return;
            }
        }
        if (event.GetType() == "keydown")
        {
            // The hexagon answers the keyboard the way a button does.
            if (!control_elements.empty() && event.GetCurrentElement() == control_elements[0])
            {
                const int hex_key = event.GetParameter<int>("key_identifier", 0);
                if (hex_key == Rml::Input::KI_RETURN || hex_key == Rml::Input::KI_SPACE)
                {
                    event.StopPropagation();
                    Rml::Dictionary params;
                    control_elements[0]->DispatchEvent("click", params);
                    return;
                }
            }
            const int key = event.GetParameter<int>("key_identifier", 0);
            if (key == Rml::Input::KI_RETURN || key == Rml::Input::KI_SPACE)
            {
                const int page = NavPage(event.GetCurrentElement());
                if (page >= 0)
                {
                    event.StopPropagation();
                    if (page != g_state.page) Show(page);
                    return;
                }
            }
            // Route rows are not native form controls. Activate only the
            // focused route itself; leave nested Test buttons to RmlUi.
            if (key == Rml::Input::KI_RETURN || key == Rml::Input::KI_SPACE) {
                Rml::Element* target = event.GetTargetElement();
                if (target && target->HasAttribute("data-transport")) {
                    const int value = target->GetAttribute<int>("data-transport", -1);
                    event.StopPropagation();
                    // The keyboard presses the row the pointer would press: one
                    // rule for both inputs, and it is the row, not a span on it.
                    Rml::Dictionary params;
                    target->DispatchEvent("click", params);
                    if (auto* list = ById(document, "protocol-list")) {
                        const Rml::String selector = "[data-transport='" + Rml::String(std::to_string(value)) + "']";
                        if (auto* updated = list->QuerySelector(selector)) updated->Focus();
                    }
                }
            }
            return;
        }
        // The hexagon's press, move, and release. These three types stop
        // here whatever their target: the id dispatch below is click-only in
        // everything it does, and a hover over a button must not press it.
        if (event.GetType() == "mousedown" || event.GetType() == "mousemove" ||
            event.GetType() == "mouseup")
        {
            HexSpinEvent(event);
            return;
        }

        Rml::Element* clicked = event.GetTargetElement();
        if(clicked && ById(document, "app-route-overlay")) {
            auto id=clicked->GetId();auto* overlay=ById(document, "app-route-overlay");
            auto get=[&](const char* key){auto* e=dynamic_cast<Rml::ElementFormControl*>(ById(document, key));return e?std::string(e->GetValue().c_str()):std::string();};
            if(id=="app-route-open"){overlay->SetClass("hidden",false);app_route_last_mode=-1;ui_app_routing_open();SyncAppRouting();event.StopPropagation();return;}
            if(id=="app-route-close"){overlay->SetClass("hidden",true);event.StopPropagation();return;}
            if(id=="app-route-refresh"){ui_app_routing_open();event.StopPropagation();return;}
            bool attempted=true,ok=false;
            if(id=="app-route-apply"){auto value=get("app-route-mode");ok=ui_app_routing_mode(value=="1"?1:value=="2"?2:0);app_route_last_mode=-1;}
            else if(id=="app-route-add")ok=ui_app_routing_add(get("app-route-id"));
            else if(id=="app-route-tile"||id=="app-route-widgets"){auto state=ui_app_routing_snapshot();ok=ui_app_routing_android_control(id=="app-route-tile",id=="app-route-tile"?!state.tile:!state.widgets);}
            else {attempted=false;for(auto* e=clicked;e && e->GetId()!="app-route-list";e=e->GetParentNode()){if(!e->HasAttribute("data-app-toggle"))continue;int index=e->GetAttribute<int>("data-app-toggle",-1);attempted=true;if(index>=0&&(size_t)index<app_route_rendered_ids.size()&&!app_route_rendered_ids[(size_t)index].empty())ok=ui_app_routing_toggle(app_route_rendered_ids[(size_t)index]);break;}}
            if(attempted){if(!ok)if(auto* message=ById(document, "app-route-message"))message->SetInnerRML("Unable to change app routing. Check platform availability.");event.StopPropagation();return;}
        }
        if(clicked && ById(document, "fx-overlay")) {
            auto id=clicked->GetId();auto* overlay=ById(document, "fx-overlay");
            auto get=[&](const char* key){auto* e=dynamic_cast<Rml::ElementFormControl*>(ById(document, key));return e?std::string(e->GetValue().c_str()):std::string();};
            auto clear=[&](const char* key){if(auto* e=dynamic_cast<Rml::ElementFormControl*>(ById(document, key)))e->SetValue("");};
            if(id=="fx-signup"){ui_open_account_signup(true);event.StopPropagation();return;}
            if(id=="fx-open"){overlay->SetClass("hidden",false);fx_last_location="\001";ui_firefox_command("load");SyncFirefox();event.StopPropagation();return;}
            if(id=="fx-close"){clear("fx-password");clear("fx-code");overlay->SetClass("hidden",true);event.StopPropagation();return;}
            if(id=="fx-captcha-continue"){fx_dismissed_captcha=0;SyncFirefox();event.StopPropagation();return;}
            if(id=="fx-add" || id=="fx-continue"){auto state=ui_firefox_snapshot();if(id=="fx-add" || state.verification || state.unblock)ById(document, id=="fx-add"?"fx-login-overlay":"fx-verify-overlay")->SetClass("hidden",false);event.StopPropagation();return;}
            if(id=="fx-login-cancel"||id=="fx-verify-cancel"||id=="fx-captcha-close"){fx_auth_waiting=false;if(id=="fx-captcha-close")fx_dismissed_captcha=ui_firefox_snapshot().captcha;else ui_firefox_command("clear-secrets");clear("fx-password");clear("fx-code");clear("fx-captcha-answer");ById(document, id=="fx-login-cancel"?"fx-login-overlay":id=="fx-verify-cancel"?"fx-verify-overlay":"fx-captcha-overlay")->SetClass("hidden",true);event.StopPropagation();return;}
            bool attempted=true,ok=false;
            if(id=="fx-location-save")ok=ui_firefox_command("location",get("fx-location"));
            else if(id=="fx-login"){ok=ui_firefox_command("login",get("fx-email"),get("fx-password"));clear("fx-password");}
            else if(id=="fx-verify"){ok=ui_firefox_command("verify",get("fx-code"));clear("fx-code");}
            else if(id=="fx-resend")ok=ui_firefox_command("resend");
            else if(id=="fx-cancel-verification")ok=ui_firefox_command("cancel");
            else if(id=="fx-captcha-submit"){ok=ui_firefox_command("captcha",get("fx-captcha-answer"));clear("fx-captcha-answer");}
            else {attempted=false;for(auto* e=clicked;e && e->GetId()!="fx-accounts";e=e->GetParentNode()){bool sel=e->HasAttribute("data-fx-select"),rem=e->HasAttribute("data-fx-remove");if(!sel&&!rem)continue;int index=e->GetAttribute<int>(sel?"data-fx-select":"data-fx-remove",-1);attempted=true;if(index>=0 && (size_t)index<fx_rendered_ids.size())ok=ui_firefox_command(sel?"select":"remove",fx_rendered_ids[(size_t)index]);break;}}
            if(attempted){if(ok&&(id=="fx-login"||id=="fx-verify"||id=="fx-cancel-verification"))fx_auth_waiting=true;if(!ok)ui_firefox_feedback("Cannot start request; check the fields or wait for the current operation.");event.StopPropagation();return;}
        }
        if(clicked && ById(document, "ur-overlay")) {
            const auto id=clicked->GetId(); auto* overlay=ById(document, "ur-overlay");
            auto get=[&](const char* key){auto* input=dynamic_cast<Rml::ElementFormControl*>(ById(document, key));return input?std::string(input->GetValue().c_str()):std::string();};
            auto clear=[&](const char* key){if(auto* input=dynamic_cast<Rml::ElementFormControl*>(ById(document, key)))input->SetValue("");};
            if(id=="ur-signup"){ui_open_account_signup(false);event.StopPropagation();return;}
            if(id=="ur-open") {overlay->SetClass("hidden",false);ur_last_transport=-1;ur_last_region="\001";ui_ur_command("load");SyncUr();event.StopPropagation();return;}
            if(id=="ur-add" || id=="ur-continue") {if(id=="ur-add" || ui_ur_snapshot().verify)ById(document, id=="ur-add"?"ur-login-overlay":"ur-verify-overlay")->SetClass("hidden",false);event.StopPropagation();return;}
            if(id=="ur-login-cancel" || id=="ur-verify-cancel") {ur_auth_waiting=false;clear("ur-password");clear("ur-code");clear("ur-auth-code");ById(document, id=="ur-login-cancel"?"ur-login-overlay":"ur-verify-overlay")->SetClass("hidden",true);event.StopPropagation();return;}
            if(id=="ur-close") {clear("ur-password");clear("ur-code");clear("ur-auth-code");overlay->SetClass("hidden",true);event.StopPropagation();return;}
            bool attempted=true,ok=false;
            if(id=="ur-save")ok=ui_ur_command("save",get("ur-region"),get("ur-transport"));
            else if(id=="ur-refresh")ok=ui_ur_command("regions");
            else if(id=="ur-login"){ok=ui_ur_command("login",get("ur-email"),get("ur-password"));clear("ur-password");}
            else if(id=="ur-code-login"){ok=ui_ur_command("code-login",get("ur-auth-code"));clear("ur-auth-code");}
            else if(id=="ur-verify"){ok=ui_ur_command("verify",get("ur-code"));clear("ur-code");}
            else if(id=="ur-resend")ok=ui_ur_command("resend");
            else { attempted=false; for(auto* e=clicked;e && e->GetId()!="ur-accounts";e=e->GetParentNode()) {
                bool select=e->HasAttribute("data-ur-select"),remove=e->HasAttribute("data-ur-remove"),usage=e->HasAttribute("data-ur-usage"); if(!select&&!remove&&!usage)continue;
                int index=e->GetAttribute<int>(select?"data-ur-select":remove?"data-ur-remove":"data-ur-usage",-1);attempted=true;
                if(index>=0 && (size_t)index<ur_rendered_ids.size())ok=ui_ur_command(select?"select":remove?"remove":"usage",ur_rendered_ids[(size_t)index]);
                break;
            }}
            if(attempted){if(ok && (id=="ur-login" || id=="ur-code-login" || id=="ur-verify"))ur_auth_waiting=true;if(!ok)ui_ur_feedback("Cannot start request. Check the fields or wait for the current request.");event.StopPropagation();return;}
        }
        if(clicked && clicked->GetId()=="firefox-relay-save") {
            auto* input=dynamic_cast<Rml::ElementFormControl*>(ById(document, "firefox-relay-url"));
            auto* message=ById(document, "firefox-relay-message");
            const bool ok=input && ui_firefox_relay_set(input->GetValue().c_str());
            if(message) message->SetInnerRML(ok?"Relay URL saved.":"Could not save the relay URL. Use a valid HTTP or HTTPS URL.");
            event.StopPropagation(); return;
        }
        if (clicked && ById(document, "core-config-overlay")) {
            const auto id = clicked->GetId();
            auto* overlay=ById(document, "core-config-overlay");
            if (id == "core-config-open") { overlay->SetClass("hidden", false); SetCorePage("core-library-page"); SyncCoreTests(); event.StopPropagation(); return; }
            if (id == "core-tab-saved" || id == "core-editor-cancel" || id == "core-import-cancel") { SetCorePage("core-library-page"); event.StopPropagation(); return; }
            if (id == "core-tab-listeners") { SetCorePage("core-listeners-page"); event.StopPropagation(); return; }
            if (id == "core-add") { OpenCoreEditor(-1); event.StopPropagation(); return; }
            if (id == "core-import") { OpenCoreGroup(-1); event.StopPropagation(); return; }
            if (id == "core-paste") { ui_core_import_text(fcae_rmlui::ReadClipboard()); event.StopPropagation(); return; }
            if (id == "core-import-submit" || id == "core-group-save") {
                auto get=[&](const char* key) { auto* e=dynamic_cast<Rml::ElementFormControl*>(ById(document, key)); return e ? std::string(e->GetValue().c_str()) : std::string(); };
                std::string error;
                bool ok=false;
                if (core_group_row>=0 && !CoreGroupUnchanged()) error="The group changed; reopen the editor.";
                else if (id=="core-group-save") ok=ui_core_group_save(core_group_row,get("core-import-url"),get("core-import-name"),error);
                else ok=ui_core_group_fetch(core_group_row,get("core-import-url"),get("core-import-name"),error);
                if (ok) SetCorePage("core-library-page"); else GroupError(error);
                event.StopPropagation(); return;
            }
            if (id=="core-group-remove") { if(auto* e=ById(document, "core-group-confirm")) e->SetClass("hidden",false); event.StopPropagation(); return; }
            if (id=="core-group-confirm-cancel") { if(auto* e=ById(document, "core-group-confirm")) e->SetClass("hidden",true); event.StopPropagation(); return; }
            if (id=="core-group-confirm-remove") {
                std::string error;
                if (!CoreGroupUnchanged()) error="The group changed; reopen the editor.";
                else if (ui_core_group_remove(core_group_row,error)) { SetCorePage("core-library-page"); event.StopPropagation(); return; }
                GroupError(error); event.StopPropagation(); return;
            }
            if (id == "core-editor-save") { SaveCoreEditor(); event.StopPropagation(); return; }
            if (id == "core-config-close" || (id == "core-config-overlay")) { overlay->SetClass("hidden", true); event.StopPropagation(); return; }
            if (id == "core-test-all") {
                // The same press the Dear ImGui page makes: the whole list
                // again, rows with a number included. The rows are marked and,
                // if the engine refuses the batch, restored by start_core_batch.
                std::vector<fcae_core_test::Config> tests;
                std::vector<int64_t> rows;
                for (size_t i = 0; i < g_app.core_configs.size(); ++i) {
                    auto& entry = g_app.core_configs[i];
                    tests.push_back({AppState::core_backend_id(entry.backend), entry.text});
                    rows.push_back((int64_t)i);
                }
                start_core_batch(std::move(tests), rows);
                event.StopPropagation(); return;
            }
            for (auto* walk=clicked; walk && walk->GetId()!="core-config-list"; walk=walk->GetParentNode()) {
                if (walk->HasAttribute("data-group-toggle")) {
                    int index=walk->GetAttribute<int>("data-group-toggle",-1);
                    if (index>=0 && (size_t)index<g_app.core_groups.size()) {
                        const auto& name=g_app.core_groups[(size_t)index].name;
                        auto it=expanded_core_groups.find(name);
                        if(it==expanded_core_groups.end()) expanded_core_groups.insert(name); else expanded_core_groups.erase(it);
                        ui_request_redraw();
                    }
                    event.StopPropagation(); return;
                }
                if (walk->HasAttribute("data-group-test")) {
                    const int index=walk->GetAttribute<int>("data-group-test",-1);
                    if (index>=0 && (size_t)index<g_app.core_groups.size() && ui_core_test_group(index))
                        expanded_core_groups.insert(g_app.core_groups[(size_t)index].name);
                    event.StopPropagation(); return;
                }
                if (walk->HasAttribute("data-group-edit")) {
                    int index=walk->GetAttribute<int>("data-group-edit",-1);
                    if(index>=0 && (size_t)index<g_app.core_groups.size()) OpenCoreGroup(index);
                    event.StopPropagation(); return;
                }
                if (walk->HasAttribute("data-group-refresh")) {
                    int index=walk->GetAttribute<int>("data-group-refresh",-1); std::string error;
                    if(index>=0 && (size_t)index<g_app.core_groups.size())
                        ui_core_group_fetch(index,g_app.core_groups[(size_t)index].url,g_app.core_groups[(size_t)index].name,error);
                    event.StopPropagation(); return;
                }
                if (walk->HasAttribute("data-core-edit")) {
                    int index=walk->GetAttribute<int>("data-core-edit", -1);
                    if (index>=0 && (size_t)index<g_app.core_configs.size()) OpenCoreEditor(index);
                    event.StopPropagation(); return;
                }
                if (walk->HasAttribute("data-core-remove")) {
                    ui_core_remove(walk->GetAttribute<int>("data-core-remove", -1));
                    event.StopPropagation(); return;
                }
                if (walk->HasAttribute("data-core-test")) {
                    int index=walk->GetAttribute<int>("data-core-test", -1);
                    if (index>=0 && (size_t)index<g_app.core_configs.size()) {
                        const auto& entry=g_app.core_configs[(size_t)index];
                        start_core_batch(
                            {{AppState::core_backend_id(entry.backend),entry.text}}, {index});
                    }
                    event.StopPropagation(); return;
                }
            }
        }

        // One press, one action. A click bubbles from the row up to the list and
        // on to the dialog, and this handler is the listener on all three -- so
        // without this a single press on "Add exit" ran three times, adding
        // three hops, and a press on a route row re-ran its own save several
        // times. Handled once here, and stopped.
        struct StopPropagation
        {
            Rml::Event& event;
            explicit StopPropagation(Rml::Event& e) : event(e) {}
            ~StopPropagation() { event.StopPropagation(); }
        } stop_propagation(event);

        for (Rml::Element* control : sponsor_controls)
        {
            Rml::Element* hit = clicked;
            while (hit && hit != control) hit = hit->GetParentNode();
            if (hit != control)
                continue;
            if (control->GetId() == "update-pill" || control->GetId() == "update-check")
            {
                // Read the same result the pill is displaying. Available and
                // Failed open their dialog directly; Idle and Latest start a
                // check, and Busy leaves the in-flight check alone. In
                // particular, neither a pill press nor its result can open a
                // dialog for Latest.
                FcaeUpdateInfo info = {};
                info.struct_size = sizeof(info);
                info.abi_version = FCAE_ABI_VERSION;
                const FcaeStatus status = fcae_poll_update(&info);
                const fcae_update::State state = fcae_update::classify(status, info);
                if (fcae_update::dialog_for(state)) {
                    update_dialog.Show(state, info);
                } else if (state != fcae_update::State::Busy) {
                    fcae_check_update_async(FCAE_VERSION, g_app.check_prereleases);
                    update_dialog.Request();
                }
                ui_request_redraw();
            }
            else if (control->GetId() == "sponsor-cta" || control->GetId() == "sponsor-body"
                     || control->GetId() == "sponsor-card")
                ui_open_sponsor_link(control->GetId() == "sponsor-cta");
            else
            {
                fcae_sponsor_set_audio_enabled(!fcae_sponsor_audio_enabled());
                UpdateSponsorAudio();
            }
            ui_request_redraw();
            return;
        }

        // The Info dialog: its button opens it, its close button and the scrim
        // behind it close it. Checked before the dial so a press on the dialog
        // can never reach the control underneath it.
        if (info_button || info_overlay)
        {
            Rml::Element* hit = clicked;
            while (hit && hit != info_button && hit != info_close && hit != info_copy_button &&
                   hit != info_logs_button && hit != info_close_footer && hit != info_overlay)
                hit = hit->GetParentNode();
            if (hit)
            {
                // A press on the dialog's own body is not a press on the scrim.
                bool on_dialog = false;
                for (Rml::Element* walk = clicked; walk && walk != info_overlay; walk = walk->GetParentNode())
                    if (walk->GetId() == "info-dialog") { on_dialog = true; break; }
                if (hit == info_button)
                    info_open = true;
                else if (hit == info_copy_button)
                {
                    if (!g_info_copy_text.empty())
                        fcae_rmlui::CopyToClipboard(g_info_copy_text.c_str());
                    ui_request_redraw();
                    return;
                }
                else if (hit == info_logs_button)
                {
                    info_open = false;
                    UpdateConnectionInfo(document, false);
                    fcae_rmlui::ShowPage(2);
                    return;
                }
                else if (hit == info_close || hit == info_close_footer)
                    info_open = false;
                else if (!on_dialog)
                    info_open = false;
                UpdateConnectionInfo(document, info_open);
                ui_request_redraw();
                return;
            }
        }

        // The protocol editor: its two buttons open it, its close button and
        // the scrim behind it close it, and a press inside the panel is not a
        // press on the scrim. Checked before the control so a press on the
        // dialog can never reach the page underneath it.
        if (!combos.empty() && transport_overlay)
        {
            for (Rml::Element* button : combos)
            {
                // The wheel goes to whatever is under the pointer, and the
                // pointer is over the open list: the listener has to be on the
                // fields themselves, the way the settings sheet listens on its
                // own viewport. Both spellings, for the reason given there.
                button->AddEventListener("wheel", this);
                button->AddEventListener("mousescroll", this);
                Rml::Element* hit = clicked;
                while (hit && hit != button) hit = hit->GetParentNode();
                if (hit != button)
                    continue;
                const Rml::String id = button->GetId();
                if (id == "protocol-button" || id == "route-card")
                {
                    // The route is twelve rows and a bookmark each, and the chain
                    // hangs off whichever one is chosen: both belong in the
                    // dialog, and the card's button is the one door into it.
                    ShowTransportDialog(true);
                    ui_request_redraw();
                    return;
                }
                // Both fields are lists, so both answer a press the same way: the
                // list that belongs to the field opens under it, and pressing the
                // field again closes it.
                menu_open = (menu_open == id) ? Rml::String() : id;
                ShowMenu(menu_open);
                ui_request_redraw();
                return;
            }

            for (Rml::Element* hit = clicked; hit; hit = hit->GetParentNode()) {
                if (hit->HasAttribute("data-protocol-test")) {
                    ui_test_protocol(hit->GetAttribute<int>("data-protocol-test", -1));
                    event.StopPropagation(); ui_request_redraw(); return;
                }
                if (hit->HasAttribute("data-protocol-test-all")) {
                    ui_test_all_protocols(); event.StopPropagation(); ui_request_redraw(); return;
                }
                if (hit->HasAttribute("data-protocol-group-test")) {
                    const int index = hit->GetAttribute<int>("data-protocol-group-test", -1);
                    if (index >= 0 && (size_t)index < g_app.core_groups.size() && ui_core_test_group(index)) {
                        const auto& group = g_app.core_groups[(size_t)index];
                        s_protocol_groups_open.insert(group.url + "\n" + group.name);
                        auto* list = ById(document, "protocol-list");
                        const float scroll = list ? list->GetScrollTop() : 0;
                        BuildProtocolMenu(document); if (list) list->SetScrollTop(scroll);
                    }
                    event.StopPropagation(); ui_request_redraw(); return;
                }
                if (hit->HasAttribute("data-protocol-group")) {
                    int index = hit->GetAttribute<int>("data-protocol-group", -1);
                    if (index >= 0 && (size_t)index < g_app.core_groups.size()) {
                        const auto& group = g_app.core_groups[(size_t)index];
                        const std::string key = group.url + "\n" + group.name;
                        auto it = s_protocol_groups_open.find(key);
                        if (it == s_protocol_groups_open.end()) s_protocol_groups_open.insert(key); else s_protocol_groups_open.erase(it);
                        auto* list = ById(document, "protocol-list");
                        const float scroll = list ? list->GetScrollTop() : 0;
                        BuildProtocolMenu(document); if (list) list->SetScrollTop(scroll);
                    }
                    event.StopPropagation(); ui_request_redraw(); return;
                }
            }
            // A row of the route list, the mode list, or the chain.
            Rml::Element* row = clicked;
            while (row && !row->HasAttribute("data-transport") && !row->HasAttribute("data-mode")
                   && !row->HasAttribute("data-remove"))
                row = row->GetParentNode();
            if (row && row->HasAttribute("data-transport"))
            {
                // The whole card chooses the route: the name, the empty part of
                // the row beside it, the result printed at its far end and the
                // card's own border. It used to be the name alone, on the
                // reasoning that the rest of the row was not the control -- but
                // the card is drawn as one target, it highlights as one target
                // when it is chosen, and a press on nine tenths of it doing
                // nothing reads as a dead control, not as care. Test, the group
                // headings and the chain rows are separate elements and have
                // already returned above, so a press that reaches here is a
                // press on the route.
                apply_transport(std::atoi(row->GetAttribute<Rml::String>("data-transport", "0").c_str()));
                ui_save_config();
                menu_open.clear();
                ShowMenu(menu_open);
                // Rebuilding the cards must not jump back to Auto when the
                // chosen route is farther down the scrollable list.
                auto* list = ById(document, "protocol-list");
                const float scroll = list ? list->GetScrollTop() : 0.0f;
                BuildTransportDialog(document);
                if (list) list->SetScrollTop(scroll);
                ui_request_redraw();
                return;
            }
            if (row && row->HasAttribute("data-mode"))
            {
                const bool tun = row->GetAttribute<Rml::String>("data-mode", "0") == "0";
                // This chooses the next session, like the ImGui selector.
                // The separate connection status reports the active mode.
                g_app.mode = tun ? 1 : 0;
                ui_save_config();
                menu_open.clear();
                ShowMenu(menu_open);
                BuildTransportDialog(document);
                ui_request_redraw();
                return;
            }
            if (row && row->HasAttribute("data-remove"))
            {
                const size_t at = (size_t)std::atoi(row->GetAttribute<Rml::String>("data-remove", "-1").c_str());
                if (at < g_app.chain_transports.size())
                    g_app.chain_transports.erase(g_app.chain_transports.begin() + (long)at);
                ui_save_config();
                BuildTransportDialog(document);
                ui_request_redraw();
                return;
            }

            // "Add exit": the chain grows by one, at the end, on the route the
            // session already uses -- an exit added blind should not be a
            // different route from the one on screen.
            Rml::Element* add = nullptr;
            for (Rml::Element* hit = clicked; hit; hit = hit->GetParentNode())
                if (hit->GetId() == "chain-add")
                {
                    add = hit;
                    break;
                }
            if (add)
            {
                // The route the session already uses: an exit added blind should
                // not also change what the session is.
                g_app.chain_transports.push_back(current_transport() < 0 ? 0 : current_transport());
                ui_save_config();
                BuildTransportDialog(document);
                ui_request_redraw();
                return;
            }

            // A press anywhere else closes a list -- including one on a combo
            // that is already handled above, which reopens it on purpose.
            if (!menu_open.empty() && !transport_open)
            {
                menu_open.clear();
                ShowMenu(menu_open);
                ui_request_redraw();
                return;
            }

            // Close and Done, and the scrim, which is everything else in the
            // overlay that is not inside the panel.
            Rml::Element* hit = clicked;
            while (hit && hit != transport_overlay && hit->GetId() != "transport-close"
                   && hit->GetId() != "transport-done")
                hit = hit->GetParentNode();
            if (hit && (hit == transport_overlay || hit->GetId() == "transport-close"
                        || hit->GetId() == "transport-done"))
            {
                const bool on_panel = hit == transport_overlay && clicked->GetParentNode()
                    && clicked->GetParentNode()->GetId() == "transport-dialog";
                // A press on the panel's own body is not a press on the scrim.
                bool inside = on_panel;
                for (Rml::Element* walk = clicked; walk && walk != transport_overlay; walk = walk->GetParentNode())
                    if (walk->GetId() == "transport-dialog")
                        inside = true;
                if (!inside || hit->GetId() == "transport-close" || hit->GetId() == "transport-done")
                {
                    ShowTransportDialog(false);
                    ui_request_redraw();
                }
                return;
            }
        }

        // The hexagon: connect, disconnect, and -- on a session whose tunnel
        // is showing -- the tunnel's own stop and start, all on the one
        // control. A press that turned into a spin had its click swallowed
        // before it got here; what reaches this is a press that stayed one.
        if (!control_elements.empty())
        {
            Rml::Element* hex = control_elements[0];
            Rml::Element* hit = clicked;
            while (hit && hit != hex) hit = hit->GetParentNode();
            if (hit == hex)
            {
                if (g_hex_drag_consumed)
                {
                    g_hex_drag_consumed = false;
                    event.StopPropagation();
                    return;
                }
                // The octagon is the session control: connect or disconnect.
                // The tunnel's stop/start lives on the small hex beneath it.
                ui_toggle_connection(fcae_rmlui::Now());
                ui_request_redraw();
                event.StopPropagation();
                return;
            }
            if (Rml::Element* stop_hex = ById(document, "tun-stop"))
            {
                Rml::Element* h2 = clicked;
                while (h2 && h2 != stop_hex) h2 = h2->GetParentNode();
                if (h2 == stop_hex && !stop_hex->IsClassSet("hidden"))
                {
                    // The same shared call the Dear ImGui page pauses and
                    // resumes with: it owns the state the word is drawn from
                    // until the engine answers, so the word cannot change and
                    // change back while the pause is in flight.
                    ui_tun_set_paused(g_state.tun_running);
                    ui_request_redraw();
                    event.StopPropagation();
                    return;
                }
            }
        }

        // The layer picker is a `data-set` control like any other, so the
        // settings binder owns it and the navigation loop below never sees it:
        // SegmentClicked() returns true for a click on a bound control.

        // Map the clicked button back to its page by position in the nav row.
        Rml::Element* target = event.GetTargetElement();
        if (!target)
            return;

        // A click on a label bubbles through its containing navigation tab;
        // the page comes from the button's id, never its position.
        const int page = NavPage(event.GetCurrentElement());
        if (page >= 0)
        {
            if (page != g_state.page)
                Show(page);
            return;
        }
    }

    Rml::Context* context = nullptr;
    Rml::ElementDocument* document = nullptr;
    // One parsed document per tab (0 = settings, 1 = home, 2 = logs). They are
    // built on first visit and then kept, so changing tabs costs a show/hide
    // instead of re-parsing the markup and re-laying-out the page.
    Rml::ElementDocument* pages[3] = {nullptr, nullptr, nullptr};
    std::string directory;
    std::vector<Rml::Element*> nav_order;
    std::vector<Rml::Element*> control_elements;
    // The two choosers on Home, and which of their lists is showing.
    std::vector<Rml::Element*> combos;

    // The connection-details dialog. `info_open` is the layer's own state: the
    // dialog belongs to the page, not to the session, so it does not survive a
    // page change and does not live in AppState.
    Rml::Element* info_button = nullptr;
    Rml::Element* info_close = nullptr;
    Rml::Element* info_copy_button = nullptr;
    Rml::Element* info_logs_button = nullptr;
    Rml::Element* info_close_footer = nullptr;
    Rml::Element* info_overlay = nullptr;
    bool info_open = false;
    std::vector<Rml::Element*> sponsor_controls;
    // The logs footer's button, and the listener it owns. One per document, so
    // neither outlives the page it belongs to.
    Rml::Element* log_jump_button = nullptr;
    /// The protocol editor: the panel, and whether it is open. The Dear ImGui
    /// page has the same dialog behind the same two buttons.
    Rml::String menu_open;
    Rml::Element* transport_overlay = nullptr;
    bool transport_open = false;
    ConnectionErrorDialog error_dialog;
    UpdateDialog update_dialog;
    BackgroundPicker background_picker;
    LogJump log_jump;
    LogActions log_action;
    std::vector<Rml::Element*> log_actions;
    // Text selection on the log page, and the lines it is selecting over.
    LogSelection log_selection;
    Rml::Element* scroll_viewport = nullptr;

public:
    // Topmost first: a sheet over the page closes before the page behind it,
    // and a captcha over the Firefox login closes before the login itself.
    bool HasOpenOverlay() const
    {
        if (!document) return false;
        for (const char* id : {"connection-error-overlay", "update-overlay",
                               "fx-captcha-overlay", "fx-verify-overlay", "fx-login-overlay", "fx-overlay",
                               "ur-verify-overlay", "ur-login-overlay", "ur-overlay",
                               "app-route-overlay", "core-config-overlay", "destination-overlay",
                               "transport-overlay", "info-overlay"})
            if (Rml::Element* element = ById(document, id))
                if (!element->IsClassSet("hidden")) return true;
        return false;
    }

    // Presses the dialog's own close button so its cleanup runs (typed
    // passwords cleared, pending flags dropped, pages reset). A fallback hide
    // covers a button whose page has no listener, so Back can never get stuck.
    bool CloseTopOverlay()
    {
        if (!document) return false;
        struct OverlayClose { const char* overlay; const char* close; };
        static const OverlayClose table[] = {
            {"connection-error-overlay", "connection-error-close"},
            {"update-overlay", "update-dialog-close"},
            {"fx-captcha-overlay", "fx-captcha-close"},
            {"fx-verify-overlay", "fx-verify-cancel"},
            {"fx-login-overlay", "fx-login-cancel"},
            {"fx-overlay", "fx-close"},
            {"ur-verify-overlay", "ur-verify-cancel"},
            {"ur-login-overlay", "ur-login-cancel"},
            {"ur-overlay", "ur-close"},
            {"app-route-overlay", "app-route-close"},
            {"core-config-overlay", "core-config-close"},
            {"destination-overlay", "destination-close"},
            {"transport-overlay", "transport-close"},
            {"info-overlay", "info-close"},
        };
        for (const auto& entry : table)
        {
            Rml::Element* overlay = ById(document, entry.overlay);
            if (!overlay || overlay->IsClassSet("hidden")) continue;
            if (Rml::Element* close = ById(document, entry.close))
            {
                Rml::Dictionary params;
                close->DispatchEvent("click", params);
                if (!overlay->IsClassSet("hidden")) overlay->SetClass("hidden", true);
            }
            else overlay->SetClass("hidden", true);
            return true;
        }
        return false;
    }
};

// ---------------------------------------------------------------------------
// Documents -> settings.
//
// A control declares what it edits with data attributes; this walks them once
// per document load and keeps the elements so a frame can write values back.
//
//   <div class="toggle" data-set="lan_sharing">
//   <div class="segmented" data-set="ip_version" data-values="4,6,0">
//   <input class="text-input" data-set="tun_mtu">
//
// Every name resolves through fcae_settings::Find(), so a typo is reported once
// at load rather than producing a control that silently does nothing.
// ---------------------------------------------------------------------------
struct Binding {
    Rml::Element* element = nullptr;
    const fcae_settings::Entry* entry = nullptr;
    std::vector<int> values; // Kind::Int only: the number each segment means
    // Resolved once when the document is bound, so a slider drag does not walk
    // the subtree (and parse a selector) on every mouse move.
    Rml::Element* fill = nullptr;
    Rml::Element* readout = nullptr;
    Rml::Element* mirror = nullptr;
    // The value last written into the element. Refresh() skips a binding whose
    // stored value has not moved, which is every binding but the one being
    // dragged during a slider drag.
    std::string last;
    // Slider geometry last written to `fill`: the fill's width is in pixels
    // measured from its track, so it is recomputed on every refresh to follow
    // a resize, but writing the same width again dirties layout for the whole
    // (very large) settings document. Remember both inputs and skip when equal.
    float fill_fraction = -1.0f;
    float fill_span = -1.0f;
};

std::vector<Binding> g_bindings;

// The settings page can be driven from outside the page -- a config reload, a
// test, another window -- so the controls are re-read once a frame. The read is
// guarded by a signature of the values: setting a property invalidates layout,
// and doing that sixty times a second for forty controls would cost more than
// the whole page. When nothing changed, nothing is written.
void RefreshBindingsIfChanged();

// The binder's own refresh, as a plain function: the page handler above is
// defined before the binder is, and a forward-declared class would have to
// agree with it on `class` versus `struct` to be the same type.
void RefreshBindings();

// One handler for every bound control and every interactive element on the
// page, so the document needs no inline script.
class SettingsBinder : public Rml::EventListener
{
    // One table per cached document, keyed by its address (Pages::Close drops
    // every document and calls Reset()). Re-collecting on every tab switch
    // reset each Binding::last, so the refresh path rewrote every control and
    // relaid the whole settings page out on each visit.
    std::map<const Rml::ElementDocument*, std::vector<Binding>> cache;
    const Rml::ElementDocument* active_document = nullptr;
public:
    void Reset()
    {
        cache.clear();
        active_document = nullptr;
        dragging_slider = nullptr;
        g_bindings.clear();
    }

    void Collect(Rml::ElementDocument* document)
    {
        dragging_slider = nullptr;
        if (active_document && active_document != document)
            cache[active_document] = g_bindings;
        active_document = document;
        if (auto found = cache.find(document); found != cache.end())
        {
            g_bindings = found->second;
            return;
        }
        g_bindings.clear();
        document->AddEventListener("mousemove", this);
        document->AddEventListener("mouseup", this);

        // RmlUi has no "elements with attribute X" call; a CSS attribute
        // selector is the portable way to ask the same question.
        Rml::ElementList elements;
        document->QuerySelectorAll(elements, "[data-set]");

        for (Rml::Element* element : elements)
        {
            const Rml::String field = element->GetAttribute<Rml::String>("data-set", "");
            const fcae_settings::Entry* entry = fcae_settings::Find(field.c_str());
            if (!entry)
            {
                std::fprintf(stderr, "fcae_rmlui: %s declares data-set=\"%s\", which is not a setting\n",
                             document->GetSourceURL().c_str(), field.c_str());
                continue;
            }

            Binding binding;
            binding.element = element;
            binding.entry = entry;
            if (element->IsClassSet("slider"))
            {
                binding.fill = element->QuerySelector(".slider-fill");
                binding.readout = element->QuerySelector(".slider-value");
                if (Rml::Element* row = element->GetParentNode())
                    binding.mirror = row->QuerySelector(".slider-mirror");
            }

            if (const Rml::String values = element->GetAttribute<Rml::String>("data-values", ""); !values.empty())
            {
                size_t start = 0;
                while (start < values.size())
                {
                    size_t end = values.find(',', start);
                    if (end == Rml::String::npos) end = values.size();
                    binding.values.push_back(std::atoi(values.substr(start, end - start).c_str()));
                    start = end + 1;
                }
            }

            element->AddEventListener("click", this);
            if (element->IsClassSet("slider")) element->AddEventListener("mousedown", this);
            g_bindings.push_back(binding);
        }

        cache.emplace(document, g_bindings);
        Refresh();
    }

    // g_app -> document. Called after every edit and once per page load, so the
    // page always shows the stored value rather than what the markup guessed.
    static void Refresh()
    {
        for (Binding& binding : g_bindings)
        {
            const std::string value = fcae_settings::Read(*binding.entry);
            // Only the binding whose value actually moved is written. During a
            // slider drag this runs on every mouse move, and writing all 106
            // bindings then (SetProperty on layout-forcing properties, a
            // SetInnerRML reparse per readout) is what made the drag stutter.
            //
            // A slider is the exception: its fill width is measured from the
            // track, so a window resize invalidates it even when the stored
            // value never moved. Those recompute every time; everything else
            // skips until its value changes.
            const bool changed = value != binding.last;
            if (!changed && !binding.element->IsClassSet("slider"))
                continue;
            binding.last = value;

            // A slider is an Int with a range, so it is recognised by its own
            // class rather than by a new Kind: the value it stores is an int
            // like any other, and the range lives in the document.
            if (binding.element->IsClassSet("slider"))
            {
                const int lo = binding.element->GetAttribute<int>("data-min", 0);
                const int hi = binding.element->GetAttribute<int>("data-max", 100);
                const int current = std::atoi(value.c_str());
                const float fraction = hi > lo
                    ? (float)(current - lo) / (float)(hi - lo) : 0.0f;
                // The fill is told its width in pixels, measured from the track
                // it sits in. A percentage was written here first and reached
                // the box as an unresolved width of zero -- the fill is out of
                // flow, so there was no parent width for the percentage to be a
                // percentage of in layout order. Pixels do not need one.
                if (binding.fill)
                {
                    float span = 0.0f;
                    if (Rml::Element* parent = binding.fill->GetParentNode())
                        span = (float)parent->GetOffsetWidth();
                    // `span` is a measurement, so it is already in physical
                    // pixels and is written in px below; the fallback is a
                    // design length and is converted here.
                    if (span <= 0.0f) span = 150.0f * g_pixel_ratio;
                    if (span != binding.fill_span || fraction != binding.fill_fraction)
                    {
                        binding.fill_span = span;
                        binding.fill_fraction = fraction;
                        char width[32];
                        std::snprintf(width, sizeof(width), "%.1fpx", span * fraction);
                        binding.fill->SetProperty("width", width);
                    }
                }
                const Rml::String readout_text = Rml::String(std::to_string(current))
                    + binding.element->GetAttribute<Rml::String>("data-unit", "%");
                // Both readouts are written only when the text moved: each
                // SetInnerRML replaces the child and re-lays out the row.
                if (binding.readout && binding.readout->GetInnerRML() != readout_text)
                    binding.readout->SetInnerRML(readout_text);
                // The FigCraft rows show the value above the track: mirror it
                // into the row's readout so both stay in step.
                if (binding.mirror && binding.mirror->GetInnerRML() != readout_text)
                    binding.mirror->SetInnerRML(readout_text);
                continue;
            }

            switch (binding.entry->kind)
            {
            case fcae_settings::Kind::Bool:
            case fcae_settings::Kind::AtomicBool:
                binding.element->SetClass("on", value == "1");
                break;
            case fcae_settings::Kind::Int:
                if (auto* input = dynamic_cast<Rml::ElementFormControl*>(binding.element)) {
                    if (input->GetValue() != value) input->SetValue(value);
                } else if (!binding.values.empty())
                {
                    const int current = std::atoi(value.c_str());
                    Rml::ElementList segments;
                    binding.element->GetElementsByTagName(segments, "div");
                    int index = 0;
                    for (Rml::Element* segment : segments)
                    {
                        if (segment->GetParentNode() != binding.element) continue;
                        if (index < (int)binding.values.size())
                            segment->SetClass("on", binding.values[index] == current);
                        ++index;
                    }
                }
                break;
            case fcae_settings::Kind::Text:
            case fcae_settings::Kind::Port:
                if (auto* input = dynamic_cast<Rml::ElementFormControl*>(binding.element))
                {
                    if (input->GetValue() != value) input->SetValue(value);
                }
                else
                {
                    binding.element->SetInnerRML(value);
                }
                break;
            }
        }
    }

    void ProcessEvent(Rml::Event& event) override
    {
        Rml::Element* clicked = event.GetTargetElement();
        if (!clicked) return;
        const Rml::String type = event.GetType();
        if (type == "mouseup") {
            if (dragging_slider) { dragging_slider = nullptr; ui_save_config(); }
            return;
        }
        if (type == "mousemove" && !dragging_slider) return;

        for (const Binding& binding : g_bindings)
        {
            // The click may land on a child of the control (a knob, a segment's
            // span), so walk up to the element that declared the setting.
            Rml::Element* hit = clicked;
            while (hit && hit != binding.element) hit = hit->GetParentNode();
            if (type == "mousemove") {
                if (binding.element != dragging_slider) continue;
            } else if (hit != binding.element) continue;
            if (type == "mousedown" && !binding.element->IsClassSet("slider")) return;

            if (binding.element->IsClassSet("slider"))
            {
                // Where the click landed across the track, as a fraction. The
                // track is the only child whose width means anything; the fill
                // inside it must not be used, or the range shrinks as the value
                // grows and the control drags itself towards the middle.
                if (type == "mousedown") dragging_slider = binding.element;
                const int lo = binding.element->GetAttribute<int>("data-min", 0);
                const int hi = binding.element->GetAttribute<int>("data-max", 100);
                Rml::Element* track = binding.element->QuerySelector(".slider-track");
                if (track)
                {
                    // `mouse_x` arrives in document space, which is the same
                    // space GetAbsoluteLeft() reports, so the two subtract
                    // directly. The track -- not the fill -- defines the width,
                    // or the range would shrink as the value grew.
                    const float left = (float)track->GetAbsoluteLeft();
                    const float width = (float)track->GetOffsetWidth();
                    const float mouse = event.GetParameter<float>("mouse_x", left);
                    float fraction = width > 0.0f ? (mouse - left) / width : 0.0f;
                    if (fraction < 0.0f) fraction = 0.0f;
                    if (fraction > 1.0f) fraction = 1.0f;
                    const int value = lo + (int)((float)(hi - lo) * fraction + 0.5f);
                    fcae_settings::Write(*binding.entry, std::to_string(value));
                }
                Refresh();
                // No UpdateScrim here: the per-frame check in Frame() already
                // repaints the surfaces when the value moves, and this ran a
                // selector walk over the whole settings document on every mouse
                // move of the drag.
                if (type == "click") ui_save_config();
                return;
            }

            if (type != "click") return;
            // Form controls commit via their change event; clicking them must
            // not reset an open dropdown to the old persisted value.
            if (dynamic_cast<Rml::ElementFormControl*>(binding.element)) return;
            switch (binding.entry->kind)
            {
            case fcae_settings::Kind::Bool:
            case fcae_settings::Kind::AtomicBool:
                fcae_settings::Write(*binding.entry,
                    fcae_settings::Read(*binding.entry) == "1" ? "0" : "1");
                if (std::strcmp(binding.entry->field, "prereleases") == 0)
                    ui_update_channel_changed();
                if (std::strcmp(binding.entry->field, "show_disconnected_real_ip") == 0
                    && g_app.show_disconnected_real_ip)
                    (void)fcae_refresh_exit_ip();
                break;

            case fcae_settings::Kind::Int:
                if (!binding.values.empty())
                {
                    // The segment that was clicked, by position, mapped through
                    // data-values -- so a segment can stand for 0, or for 6.
                    Rml::ElementList segments;
                    binding.element->GetElementsByTagName(segments, "div");
                    int index = -1, seen = 0;
                    for (Rml::Element* segment : segments)
                    {
                        if (segment->GetParentNode() != binding.element) continue;
                        Rml::Element* within = clicked;
                        while (within && within != segment) within = within->GetParentNode();
                        if (within == segment) { index = seen; break; }
                        ++seen;
                    }
                    if (index >= 0 && index < (int)binding.values.size())
                        fcae_settings::Write(*binding.entry, std::to_string(binding.values[index]));
                }
                break;

            default:
                break; // text fields commit on change, not click
            }

            Refresh();
            // A dimmed backdrop is visible while the value is being changed, so
            // it is applied on the same frame rather than at the next page load.
            if (g_active_document)
                UpdateScrim(g_active_document);
            ui_save_config();
            return;
        }
    }
private:
    Rml::Element* dragging_slider = nullptr;
};

// Text fields commit when the user leaves them or presses enter: writing on
// every keystroke would fight the user mid-word.
class TextCommitter : public Rml::EventListener
{
public:
    void Collect(Rml::ElementDocument*)
    {
        for (const Binding& binding : g_bindings)
        {
            if (binding.entry->kind != fcae_settings::Kind::Text &&
                binding.entry->kind != fcae_settings::Kind::Port &&
                !(binding.entry->kind == fcae_settings::Kind::Int &&
                  dynamic_cast<Rml::ElementFormControl*>(binding.element)))
                continue;
            binding.element->AddEventListener("change", this);
        }
    }

    void ProcessEvent(Rml::Event& event) override
    {
        Rml::Element* target = event.GetTargetElement();
        if (!target) return;
        auto* input = dynamic_cast<Rml::ElementFormControl*>(target);
        if (!input) return;

        const Rml::String field = target->GetAttribute<Rml::String>("data-set", "");
        if (g_rebuilding_psiphon_regions && field=="psiphon_region") return;
        const fcae_settings::Entry* entry = fcae_settings::Find(field.c_str());
        if (!entry) return;

        const std::string value = input->GetValue().c_str();
        if ((entry->kind == fcae_settings::Kind::Int || entry->kind == fcae_settings::Kind::Port) &&
            target->HasAttribute("data-min")) {
            char* end = nullptr;
            const long n = std::strtol(value.c_str(), &end, 10);
            if (value.empty() || *end || n < target->GetAttribute<int>("data-min", INT_MIN) ||
                n > target->GetAttribute<int>("data-max", INT_MAX)) {
                input->SetValue(fcae_settings::Read(*entry));
                return;
            }
        }
        if (!fcae_settings::Write(*entry, value))
        {
            // Rejected (a port out of range): put the stored value back rather
            // than leaving the field showing something that was not accepted.
            input->SetValue(fcae_settings::Read(*entry));
            return;
        }
        if (field == "ui_layer") ui_request_redraw();
        if (field == "tun_engine")
            fcae_ui_diagnostic(0, uint32_t(g_app.tun_engine));
        else if (field == "firefox_log") ui_apply_backend_log_level(2,g_app.firefox_log);
        else if (field == "urnetwork_log") ui_apply_backend_log_level(6,g_app.urnetwork_log);
        SettingsBinder::Refresh();
        ui_save_config();
    }
};

SettingsBinder g_settings_binder;
TextCommitter g_text_committer;

// The definition of the forward declaration at the top of the file.
void RefreshBindings() { SettingsBinder::Refresh(); }
void ResetSettingsBindings() { g_settings_binder.Reset(); }

void RefreshBindingsIfChanged()
{
    // The signature is a string per stored value (106 of them), and nothing
    // outside this layer moves a setting more than a few times a second. A
    // four-times-a-second check is still prompt for a config reload and costs
    // a quarter of the allocations; local edits call Refresh() directly.
    static int tick = 0;
    if (tick != 0 && (tick % 15) != 0) { ++tick; return; }
    ++tick;
    static std::string last;
    std::string signature;
    for (const Binding& binding : g_bindings)
    {
        signature += fcae_settings::Read(*binding.entry);
        signature += ';';
    }
    if (signature == last)
        return;
    last = signature;
    SettingsBinder::Refresh();
    if (g_active_document)
        UpdateScrim(g_active_document);
}

// Bumped every time a document is loaded. Per-page caches that memoise what
// they wrote (the sponsor card, the element table) key on this as well as the
// document pointer, because RmlUi can hand a freshly loaded page the address
// the closed one just freed.
static unsigned g_document_generation = 0;

// What Pages::Show() calls once a document is live. `fresh` is true only on
// the first show of a loaded document: rebuilding the static parts (the
// version label, the engine list, the event wiring) on every tab switch dirtied
// layout and threw away the select's picked value for no gain.
void BindDocument(Rml::ElementDocument* document, bool fresh)
{
    // Only a freshly loaded document is a new generation: cached pages keep
    // their elements and their cached geometry, and bumping this on every tab
    // switch made every per-document cache keyed on it (the sponsor card, for
    // one) rewrite layout-forcing properties the moment the page returned.
    if (fresh) {
        ++g_document_generation;
        InvalidateDocumentLookup(document);
    }
    if (fresh) {
        if (Rml::Element* version = ById(document, "app-version")) {
            // The header sub-line is the version, nothing more: "Aurora Orbit"
            // is the design bundle's codename, not something the product says.
            Rml::String text = "v";
            text += fcae_display_version();
            version->SetInnerRML(text);
        }
    }
    if (fresh) {
        if (auto* selector = dynamic_cast<Rml::ElementFormControlSelect*>(ById(document, "tun-engine-select"))) {
            selector->RemoveAll();
            const uint32_t count = fcae_tun_engine_count();
            for (uint32_t i = 0; i < count; ++i) {
                FcaeTunEngineInfo info = {};
                info.struct_size = sizeof(info);
                info.abi_version = FCAE_ABI_VERSION;
                if (fcae_tun_engine_info(i, &info) != FCAE_OK) continue;
                Rml::String name;
                for (const char* p = info.display_name; *p; ++p) {
                    if (*p == '&') name += "&amp;";
                    else if (*p == '<') name += "&lt;";
                    else if (*p == '>') name += "&gt;";
                    else name += *p;
                }
                if (!info.available) name += " (unavailable)";
                selector->Add(name, std::to_string(i));
            }
            if (selector->GetNumOptions() == 0) {
                selector->Add("No engines available", "0");
                selector->SetAttribute("disabled", "disabled");
            }
        }
    }
    g_settings_binder.Collect(document);
    if (fresh)
        g_text_committer.Collect(document);
}

// ---------------------------------------------------------------------------
// Application state -> document.
//
// The pages show numbers the engine reports, so the values are refreshed every
// frame rather than baked into the markup.
// ---------------------------------------------------------------------------
// The connect circle and the tunnel button under it. Both are drawn in one
// colour, so the only thing that changes between states is the word and the
// half-turn of the ring.
bool start_core_batch(std::vector<fcae_core_test::Config> jobs,
                      const std::vector<int64_t>& rows)
{
    const uint32_t workers = (uint32_t)std::clamp(g_app.test_workers, 0, 32);
    // Mark the rows as running *before* the batch goes in: an engine may
    // answer synchronously (the test stub does, inside start()), and a mark
    // written on the way out would overwrite the number that just landed.
    // A batch the engine refuses rolls every mark back, so a row the press
    // never took keeps the value it had.
    struct Mark { size_t row; size_t job; long long last_ms; bool has; fcae_core_test::Result prior; };
    std::vector<Mark> marks;
    marks.reserve(jobs.size());
    for (size_t i = 0; i < jobs.size() && i < rows.size(); ++i) {
        const int64_t row = rows[i];
        if (row < 0 || (size_t)row >= g_app.core_configs.size()) continue;
        Mark m{};
        m.row = (size_t)row;
        m.job = i;
        m.last_ms = g_app.core_configs[(size_t)row].last_test_ms;
        m.has = fcae_core_test::get(jobs[i], m.prior);
        marks.push_back(m);
        g_app.core_configs[(size_t)row].last_test_ms = -2;
        fcae_core_test::put(jobs[i], {-2, {}});
    }
    if (!fcae_core_test::start(jobs, workers)) {
        for (const Mark& m : marks) {
            g_app.core_configs[m.row].last_test_ms = m.last_ms;
            if (m.has) fcae_core_test::put(jobs[m.job], m.prior);
        }
        return false;
    }
    return true;
}

void SetExitIpText(Rml::Element* element, const std::string& text)
{
    if (!element) return;
    // Lookup responses are data, not markup. Keep the existing RML update
    // path, but escape the three characters that can start a tag or entity.
    std::string escaped;
    escaped.reserve(text.size());
    for (char c : text) {
        if (c == '&') escaped += "&amp;";
        else if (c == '<') escaped += "&lt;";
        else if (c == '>') escaped += "&gt;";
        else escaped += c;
    }
    if (element->GetInnerRML() != escaped) element->SetInnerRML(escaped);
}

/// Paint the Home network card exclusively from the shared route-aware cache.
/// The cache retains the last successful answer for the same route during a
/// refresh or retry, but invalidates it on route changes and hidden disconnects.
void UpdateExitIpCard(Rml::ElementDocument* document)
{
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
    SetExitIpText(ById(document, "exit-ip"), ip4_text);
    SetExitIpText(ById(document, "exit-ip6"), ip6_text);
    // The route card shows the same two addresses under its row on a phone,
    // where the network card keeps only the figures; the IPv6 line is only
    // there when the session has one.
    SetExitIpText(ById(document, "route-ip4"), ip4_text);
    SetExitIpText(ById(document, "route-ip6"), ip6_text);
    if (Rml::Element* ips = ById(document, "route-ips"))
        ips->SetClass("has-ip6", has_cached && exit_ip6[0] != '\0');
    // The route card's flag tile shows the exit country when one is known and
    // a dash otherwise, matching the network card's unknown-state glyph -- an
    // empty tile kept the cyan gradient and read as a blank blue pill.
    SetExitIpText(ById(document, "exit-cc"),
                  exit_country[0] != '\0' ? std::string(exit_country) : std::string("-"));
    // The card's headline is where the route exits -- the country the exit IP
    // resolves to, the way the design's card names the location. The protocol
    // is the Protocol button's value now; repeating it here beside that button
    // read as a placeholder. Without a country the address stands in; without
    // either, the card says which of the two it is waiting for.
    std::string headline = "Exit unknown";
    if (has_cached && exit_country[0] != '\0') {
        const std::string code = RegionUi::upper(exit_country);
        const auto found = RegionUi::countries().find(code);
        headline = found != RegionUi::countries().end() ? found->second : std::string(exit_country);
    } else if (has_cached && exit_ip4[0] != '\0') {
        headline = exit_ip4;
    } else if (exit_ip_state == FCAE_EXIT_IP_LOADING) {
        headline = "Locating\xe2\x80\xa6";
    } else if (exit_ip_state == FCAE_EXIT_IP_DISCONNECTED) {
        headline = "No exit IP";
    }
    SetExitIpText(ById(document, "route-name"), headline);
    const std::string flag = has_cached ? RegionUi::flag(RegionUi::upper(exit_country)) : std::string();
    const std::string flag_text = !flag.empty() ? flag : std::string("-");
    SetExitIpText(ById(document, "exit-flag-glyph"), flag_text);
    if (Rml::Element* element = ById(document, "exit-flag"))
        // The unknown glyph is visible content too; only a real flag replaces
        // it, so the markup's initial `empty` hiding class must be cleared.
        element->SetClass("empty", false);
}

void UpdateHomeControls(Rml::ElementDocument* document)
{
    // The hero's hexagon, as one control: its fill, its word, and the spin it
    // makes while a session comes up. Everything is read from the state the
    // Dear ImGui page answers to, so the two pages show one session.
    const auto state = g_app.ffi_state.load();
    const bool busy = g_app.start_busy.load() || state == FCAE_STATE_PROVISIONING ||
                      state == FCAE_STATE_SCANNING || state == FCAE_STATE_CONNECTING ||
                      state == FCAE_STATE_RECONNECTING || state == FCAE_STATE_CONNECTED;
    // Coming up, as opposed to up: the one state the auto-spin is shown for.
    const bool working = g_app.start_busy.load() || state == FCAE_STATE_PROVISIONING ||
                         state == FCAE_STATE_SCANNING || state == FCAE_STATE_CONNECTING ||
                         state == FCAE_STATE_RECONNECTING;
    const bool error = state == FCAE_STATE_ERROR && !busy;

    // The spring a released drag left behind: it turns back to rest with a
    // little overshoot, and keeps the frames coming until it settles.
    if (g_hex_spin)
    {
        if (Rml::Element* shape = ById(document, "hex-shape"))
        {
            const double now = fcae_rmlui::Now();
            double dt = now - g_hex_last_t;
            g_hex_last_t = now;
            if (dt > 0.05) dt = 0.05;
            if (dt < 0.0) dt = 0.0;
            g_hex_vel += (-58.0 * g_hex_angle - 6.5 * g_hex_vel) * dt;
            g_hex_angle += g_hex_vel * dt;
            if (std::fabs(g_hex_angle) < 0.35 && std::fabs(g_hex_vel) < 4.0)
            {
                g_hex_angle = 0.0;
                g_hex_vel = 0.0;
                g_hex_spin = false;
                shape->SetProperty("transform", "rotate(0deg)");
            }
            else
            {
                char buf[48];
                std::snprintf(buf, sizeof(buf), "rotate(%.1fdeg)", g_hex_angle);
                shape->SetProperty("transform", buf);
            }
            ui_request_redraw();
        }
        else
        {
            g_hex_spin = false;
        }
    }

    if (Rml::Element* hex = ById(document, "connect-hex"))
    {
#if defined(FCAE_IOS)
        const bool tun = false; // NetworkExtension cannot pause the TUN independently.
#else
        // The same rule the Dear ImGui page asks for, from the same state: the
        // two layers cannot show the control in different states.
        const bool tun = ui_tun_control_visible() && g_hex_tun_session;
#endif
        const bool tun_up = tun && g_state.connected;
        const bool running = !ui_tun_paused();
        // The word is read here, not from the page's cached copy, so a press
        // is answered in the frame it happens.
        // The disc is the session control: sky for CONNECT, amber while the
        // handshake runs, mint for DISCONNECT, red only for the error's RESET
        // (desktop.js:117/129/141). The tunnel's merged START/STOP lives on the
        // small pill beneath it and exists only while a tun session is up.
        const Rml::String text = error ? "RESET"
                                : working ? "CONNECTING"
                                : g_state.connected ? "DISCONNECT"
                                : "CONNECT";
        const Rml::String fill = error ? "danger" : "go";
        hex->SetClass("go", fill == "go");
        hex->SetClass("danger", fill == "danger");
        hex->SetClass("connected", g_state.connected && !error);
        hex->SetClass("stop", false);
        hex->SetClass("start", false);
        hex->SetClass("working", working);
        // The busy portal owns the ripple (infinite loop); a completed press
        // class would otherwise outrank it by specificity.
        if (working) {
            hex->SetClass("press-a", false);
            hex->SetClass("press-b", false);
        }
        if (Rml::Element* stop_hex = ById(document, "tun-stop"))
        {
            stop_hex->SetClass("hidden", !tun_up);
            if (tun_up)
            {
                stop_hex->SetClass("stop", running);
                stop_hex->SetClass("start", !running);
                if (Rml::Element* stop_label = ById(document, "tun-stop-label"))
                {
                    const char* word = running ? "Stop tunnel" : "Start tunnel";
                    if (stop_label->GetInnerRML() != word) stop_label->SetInnerRML(word);
                }
            }
        }
        // Written only when it changes: SetInnerRML replaces the child, and
        // doing that every frame rebuilds the label sixty times a second for
        // nothing.
        if (Rml::Element* label = ById(document, "connect-label"))
            if (label->GetInnerRML() != text) label->SetInnerRML(text);
        if (Rml::Element* portal = BySelector(document, ".portal")) {
            portal->SetClass("on", g_state.connected && !error && !working);
            portal->SetClass("busy", working);
            portal->SetClass("error", error);
        }
        if (Rml::Element* arc = BySelector(document, ".progress-arc"))
            arc->SetClass("hidden", !working);
        if (Rml::Element* badge = BySelector(document, ".check-badge"))
            badge->SetClass("hidden", !(g_state.connected && !error && !working));
        if (Rml::Element* spinner = BySelector(document, ".spinner-badge"))
            spinner->SetClass("hidden", !working);
    }

    UpdateExitIpCard(document);

    UpdateTransportLine(document);

}

// Every page has the same live, actionable update status, not a static
// "up to date" claim when no check has actually completed.
void UpdateHeaderUpdate(Rml::ElementDocument* document, UpdateDialog& dialog) {
    Rml::Element* label = ById(document, "update-label");
    Rml::Element* pill = ById(document, "update-pill");
    FcaeUpdateInfo info = {};
    info.struct_size = sizeof(info);
    info.abi_version = FCAE_ABI_VERSION;
    // The struct is filled whether or not a check has finished, and the status
    // says only whether one has: fcae_rmlui_update::Apply() reads the state from
    // the fields. Reading it from the status is what made this pill say FAILED
    // on a fresh start, where no check had run, and never say CHECKING at all.
    const FcaeStatus status = fcae_poll_update(&info);
    const fcae_update::State state = fcae_update::classify(status, info);
    fcae_rmlui_update::Apply(label, pill, status, info);

    // Observe automatic checks too. Available and Failed open once per result;
    // Latest only changes the pill. The observation belongs to the dialog host,
    // not to one document, so page changes cannot reopen a dismissed result.
    const bool was_open = dialog.Open();
    const bool shown = dialog.Observe(state, info);
    if (shown || dialog.Open() != was_open) ui_request_redraw();
}

// Sponsor media is copied once by the shared UI poller, then uploaded only
// when its foreground or background generation changes.
void UpdateSponsorCard(Rml::ElementDocument* document)
{
    const UiSponsorSnapshot snapshot = ui_sponsor_snapshot();
    const FcaeSponsorInfo& info = snapshot.info;
    const bool campaign = info.available;

    // Every write below is a pure function of the campaign snapshot, and the
    // snapshot changes a few times a minute at most -- yet the writes are
    // layout-forcing (height, font-size, line-height) and recolour the card's
    // background, so doing them every frame re-runs the whole document's
    // layout and rebuilds the background geometry 60 times a second. The
    // inputs are therefore hashed into a signature and the frame is skipped
    // entirely while nothing moved.
    //
    // The document pointer is part of the key: a freshly loaded page starts
    // from the stylesheet's own values and has to be written again, and a
    // reused address must not be mistaken for the same page.
    static const Rml::ElementDocument* last_document = nullptr;
    static unsigned last_generation = 0;
    static std::string last_signature;
    std::string signature;
    signature.reserve(320);
    signature += campaign ? '1' : '0';
    signature += '|';
    signature += std::to_string(info.message_scale);
    signature += '|';
    signature += std::to_string(info.card_color);
    signature += '|';
    signature += std::to_string(info.background_color_opacity);
    signature += '|';
    signature += std::to_string(info.title_scale);
    signature += '|';
    signature += std::to_string(info.title_color);
    signature += '|';
    signature += std::to_string(info.title_opacity);
    signature += '|';
    signature += std::to_string(info.message_color);
    signature += '|';
    signature += std::to_string(info.message_opacity);
    signature += '|';
    signature += std::to_string(info.campaign_count);
    signature += '|';
    signature += std::to_string(snapshot.background_generation);
    signature += '|';
    signature += std::to_string(info.background_opacity);
    signature += '|';
    signature += std::to_string(info.background_scale);
    signature += '|';
    signature += std::to_string(snapshot.foreground_generation);
    signature += '|';
    signature += std::to_string(info.icon_opacity);
    signature += '|';
    signature += std::to_string(info.icon_scale);
    signature += '|';
    signature += std::to_string(info.icon_x);
    signature += '|';
    signature += std::to_string(info.icon_y);
    // Everything the writes below read, including the shapes: the engine can
    // swap a campaign's pixels without bumping its generation bits, and the
    // media's validity test reads the dimensions and the buffer sizes.
    signature += '|';
    signature += info.title;
    signature += '\x1f';
    signature += info.message;
    signature += '|';
    signature += std::to_string(info.width);
    signature += '|';
    signature += std::to_string(info.height);
    signature += '|';
    signature += std::to_string(info.background_width);
    signature += '|';
    signature += std::to_string(info.background_height);
    signature += '|';
    signature += std::to_string(snapshot.foreground_size);
    signature += '|';
    signature += std::to_string(snapshot.background_size);
    signature += '|';
    signature += snapshot.foreground ? '1' : '0';
    signature += snapshot.background ? '1' : '0';
    if (last_generation == g_document_generation && last_document == document &&
        signature == last_signature)
        return;
    last_document = document;
    last_generation = g_document_generation;
    last_signature = std::move(signature);

    // On a phone the stylesheet owns the sponsor strip's size (a 38dp row with
    // a 12dp title), so the desktop's inline sizing (a 62dp+ card, a 14.5dp
    // title) must be skipped -- writing it over the mobile CSS is what pushed
    // the label off the strip's centre line.
    const Rml::Context* sctx = document->GetContext();
    const bool phone = sctx && g_pixel_ratio > 0.0f &&
        (float)sctx->GetDimensions().x / g_pixel_ratio < 720.0f;

    if (Rml::Element* body = ById(document, "sponsor-body")) {
        if (phone) {
            body->RemoveProperty(Rml::PropertyId::Height);
        } else {
            // A design length, like the stylesheet's: `dp`, so it grows with the
            // display's pixel ratio the way the card around it does. The fallback
            // card is a flat row with the artwork tile, so it keeps auto height.
            const std::string height = campaign
                ? std::to_string(ui_sponsor_card_height(info.message_scale)) + "dp" : "auto";
            body->SetProperty("height", height);
        }
    }
    auto css_color = [](uint32_t argb, uint32_t fallback, unsigned opacity) {
        const uint32_t color=argb ? argb : fallback;
        const unsigned alpha=((color >> 24) & 255u)*std::min(opacity,100u)/100u;
        return "rgba("+std::to_string((color >> 16)&255u)+","+
            std::to_string((color >> 8)&255u)+","+std::to_string(color&255u)+","+
            std::to_string(alpha*100u/255u)+"%)";
    };
    if (Rml::Element* body=ById(document, "sponsor-body"))
        body->SetProperty("background-color",campaign
            ? css_color(info.card_color,0xff131a22u,info.background_color_opacity)
            : "transparent");
    auto typography = [&](const char* id, unsigned scale, uint32_t color,
                          uint32_t fallback, unsigned opacity, float base) {
        if (Rml::Element* element=ById(document, id)) {
            if (!phone) {
                const unsigned value=campaign ? std::clamp(scale ? scale : 100u,50u,200u) : 100u;
                // Design lengths: `dp`, so a campaign's type scales with the
                // display the way the stylesheet's does.
                const float size=base*(float)value/100.0f;
                element->SetProperty("font-size",std::to_string(size)+"dp");
                element->SetProperty("line-height",std::to_string(size*1.2f)+"dp");
            }
            element->SetProperty("color",campaign ? css_color(color,fallback,opacity)
                : css_color(0,fallback,100));
        }
    };
    typography("sponsor-title",info.title_scale,info.title_color,campaign?0xffffffffu:0xfff4f8ffu,info.title_opacity,14.5f);
    typography("sponsor-message",info.message_scale,info.message_color,campaign?0xffd9e8ffu:0xffa8b8ceu,info.message_opacity,12.0f);
    auto text = [](Rml::Element* element, const char* value) {
        if (!element) return;
        Rml::String escaped;
        for (const char* p = value; *p; ++p) {
            if (*p == '&') escaped += "&amp;";
            else if (*p == '<') escaped += "&lt;";
            else if (*p == '>') escaped += "&gt;";
            else escaped += *p;
        }
        if (element->GetInnerRML() != escaped) element->SetInnerRML(escaped);
    };
    text(ById(document, "sponsor-title"), campaign ? info.title : "Become a sponsor");
    text(ById(document, "sponsor-message"), campaign ? info.message : "Reach privacy-minded users on every connect.");
    // The call to action is the sponsor-policy link, so it reads as the
    // invitation it is. The empty state's title ("Become a sponsor") would
    // only repeat it: that title is shown for a campaign (the sponsor's own
    // name), and the invitation is the link alone.
    text(ById(document, "sponsor-cta"), "Want to become a sponsor?");
    if (Rml::Element* title = ById(document, "sponsor-title"))
        title->SetClass("hidden", !campaign);
    const std::string count = campaign && info.campaign_count > 1
        ? std::to_string(info.campaign_count) + " sponsors" : "";
    text(ById(document, "sponsor-count"), count.c_str());
    if (Rml::Element* count_element = ById(document, "sponsor-count"))
        count_element->SetClass("hidden", count.empty());
    // The same two sentences the Dear ImGui card shows when it is hovered, so
    // the two layers explain the card the same way.
    g_state.sponsor_hint = info.campaign_count > 1
        ? "Click to open, drag to change sponsor"
        : "Click to open sponsor website";

    auto media = [&](const char* id, int slot, const uint8_t* pixels, size_t bytes,
                     uint32_t width, uint32_t height, uint64_t generation, uint8_t opacity,
                     uint32_t scale, int x, int y) {
        Rml::Element* element = ById(document, id);
        if (!element) return;
        // Show the artwork whenever the core handed us valid pixels -- the
        // built-in demo card included, exactly as the Dear ImGui card does --
        // not only for a live campaign, so the two layers agree.
        const bool valid = pixels && generation && width && height
            && width <= 16384 && height <= 16384
            && static_cast<size_t>(width) * height <= bytes / 4;
#if defined(FCAE_RMLUI_GL) || defined(FCAE_RMLUI_DX11) || defined(FCAE_RMLUI_METAL)
        if (valid) fcae_rmlui::RendererSponsorFrame(slot, pixels, static_cast<int>(width),
                                                    static_cast<int>(height), generation, std::min<uint8_t>(opacity, 100));
        element->SetClass("hidden", !valid);
#else
        (void)slot; (void)generation;
        element->SetClass("hidden", true);
#endif
        if (!valid) return;
        const int size = std::clamp(static_cast<int>(scale), 50, 160);
        auto percent = [](int n) { return std::to_string(n) + "%"; };
        element->SetProperty("width", percent(size));
        element->SetProperty("height", percent(size));
        element->SetProperty("left", percent(x - size / 2));
        element->SetProperty("top", percent(y - size / 2));
    };
    media("sponsor-media-background", 1, snapshot.background, snapshot.background_size,
          info.background_width, info.background_height, snapshot.background_generation,
          info.background_opacity, info.background_scale, 50, 50);
    media("sponsor-media-foreground", 0, snapshot.foreground, snapshot.foreground_size,
          info.width, info.height, snapshot.foreground_generation,
          info.icon_opacity, info.icon_scale, info.icon_x, info.icon_y);
}

// The protocol editor's contents, filled from the Dear ImGui page's own list so
// the two layers cannot name the same session differently.
//
// RmlUi has no native select and no scrollable list widget, so each list is a
// panel of rows rebuilt whenever the dialog opens or a choice is made. Rows
// carry their value in an attribute rather than a closure, because the host
// dispatches through one listener and has to read back which row was pressed.
static Rml::String EscapeRouteName(const std::string& value) {
    Rml::String out; for (char c : value) {
        if (c == '&') out += "&amp;"; else if (c == '<') out += "&lt;";
        else if (c == '>') out += "&gt;"; else out += c;
    } return out;
}

/// A label cut to the room it has, on a character boundary (never inside a
/// UTF-8 sequence), with an ellipsis -- measured in the element's own font.
/// The RmlUi counterpart of the Dear ImGui page's fit_core_name: RmlUi has no
/// text-overflow, so a value that outgrows its control is cut here, once,
/// against the width the control actually has.
static Rml::String FitText(Rml::Element* measure, const Rml::String& text, float room) {
    if (room <= 0.0f) return Rml::String();
    if ((float)Rml::ElementUtilities::GetStringWidth(measure, text) <= room) return text;
    static const char kEllipsis[] = "\xe2\x80\xa6";
    const float ellipsis = (float)Rml::ElementUtilities::GetStringWidth(measure, kEllipsis);
    size_t best = 0;
    for (size_t i = 0; i < text.size();) {
        size_t next = i + 1;
        while (next < text.size() && ((unsigned char)text[next] & 0xC0) == 0x80) ++next;
        const float width = (float)Rml::ElementUtilities::GetStringWidth(
            measure, Rml::StringView(text, 0, next)) + ellipsis;
        if (width > room) break;
        best = next;
        i = next;
    }
    return text.substr(0, best) + kEllipsis;
}

void BuildProtocolMenu(Rml::ElementDocument* document) {
    Rml::Element* list = ById(document, "protocol-list");
    if (!list) return;
    const TransportLabels& labels = transport_labels_cached(false);
    const int current = current_transport();
    Rml::String markup;
    auto row = [&](int i) {
        markup += Rml::String("<div class=\"protocol-config-card") + (i == current ? " selected" : "") + "\">";
        markup += "<div class=\"menu-item";
        if (i == current) markup += " on";
        markup += "\" role=\"radio\" aria-checked=\"" + Rml::String(i == current ? "true" : "false") + "\" data-transport=\"" + Rml::String(std::to_string(i)) + "\"><span class=\"protocol-name\">";
        markup += EscapeRouteName(labels.names[(size_t)i]);
        markup += "</span>";
        // The result of a test belongs beside the name it was measured for, in
        // the colour of its outcome: green "400ms" when the route answered, red
        // "-1ms" when it did not. It used to sit next to the Test button under
        // the name, in the row's own text colour, where neither the pairing nor
        // the outcome was visible.
        int64_t ms = -2;
        if (ui_protocol_test_result(i, ms))
            markup += "<span class=\"protocol-ping " + Rml::String(ms < 0 ? "failed" : "ok") + "\">"
                + Rml::String(ms < 0 ? "-1 ms" : std::to_string(ms) + " ms") + "</span>";
        markup += "</div>";
        markup += "<div class=\"protocol-test-row\"><button data-protocol-test=\"" + Rml::String(std::to_string(i)) + "\"><span>Test</span></button></div>";
        markup += "</div>";
    };
    markup += Rml::String("<div class=\"protocol-config-card") + (current == -1 ? " selected" : "") + "\"><div class=\"menu-item" + (current == -1 ? " on" : "") + "\" role=\"radio\" aria-checked=\"" + (current == -1 ? "true" : "false") + "\" data-transport=\"-1\"><span class=\"protocol-name\">Auto</span></div></div>";

    for (int i = 0; i < kCoreTransportBase; ++i) row(i);
    for (size_t i = 0; i < g_app.core_configs.size(); ++i) {
        int group = g_app.core_configs[i].group;
        if (group < 0 || (size_t)group >= g_app.core_groups.size()) row(kCoreTransportBase + (int)i);
    }
    for (size_t group = 0; group < g_app.core_groups.size(); ++group) {
        const auto& entry = g_app.core_groups[group];
        const bool open = s_protocol_groups_open.count(entry.url + "\n" + entry.name) != 0;
        int group_configs = 0;
        for (const auto& config : g_app.core_configs) if (config.group == (int)group) ++group_configs;
        markup += "<div class=\"protocol-group\"><div class=\"protocol-group-header\"><button class=\"protocol-group-toggle\" data-protocol-group=\"" + Rml::String(std::to_string(group)) + "\" aria-expanded=\"" + (open ? "true" : "false") + "\">";
        markup += "<span class=\"protocol-group-chevron\">" + Rml::String(open ? "v" : ">") + "</span><span class=\"protocol-group-name\">";
        markup += EscapeRouteName(entry.name); markup += "</span>";
        markup += "<span class=\"protocol-group-count\">" + Rml::String(std::to_string(group_configs)) + (group_configs == 1 ? " config" : " configs") + "</span></button>";
        markup += "<div class=\"protocol-group-actions\"><button data-protocol-group-test=\"" + Rml::String(std::to_string(group)) + "\"" +
            (group_configs == 0 ? " disabled=\"disabled\"" : "") + "><span>Test</span></button></div></div>";
        if (open) for (size_t i = 0; i < g_app.core_configs.size(); ++i)
            if (g_app.core_configs[i].group == (int)group) row(kCoreTransportBase + (int)i);
        markup += "</div>";
    }
    list->SetInnerRML(markup);
}

void BuildModeMenu(Rml::ElementDocument* document)
{
    const bool tun = g_app.mode == 1;
    Rml::Element* menu = ById(document, "mode-rows");
    if (!menu)
        return;
    // The dropdown's anatomy is the design's (screens_menus.js: "Connection
    // mode" caption, a 58dp row per mode with an icon tile, the name, the one
    // line explaining it and a check on the chosen one). The row stays the
    // click target: the host walks up from whatever inside it was pressed to
    // the element carrying data-mode.
    const auto row = [](bool active, const char* mode, const char* tone, const char* glyph,
                        const char* label, const char* sub) {
        Rml::String html = "<div class=\"menu-item";
        if (active) html += " on";
        html += "\" data-mode=\"";
        html += mode;
        html += "\"><span class=\"menu-ico ";
        html += tone;
        html += "\"><span class=\"menu-ico-glyph ";
        html += glyph;
        html += "\"></span></span><span class=\"menu-copy\"><span class=\"menu-label\">";
        html += label;
        html += "</span><span class=\"menu-sub\">";
        html += sub;
        html += "</span></span>";
        if (active) html += "<span class=\"menu-check\"><span class=\"menu-check-glyph\"></span></span>";
        html += "</div>";
        return html;
    };
#if defined(FCAE_IOS)
    (void)tun;
    menu->SetInnerRML(Rml::String("<div class=\"menu-title\">Connection mode</div>")
        + row(true, "0", "menu-ico-tun", "icon-shield", "TUN", "System-wide tunnel"));
#else
    menu->SetInnerRML(Rml::String("<div class=\"menu-title\">Connection mode</div>")
        + row(tun, "0", "menu-ico-tun", "icon-shield", "TUN", "System-wide tunnel")
        + row(!tun, "1", "menu-ico-proxy", "icon-globe", "PROXY", "Local SOCKS5 / HTTP proxy only"));
#endif
}

void BuildChainList(Rml::ElementDocument* document)
{
    Rml::Element* list = ById(document, "chain-list");
    if (!list)
        return;
    const TransportLabels& labels = transport_labels_cached(false);
    Rml::String markup;
    for (size_t i = 0; i < g_app.chain_transports.size(); i++)
    {
        const int hop = g_app.chain_transports[i];
        const Rml::String name = (hop >= 0 && hop < (int)labels.names.size())
            ? Rml::String(labels.names[(size_t)hop]) : Rml::String("not chosen");
        markup += "<div class=\"chain-row\">";
        markup += "<span class=\"chain-index\">" + Rml::String(std::to_string(i + 1)) + "</span>";
        markup += "<span class=\"chain-hop\">" + name + "</span>";
        markup += "<span class=\"chain-remove\" data-remove=\"" + Rml::String(std::to_string(i))
                + "\">x</span>";
        markup += "</div>";
    }
    list->SetInnerRML(markup);
}

/// The line under the two buttons: what the next session will be, in the same
/// words the Dear ImGui card prints.
void UpdateTransportLine(Rml::ElementDocument* document)
{
    Rml::Element* line = ById(document, "transport-line");
    Rml::Element* route_chain = ById(document, "route-chain");
    if (!line && !route_chain)
        return;
    const TransportLabels& labels = transport_labels_cached(false);
    // The chain is the route card's sub-line: "Direct", or the hops joined by
    // arrows. It is what the Protocol button's editor edits, in the words the
    // Dear ImGui card prints for the same setting.
    Rml::String chain;
    if (g_app.chain_transports.empty())
    {
        chain += "Direct";
    }
    else
    {
        for (size_t i = 0; i < g_app.chain_transports.size(); i++)
        {
            const int hop = g_app.chain_transports[i];
            if (i) chain += " \xe2\x86\x92 ";
            chain += (hop >= 0 && hop < (int)labels.names.size())
                ? Rml::String(labels.names[(size_t)hop]) : Rml::String("?");
        }
    }
    if (route_chain && route_chain->GetInnerRML() != chain) route_chain->SetInnerRML(chain);
    if (!line)
        return;

    // The Protocol button's value is the route it edits: the chosen transport,
    // or Auto-select -- the label the editor lists (desktop.js: the button
    // reads "Protocol  VLESS + Reality"). The route card's headline used to
    // carry it, which left the button saying nothing about its own subject.
    const int current = current_transport();
    const bool auto_route = current < 0 || (size_t)current >= labels.names.size();
    const Rml::String route = auto_route ? Rml::String("Auto-select")
                                         : Rml::String(labels.names[(size_t)current]);
    // Cut to the room the button leaves beside its word and icon. The room is
    // read from the last layout (this write happens before the frame's layout),
    // so a resize settles one frame later; before the first layout there is
    // nothing to measure against and the value waits a frame.
    Rml::Element* button = ById(document, "protocol-button");
    Rml::Element* word = button ? button->QuerySelector(".transport-label") : nullptr;
    Rml::Element* icon = button ? button->QuerySelector(".tr-icon") : nullptr;
    if (!button || !word || !icon)
        return;
    // The word is hidden on the narrowest phones (its box is then 0 wide).
    const float content = button->GetBox().GetSize().x;
    if (content <= 0.0f)
        return;
    const Rml::Box& icon_box = icon->GetBox();
    const float room = content - icon_box.GetSize().x
        - icon_box.GetEdge(Rml::BoxArea::Margin, Rml::BoxEdge::Right)
        - word->GetBox().GetSize().x - 8.0f * g_pixel_ratio;
    // #transport-line is an inline-flex pill; RmlUi sizes raw text directly
    // inside a flex container to zero width, so the label lives in a span.
    const Rml::String line_markup = "<span>" + EscapeRouteName(FitText(line, route, room)) + "</span>";
    if (line->GetInnerRML() != line_markup) line->SetInnerRML(line_markup);
}

// --------------------------------------------------------------- the hint --
//
// RmlUi has no tooltips. `title` is not one of the attributes it reads (the
// question was asked upstream and answered "not planned"), and there is no
// tooltip element to put in a document -- so the application owns one element,
// #fcae-hint, and moves it to whatever needs explaining.
//
// What needs explaining is written in three places, and all three are read here:
//   data-hint   a sentence for a control whose label does not say what it does;
//   title       what the markup has carried since it was written, which until
//               now did nothing at all on this layer;
//   .note       the small print under a setting, which is the explanation of the
//               control above it -- hovering the line of type is the same as
//               hovering the setting it is about, and the hint shows the note
//               where it can be read while the control stays visible.
// The sponsor card is the fourth case: it is an advertisement that opens a
// website, and nothing on it says so. That text is assembled at UpdateSponsorCard
// time, because it depends on whether there is more than one campaign.
//
// The rules are the ones every desktop tooltip follows, and they matter on a
// page that scrolls under the pointer: a rest of a moment before the hint
// appears (a hint that flashes under a pointer on its way past is noise), no
// hint at all while a finger is down (the press is the gesture there), the hint
// follows the pointer once it is up so it never hides the thing it explains, and
// it is clamped inside the page so a hint for something at the edge is still
// readable.
static std::string s_hint_target;      // what the pointer is explaining, by identity
static double s_hint_since = 0.0;      // when that started, for the rest
static bool s_hint_shown = false;
static std::string s_hint_text;
static Rml::Element* s_hint_element = nullptr;
static Rml::Vector2f s_hint_size(0.0f, 0.0f);

/// How long the pointer has to rest on something before it is explained.
static const double kHintDelaySeconds = 0.5;

static void HintHide()
{
    if (s_hint_element && s_hint_shown)
        s_hint_element->SetClass("hidden", true);
    s_hint_shown = false;
}

/// The sentence the hovered element is explained by, or nothing.
///
/// The walk up the tree is what makes this work without decorating the document:
/// the pointer is over a `<span>` inside a toggle, a `<b>` inside a note, a line
/// of a sponsor card. The nearest ancestor that has something to say answers for
/// all of them, which is also how a tooltip is expected to behave.
static std::string HintFor(Rml::Element* hovered)
{
    for (Rml::Element* element = hovered; element; element = element->GetParentNode())
    {
        if (element->GetId() == "fcae-hint")
            return std::string();
        Rml::String text = element->GetAttribute<Rml::String>("data-hint", "");
        if (text.empty())
        {
            // The sponsor card changes what it says about itself, so it is asked
            // first: a campaign that never wrote a hint of its own still has its
            // card explained, because opening a website is not a thing the card
            // says it does.
            if (element->GetId() == "sponsor-body")
                text = g_state.sponsor_hint;
            else
                text = element->GetAttribute<Rml::String>("title", "");
        }
        if (!text.empty())
            return std::string(text.c_str());
    }
    return std::string();
}

/// Where the pointer is, which is where the hint is put -- unless a finger is
/// down, when there is no hint at all.
static bool HintPointer(Rml::Context* context, Rml::Vector2f& position)
{
    if (!context || context->IsMouseInteracting() || !g_pointer_tracker.seen)
        return false;
    position = g_pointer_tracker.position;
    return true;
}

void TickHint(Rml::ElementDocument* document, double now)
{
    if (!document)
        return;
    if (!s_hint_element || s_hint_element->GetOwnerDocument() != document)
    {
        s_hint_element = ById(document, "fcae-hint");
        s_hint_shown = false;
        s_hint_size = Rml::Vector2f(0.0f, 0.0f);
        s_hint_target.clear();
    }
    if (!s_hint_element)
        return;

    // The context the hint draws in is the document's own; asking the document
    // keeps this code independent of the host object, which is defined below it.
    Rml::Context* const context = document->GetContext();
    Rml::Vector2f pointer(0.0f, 0.0f);
    if (!HintPointer(context, pointer))
    {
        s_hint_target.clear();
        HintHide();
        return;
    }

    Rml::Element* hovered = context ? context->GetHoverElement() : nullptr;
    const std::string text = HintFor(hovered);
    // The identity of what is being explained, not the pointer's position: the
    // pointer resting inside one toggle must not restart the wait every frame,
    // while moving to the next row must.
    std::string target;
    if (hovered && !text.empty())
    {
        char key[64];
        std::snprintf(key, sizeof(key), "%p", static_cast<void*>(hovered));
        target = key;
    }
    if (target != s_hint_target)
    {
        s_hint_target = target;
        s_hint_since = now;
        s_hint_text = text;
        HintHide();
        if (target.empty())
            return;
    }
    if (target.empty())
        return;
    if (!s_hint_shown && now - s_hint_since < kHintDelaySeconds)
        return;
    if (context && context->IsMouseInteracting())
    {
        // A press under a hint that is already up: the hint goes, so the press
        // lands on what it was explaining and not on an explanation of it.
        s_hint_target.clear();
        HintHide();
        return;
    }
    if (!s_hint_shown)
    {
        // The markup is written once per hint, not once per frame: SetInnerRML
        // dirties the element's layout, and a hint that re-dirties its own layout
        // every frame is a hint that never settles.
        s_hint_element->SetInnerRML(Rml::String(s_hint_text.c_str()));
        s_hint_element->SetClass("hidden", false);
        s_hint_shown = true;
    }
    // Measured every frame while it is up -- after the frame that first shows it,
    // when the box exists -- so a longer sentence never keeps the shorter one's
    // width, and placed below and to the right of the pointer, inside the page.
    // The offset properties are in physical pixels, which is what a laid-out
    // measurement is in; `dp` here would be multiplied by the ratio a second time.
    s_hint_size = Rml::Vector2f(static_cast<float>(s_hint_element->GetOffsetWidth()),
                                static_cast<float>(s_hint_element->GetOffsetHeight()));
    const Rml::Vector2i dimensions = context ? context->GetDimensions() : Rml::Vector2i(0, 0);
    const float margin = 8.0f * g_pixel_ratio;
    const float gap = 12.0f * g_pixel_ratio;
    if (s_hint_size.x > 0.0f && s_hint_size.y > 0.0f && dimensions.x > 0 && dimensions.y > 0)
    {
        const float max_x = Rml::Math::Max(margin,
            static_cast<float>(dimensions.x) - s_hint_size.x - margin);
        const float max_y = Rml::Math::Max(margin,
            static_cast<float>(dimensions.y) - s_hint_size.y - margin);
        const float x = Rml::Math::Clamp(pointer.x + gap, margin, max_x);
        const float y = Rml::Math::Clamp(pointer.y + gap, margin, max_y);
        s_hint_element->SetProperty("left", Rml::String(std::to_string(x) + "px"));
        s_hint_element->SetProperty("top", Rml::String(std::to_string(y) + "px"));
    }
}


void BuildTransportDialog(Rml::ElementDocument* document)
{
    BuildProtocolMenu(document);
    BuildModeMenu(document);
    BuildChainList(document);
    UpdateTransportLine(document);
}

// The background picker, built from the same list the Dear ImGui page draws.
// Legacy id -> action: the two presets are the segments; every added picture is
// a chip that selects it, with an x inside that forgets it.
void UpdateBackgroundPicker(Rml::ElementDocument* document)
{
    if (auto* preset = dynamic_cast<Rml::ElementFormControlSelect*>(ById(document, "background-preset"))) {
        Rml::String markup = "<option value=\"p0\">Aurora Peaks</option><option value=\"p1\">None</option>";
        Rml::String current = ui_background_mode() == 1 ? "p1" : "p0";
        for (int i=0; i<ui_background_image_count(); ++i) {
            Rml::String escaped;
            for (const char* c=ui_background_image_name(i); *c; ++c) {
                if (*c=='&') escaped += "&amp;"; else if (*c=='<') escaped += "&lt;";
                else if (*c=='>') escaped += "&gt;"; else escaped += *c;
            }
            const Rml::String key = "i" + Rml::String(std::to_string(i));
            markup += "<option value=\"" + key + "\">" + escaped + "</option>";
            if (ui_background_image_active(i)) current = key;
        }
        if (preset->GetAttribute<Rml::String>("data-options", "") != markup) {
            // Clear the old options first. A select moves every child it is
            // given into its drop-down box, so writing new markup over the old
            // children appended a second copy of each option: the list grew
            // from two entries to five on the first rebuild.
            //
            // First build on a freshly loaded document skips the teardown:
            // RemoveAll() on a select that has not been through a layout yet
            // walks a drop-down list this RmlUi build hands back with stale
            // entries, and the suite segfaults in ClearOptions. The markup's
            // own options are already the right ones there, so adopting them
            // is enough; later rebuilds (attr present) do the full clear.
            if (preset->HasAttribute("data-options"))
                preset->RemoveAll();
            preset->SetInnerRML(markup);
            preset->SetAttribute("data-options", markup);
        }
        if (preset->GetValue() != current) preset->SetValue(current);
    }

    // The preview's caption and the picker's one line of feedback come from the
    // same state the select does: the built-in picture, "none", or the added
    // image the user picked. Written only when they move, like everything else
    // in this function.
    {
        const int mode = ui_background_mode();
        const int count = ui_background_image_count();
        int active = -1;
        for (int i = 0; i < count; ++i)
            if (ui_background_image_active(i)) active = i;

        Rml::String name, desc;
        if (active >= 0 && mode != 1) {
            name = ui_background_image_name(active);
            desc = "Your picture · stored on this device";
        } else if (mode == 1) {
            name = "No artwork";
            desc = "Plain backdrop behind the glass";
        } else {
            name = "Aurora Peaks";
            desc = "Mountain artwork · default preset";
        }

        Rml::String resolution = "1536 × 1024";
        const uint8_t* rgba = nullptr;
        int width = 0, height = 0;
        uint64_t generation = 0;
        if (mode != 1 && ui_background_custom_pixels(rgba, width, height, generation) &&
            width > 0 && height > 0) {
            char buf[32];
            std::snprintf(buf, sizeof buf, "%d × %d", width, height);
            resolution = buf;
        } else if (mode == 1) {
            resolution = "—";
        }

        auto set_text = [document](const char* id, const Rml::String& text) {
            if (Rml::Element* element = ById(document, id))
                if (element->GetInnerRML() != text)
                    element->SetInnerRML(text);
        };
        set_text("bg-preview-name", name);
        set_text("bg-preview-desc", desc);
        set_text("bg-resolution", resolution);

        // The picker's single line of feedback: a failure, usually ("Install
        // zenity or kdialog", "Could not read that file"), or nothing.
        const char* note = ui_background_note();
        if (Rml::Element* element = ById(document, "background-note")) {
            const Rml::String text = note ? Rml::String(note) : Rml::String();
            if (element->GetInnerRML() != text)
                element->SetInnerRML(text);
            element->SetClass("hidden", text.empty());
        }
    }

    if (Rml::Element* holder = ById(document, "background-images"))
    {
        Rml::String markup;
        const int count = ui_background_image_count();
        for (int i = 0; i < count; ++i)
        {
            const char* name = ui_background_image_name(i);
            // The file name is data from the user's disk: escaped, so a picture
            // called "<b>.png" stays text.
            Rml::String escaped;
            for (const char* c = name; *c; ++c)
            {
                if (*c == '<') escaped += "&lt;";
                else if (*c == '>') escaped += "&gt;";
                else if (*c == '&') escaped += "&amp;";
                else escaped += *c;
            }
            markup += "<div class=\"background-chip";
            if (ui_background_image_active(i)) markup += " on";
            markup += "\" data-pick=\"";
            markup += std::to_string(i);
            markup += "\"><span class=\"name\">";
            markup += escaped;
            markup += "</span><span class=\"remove\" data-remove=\"";
            markup += std::to_string(i);
            markup += "\">x</span></div>";
        }
        // Rebuilding every frame destroys the pressed chip before mouse-up.
        if (holder->GetAttribute<Rml::String>("data-rendered-markup", "") != markup) {
            holder->SetInnerRML(markup);
            holder->SetAttribute("data-rendered-markup", markup);
        }
    }

    if (Rml::Element* note = ById(document, "background-note")) {
        const Rml::String message(ui_background_note());
        if (note->GetInnerRML() != message) note->SetInnerRML(message);
    }
}

// The built-in artwork's pixel size, exactly as work/gen_background.py writes
// it; the cover maths below scales the picture without decoding it.
static constexpr int kArtworkWidth = 1536;
static constexpr int kArtworkHeight = 1024;
static int g_art_image_w = kArtworkWidth;
static int g_art_image_h = kArtworkHeight;

// RmlUi 6.3's image decorator stretches to fill and has no reachable `cover`
// (the fit keywords belong to the tiled decorator; the positional form ignores
// them), so the fit is done by hand: #art-img is sized to the larger of the
// two scale factors and centred, and #art clips the overhang. Re-run only when
// the box or the source moved -- a window resize changes neither setting.
void UpdateArtCover(Rml::ElementDocument* document)
{
    Rml::Element* art = ById(document, "art");
    Rml::Element* img = ById(document, "art-img");
    if (!art || !img) return;
    const float bw = (float)art->GetOffsetWidth();
    const float bh = (float)art->GetOffsetHeight();
    if (bw <= 0.0f || bh <= 0.0f) return;
    const Rml::String source = img->GetAttribute<Rml::String>("data-background-source", "");
    const int iw = g_art_image_w, ih = g_art_image_h;
    if (iw <= 0 || ih <= 0) return;
    // The key lives on the element, so each cached document remembers its own
    // cover geometry. A single static slot meant every tab switch rewrote
    // width/height on the returning page's #art-img, and in RmlUi any
    // layout-forcing property write reformats the whole document (~80 ms here).
    char key[160];
    std::snprintf(key, sizeof key, "%d|%d|%d|%d|%.1f|%.1f|%s", iw, ih,
                  (int)std::lround(bw * 10.0f), (int)std::lround(bh * 10.0f), bw, bh,
                  source.c_str());
    if (img->GetAttribute<Rml::String>("data-cover-key", "") == key)
        return;
    img->SetAttribute("data-cover-key", key);
    const float scale = std::max(bw / (float)iw, bh / (float)ih);
    const float w = (float)iw * scale, h = (float)ih * scale;
    char buf[32];
    std::snprintf(buf, sizeof buf, "%.1fpx", w); img->SetProperty("width", buf);
    std::snprintf(buf, sizeof buf, "%.1fpx", h); img->SetProperty("height", buf);
    std::snprintf(buf, sizeof buf, "%.1fpx", (bw - w) * 0.5f); img->SetProperty("left", buf);
    std::snprintf(buf, sizeof buf, "%.1fpx", (bh - h) * 0.5f); img->SetProperty("top", buf);
}

// The darkness over the artwork, from the shared setting. RmlUi cannot parse a
// computed colour into a rule, so the scrim's background is written as a
// property instead -- one string, one number, both layers darker by the same
// amount. Called on every page change and whenever the value moves.
//
// The wallpaper stays visible around the interface, while the app's panels
// remain readable glass rather than becoming transparent windows. The opacity
// preference is mapped to a readable floor for surface alpha; wallpaper darkness
// remains an independent control and reaches a fully dark scrim at its maximum.
void UpdateScrim(Rml::ElementDocument* document)
{
    // Design glass: surface alpha = opacity * 0.92 (72 % -> 66 % of #081527),
    // with a readable floor so text never sits on bare wallpaper.
    const int surface_alpha = std::max(24, (std::clamp(g_app.ui_background_opacity, 0, 100) * 92 + 50) / 100);
    // On a phone the hero sits on the scene with no card box (mobile.js
    // heroStage); the inline surface colour below would otherwise paint a dark
    // panel behind the portal, so the hero is left transparent at this width.
    const Rml::Context* sctx = document->GetContext();
    const bool phone = sctx && g_pixel_ratio > 0.0f &&
        (float)sctx->GetDimensions().x / g_pixel_ratio < 720.0f;
    for (Rml::Element* element : ScrimSurfaces(document)) {
        // Dialogs and interactive controls stay opaque even when the user
        // chooses transparent page surfaces. Never tint cards inside a modal.
        bool in_dialog = false;
        for (Rml::Element* p = element; p; p = p->GetParentNode()) {
            const auto& id = p->GetId();
            if (id.size() >= 8 && id.compare(id.size() - 8, 8, "-overlay") == 0) { in_dialog = true; break; }
        }
        if (in_dialog)
            continue;
        if (phone && element->GetId() == "control") {
            element->SetProperty("background-color", "transparent");
            continue;
        }
        const bool key_card = element->GetId() == "wedge" || element->GetId() == "sponsor-card";
        const int alpha = key_card ? std::max(surface_alpha, 65) : surface_alpha;
        char panel_colour[64];
        std::snprintf(panel_colour, sizeof(panel_colour), "rgba(10, 22, 40, %d%%)", alpha);
        element->SetProperty("background-color", panel_colour);
    }
    const bool no_image = std::strcmp(g_app.background_mode, "none") == 0;
    const uint8_t* pixels = nullptr;
    int width = 0, height = 0;
    uint64_t generation = 0;
    const bool custom = !no_image && ui_background_custom_pixels(pixels, width, height, generation);
    const Rml::String source = custom
        ? "fcae://background/custom-" + std::to_string(generation)
        : "../../../mountain.png";
    // The page's picture lives in a child the host sizes to cover (#art clips
    // the overhang); the decorator itself only stretches to fill.
    if (Rml::Element* art = ById(document, "art")) {
        art->SetClass("hidden", no_image);
        Rml::Element* target = art;
        if (Rml::Element* img = ById(document, "art-img"))
            target = img;
        if (target->GetAttribute<Rml::String>("data-background-source", "") != source) {
            target->SetAttribute("data-background-source", source);
            target->SetProperty("decorator", "image( " + source + " )");
        }
    }
    g_art_image_w = (custom && width > 0) ? width : kArtworkWidth;
    g_art_image_h = (custom && height > 0) ? height : kArtworkHeight;
    // Design scrim (lib.js:625-626): #040A16 at min(.92, d+.12) top,
    // min(.86, d*.64) at the horizon, min(.96, d+.22) at the floor. RmlUi's
    // legacy vertical-gradient is two-stop, so the horizon alpha is the
    // scrim's background and the remaining top/floor opacity sits in two
    // gradient children, pre-divided over the horizon.
    const int dim = g_app.background_dim < 0 ? 0 : (g_app.background_dim > 100 ? 100 : g_app.background_dim);
    const float d = dim / 100.0f;
    const float mid = std::min(0.86f, d * 0.64f);
    const float top = std::min(0.92f, d + 0.12f);
    const float bottom = std::min(0.96f, d + 0.22f);
    const float extra_top = mid < 1.0f ? std::max(0.0f, 1.0f - (1.0f - top) / (1.0f - mid)) : 0.0f;
    const float extra_bottom = mid < 1.0f ? std::max(0.0f, 1.0f - (1.0f - bottom) / (1.0f - mid)) : 0.0f;
    auto percent = [](float a) { return (int)std::lround(std::clamp(a, 0.0f, 1.0f) * 100.0f); };
    if (Rml::Element* scrim = ById(document, "scrim")) {
        scrim->SetClass("hidden", no_image);
        char colour[64];
        std::snprintf(colour, sizeof(colour), "rgba(4, 10, 22, %d%%)", percent(mid));
        scrim->SetProperty("background-color", colour);
        if (Rml::Element* layer = ById(document, "scrim-top")) {
            char rule[128];
            std::snprintf(rule, sizeof(rule), "vertical-gradient( rgba(4, 10, 22, %d%%) rgba(4, 10, 22, 0%%) )", percent(extra_top));
            layer->SetProperty("decorator", rule);
        }
        if (Rml::Element* layer = ById(document, "scrim-bottom")) {
            char rule[128];
            std::snprintf(rule, sizeof(rule), "vertical-gradient( rgba(4, 10, 22, 0%%) rgba(4, 10, 22, %d%%) )", percent(extra_bottom));
            layer->SetProperty("decorator", rule);
        }
    }
}

// The connection details, written into the dialog the Info button opens.
//
// The same facts the Dear ImGui popup prints, from the same sources: the
// telemetry block for what is running, and the settings' listener ports for
// Live core listeners are preferred over configured fallback ports.
void FormatDuration(unsigned long long seconds, char* out, size_t cap);

void UpdateConnectionInfo(Rml::ElementDocument* document, bool open)
{
    if (Rml::Element* overlay = ById(document, "info-overlay"))
    {
        overlay->SetClass("hidden", !open);
        if (!open)
            return;
    }
    else
    {
        return;
    }

    Rml::Element* body = ById(document, "info-body");
    if (!body)
        return;

    // The body is written as one SetInnerRML: parsing it destroys every row and
    // re-lays out the dialog, which is far too expensive to do 60 times a
    // second for values (uptime, bytes sent) that only have to look live. Six
    // rebuilds a second read as live and cost a tenth of the work; the first
    // frame the dialog opens always rebuilds, so it never appears stale.
    //
    // was_open has to be cleared on the closed path -- the early return above
    // runs before it otherwise -- or the first open after a close would skip
    // its rebuild and show the previous session's body for up to nine frames.
    // The document pointer is part of the key for the same reason the sponsor
    // cache keys on it: a reloaded page starts from empty markup.
    static unsigned frame = 0;
    static bool was_open = false;
    static const Rml::ElementDocument* last_doc = nullptr;
    if (!open) { was_open = false; return; }
    if (!was_open || last_doc != document) { frame = 9; was_open = true; last_doc = document; }
    if ((++frame % 10) != 0)
        return;

    FcaeTelemetry telemetry = {};
    telemetry.struct_size = sizeof(telemetry);
    telemetry.abi_version = FCAE_ABI_VERSION;
    const bool have = fcae_get_telemetry(&telemetry) == FCAE_OK;
#if defined(ANDROID)
    if (have) android_ui_telemetry(telemetry);
#endif
    const bool connected = have && telemetry.state == FCAE_STATE_CONNECTED;

    // Everything below is text from the engine and from the settings file, so
    // it is escaped before it becomes markup: a peer name is not trusted HTML.
    auto escape = [](const std::string& in) {
        Rml::String out;
        for (char c : in)
        {
            if (c == '<') out += "&lt;";
            else if (c == '>') out += "&gt;";
            else if (c == '&') out += "&amp;";
            else out += c;
        }
        return out;
    };
    auto line = [&](const std::string& text) {
        return "<span class=\"line\">" + escape(text) + "</span>";
    };
    Rml::String markup;

    // Design (Dialog_Connection_Info / Sheet_Connection_Info): a mint status
    // strip on top, then a KV panel of the session facts, then the live
    // listeners. The strip and the panel are also what "Copy details" puts on
    // the clipboard, so the text is kept alongside the markup.
    g_info_copy_text.clear();
    {
        char duration[48] = "--";
        FormatDuration(telemetry.uptime_secs, duration, sizeof duration);
        char sent[48] = "--", recv[48] = "--";
        if (connected)
        {
            telemetry_format_quantity(sent, sizeof sent, telemetry.total_tx, false);
            telemetry_format_quantity(recv, sizeof recv, telemetry.total_rx, false);
        }
        const TransportLabels& labels = transport_labels_cached(false);
        const int current = current_transport();
        const std::string route = (current >= 0 && (size_t)current < labels.names.size())
            ? labels.names[(size_t)current] : std::string("Auto");
        const char* status = connected ? "Connected" : "Disconnected";
        markup += "<div class=\"info-strip" + std::string(connected ? " ok" : " idle") + "\">"
                  "<span class=\"info-strip-dot\"></span>"
                  "<span class=\"info-strip-copy\">"
                  "<span class=\"info-strip-title\">" + std::string(status) + "</span>"
                  "<span class=\"info-strip-sub\">" + escape(route) + " \xc2\xb7 " + escape(duration) + "</span>"
                  "</span></div>";
        markup += "<div class=\"info-kv-panel\">";
        auto kv = [&](const char* key, const std::string& value) {
            markup += "<div class=\"info-kv\"><span class=\"info-kv-key\">" + escape(key) +
                      "</span><span class=\"info-kv-val\">" + escape(value) + "</span></div>";
            g_info_copy_text += std::string(key) + ": " + value + "\n";
        };
        kv("Status", connected ? "Connected" : "Disconnected");
        kv("Route", route);
        kv("Uptime", duration);
        kv("Peer", telemetry.connected_peer[0] ? telemetry.connected_peer : "\xe2\x80\x94");
        kv("Local IP", telemetry.lan_ip[0] ? telemetry.lan_ip : "\xe2\x80\x94");
        kv("Reconnects", std::to_string(telemetry.reconnect_count));
        kv("Sent", sent);
        kv("Received", recv);
        markup += "</div>";
    }

    if (connected)
    {
        const bool share = telemetry.lan_enabled && telemetry.lan_ip[0]
            && std::strcmp(telemetry.lan_ip, "127.0.0.1") != 0;
        auto endpoint = [&](const std::string& name, const std::string& kind,
                            const std::string& port, bool lan) {
            if (port.empty() || port == "0") return;
            std::string text = name + " local: " + kind + " 127.0.0.1:" + port;
            if (share && lan) text += " | LAN: " + std::string(telemetry.lan_ip) + ":" + port;
            markup += line(text);
        };
        char records[4096] = {};
        const uint32_t size = fcae_ui_live_listeners(records, sizeof(records));
        if (size >= sizeof(records)) records[0] = 0;
        else records[size] = 0;
        const int core = g_app.final_listener_core();
        const char* core_name = core == FCAE_BACKEND_XRAY ? "Xray" :
            core == FCAE_BACKEND_SINGBOX ? "sing-box" : core == FCAE_BACKEND_MIHOMO ? "Mihomo" : "";
        bool exit_reported = false;
        for (const char* cursor = records; *cursor; ) {
            const char* end = std::strchr(cursor, ';');
            if (!end) end = cursor + std::strlen(cursor);
            std::string fields[6];
            const char* start = cursor;
            bool valid = true;
            for (int i = 0; i < 5; ++i) {
                const char* bar = static_cast<const char*>(std::memchr(start, '|', end - start));
                if (!bar) { valid = false; break; }
                fields[i].assign(start, bar);
                start = bar + 1;
            }
            if (valid) {
                fields[5].assign(start, end);
                if (fields[0] == core_name) exit_reported = true;
                for (char& c : fields[3]) c = static_cast<char>(std::toupper(static_cast<unsigned char>(c)));
                if (fields[3] == "SOCKS") fields[3] = "SOCKS5";
                endpoint(fields[2].empty() ? fields[0] : fields[2], fields[3], fields[4], fields[5] == "any");
            }
            cursor = *end ? end + 1 : end;
        }
        const bool tor = g_app.protocol == 4 || std::find(g_app.chain_transports.begin(), g_app.chain_transports.end(), 4) != g_app.chain_transports.end();
        const bool psiphon = g_app.chain_transports.empty()
            ? telemetry.backend == FCAE_BACKEND_PSIPHON : g_app.chain_transports.back() == 5;
        const char* name = g_app.final_listener_is_urnetwork() ? "URnetwork" :
            g_app.final_listener_is_firefox() ? "Firefox" : *core_name ? core_name :
            psiphon ? "Psiphon" : "Aether";
        if (const auto* config = g_app.final_core_config())
            if (core && !config->name.empty()) name = config->name.c_str();
        if (!exit_reported && g_app.protocol != 4 && !psiphon) {
            if (g_app.listener_socks_enabled())
                endpoint(name, "SOCKS5", std::to_string(g_app.listener_socks_port() ? g_app.listener_socks_port() : g_app.default_listener_socks_port()), true);
            if (g_app.listener_http_enabled()) endpoint(name, "HTTP", std::to_string(g_app.listener_http_port()), true);
        }
        if (tor) {
            endpoint("Tor", "SOCKS5", std::to_string(g_app.tor_socks_port ? g_app.tor_socks_port : 1821), true);
            if (g_app.tor_http_enabled) endpoint("Tor", "HTTP", std::to_string(g_app.tor_http_port), true);
        }
        if (psiphon) {
            endpoint("Psiphon", "SOCKS5", std::to_string(fcae_psiphon_socks_port()), true);
            endpoint("Psiphon", "HTTP", std::to_string(fcae_psiphon_http_port()), true);
        }
    }
    body->SetInnerRML(markup);
}

// How long a session has held, in the largest two units that mean anything:
// "42s", "30m 47s", "1h 04m", "3d 06h". A tunnel is left up for days, so a
// counter that only says minutes stops being a fact and becomes arithmetic.
void FormatDuration(unsigned long long seconds, char* out, size_t cap)
{
    // The formatter lives in ui_render.cpp, next to the clock the rest of the
    // session data comes from: one implementation, so the two layers cannot
    // disagree about how "1h 04m" is written.
    telemetry_format_duration(seconds, out, cap);
}

// ---------------------------------------------------------------------------
// Animated rate counters.
//
// The design counts a changed rate up over 420 ms on an emphasized quintic
// curve. Numbers are the one thing the stylesheet cannot animate, so the
// host interpolates and only commits when the formatted words change: a tick
// costs a handful of small text writes instead of a relayout every frame.
// ---------------------------------------------------------------------------
struct RateCounter
{
    Rml::ElementDocument* document = nullptr;
    double started = -1.0;
    double from = 0.0, to = 0.0;
    Rml::String target_value, target_unit;
};

RateCounter g_download_counter, g_upload_counter;

void ResetRateCounters()
{
    g_download_counter = RateCounter{};
    g_upload_counter = RateCounter{};
}

void UpdateRateCounter(Rml::ElementDocument* document, RateCounter& counter,
                       const char* value_id, const char* unit_id, uint64_t bytes)
{
    Rml::Element* value = ById(document, value_id);
    if (!value)
        return;
    Rml::Element* unit = ById(document, unit_id);

    char formatted[64];
    telemetry_format_quantity(formatted, sizeof(formatted), bytes, true);
    char* space = std::strchr(formatted, ' ');
    if (space) *space++ = '\0';
    const Rml::String value_text(formatted);
    const Rml::String unit_text(space ? space : "");

    const double now = fcae_rmlui::Now();
    if (counter.document != document)
    {
        counter = RateCounter{};
        counter.document = document;
        counter.from = counter.to = (double)bytes;
        counter.target_value = value_text;
        counter.target_unit = unit_text;
        if (value->GetInnerRML() != value_text) value->SetInnerRML(value_text);
        if (unit && unit->GetInnerRML() != unit_text) unit->SetInnerRML(unit_text);
        return;
    }

    if (value_text != counter.target_value || unit_text != counter.target_unit)
    {
        // Retarget from wherever the ease has reached, so a second change
        // mid-flight continues from the number on screen.
        double current = counter.to;
        if (counter.started >= 0.0)
        {
            const double t = std::min(1.0, (now - counter.started) / 0.42);
            const double eased = 1.0 - std::pow(1.0 - t, 5.0);
            current = counter.from + (counter.to - counter.from) * eased;
        }
        counter.from = current;
        counter.to = (double)bytes;
        counter.started = now;
        counter.target_value = value_text;
        counter.target_unit = unit_text;
    }
    else if (counter.started < 0.0)
    {
        // Same words as already shown: remember the fresher bytes as the
        // next ease's starting point without touching the page.
        counter.to = (double)bytes;
        return;
    }

    Rml::String shown_value = counter.target_value;
    Rml::String shown_unit = counter.target_unit;
    if (counter.started >= 0.0)
    {
        const double t = std::min(1.0, (now - counter.started) / 0.42);
        if (t >= 1.0)
        {
            counter.started = -1.0;
        }
        else
        {
            const double eased = 1.0 - std::pow(1.0 - t, 5.0);
            const double sample = counter.from + (counter.to - counter.from) * eased;
            telemetry_format_quantity(formatted, sizeof(formatted), (uint64_t)std::max(0.0, sample), true);
            char* split = std::strchr(formatted, ' ');
            if (split) *split++ = '\0';
            shown_value = formatted;
            shown_unit = split ? split : "";
        }
    }
    if (value->GetInnerRML() != shown_value) value->SetInnerRML(shown_value);
    if (unit && unit->GetInnerRML() != shown_unit) unit->SetInnerRML(shown_unit);
}

void UpdateHome(Rml::ElementDocument* document)
{
    FcaeTelemetry telemetry = {};
    telemetry.struct_size = sizeof(telemetry);
    telemetry.abi_version = FCAE_ABI_VERSION;
    const bool have = fcae_get_telemetry(&telemetry) == FCAE_OK;
#if defined(ANDROID)
    if (have) android_ui_telemetry(telemetry);
#endif
    // The tunnel's state comes from the shared control, not from a read of its
    // own: the same answer the Dear ImGui page draws from, including while a
    // pause or resume is still on its way to the engine.
    g_state.tun_running = !ui_tun_paused();
    g_state.connected = have && telemetry.state == FCAE_STATE_CONNECTED;

    char text[160];
    const bool tun = have && telemetry.active_mode == FCAE_MODE_TUN;
    g_hex_tun_session = tun;

    // Written before the numbers, and written whether or not the engine
    // answered: a telemetry read that fails (the runtime is still starting)
    // used to return from here first, which left the two buttons showing the
    // document's placeholder words -- DISCONNECT and STOP -- with no session
    // behind them.
    UpdateHomeControls(document);
    // Keep the headline and the pill above the primary action in sync with the
    // actual session, including the in-between states. A missing telemetry
    // snapshot is a disconnected presentation, never stale text from a prior
    // session.
    const bool busy = have && (telemetry.state == FCAE_STATE_PROVISIONING ||
                               telemetry.state == FCAE_STATE_SCANNING ||
                               telemetry.state == FCAE_STATE_CONNECTING ||
                               telemetry.state == FCAE_STATE_RECONNECTING);
    const bool error = have && telemetry.state == FCAE_STATE_ERROR;
    const bool paused = tun && !g_state.tun_running;
    const char* status = error ? "ERROR" : busy ? "CONNECTING" : paused ? "PAUSED" :
                         g_state.connected ? "CONNECTED" : "DISCONNECTED";
    const char* net_status = error ? "ERROR" : busy ? "HANDSHAKE" : paused ? "PAUSED" :
                             g_state.connected ? "PROTECTED" : "IDLE";
    Rml::Element* state_elements[2] = {nullptr, nullptr};
    bool state_changed = false;
    for (int i = 0; i < 2; ++i) {
        const char* id = i == 0 ? "state-label" : "session-state";
        if (Rml::Element* element = (state_elements[i] = ById(document, id))) {
            const char* copy = i == 0 ? net_status : status;
            Rml::Element* text_element = ById(document, i == 0 ? "state-label-text" : "session-state-text");
            if (text_element && text_element->GetInnerRML() != copy) {
                text_element->SetInnerRML(copy);
                state_changed = true;
            }
            element->SetClass("on", g_state.connected && !paused && !error);
            element->SetClass("off", !g_state.connected && !busy && !error && !paused);
            element->SetClass("busy", (busy && !error) || paused);
            element->SetClass("error", error);
        }
    }

    // Uptime is formatted once and shared by the network card and the micro
    // chip: writing "--" into the chip here and the real clock further down
    // made the two disagree every frame, and each rewrite relaid out the page.
    char uptime_text[32] = "--";
    if (have && g_state.connected)
    {
        const unsigned long long total = (unsigned long long)telemetry.uptime_secs;
        std::snprintf(uptime_text, sizeof(uptime_text), "%02llu:%02llu:%02llu",
                      total / 3600ull, (total / 60ull) % 60ull, total % 60ull);
    }

    // High contrast is a stored setting: keep the document class in step.
    if (document->IsClassSet("high-contrast") != g_app.high_contrast)
        document->SetClass("high-contrast", g_app.high_contrast);

    // The hero headline under the portal mirrors the same state machine, so
    // the page never shows a stale phrase from an earlier session.
    bool title_changed = false;
    Rml::Element* hero_title = ById(document, "hero-title");
    Rml::Element* hero_sub = ById(document, "hero-sub");
    {
        const char* title = error ? "Connection failed" : busy ? "Securing your tunnel\xe2\x80\xa6" :
                            paused ? "Tunnel paused" : g_state.connected ? "You\xe2\x80\x99re protected" :
                            "Not connected";
        const char* sub = error ? "Check Logs for details, then try again." :
                          busy ? "Negotiating the route and verifying the handshake." :
                          paused ? "Traffic is held while the tunnel is paused. Resume when ready." :
                          g_state.connected ? (tun ? "Encrypted via your active route \xc2\xb7 tunnel ready"
                                                   : "Traffic is routed through the local proxy.")
                          : "Your traffic isn\xe2\x80\x99t protected yet. Connect in one tap.";
        if (hero_title && hero_title->GetInnerRML() != title) {
            hero_title->SetInnerRML(title);
            title_changed = true;
        }
        if (hero_sub && hero_sub->GetInnerRML() != sub) {
            hero_sub->SetInnerRML(sub);
            title_changed = true;
        }
    }
    // A changed state word or headline crossfades into place. Two otherwise
    // identical animations alternate so each change restarts the fade; simply
    // re-setting the same class would leave RmlUi on the finished frame.
    if (state_changed || title_changed) {
        static bool s_swap_phase = false;
        s_swap_phase = !s_swap_phase;
        for (Rml::Element* element : {state_elements[0], state_elements[1], hero_title, hero_sub}) {
            if (!element) continue;
            element->SetClass("swap-a", !s_swap_phase);
            element->SetClass("swap-b", s_swap_phase);
        }
    }
    // The route card's sub-line names the selection strategy and the mode the
    // next session will use. Both come from configuration, not telemetry, so
    // they are written before the telemetry gate below: a session with no
    // telemetry (or a failed poll) must still show the real command. The
    // route itself is the Protocol button's value (UpdateTransportLine); the
    // card's headline is where that route exits (UpdateExitIpCard).
    {
        const TransportLabels& labels = transport_labels_cached(false);
        const int current = current_transport();
        const bool auto_route = current < 0 || (size_t)current >= labels.names.size();
        if (Rml::Element* strategy = ById(document, "route-strategy"))
        {
            const Rml::String strategy_text = auto_route ? Rml::String("Auto-select · Best ping")
                                                         : Rml::String("Best ping");
            if (strategy->GetInnerRML() != strategy_text) strategy->SetInnerRML(strategy_text);
        }
        const Rml::String mode = g_app.mode == 1 ? "TUN" : "PROXY";
        for (const char* id : { "mode-value", "route-mode" })
            if (Rml::Element* element = ById(document, id))
                if (element->GetInnerRML() != mode) element->SetInnerRML(mode);
    }
    if (!have)
        return;

    if (Rml::Element* element = ById(document, "connection-uptime"))
    {
        if (element->GetInnerRML() != uptime_text) element->SetInnerRML(uptime_text);
    }

    // One formatter for both UIs, including values above GB. Keep the number
    // and unit separate here so the number can carry the larger type weight;
    // changed rates count up over 420 ms instead of snapping.
    UpdateRateCounter(document, g_download_counter, "download-rate", "download-unit", telemetry.rx_bytes_sec);
    UpdateRateCounter(document, g_upload_counter, "upload-rate", "upload-unit", telemetry.tx_bytes_sec);
    for (const auto& total : {std::pair<const char*, uint64_t>{"download-total", telemetry.total_rx},
                              std::pair<const char*, uint64_t>{"upload-total", telemetry.total_tx}}) {
        char formatted[64];
        telemetry_format_quantity(formatted, sizeof(formatted), total.second, false);
        if (auto* element = ById(document, total.first)) {
            const Rml::String text = Rml::String("Total ") + formatted;
            if (element->GetInnerRML() != text) element->SetInnerRML(text);
        }
    }

    if (Rml::Element* rtt = ById(document, "rtt")) {
        if (!g_state.connected || telemetry.rtt_ms == 0) std::snprintf(text, sizeof(text), "--");
        else if (telemetry.rtt_ms == UINT32_MAX) std::snprintf(text, sizeof(text), "-1");
        else std::snprintf(text, sizeof(text), "%u", telemetry.rtt_ms);
        if (rtt->GetInnerRML() != text) rtt->SetInnerRML(text);
        if (auto* unit = ById(document, "rtt-unit")) {
            const char* label = std::strcmp(text, "--") == 0 ? "" : "ms";
            if (unit->GetInnerRML() != label) unit->SetInnerRML(label);
        }
        if (auto* ping = ById(document, "route-ping")) {
            const Rml::String ping_copy = (std::strcmp(text, "--") == 0 || std::strcmp(text, "-1") == 0)
                ? Rml::String("-- ms") : (Rml::String(text) + " ms");
            if (ping->GetInnerRML() != ping_copy) ping->SetInnerRML(ping_copy);
        }
    }

    UpdateSponsorCard(document);
}

void UpdateLogFooter(Rml::ElementDocument* document, size_t total);

// What the page just copied, said once beside the switch and then faded out,
// the way the Dear ImGui page does it. The text is written only when it
// changes -- rewriting an unchanged text node every frame leaves it unlaid
// out -- while the opacity is this frame's, so the fade is smooth.
void UpdateCopyStatus(Rml::ElementDocument* document)
{
    Rml::Element* status = document ? ById(document, "log-copied") : nullptr;
    if (!status)
        return;
    const float alpha = g_app.copy_status_alpha();
    if (alpha <= 0.0f) {
        if (!status->GetInnerRML().empty()) status->SetInnerRML("");
        return;
    }
    const Rml::String text(g_app.copy_status);
    if (status->GetInnerRML() != text) status->SetInnerRML(text);
    status->SetProperty(Rml::PropertyId::Opacity, Rml::Property(alpha, Rml::Unit::NUMBER));
    ui_request_redraw();
}

// Write a short single-line text without dirtying the document's layout:
// a plain SetInnerRML replaces the text child and flags the whole document
// for re-formatting, which on the log page re-shapes all two hundred rows
// for a counter that changed by one. When the element holds one text node,
// the same trick the pooled rows use applies -- suppress the layout dirty
// and rebuild the single line record by hand. Anything else falls back to
// the ordinary write.
void SetTextNoLayout(Rml::Element* element, const Rml::String& text)
{
    if (!element)
        return;
    if (auto* child = dynamic_cast<Rml::ElementText*>(element->GetFirstChild()))
    {
        if (child->GetText() == text)
            return;
        child->SuppressAutoLayout();
        child->SetText(text);
        child->ClearLines();
        if (!text.empty())
            child->AddLine(Rml::Vector2f(0.0f, 0.0f), text);
        return;
    }
    if (element->GetInnerRML() != text)
        element->SetInnerRML(text);
}

void ScrollLogToTail(Rml::Element* panel)
{
    if (!panel)
        return;
    const float bottom = panel->GetScrollHeight() - panel->GetClientHeight();
    panel->SetScrollTop(bottom > 0.0f ? bottom : 0.0f);
}

void UpdateLogFollow(Rml::ElementDocument* document)
{
    if (Rml::Element* toggle = ById(document, "auto-scroll"))
        toggle->SetClass("on", g_app.auto_scroll);
    if (Rml::Element* word = ById(document, "log-follow"))
    {
        // The word and its colour are one fact: green while the page is on the
        // tail, amber when it is not -- because the switch is off, or because the
        // view was moved. That is the Dear ImGui footer's rule, so the two pages
        // read the same at a glance.
        const Rml::String text = g_app.auto_scroll
                          ? (s_log_follow ? Rml::String("following") : Rml::String("scrolled up"))
                          : Rml::String("paused");
        // This reconciliation runs after layout. Replacing an unchanged text
        // node each frame leaves it permanently unlaid out and invisible. The
        // caption is an inline-flex container: a bare text node inside one is
        // not laid out (RmlUi lays out element children only), so the word is
        // wrapped in a span and the comparison reads the wrapper's markup.
        const Rml::String markup = "<span>" + text + "</span>";
        if (word->GetInnerRML() != markup) word->SetInnerRML(markup);
        word->SetClass("paused", !g_app.auto_scroll);
        word->SetClass("scrolled", g_app.auto_scroll && !s_log_follow);
    }
    // The jump is a real target only when there is something to jump to: the
    // view is off the tail, or the setting says new lines must not pull it.
    if (Rml::Element* jump = ById(document, "log-jump"))
        jump->SetClass("idle", g_app.auto_scroll && s_log_follow);
}

/// One frame's reconciliation between the setting, the panel's offset and the
/// two labels that describe them.
///
/// This is the Dear ImGui page's rule, written once for this layer: the switch
/// says whether new lines pull the view along; a wheel is the reader taking the
/// view off the tail; and while the view *is* following, the newest line stays
/// at the bottom -- including across a rebuild, because the panel is thrown away
/// and rebuilt whenever a line arrives, which resets its offset.
void SyncLogFollow(Rml::ElementDocument* document)
{
    Rml::Element* panel = document ? ById(document, "log-panel") : nullptr;
    if (!panel)
        return;
    const float bottom = panel->GetScrollHeight() - panel->GetClientHeight();
    const bool tail = bottom <= 1.0f || panel->GetScrollTop() >= bottom - 2.0f;

    if (s_log_wheel)
    {
        // A wheel is a person looking at another part of the log, and RmlUi
        // spends the next few updates moving the panel there. So the reading is
        // taken once the travel has happened -- until then the view is neither
        // re-pinned nor declared to be off the tail, because it is in between.
        if (!tail)
        {
            s_log_follow = false;
            s_log_wheel = false;
        }
        else if (++s_log_wheel_frames > 30)
        {
            // A notch that could not move anything: the panel is already showing
            // everything, so there is no state to change.
            s_log_wheel = false;
        }
        UpdateLogFollow(document);
        return;
    }
    else if (g_app.auto_scroll && s_log_follow && !tail)
    {
        // The panel was rebuilt under a following view: put the newest line back
        // where a following view expects it.
        ScrollLogToTail(panel);
    }
    UpdateLogFollow(document);
}

void UpdateLogs(Rml::ElementDocument* document, LogSelection* selection)
{
    Rml::Element* panel = ById(document, "log-panel");
    if (!panel)
        return;

    // The console title is the product's log-file label on desktop
    // ("session.log — live", desktop.js:590) and just the file name on a phone
    // (mobile.js:305), where the LIVE pill already says the rest.
    if (Rml::Element* title = BySelector(document, ".console-title"))
    {
        Rml::Context* context = document->GetContext();
        const bool phone = context && g_pixel_ratio > 0.0f &&
            (float)context->GetDimensions().x / g_pixel_ratio < 720.0f;
        const Rml::String text = phone ? Rml::String("session.log") : Rml::String("session.log — live");
        if (title->GetInnerRML() != text) title->SetInnerRML(text);
    }

    // Keep the displayed rows and their backing snapshot stable while the user
    // selects text. A live log arrival must not rebuild the DOM mid-gesture;
    // once released, the next frame immediately catches up with the buffer.
    if (selection && selection->dragging)
        return;

    // The engine keeps the ring buffer and AppState serialises access to it,
    // so the same snapshot the Dear ImGui page renders is what lands here.
    static uint64_t revision = ~0ull;
    static std::vector<LogLine> lines;
    g_app.sync_log_lines(revision, lines);

    // Rebuild only when something changed; the panel is otherwise static.
    //
    // The document is part of that decision, not just the revision: both
    // counters start at the same sentinel, so the first pass over a freshly
    // shown page compared equal to a page that had never been drawn and
    // returned early -- leaving the markup that shipped in logs.rml on screen
    // and the selection listener attached to nothing.
    static uint64_t rendered_revision = ~0ull;
    static Rml::ElementDocument* rendered_document = nullptr;
    static size_t rendered_lines = 0;
    static std::string rendered_tail;
    if (revision == rendered_revision && document == rendered_document)
        return;

    const bool same_document = (document == rendered_document);
    const size_t previous_lines = same_document ? rendered_lines : 0;
    const std::string previous_tail = same_document ? rendered_tail : std::string();

    // How many lines arrived since the last pass? The ring drops its oldest
    // line once full, so the previous tail is looked up over the last few
    // entries rather than assumed to sit at a fixed index.
    size_t appended = 0;
    if (previous_lines > 0 && !previous_tail.empty())
    {
        const size_t lookback = std::min<size_t>(std::min<size_t>(previous_lines, 16), lines.size());
        // The previous tail is the only anchor, and it is not unique: a new
        // line can carry the same text as the last written one (repeated
        // heartbeats are the norm). Counting matches, not taking the first,
        // keeps the ambiguity visible: two or more matches means the anchor
        // may be a new line, so `appended` is unknown and the full rebuild
        // below is the only correct write. A single match is unambiguous.
        size_t matches = 0;
        for (size_t k = 1; k <= lookback; ++k)
        {
            if (lines[lines.size() - k].text == previous_tail)
            {
                appended = k - 1;
                ++matches;
            }
        }
        if (matches != 1)
            appended = 0;
    }
    const size_t evicted = (appended > 0 && previous_lines + appended >= lines.size())
        ? previous_lines + appended - lines.size() : 0;
    // Appending only the new rows keeps a streaming log row-sized instead of
    // re-parsing two hundred lines (and re-laying them out) per message.
    const bool incremental = appended > 0 && previous_lines > 0 && evicted <= previous_lines &&
        (size_t)panel->GetNumChildren() == previous_lines;

    // Rolling a full ring is the streaming hot path, and RmlUi prices it
    // differently from anything else on the page. RmlUi 6.3 has no
    // incremental layout: AppendChild/RemoveChild call DirtyLayout() on the
    // document and SetText on a text node does too, and the next
    // Context::Update() formats the entire document -- re-shaping the text of
    // all two hundred rows, including the ones that did not change (~6 ms for
    // one line). What does NOT dirty layout is moving an element: a
    // relatively-positioned row's `top` only updates its offset, and
    // ElementText::SuppressAutoLayout() lets the text node change its string
    // without flagging the document, provided its line records are rebuilt
    // by hand (they are normally written by the inline layout pass).
    //
    // So a pooled panel keeps its rows in the DOM in a fixed order and
    // rotates them with `top`: the row leaving the top of the view is reused
    // for the newest line, its tag and message text are rewritten in place,
    // and every row's `top` is set to its visual slot. No element is created,
    // destroyed or moved, and layout stays clean, so a line costs a fraction
    // of a millisecond instead of most of a frame. Everything that reads the
    // panel -- scrolling, selection, follow -- still sees a normal 200-row
    // scroll container; selection maps rows to lines in visual order.
    static Rml::ElementDocument* pool_document = nullptr;
    static Rml::Element* pool_panel = nullptr;
    static size_t pool_head = 0;      // DOM index of the visually first row
    static float pool_row_height = 0; // row height the offsets were built for
    bool pooled = false;

    // HH:MM:SS.mmm in local time, from the arrival stamp captured in add_log().
    auto format_time = [](uint64_t ts_ms, char* out, size_t out_size) {
        const std::time_t sec = static_cast<std::time_t>(ts_ms / 1000);
        const unsigned ms = static_cast<unsigned>(ts_ms % 1000);
        std::tm tmv{};
#if defined(_WIN32)
        localtime_s(&tmv, &sec);
#else
        localtime_r(&sec, &tmv);
#endif
        std::snprintf(out, out_size, "%02d:%02d:%02d.%03u",
                      tmv.tm_hour, tmv.tm_min, tmv.tm_sec, ms);
    };

    // A producer that tags its lines writes `[tag] message`; the tag is a
    // source, not part of the message. Split it off for display only: the
    // stored text stays untouched, so copy/export and the ImGui page see the
    // original line. No `[tag]` prefix means no source, ever -- the column
    // is omitted rather than filled with a guess.
    auto split_source = [](const std::string& text, std::string& source, std::string& display) {
        source.clear();
        display = text;
        if (text.size() < 3 || text.front() != '[')
            return;
        const size_t close = text.find(']', 1);
        if (close == std::string::npos || close < 2 || close > 32)
            return;
        for (size_t i = 1; i < close; ++i) {
            const char c = text[i];
            if (!(std::isalnum(static_cast<unsigned char>(c)) || c == '-' || c == '_' || c == '.'))
                return;
        }
        source = text.substr(1, close - 1);
        size_t start = close + 1;
        if (start < text.size() && text[start] == ' ')
            ++start;
        display = text.substr(start);
    };

    auto child_by_class = [](Rml::Element* row, const char* cls) -> Rml::Element* {
        if (!row)
            return nullptr;
        for (int i = 0; i < row->GetNumChildren(); ++i) {
            if (Rml::Element* child = row->GetChild(i)) {
                if (child->GetClassNames().find(cls) != Rml::String::npos)
                    return child;
            }
        }
        return nullptr;
    };
    if (incremental && evicted > 0 && evicted == appended && appended <= lines.size() / 2)
    {
        // All conditions are cheap reads of state the last update left
        // behind. Anything unexpected (a new document, a resize that changed
        // the row height, a row of another shape, hand-edited markup) drops
        // to the ordinary rebuild below, which is always correct.
        const int count = panel->GetNumChildren();
        Rml::Element* first = count > 0 ? panel->GetChild(0) : nullptr;
        Rml::Element* last = count > 0 ? panel->GetChild(count - 1) : nullptr;
        const float height = first ? first->GetBox().GetSize(Rml::BoxArea::Border).y : 0.0f;
        // Rows carry time + level + message, plus a source span only when the
        // stored text had a `[tag]` prefix, so 3 or 4 children. The first and
        // last spans pin the shape; the recycle below locates the rest by
        // class and falls back if a recycled row's source presence differs.
        // The pool rotates rows by a single fixed row height. Phone-width
        // rows wrap, so their heights vary line to line; never recycle there
        // -- the ordinary rebuild below lays every wrapped row out correctly.
        const float panel_width = panel->GetBox().GetSize(Rml::BoxArea::Border).x;
        pooled = pool_document == document && pool_panel == panel && (size_t)count == previous_lines
            && panel_width >= 720.0f
            && first && last && height > 0.0f
            && last->GetBox().GetSize(Rml::BoxArea::Border).y == height
            && (pool_row_height == 0.0f || pool_row_height == height)
            && first->GetNumChildren() >= 3 && first->GetNumChildren() <= 4
            && last->GetNumChildren() >= 3 && last->GetNumChildren() <= 4
            && child_by_class(first, "log-time") && child_by_class(first, "log-text")
            && child_by_class(last, "log-time") && child_by_class(last, "log-text")
            && pool_head < (size_t)count;
        if (pooled)
            pool_row_height = height;
    }

    // Rewrite one text node in place without laying the document out. Only
    // safe while the new string fits on the single line the row has now; if
    // it would wrap, the ordinary layout path is used so the row grows the
    // way it always did.
    auto fast_text = [](Rml::ElementText* text, Rml::Element* row, const std::string& content) -> bool {
        if (!text || !row)
            return false;
        float available = row->GetBox().GetSize(Rml::BoxArea::Content).x;
        if (available <= 0.0f)
            return false;
        const float text_left = text->GetAbsoluteOffset(Rml::BoxArea::Border).x - row->GetAbsoluteOffset(Rml::BoxArea::Border).x;
        available -= text_left;
        if (available <= 0.0f)
            return false;
        const float width = (float)Rml::ElementUtilities::GetStringWidth(
            text, Rml::StringView(content.data(), content.data() + content.size()));
        if (width > available - 1.0f)
            return false;
        text->SuppressAutoLayout();
        text->SetText(content);
        text->ClearLines();
        if (!content.empty())
            text->AddLine(Rml::Vector2f(0.0f, 0.0f), content);
        return true;
    };

    auto escape_log = [](const std::string& text) {
        Rml::String escaped;
        escaped.reserve(text.size());
        for (char c : text)
        {
            if (c == '<') escaped += "&lt;";
            else if (c == '>') escaped += "&gt;";
            else if (c == '&') escaped += "&amp;";
            else escaped += c;
        }
        return escaped;
    };
    auto row_markup = [&](size_t i) {
        const auto& entry = lines[i];
        const bool latest = (i + 1 == lines.size());
        const size_t age = lines.size() - 1 - i;
        const char* tag = entry.level == 1 ? "WARN" : entry.level == 2 ? "ERROR" : "INFO";
        const char* lvl = entry.level == 1 ? "warn" : entry.level == 2 ? "err" : "info";
        char time_text[16];
        format_time(entry.ts_ms, time_text, sizeof(time_text));
        std::string source, display;
        split_source(entry.text, source, display);
        Rml::String row = "<div class=\"log-line";
        if (latest) row += " latest";
        // Rows that arrived while the page was open rise in with the wash;
        // redrawing existing rows never replays their entrance.
        if (appended > 0 && age < 4)
            row += " new-" + std::to_string(age);
        row += "\"><span class=\"log-time\">";
        row += time_text;
        row += "</span><span class=\"tag lvl-";
        row += lvl;
        row += "\">";
        row += tag;
        row += "</span>";
        // The source span is always emitted (empty when a line carries no
        // [tag] prefix) so the message column sits at the same x on every row.
        // Omitting it shifted source-less messages ~70dp to the left.
        row += "<span class=\"log-src\">";
        if (!source.empty())
            row += escape_log(source);
        row += "</span>";
        row += "<span class=\"log-text\">";
        row += escape_log(display);
        row += "</span></div>";
        return row;
    };

    if (pooled)
    {
        const size_t count = lines.size();
        // The evicted rows are the next `appended` rows after the head in DOM
        // order; each is rewritten for the line that takes its place at the
        // tail. Their text nodes are the rows' own children (the tag and the
        // message span), and SetText takes raw text, so no escaping applies.
        bool all_fast = true;
        for (size_t k = 0; k < appended; ++k)
        {
            Rml::Element* row = panel->GetChild((int)((pool_head + k) % count));
            // Rows always carry [time, tag, source, text] in that order: the
            // gate above checked the shape of the first and last row, and only
            // row_markup ever builds them, so the spans are read by position
            // instead of by class name (a class scan allocates a string per
            // child, and this runs for every recycled row of every line).
            const int kids = row ? row->GetNumChildren() : 0;
            Rml::Element* time_span = kids >= 3 ? row->GetChild(0) : nullptr;
            Rml::Element* tag_span = kids >= 3 ? row->GetChild(1) : nullptr;
            Rml::Element* src_span = kids >= 4 ? row->GetChild(2) : nullptr;
            Rml::Element* text_span = kids >= 3 ? row->GetChild(kids - 1) : nullptr;
            auto* time_text = time_span ? dynamic_cast<Rml::ElementText*>(time_span->GetFirstChild()) : nullptr;
            auto* tag_text = tag_span ? dynamic_cast<Rml::ElementText*>(tag_span->GetFirstChild()) : nullptr;
            auto* src_text = src_span ? dynamic_cast<Rml::ElementText*>(src_span->GetFirstChild()) : nullptr;
            auto* body_text = text_span ? dynamic_cast<Rml::ElementText*>(text_span->GetFirstChild()) : nullptr;
            const size_t i = lines.size() - appended + k;
            const auto& entry = lines[i];
            const char* tag = entry.level == 1 ? "WARN" : entry.level == 2 ? "ERROR" : "INFO";
            std::string source, display;
            split_source(entry.text, source, display);
            // Every row now carries the source span, so a recycle only needs
            // the four spans to exist; the source text inside may be empty (a
            // source-less line) and is handled below.
            if (!time_span || !tag_span || !src_span || !text_span || !body_text)
            {
                all_fast = false;
                break;
            }
            // The level colours are written as inline properties, not as the
            // lvl-* classes: a class change dirties the panel's child
            // definitions and re-matches the whole theme against all two
            // hundred rows, which is the very cost the pool exists to avoid.
            // The properties are not layout-forcing, so they cost nothing.
            {
                static const char* const k_fg[] = { "#38bdf8", "#fbbf24", "#fb7185" };
                const int lvl = entry.level == 2 ? 2 : entry.level;
                // Colour only: the stylesheet keeps the level tag plain text
                // (no pill background), and writing one back here made recycled
                // rows look different from never-recycled ones.
                tag_span->SetProperty("color", k_fg[lvl]);
            }
            char time_buf[16];
            format_time(entry.ts_ms, time_buf, sizeof(time_buf));
            // The source span is always present now (empty for a source-less
            // line), so the message column never shifts. A layout-free write
            // never re-flows the row; the only risk is the new source text
            // overflowing the column's laid-out box and touching the message.
            // Compare measured widths, not lengths. Clearing to empty is a
            // plain text write. A row that was built without a source text
            // node cannot take a sourced line without re-flowing, so that one
            // case takes the rebuild below.
            const float src_box = src_span->GetBox().GetSize(Rml::BoxArea::Border).x;
            const bool src_laid_out = src_box > 0.5f;
            bool wrote_src = true;
            if (!source.empty())
            {
                if (!src_text)
                {
                    all_fast = false;
                    break;
                }
                if (src_laid_out)
                {
                    const float src_w = (float)Rml::ElementUtilities::GetStringWidth(
                        src_text, Rml::StringView(source.data(), source.data() + source.size()));
                    if (src_w > src_box - 0.5f)
                    {
                        all_fast = false;
                        break;
                    }
                }
                wrote_src = fast_text(src_text, row, source);
            }
            else if (src_text)
            {
                wrote_src = fast_text(src_text, row, source); // clears to ""
            }
            if (!fast_text(time_text, row, time_buf) || !fast_text(tag_text, row, tag)
                || !wrote_src || !fast_text(body_text, row, display))
            {
                all_fast = false;
                break;
            }
            // The entrance classes belong to the line that just arrived, and
            // only to it: the recycled row's old entrance classes (if it had
            // any from its previous life) are dropped in the same write, so
            // the animation list never accumulates a second wash. Rows that
            // were not recycled keep theirs, exactly as when they were
            // appended, so a wash is never cut short.
            const size_t age = count - 1 - i;
            Rml::String classes = "log-line";
            if (age < 4)
                classes += " new-" + std::to_string(age);
            row->SetClassNames(classes);
        }
        if (all_fast)
        {
            const size_t previous_latest = (pool_head + count - 1) % count;
            pool_head = (pool_head + appended) % count;
            // Place each row in its visual slot with a relative offset: the
            // DOM order never changes, only where each fixed-height row sits.
            for (size_t j = 0; j < count; ++j)
            {
                Rml::Element* row = panel->GetChild((int)j);
                if (!row)
                    continue;
                const size_t visual = (j + count - pool_head) % count;
                const float top = ((float)visual - (float)j) * pool_row_height;
                row->SetProperty(Rml::PropertyId::Top, Rml::Property(top, Rml::Unit::PX));
            }
            // The `latest` marker moves between exactly two rows, and it is
            // painted with properties for the same reason the level colours
            // are: a class change would re-match the whole theme against all
            // two hundred rows. The tint is a decorator -- the theme paints
            // #log-panel the same way -- the brighter message colour is a
            // property on the row's text node, and the 2.5dp cyan bar is an
            // inset box-shadow (not border-left-width, which forces layout)
            // pinned to the row's left edge, exactly like the class-based
            // marker the non-pooled path draws.
            auto set_latest = [&](Rml::Element* row, bool on) {
                if (!row)
                    return;
                row->SetProperty("decorator", on ? "vertical-gradient( rgba(34,211,238,9%) rgba(34,211,238,9%) )" : "");
                if (on)
                    row->SetProperty("box-shadow", "inset 2.5dp 0 0 0 #22d3ee");
                else
                    row->RemoveProperty(Rml::PropertyId::BoxShadow);
                if (Rml::Element* text_span = row->GetChild(row->GetNumChildren() - 1))
                {
                    if (auto* text = dynamic_cast<Rml::ElementText*>(text_span->GetFirstChild()))
                    {
                        if (on)
                            text->SetProperty("color", "#f4f8ff");
                        else
                            text->RemoveProperty(Rml::PropertyId::Color);
                    }
                }
            };
            set_latest(panel->GetChild((int)previous_latest), false);
            // The row that was latest before the pool took over may still
            // carry the class from the last full rebuild; clear it once (the
            // call is a no-op afterwards, so it costs nothing per frame).
            if (Rml::Element* row = panel->GetChild((int)previous_latest))
                row->SetClass("latest", false);
            set_latest(panel->GetChild((int)((pool_head + count - 1) % count)), true);
        }
        else
        {
            // A line that wraps, or a row of an unexpected shape: rebuild the
            // panel in DOM order and let the layout pass measure everything.
            Rml::String markup;
            markup.reserve(lines.size() * 96);
            for (size_t i = 0; i < lines.size(); ++i)
                markup += row_markup(i);
            panel->SetInnerRML(markup);
            pool_document = document;
            pool_panel = panel;
            pool_head = 0;
            pool_row_height = 0.0f;
        }
    }
    else if (incremental)
    {
        for (size_t i = 0; i < evicted && panel->GetNumChildren() > 0; ++i)
            panel->RemoveChild(panel->GetFirstChild());
        if (Rml::Element* previous_last = panel->GetChild(panel->GetNumChildren() - 1))
            previous_last->SetClass("latest", false);
        Rml::String added;
        for (size_t i = lines.size() - appended; i < lines.size(); ++i)
            added += row_markup(i);
        Rml::Factory::InstanceElementText(panel, added);
        if (Rml::Element* newest = panel->GetChild(panel->GetNumChildren() - 1))
            newest->SetClass("latest", true);
        pool_document = document;
        pool_panel = panel;
        pool_head = 0;
        pool_row_height = 0.0f;
    }
    else
    {
        // One <div class="log-line"> per entry, so the panel scrolls like a
        // list. Log text is data: it is escaped so a message containing
        // markup stays text.
        Rml::String markup;
        markup.reserve(lines.size() * 96);
        for (size_t i = 0; i < lines.size(); ++i)
            markup += row_markup(i);
        panel->SetInnerRML(markup);
        pool_document = document;
        pool_panel = panel;
        pool_head = 0;
        pool_row_height = 0.0f;
    }

    rendered_revision = revision;
    rendered_document = document;
    rendered_lines = lines.size();
    rendered_tail = lines.empty() ? std::string() : lines.back().text;

    // The selection needs the same rows the panel was just given: a press is
    // turned back into text through them, not by walking the document. It
    // measures the displayed message (source prefix stripped), because that
    // is what the .log-text span shows; the stored lines remain the source
    // for copy-all.
    if (selection)
    {
        selection->SetLines(&lines);
        selection->Collect(panel);
    }

    UpdateLogFooter(document, lines.size());
}

// The footer states what the panel holds and whether the view is following the
// tail. "Following" here is exact, not decorative: this panel is rebuilt whole
// on every change and always shows the newest lines, so the view is always live
// -- the button beside the count exists to say so, and is dimmed because it has
// nothing to jump to.
void UpdateLogFooter(Rml::ElementDocument* document, size_t total)
{
    if (Rml::Element* count = ById(document, "log-count"))
    {
        // Group the thousands (desktop.js:609 shows "1,248 lines").
        const std::string digits = std::to_string(total);
        std::string grouped;
        grouped.reserve(digits.size() + digits.size() / 3);
        for (size_t i = 0; i < digits.size(); ++i)
        {
            if (i > 0 && (digits.size() - i) % 3 == 0) grouped += ',';
            grouped += digits[i];
        }
        char text[80];
        std::snprintf(text, sizeof(text), "%s line%s", grouped.c_str(), total == 1 ? "" : "s");
        SetTextNoLayout(count, text);
    }
    UpdateLogFollow(document);
}

} // namespace

// ---------------------------------------------------------------------------
// The host itself. A platform frontend calls these from its event loop.
// ---------------------------------------------------------------------------
namespace fcae_rmlui {

struct Host
{
    Rml::Context* context = nullptr;
    Pages pages;
    std::string directory;
};

static Host g_host;

static const char* g_last_error = "";

const char* LastError() { return g_last_error; }

static ClipboardWriter g_clipboard_writer = nullptr;
static ClipboardReader g_clipboard_reader = nullptr;

void SetClipboardWriter(ClipboardWriter writer) { g_clipboard_writer = writer; }
void SetClipboardReader(ClipboardReader reader) { g_clipboard_reader = reader; }
const char* ReadClipboard() { return g_clipboard_reader ? g_clipboard_reader() : nullptr; }

void CopyToClipboard(const char* text)
{
    if (g_clipboard_writer && text)
        g_clipboard_writer(text);
}

double Now()
{
    using clock = std::chrono::steady_clock;
    static const clock::time_point start = clock::now();
    return std::chrono::duration<double>(clock::now() - start).count();
}

// ---------------------------------------------------------------------------
// The two interfaces RmlUi cannot run without.
//
// RmlUi owns neither the file system nor the clock, so a host has to supply
// both. They live here, in the layer, rather than in each program that starts
// it: the offline renderer and the settings test each brought their own, and
// the one host that matters -- the application -- brought none. Without a
// SystemInterface the default JoinPath() concatenates "@font-face url(\"x.ttf\")"
// and the directory by hand, so the stylesheet's own url(...) wrapper survives
// into the path: no font ever loaded and the production window drew no text at
// all. Without a FileInterface there was nothing to read the documents with to
// begin with. A missing font is silent, which is why this went unnoticed.
// ---------------------------------------------------------------------------
class HostSystemInterface : public Rml::SystemInterface
{
public:
    void SetClipboardText(const Rml::String& text) override { CopyToClipboard(text.c_str()); }
    void GetClipboardText(Rml::String& text) override {
        const char* value = g_clipboard_reader ? g_clipboard_reader() : nullptr;
        text = value ? value : "";
    }
    double GetElapsedTime() override
    {
        using namespace std::chrono;
        static const auto start = steady_clock::now();
        return duration<double>(steady_clock::now() - start).count();
    }

    void JoinPath(Rml::String& translated, const Rml::String& document_path,
                  const Rml::String& path) override
    {
        std::string p(path);
        const size_t u = p.find("url(");
        if (u != std::string::npos)
        {
            p = p.substr(u + 4);
            if (!p.empty() && p.back() == ')') p.pop_back();
            if (p.size() >= 2 && (p.front() == '"' || p.front() == '\''))
                p = p.substr(1, p.size() - 2);
        }
        const std::string doc(document_path);
        const size_t slash = doc.find_last_of('/');
        if (!p.empty() && p[0] == '/')
            translated = p;
        else if (slash == std::string::npos)
            translated = p;
        else
            translated = doc.substr(0, slash) + "/" + p;
    }

    bool LogMessage(Rml::Log::Type type, const Rml::String& message) override
    {
        // Errors always; warnings only when asked, because a property RmlUi
        // does not support parses as nothing at all and the one line that
        // explains it has to be reachable (see RML_LOG).
        const bool verbose = std::getenv("RML_LOG") != nullptr;
        if (type == Rml::Log::LT_ERROR || type == Rml::Log::LT_ASSERT
            || (verbose && type == Rml::Log::LT_WARNING))
            std::fprintf(stderr, "[rmlui] %s\n", message.c_str());
        return true;
    }
};

class HostFileInterface : public Rml::FileInterface
{
public:
    struct Handle
    {
        const std::vector<unsigned char>* memory = nullptr;
        size_t position = 0;
        FILE* disk = nullptr;
    };

    Rml::FileHandle Open(const Rml::String& path) override
    {
        // The pages and the theme are compiled into the executable, so a
        // release is one file with no fcae_ui folder beside it. Names outside
        // that table still fall back to the disk.
        if (const auto* bytes = fcae_rmlui_documents::Find(path))
            return reinterpret_cast<Rml::FileHandle>(new Handle{bytes, 0, nullptr});
#if defined(_WIN32)
        const int count=MultiByteToWideChar(CP_UTF8,MB_ERR_INVALID_CHARS,path.c_str(),-1,nullptr,0);
        if (count<=0) return 0;
        std::wstring wide(static_cast<size_t>(count),L'\0');
        if (!MultiByteToWideChar(CP_UTF8,MB_ERR_INVALID_CHARS,path.c_str(),-1,wide.data(),count)) return 0;
        FILE* file = _wfopen(wide.c_str(),L"rb");
#else
        FILE* file = std::fopen(path.c_str(), "rb");
#endif
        return file ? reinterpret_cast<Rml::FileHandle>(new Handle{nullptr, 0, file}) : 0;
    }
    void Close(Rml::FileHandle file) override
    {
        delete reinterpret_cast<Handle*>(file);
    }
    size_t Read(void* buffer, size_t size, Rml::FileHandle file) override
    {
        Handle* handle = reinterpret_cast<Handle*>(file);
        if (!handle) return 0;
        if (handle->memory)
        {
            const size_t total = handle->memory->size();
            if (handle->position >= total) return 0;
            const size_t left = total - handle->position;
            const size_t n = size < left ? size : left;
            if (n) std::memcpy(buffer, handle->memory->data() + handle->position, n);
            handle->position += n;
            return n;
        }
        return handle->disk ? std::fread(buffer, 1, size, handle->disk) : 0;
    }
    bool Seek(Rml::FileHandle file, long offset, int origin) override
    {
        Handle* handle = reinterpret_cast<Handle*>(file);
        if (!handle) return false;
        if (handle->memory)
        {
            const long total = (long)handle->memory->size();
            const long base = origin == SEEK_SET ? 0 : origin == SEEK_CUR ? (long)handle->position : total;
            const long target = base + offset;
            if (target < 0) return false;
            handle->position = (size_t)target;
            return true;
        }
        return handle->disk ? std::fseek(handle->disk, offset, origin) == 0 : false;
    }
    size_t Tell(Rml::FileHandle file) override
    {
        Handle* handle = reinterpret_cast<Handle*>(file);
        if (!handle) return 0;
        return handle->memory ? handle->position : (size_t)std::ftell(handle->disk);
    }
    size_t Length(Rml::FileHandle file) override
    {
        Handle* handle = reinterpret_cast<Handle*>(file);
        if (!handle) return 0;
        if (handle->memory) return handle->memory->size();
        const long here = std::ftell(handle->disk);
        std::fseek(handle->disk, 0, SEEK_END);
        const long len = std::ftell(handle->disk);
        std::fseek(handle->disk, here, SEEK_SET);
        return (size_t)len;
    }
};

HostSystemInterface g_system_interface;
HostFileInterface g_file_interface;
class HostTextInputHandler : public Rml::TextInputHandler {
public:
    Rml::TextInputContext* active = nullptr;
    void OnActivate(Rml::TextInputContext* context) override { active = context; }
    void OnDeactivate(Rml::TextInputContext* context) override { if (active == context) active = nullptr; }
    void OnDestroy(Rml::TextInputContext* context) override { if (active == context) active = nullptr; }
};
HostTextInputHandler g_text_input;
Rml::TextInputHandler* g_platform_text_input = nullptr;
void SetPlatformTextInputHandler(Rml::TextInputHandler* handler) { g_platform_text_input = handler; }
bool WantsTextInput() { return g_text_input.active != nullptr; }

bool Initialise(const char* document_directory, int width, int height)
{
    static fcae_rmlui_bidi::FontEngine font_engine;
    g_host.directory = document_directory ? document_directory : "fcae_ui";

    // Before RendererInitialise and Rml::Initialise: the stylesheet is read and
    // its fonts resolved through these.
    Rml::SetSystemInterface(&g_system_interface);
    Rml::SetFileInterface(&g_file_interface);
    Rml::SetTextInputHandler(g_platform_text_input ? g_platform_text_input : &g_text_input);

    if (!RendererInitialise(width, height)) {
        g_last_error = "the RmlUi renderer could not be created";
        return false;
    }
    Rml::SetRenderInterface(Renderer());
    Rml::SetFontEngineInterface(&font_engine);

    if (!Rml::Initialise()) {
        g_last_error = "Rml::Initialise() failed";
        RendererShutdown();
        return false;
    }

    // One shared proportional and monospace face across both renderers. Use
    // the same medium weight for all UI weights, just as the ImGui atlas does.
    const auto normal = Rml::Style::FontStyle::Normal;
    const Rml::Span<const Rml::byte> main_font(kUiFontTtf, kUiFontTtfSize);
    const Rml::Span<const Rml::byte> code_font(kUiCodeFontTtf, kUiCodeFontTtfSize);
    if (!Rml::LoadFontFace(main_font, "FCAEText", normal, Rml::Style::FontWeight::Normal, false) ||
        !Rml::LoadFontFace(code_font, "FCAECode", normal, Rml::Style::FontWeight::Normal, false)) {
        g_last_error = "the shared interface fonts could not be loaded";
        Rml::Shutdown(); RendererShutdown(); return false;
    }
    // The identical bundled typeface used by ImGui, registered as fallback for
    // every family including text inputs and the monospace log view.
    if (!Rml::LoadFontFace(Rml::Span<const Rml::byte>(kUiFontArabicTtf, kUiFontArabicTtfSize),
                           "FCAE Arabic", Rml::Style::FontStyle::Normal, Rml::Style::FontWeight::Normal, true)) {
        g_last_error = "the shared Persian/Arabic font could not be loaded";
        Rml::Shutdown(); RendererShutdown(); return false;
    }

    const auto& emoji_data=ui_emoji_font();
    if (!Rml::LoadFontFace(Rml::Span<const Rml::byte>(emoji_data.data(), emoji_data.size()),
                           "FCAE Emoji", normal, Rml::Style::FontWeight::Normal, true)) {
        g_last_error = "the shared emoji font could not be loaded";
        Rml::Shutdown(); RendererShutdown(); return false;
    }

    const auto& shaping_font=ui_shaping_font();
    if (!Rml::LoadFontFace(Rml::Span<const Rml::byte>(shaping_font.data(),shaping_font.size()),
                           "FCAE Shaping", normal, Rml::Style::FontWeight::Normal, true)) {
        g_last_error="the shared shaping font could not be loaded";
        Rml::Shutdown(); RendererShutdown(); return false;
    }
    const auto& cjk_font = ui_cjk_font();
    if (!Rml::LoadFontFace(Rml::Span<const Rml::byte>(cjk_font.data(), cjk_font.size()),
                           "FCAE CJK", normal, Rml::Style::FontWeight::Normal, true)) {
        g_last_error = "the shared Chinese font could not be loaded";
        Rml::Shutdown(); RendererShutdown(); return false;
    }

    for (const auto& face : {std::pair<const char*, const std::vector<unsigned char>*>{"FCAE Korean", &ui_korean_font()},
                             {"FCAE Hebrew", &ui_hebrew_font()}, {"FCAE Scripts", &ui_scripts_font()}}) {
        if (!Rml::LoadFontFace(Rml::Span<const Rml::byte>(face.second->data(), face.second->size()),
                               face.first, normal, Rml::Style::FontWeight::Normal, true)) {
            g_last_error = "a shared language font could not be loaded";
            Rml::Shutdown(); RendererShutdown(); return false;
        }
    }

    g_host.context = Rml::CreateContext("fcae", Rml::Vector2i(width, height));
    if (!g_host.context) {
        g_last_error = "Rml::CreateContext() failed";
        Rml::Shutdown();
        RendererShutdown();
        return false;
    }

    if (!g_host.pages.Initialise(g_host.context, g_host.directory)) {
        // Say which file, not just that one was bad: the layer reverts to Dear
        // ImGui on this path, and "missing or malformed" sent whoever read the
        // log looking through four documents by hand.
        static std::string page_error;
        page_error = "the RmlUi page could not be loaded (looked for " +
                     std::string(PageDocument(g_state.page)) + ")";
        g_last_error = page_error.c_str();
        g_host.pages.Close();
        Rml::RemoveContext("fcae");
        g_host.context = nullptr;
        Rml::Shutdown();
        RendererShutdown();
        return false;
    }
    return true;
}

void Shutdown()
{
    // The document has to go before the context: Pages owns it, and a context
    // removed while one of its documents is still alive leaves RmlUi holding a
    // dangling element. This is the crash the offline host never hit because it
    // lets the process exit instead of shutting down.
    g_host.pages.Close();
    if (g_host.context)
        Rml::RemoveContext("fcae");
    g_host.context = nullptr;
    Rml::Shutdown();
    g_text_input.active = nullptr;
    RendererShutdown();
}

// One frame: drain the documents, refresh the values the engine owns, then let
// the platform frontend submit the geometry.
void Frame(double)
{
    if (!g_host.context)
        return;
    g_pixel_ratio = g_host.context->GetDensityIndependentPixelRatio();
    if (!(g_pixel_ratio > 0.0f))
        g_pixel_ratio = 1.0f;
    // These main-thread tasks must run in either UI, not only ui_frame().
    if (ui_runtime_ready()) {
        // Keep the shared telemetry snapshot fresh: the shared predicates this
        // page asks (ui_tun_control_visible, session live/mode) read
        // g_app.telem, which the ImGui frame path refreshes through
        // ui_should_render() -- a RmlUi-mode platform loop still calls that,
        // and doing it here as well makes the host self-sufficient.
        ui_poll_telemetry_now();
        ui_handoff_tick();
        ui_process_background_selection();
        // The sponsor manifest refreshes on the engine's schedule, not on a
        // button: the design's sponsor card has no refresh control, so the
        // due check runs here, the same way the ImGui layer runs it.
        static double s_sponsor_manifest_check = 0.0;
        const double now = fcae_rmlui::Now();
        if (now >= s_sponsor_manifest_check)
        {
            const uint64_t remaining = fcae_sponsor_manifest_refresh_remaining_secs();
            if (remaining == 0)
                fcae_sponsor_refresh_manifest_async();
            s_sponsor_manifest_check = now + (remaining == 0 ? 60.0 : (double)remaining);
        }
    }
    // The log's selection ends when the button comes up, wherever it came up:
    // a release outside the panel reaches no element here, so it cannot be
    // left to an event. A pointer that is not down is the answer either way,
    // and it is the same answer for a finger and for a mouse.
    if (g_state.page == 2)
        g_host.pages.LogSelectionHost().Tick(g_host.context->IsMouseInteracting());

    // Content first, layout second.
    //
    // RmlUi formats a document inside Context::Update(), and an element whose
    // text is written *after* that update is not measured until the next frame
    // -- it keeps a 0 x 0 box and draws nothing at all. Every panel here is
    // written from state once a frame (the Info dialog's rows, the log, the
    // settings readouts), so writing them after the update meant the content
    // was always one frame away from being laid out: the connection details
    // dialog came up as an empty frame, every frame. Writing before the update
    // is what gets the new rows measured before this frame is painted.
    if (Rml::ElementDocument* document = g_host.pages.Get())
    {
        UpdateBrandColour(document);
        UpdateArtCover(document);
        UpdateHeaderUpdate(document, g_host.pages.UpdateDialogHost());
        g_host.pages.SyncErrorDialog();
        if (ui_runtime_ready()) ui_sync_core_test_results();
        g_host.pages.SyncCoreTests();
        if (auto* overlay = ById(document, "transport-overlay")) {
            // The protocol list only shows test numbers while the dialog is
            // open (or while a batch is running, so the first open frame is
            // already current). Polling the test cache 60 times a second with
            // the dialog closed -- and writing the config when a number lands
            // -- is work nobody can see, and the write is a synchronous file
            // write in the middle of a frame.
            const bool overlay_open = !overlay->IsClassSet("hidden");
            static std::string previous;
            if (overlay_open || fcae_core_test::busy()) {
                std::string snapshot = fcae_core_test::busy() ? "busy" : "idle";
                for (int i = 0; i < kCoreTransportBase; ++i) {
                    int64_t value = -2; ui_protocol_test_result(i, value); snapshot += ";" + std::to_string(value);
                }
                for (const auto& entry : g_app.core_configs) {
                    fcae_core_test::Result result;
                    snapshot += fcae_core_test::get({AppState::core_backend_id(entry.backend), entry.text}, result)
                        ? (";" + std::to_string(result.ms)) : (";" + std::to_string(entry.last_test_ms));
                }
                if (overlay_open && snapshot != previous)
                    if (auto* list = ById(document, "protocol-list")) {
                        const float scroll = list->GetScrollTop(); BuildProtocolMenu(document); list->SetScrollTop(scroll);
                    }
                previous = std::move(snapshot);
            } else {
                // Closed and idle: forget the last snapshot so reopening the
                // dialog rebuilds from whatever the engine holds now.
                previous.clear();
            }
        }
        ui_firefox_tick();
        g_host.pages.SyncFirefox();
        g_host.pages.SyncAppRouting();
        ui_ur_tick();
        g_host.pages.SyncUr();
        // Settings may also change in the other layer or via configuration.
        // Keep Home and Logs surfaces and the image scrim in sync without
        // rewriting every surface on every frame.
        static int last_surface = -1, last_dim = -1;
        static std::string last_mode, last_image;
        if (last_surface != g_app.ui_background_opacity || last_dim != g_app.background_dim ||
            last_mode != g_app.background_mode || last_image != g_app.background_image) {
            UpdateScrim(document);
            last_surface = g_app.ui_background_opacity;
            last_dim = g_app.background_dim;
            last_mode = g_app.background_mode;
            last_image = g_app.background_image;
        }
        switch (g_state.page)
        {
        case 0:
            for (const char* id : {"ech-domain-row", "ech-dns-row"})
                if (auto* row = ById(document, id)) row->SetClass("hidden", !g_app.ech_enabled);
            for (const char* id : {"frag-min-size-row", "frag-max-size-row", "frag-min-delay-row", "frag-max-delay-row", "frag-sni-row"})
                if (auto* row = ById(document, id)) row->SetClass("hidden", !g_app.fragment_enabled);
            // Match the conditions used by the ImGui TUN page. These values
            // belong to tun2socks only; leak guard exists on Windows only.
            for (const char* id : {"tun-tcp-send-row", "tun-tcp-receive-row", "tun-tcp-auto-row"})
                if (auto* row=ById(document, id)) row->SetClass("hidden",g_app.tun_engine!=0);
            if (auto* row=ById(document, "tun-leak-guard-row")) {
#if defined(_WIN32)
                row->SetClass("hidden",false);
#else
                row->SetClass("hidden",true);
#endif
            }
            if (auto* row=ById(document, "tun-dns-firewall-row")) {
#if defined(ANDROID)
                row->SetClass("hidden",true);
#else
                row->SetClass("hidden",false);
#endif
            }
            // Match the diagnostics on the ImGui settings page. Invalid
            // configuration remains editable but is never silently presented
            // as if it were usable.
            if (auto* message=ById(document, "mtu-validation")) {
                const Rml::String text = g_app.parsed_tun_mtu() == 0xffffffffu ? "MTU must be between 1280 and 9000 bytes." : "";
                if (message->GetInnerRML()!=text) message->SetInnerRML(text);
            }
            if (auto* message=ById(document, "buffer-validation")) {
                const bool invalid = !fcae_parse_tcp_buffer_size(g_app.tun_tcp_sndbuf) || !fcae_parse_tcp_buffer_size(g_app.tun_tcp_rcvbuf);
                const Rml::String text = invalid ? "TCP buffers must be between 4096 and 4194304 bytes." : "";
                if (message->GetInnerRML()!=text) message->SetInnerRML(text);
                if (auto* row=ById(document, "tun-buffer-validation-row")) row->SetClass("hidden",g_app.tun_engine!=0 || !invalid);
            }
            if (auto* message=ById(document, "proxy-validation")) {
                char detail[2048] = {};
                const bool invalid = g_app.upstream_proxy[0] && !fcae_normalize_upstream_proxy(g_app.upstream_proxy, detail, sizeof(detail));
                const Rml::String text = invalid ? "Invalid upstream proxy. Use a supported proxy URL." : "";
                if (message->GetInnerRML()!=text) message->SetInnerRML(text);
                if (auto* pill=ById(document, "proxy-valid"))
                    pill->SetClass("hidden", !(g_app.upstream_proxy[0] && !invalid));
            }
            RefreshBindingsIfChanged();
            g_host.pages.SyncPsiphonRegions();
            UpdateBackgroundPicker(document);
            break;
        case 1:
            UpdateHome(document);
            // The dialog is drawn over the page, so it is written every frame
            // whether it is open or not -- the first of those is what keeps it
            // closed until the Info button is pressed.
            UpdateConnectionInfo(document, g_host.pages.InfoOpen());
            break;
        case 2:
            UpdateLogs(document, &g_host.pages.LogSelectionHost());
            UpdateCopyStatus(document);
            break;
        default: break;
        }
    }

    if (Rml::ElementDocument* document = g_host.pages.Get())
        NavCapsuleTick(document, g_state.page, g_host.context->GetDimensions());
    g_host.context->Update();
    NavCapsuleAfterUpdate();

    // The hint, after the layout and before the paint: it needs the page's
    // boxes to know how big its own box is, and it moves the box it just
    // measured, so the next update lays it out where this frame drew it.
    if (Rml::ElementDocument* document = g_host.pages.Get())
        TickHint(document, Now());

    // The log's follow state is read from the panel the update has just laid
    // out: the offset and the content height are only meaningful once RmlUi has
    // formatted the new rows, which happens inside Update().
    if (g_state.page == 2)
        if (Rml::ElementDocument* document = g_host.pages.Get())
            SyncLogFollow(document);

    g_host.context->Render();
}

bool ShowPage(int page)
{
    return g_host.pages.Show(page);
}

Rml::Context* Context()
{
    return g_host.context;
}

bool Back()
{
    if (!g_host.context) return false;
    // A focused text field lets go first. WantsTextInput() turns false and the
    // phone host hides its soft keyboard; the next Back reaches the dialog.
    Rml::Element* focus = g_host.context->GetFocusElement();
    if (focus && (dynamic_cast<Rml::ElementFormControlInput*>(focus) ||
                  dynamic_cast<Rml::ElementFormControlTextArea*>(focus)))
    {
        focus->Blur();
        return true;
    }
    return g_host.pages.CloseTopOverlay();
}

bool HasOpenOverlay()
{
    return g_host.pages.HasOpenOverlay();
}

} // namespace fcae_rmlui
