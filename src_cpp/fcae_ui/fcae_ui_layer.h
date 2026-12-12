// FCAE VPN -- the interface layer switch.
//
// Two complete interfaces ship in this tree and in the same executable:
//
//   * Dear ImGui -- the FCAE widget layer on top of stock Dear ImGui
//                 (stock ImGui plus additive FCAE controls), driven by
//                 ui_render.cpp.
//   * RmlUi      -- the documents in fcae_ui/rml, driven by
//                 fcae_rmlui_main.cpp. Work in progress: it is finished
//                 against the Dear ImGui page, is not compiled into the builds
//                 this tree produces (FCAE_RMLUI=OFF), and says so in the
//                 picker as "RmlUi (WIP)".
//
// Which one runs is `g_app.ui_layer`, stored as `ui_layer` in FCAE_VPN.cfg and
// set from App Settings in either interface. The GLFW host applies changes at
// a frame boundary, while the shared engine and active session keep running.
//
// The layer selection API is header-only and inline so a build that has only the ImGui layer still compiles: the RmlUi
// calls disappear when FCAE_RMLUI_COMPILED is 0 -- which is now the default in
// every build this tree produces (FCAE_RMLUI=OFF), while the layer is finished.
// Every test below is `#if FCAE_RMLUI_COMPILED` rather than
// `#ifdef FCAE_RMLUI_COMPILED`, because the host header always defines it: 0 is
// "not in this build", and an undefined macro would silently compile the RmlUi
// calls into a binary that has no RmlUi in it.
#pragma once

#include "fcae.h"

#include "fcae_ui/rml/fcae_rmlui_host.h"

namespace fcae_ui_layer {

enum Layer { kImGui = 0, kRmlUi = 1 };

// What the pickers call each layer. RmlUi's name carries the tag because the
// layer is still being built: the second interface is complete enough to run
// when it is compiled in, but it is not what ships and it is off in every build
// this tree produces, so a bare "RmlUi" in a settings menu would promise a
// choice that only exists in a hand-made CMake build. One string, used by the
// Dear ImGui picker, the RmlUi document's own picker and the tooltips, so they
// cannot disagree.
inline const char* const kImGuiLabel = "Dear ImGui";
inline const char* const kRmlUiLabel = "RmlUi (WIP)";

// The layer this binary was asked to use. Honours the saved setting only when
// the build can satisfy it, so a config file copied from a full build into an
// ImGui-only build still starts.
inline Layer FromSettings() {
#if FCAE_RMLUI_COMPILED
    return g_app.ui_layer == 1 ? kRmlUi : kImGui;
#else
    return kImGui;
#endif
}

// True when this build has both layers, i.e. the picker can do something.
inline bool CanSwitch() { return FCAE_RMLUI_COMPILED != 0; }

inline const char* Name(Layer layer) {
    return layer == kRmlUi ? kRmlUiLabel : kImGuiLabel;
}

// What the picker says when the pointer rests on it, once per build: the same
// sentence either way about what the layer is, and -- only when it is not in
// this build -- why choosing it does nothing.
inline const char* DescribeLayer() {
#if FCAE_RMLUI_COMPILED
    return "The second interface: the same application, rebuilt from RmlUi "
           "documents and style sheets. Work in progress.";
#else
    return "The second interface: the same application, rebuilt from RmlUi "
           "documents and style sheets. Work in progress, and not compiled into "
           "this build yet, so Dear ImGui is what draws.";
#endif
}

// ---------------------------------------------------------------------------
// RmlUi lifecycle. These are no-ops in an ImGui-only build, so the caller does
// not need #ifdefs around each one.
// ---------------------------------------------------------------------------
inline const char* g_last_error = "";

inline const char* LastError() { return g_last_error; }

// True once the RmlUi layer is the one drawing. InitialiseRmlUi() can fail (a
// missing document, no GL, a shader that will not compile); in that case this
// stays false and the caller draws Dear ImGui instead of an empty window.
inline bool g_using_rmlui = false;

inline bool InitialiseRmlUi(const char* document_directory, int width, int height) {
#if FCAE_RMLUI_COMPILED
    g_using_rmlui = fcae_rmlui::Initialise(document_directory, width, height);
    if (!g_using_rmlui) g_last_error = fcae_rmlui::LastError();
    return g_using_rmlui;
#else
    (void)document_directory; (void)width; (void)height;
    g_last_error = "this build has no RmlUi layer";
    g_using_rmlui = false;
    return false;
#endif
}

inline bool UsingRmlUi() { return g_using_rmlui; }

inline void RenderRmlUiFrame(double delta_time, int width, int height) {
    (void)delta_time;
#if FCAE_RMLUI_COMPILED
    if (!g_using_rmlui) return;
    fcae_rmlui::RendererBeginFrame(width, height);
    fcae_rmlui::Frame(delta_time);
    fcae_rmlui::RendererEndFrame();
#else
    (void)width; (void)height;
#endif
}

inline void ShutdownRmlUi() {
#if FCAE_RMLUI_COMPILED
    if (g_using_rmlui) fcae_rmlui::Shutdown();
    g_using_rmlui = false;
#endif
}

} // namespace fcae_ui_layer
