// FCAE VPN -- the RmlUi host as the rest of the application sees it.
//
// fcae_rmlui_main.cpp owns the documents; this declares the small surface the
// platform frontends and fcae_ui_layer.h need, so neither of them has to
// include RmlUi's headers. Keeping RmlUi out of the frontends matters: they are
// compiled on toolchains that have no RmlUi checkout, and the RmlUi layer is
// optional (see FCAE_UI_LAYER_RMLUI in fcae_ui_layer.h).
#pragma once
#include <cstdint>

#if defined(FCAE_RMLUI_GL) || defined(FCAE_RMLUI_ENABLED)
#define FCAE_RMLUI_COMPILED 1
#else
// An empty -DFCAE_RMLUI_COMPILED= would redefine this to nothing, and `#if` on
// an empty macro is an error; the empty definition is dropped here instead.
#undef FCAE_RMLUI_COMPILED
#define FCAE_RMLUI_COMPILED 0
#endif

namespace Rml { class RenderInterface; class Context; class TextInputHandler; }
#if defined(FCAE_RMLUI_DX11)
struct ID3D11Device;
struct ID3D11RenderTargetView;
#endif

namespace fcae_rmlui {

// Brings up the RmlUi library, a context the size of the window, the three
// documents and the renderer. Returns false with a reason in LastError().
bool Initialise(const char* document_directory, int width, int height);
void Shutdown();

// One frame: update the documents and submit their geometry. The renderer is
// the one RmlUi was handed in Initialise(), so Frame() does the whole job --
// there is no second entry point that would submit the same frame twice.
void Frame(double delta_time);

const char* LastError();
bool WantsTextInput();
void SetPlatformTextInputHandler(Rml::TextInputHandler* handler);

// Escape / Android Back, in order of what is on top: a focused text field
// lets go first (so the phone hides its keyboard), otherwise the topmost
// dialog closes through its own close button. Returns true when it consumed
// the press; false means nothing was open and the platform may leave the page.
bool Back();
// True while any dialog or sheet is visible. Android uses it to decide that
// Back belongs to the dialog instead of closing the activity.
bool HasOpenOverlay();

// The clipboard, from the layer to the platform frontend.
//
// The Dear ImGui page copies through ImGui::SetClipboardText(), which reaches
// the platform through Dear ImGui's own backend. RmlUi has no such call -- it
// only ever pastes into a text input -- so a page that copies text needs an
// entry point of its own. A frontend installs one; a host that never copies
// (the offline renderer, a test) installs nothing and the copy is a no-op that
// still tells the footer what happened.
using ClipboardWriter = void (*)(const char* text);
using ClipboardReader = const char* (*)();
void SetClipboardWriter(ClipboardWriter writer);
void SetClipboardReader(ClipboardReader reader);
void CopyToClipboard(const char* text);
const char* ReadClipboard();

// Switches the visible document, the way the navigation bar does. Exposed so a
// test can reach a page without synthesising clicks on the nav row.
bool ShowPage(int page);

// The context the documents live in; the platform frontend needs it to forward
// input, and a test needs it to look up an element.
Rml::Context* Context();

// Renderer entry points, implemented by backends/gl3/rmlui_renderer.cpp.
Rml::RenderInterface* Renderer();
bool RendererInitialise(int width, int height);
void RendererShutdown();
void RendererBeginFrame(int width, int height);
void RendererEndFrame();
void RendererSetPixelScale(float scale);
#if defined(FCAE_RMLUI_GL) || defined(FCAE_RMLUI_DX11) || defined(FCAE_RMLUI_METAL)
void RendererSponsorFrame(int slot, const uint8_t* rgba, int width, int height, uint64_t generation, uint8_t opacity);
#endif

#if defined(FCAE_RMLUI_METAL)
void RendererSetMetalDevice(void* device);
void RendererSetMetalEncoder(void* encoder, int width, int height);
#endif
#if defined(FCAE_RMLUI_DX11)
void RendererSetD3DDevice(ID3D11Device* device);
void RendererSetD3DTarget(ID3D11RenderTargetView* target);
#endif

} // namespace fcae_rmlui
