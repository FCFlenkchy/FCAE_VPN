// FCAE VPN -- representative RmlUi preview.
//
// The offline host (rmlui_host.cpp) renders one document's static markup: it
// never runs the application's state updates, so its screenshots show the
// markup's placeholder values (slider knobs parked at 0, an empty log ring, the
// route card's fallback text). This tool instead drives the REAL fcae_rmlui
// host -- Initialise/ShowPage/Frame run every update exactly as they do in the
// app -- and rasterises the result with the same software renderer, so what it
// writes is what the application draws.
//
//   rmlui_preview <page 0|1|2> <width> <height> <ssaa> <docs_dir> <out.ppm>
//
// Pages: 0 settings, 1 home, 2 logs. Supersampled like the offline host: the
// context is sized width*ssaa by height*ssaa with a matching density ratio, then
// box-filtered down, so edges come out as crisp as a GPU's multisampled target.
#include "rmlui_host_render.h"

#include "fcae_ui/rml/fcae_rmlui_host.h"
#include "ui_render.h"

#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <thread>

namespace {

HostRenderInterface g_render;

// Box-filter the supersampled bitmap down to the output size, exactly as the
// offline host does (premultiplied samples average correctly).
void downscale(const soft::Bitmap& src, int ssaa, int w, int h, soft::Bitmap& dst)
{
    dst.Init(w, h, 0.0f, 0.0f, 0.0f);
    const float inv = 1.0f / (float)(ssaa * ssaa);
    for (int y = 0; y < h; y++)
        for (int x = 0; x < w; x++)
        {
            float r = 0.0f, g = 0.0f, b = 0.0f, a = 0.0f;
            for (int sy = 0; sy < ssaa; sy++)
                for (int sx = 0; sx < ssaa; sx++)
                {
                    const float* s = &src.px[((size_t)(y * ssaa + sy) * src.w + (x * ssaa + sx)) * 4];
                    r += s[0]; g += s[1]; b += s[2]; a += s[3];
                }
            float* d = &dst.px[((size_t)y * w + x) * 4];
            d[0] = r * inv; d[1] = g * inv; d[2] = b * inv; d[3] = a * inv;
        }
}

} // namespace

// The application's renderer entry points, backed by the shared software
// rasteriser. RmlUi submits geometry during Context::Render() (inside
// fcae_rmlui::Frame); Rasterise() replays it into the bitmap and clears the
// queue, so each frame starts clean.
namespace fcae_rmlui {
bool RendererInitialise(int width, int height)
{
    g_render.SetPageSize(width, height);
    return true;
}
Rml::RenderInterface* Renderer() { return &g_render; }
void RendererShutdown() {}
void RendererBeginFrame(int, int) {}
void RendererEndFrame() {}
void RendererSetPixelScale(float) {}
} // namespace fcae_rmlui

int main(int argc, char** argv)
{
    if (argc < 7)
    {
        std::fprintf(stderr, "usage: %s <page> <width> <height> <ssaa> <docs_dir> <out.ppm>\n", argv[0]);
        return 2;
    }
    const int page = std::atoi(argv[1]);
    const int width = std::atoi(argv[2]);
    const int height = std::atoi(argv[3]);
    const int ssaa = std::atoi(argv[4]) > 0 ? std::atoi(argv[4]) : 1;
    const char* docs = argv[5];
    const char* out = argv[6];
    const int sample_w = width * ssaa, sample_h = height * ssaa;

    if (!fcae_rmlui::Initialise(docs, sample_w, sample_h))
    {
        std::fprintf(stderr, "initialise failed: %s\n", fcae_rmlui::LastError());
        return 1;
    }
    // The context is sized in physical pixels; the ratio puts the document back
    // into the requested dp box, so the layout is identical at any sample count.
    if (Rml::Context* ctx = fcae_rmlui::Context()) {
        ctx->SetDensityIndependentPixelRatio((float)ssaa);
        // Lay out once at the new ratio before the frame loop: the nav capsule's
        // snap reads the buttons' physical-pixel offsets, and those must be the
        // ratio-correct ones, not the ratio-1 boxes Initialise first laid out.
        ctx->Update();
    }

    // Seed a representative log ring so the console shows a live session rather
    // than an empty box. The stub FFI has no engine to produce logs, so the
    // preview fills the ring the way a running session would; a few carry a
    // [tag] source so the source column is exercised too.
    {
        static const char* const k_lines[] = {
            "[core] config loaded: FCAE_VPN.cfg",
            "[core] settings and profile ready",
            "[tun] interface created",
            "[net] resolving endpoint pool",
            "[core] waiting for a session",
            "[tun] handshake started",
            "[net] 3 endpoints reachable",
            "[core] profile applied: default",
            "[tun] tunnel established",
            "[net] routing table installed",
            "[core] telemetry online",
            "[tun] keepalive scheduled",
        };
        for (int i = 0; i < 24; i++)
            g_app.add_log(i % 11 == 7 ? 1 : 0, k_lines[i % 12]);
    }

    // The preview never runs ui_init()'s background runtime thread, so nothing
    // has refreshed the shared telemetry snapshot the host's predicates read
    // (ui_tun_control_visible() -> g_app.telem). Poll it once, as the app does
    // every frame, so the render shows the TUN "Stop tunnel" control that the
    // real connected session shows.
    ui_poll_telemetry_now();

    fcae_rmlui::ShowPage(page);

    // Run real frames so the state updates land and the short animations settle.
    // Rasterise clears the render queue, so intermediate frames are flushed into
    // a 1x1 bitmap purely to drop their geometry cheaply; only the final settled
    // frame is rasterised at full size.
    soft::Bitmap bm, tiny;
    tiny.Init(1, 1, 0.0f, 0.0f, 0.0f);
    for (int i = 0; i < 12; i++)
    {
        fcae_rmlui::Frame(1.0 / 60.0);
        std::this_thread::sleep_for(std::chrono::milliseconds(40));
        if (i + 1 < 12)
        {
            g_render.Rasterise(tiny);
            g_render.SetPageSize(sample_w, sample_h);
        }
    }
    // Optional: dump key layout boxes from THIS process (same documents and
    // frames that are about to be rasterised) when FCAE_PREVIEW_DUMP is set.
    if (const char* dump = std::getenv("FCAE_PREVIEW_DUMP"))
    {
        (void)dump;
        Rml::Context* ctx = fcae_rmlui::Context();
        Rml::ElementDocument* doc = ctx ? ctx->GetDocument(ctx->GetNumDocuments() - 1) : nullptr;
        if (doc)
        {
            static const char* const sels[] = {
                "#main", "#settings", "#settings-0", "#settings-0 .art-card",
                "#settings-0 .tone-card", ".tone-head-title", "#settings-navigation",
                "#home-scroll", ".hero-panel", "#tun-stop", ".portal", ".hero-text",
                "#route-card", "#wedge", "#sponsor-card", "#logs-head", ".console-card",
                "#log-panel", "#log-footer", "#nav",
            };
            for (const char* sel : sels)
            {
                Rml::Element* e = doc->QuerySelector(sel);
                if (!e) continue;
                const Rml::Vector2f p = e->GetAbsoluteOffset(Rml::BoxArea::Border);
                std::printf("  %-32s x=%.1f y=%.1f w=%.1f h=%.1f (offset %dx%d)\n", sel, p.x, p.y,
                            e->GetBox().GetSize().x, e->GetBox().GetSize().y,
                            (int)e->GetOffsetWidth(), (int)e->GetOffsetHeight());
            }
        }
    }
    bm.Init(sample_w, sample_h, 0.0f, 0.0f, 0.0f);
    g_render.Rasterise(bm);

    soft::Bitmap picture;
    if (ssaa > 1)
    {
        downscale(bm, ssaa, width, height, picture);
        if (!picture.WritePPMPremultipliedOnBlack(out))
        {
            std::fprintf(stderr, "failed to write %s\n", out);
            return 1;
        }
    }
    else
    {
        if (!bm.WritePPMPremultipliedOnBlack(out))
        {
            std::fprintf(stderr, "failed to write %s\n", out);
            return 1;
        }
    }
    std::printf("wrote %s (%dx%d, ssaa=%d) draws=%d tris=%d\n", out, width, height, ssaa,
                g_render.debug_draws, g_render.debug_tris);

    fcae_rmlui::Shutdown();
    return 0;
}