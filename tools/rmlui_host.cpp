// Headless RmlUi host.
//
// Implements the three interfaces RmlUi needs (System, File, Render), loads the
// FCAE document, and renders it into a software bitmap -- no GPU, no window.
//
// The renderer rasterises RmlUi's vertex/index/texture output directly, so what
// comes out is what RmlUi laid out: real boxes, real text shaping through
// FreeType, real CSS.
//
// Usage: rml_host <document.rml> <out.ppm> <width> <height> <font_dir>

#include "RmlUi/Core.h"
#include <Core/FontEngineDefault/FontEngineInterfaceDefault.h>
#include "fcae_logo.h"
#include "fcae_ui/rml/fcae_icons.h"
#include "fcae_ui/rml/fcae_portal.h"
#include "soft_render.h"
#include "png_load.h"

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <cstdint>
#include <cmath>
#include <string>
#include <vector>
#include <map>
#include <chrono>

// ---------------------------------------------------------------------------
// System interface
// ---------------------------------------------------------------------------
class HostSystemInterface : public Rml::SystemInterface
{
public:
    double GetElapsedTime() override
    {
        using namespace std::chrono;
        static const auto start = steady_clock::now();
        return duration<double>(steady_clock::now() - start).count();
    }

    // RmlUi resolves @font-face sources through JoinPath(document_path, src), so
    // the "url(\"x.ttf\")" token is normalised here rather than in Open().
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
        std::string doc(document_path);
        const size_t slash = doc.find_last_of('/');
        const std::string dir = (slash == std::string::npos) ? std::string(".") : doc.substr(0, slash);
        if (!p.empty() && p[0] == '/')
            translated = p;
        else
            translated = dir + "/" + p;
    }

    bool LogMessage(Rml::Log::Type type, const Rml::String& message) override
    {
        // Warnings too, and only when asked: a stylesheet property RmlUi does
        // not support parses as nothing at all, with no error and no visual
        // clue beyond "that rule had no effect", so the one diagnostic that
        // explains it has to be reachable.
        const bool verbose = std::getenv("RML_LOG") != nullptr;
        if (type == Rml::Log::LT_ERROR || type == Rml::Log::LT_ASSERT
            || (verbose && type == Rml::Log::LT_WARNING))
            std::fprintf(stderr, "[rmlui] %s\n", message.c_str());
        return true;
    }
};

// ---------------------------------------------------------------------------
// File interface: plain files plus a virtual mount for fonts and images.
// ---------------------------------------------------------------------------
class HostFileInterface : public Rml::FileInterface
{
public:
    Rml::FileHandle Open(const Rml::String& path) override
    {
        std::string resolved = Resolve(path);
        FILE* f = std::fopen(resolved.c_str(), "rb");
        return (Rml::FileHandle)f;
    }
    void Close(Rml::FileHandle file) override { std::fclose((FILE*)file); }

    size_t Read(void* buffer, size_t size, Rml::FileHandle file) override
    {
        return std::fread(buffer, 1, size, (FILE*)file);
    }
    bool Seek(Rml::FileHandle file, long offset, int origin) override
    {
        return std::fseek((FILE*)file, offset, origin) == 0;
    }
    size_t Tell(Rml::FileHandle file) override { return (size_t)std::ftell((FILE*)file); }
    size_t Length(Rml::FileHandle file) override
    {
        const long here = std::ftell((FILE*)file);
        std::fseek((FILE*)file, 0, SEEK_END);
        const long len = std::ftell((FILE*)file);
        std::fseek((FILE*)file, here, SEEK_SET);
        return (size_t)len;
    }

    void SetFontDir(const std::string& dir) { font_dir = dir; }
    void SetBaseDir(const std::string& dir) { base_dir = dir; }

private:
    std::string Resolve(const Rml::String& path) const
    {
        std::string p(path);
        // RmlUi hands the url token through as url("name.ttf"); strip the wrapper.
        if (p.rfind("url(", 0) == 0)
        {
            p = p.substr(4);
            if (!p.empty() && p.back() == ')') p.pop_back();
            if (p.size() >= 2 && (p.front() == '"' || p.front() == '\'')) p = p.substr(1, p.size() - 2);
        }
        // RmlUi resolves relative to the document; this host resolves relative to
        // the document's directory plus the font directory.
        if (!p.empty() && p[0] == '/')
            return p;
        std::string in_base = base_dir + "/" + p;
        if (FILE* f = std::fopen(in_base.c_str(), "rb")) { std::fclose(f); return in_base; }
        return font_dir + "/" + p;
    }
    std::string font_dir;
    std::string base_dir;
};

// ---------------------------------------------------------------------------
// Render interface: keeps the geometry, rasterises on demand.
// ---------------------------------------------------------------------------
struct HostGeometry
{
    std::vector<Rml::Vertex> vertices;
    std::vector<int> indices;
};

struct HostTexture
{
    int width = 0, height = 0;
    std::vector<uint8_t> rgba;
    // Mip chain, level 1..n, each a 2x2 box average of the level above. The
    // pages' icons are baked at 112px and drawn as small as 14dp and the disc
    // at 432px for a 216dp box: bilinear on level 0 alone samples every eighth
    // texel at that ratio, which is exactly the stair-stepping that made the
    // artwork look pixely. The shipped backends mip their uploads (GL3 and
    // DX11 both generate the chain); this host has to do the same or its
    // screenshots lie about what the application draws.
    std::vector<std::vector<uint8_t>> mips;
    // Only the page's own artwork gets a chain. The font atlas goes through
    // GenerateTexture like everything else, and mip-filtering an atlas bleeds
    // each glyph's ink across its cell -- at a 0.4 blend that reads as a grey
    // block behind every letter. Images are downscaled 2-8x and need the
    // chain; glyphs are drawn near 1:1 and must stay on level 0.
    bool mippable = true;
    mutable bool mips_built = false;
};

static void BuildMipLevel(std::vector<uint8_t>& out, const uint8_t* src, int sw, int sh);

// Builds the chain on first use: LoadTexture's many creation sites hand back a
// finished texture, and the font atlas never asks for one.
static void BuildMipChain(HostTexture& t)
{
    t.mips.clear();
    t.mips_built = true;
    const uint8_t* src = t.rgba.data();
    int w = t.width, h = t.height;
    while (w > 1 || h > 1)
    {
        std::vector<uint8_t> level;
        BuildMipLevel(level, src, w, h);
        t.mips.push_back(std::move(level));
        src = t.mips.back().data();
        w = std::max(1, w / 2);
        h = std::max(1, h / 2);
    }
}

// One 2x2 box-average level. Premultiplied RGBA averages correctly under box
// filtering, so no un-premultiply step is needed.
static void BuildMipLevel(std::vector<uint8_t>& out, const uint8_t* src, int sw, int sh)
{
    const int dw = std::max(1, sw / 2), dh = std::max(1, sh / 2);
    out.assign((size_t)dw * dh * 4, 0);
    for (int y = 0; y < dh; y++)
    {
        const int y0 = std::min(y * 2, sh - 1);
        const int y1 = std::min(y * 2 + 1, sh - 1);
        for (int x = 0; x < dw; x++)
        {
            const int x0 = std::min(x * 2, sw - 1);
            const int x1 = std::min(x * 2 + 1, sw - 1);
            const uint8_t* p00 = &src[((size_t)y0 * sw + x0) * 4];
            const uint8_t* p10 = &src[((size_t)y0 * sw + x1) * 4];
            const uint8_t* p01 = &src[((size_t)y1 * sw + x0) * 4];
            const uint8_t* p11 = &src[((size_t)y1 * sw + x1) * 4];
            uint8_t* d = &out[((size_t)y * dw + x) * 4];
            for (int c = 0; c < 4; c++)
                d[c] = (uint8_t)((p00[c] + p10[c] + p01[c] + p11[c] + 2) / 4);
        }
    }
}

class HostRenderInterface : public Rml::RenderInterface
{
    // Declared first: the replay methods take these in their parameter lists,
    // and a parameter list is parsed where it is written, not after the class.
    struct Draw
    {
        // Owned copies: the box-shadow callback's mask and shadow geometries
        // are stack objects that RmlUi releases before the frame replays, so a
        // queued pointer would be dangling by rasterise time.
        std::vector<Rml::Vertex> vertices;
        std::vector<int> indices;
        Rml::Vector2f translation;
        Rml::Matrix4f transform;
        Rml::TextureHandle texture;
        // The scissor that was in force when this geometry was submitted. RmlUi
        // sets it per element, so a draw has to remember its own: reading the
        // latest scissor at rasterise time clips everything to whatever the last
        // element happened to be.
        Rml::Rectanglei clip;
        bool clipped;
        // Clip-mask state captured with the draw, for the same reason the
        // scissor is: RmlUi arms and disarms the mask per element, and a
        // replay that read "current" would paint every draw with the last
        // element's mask.
        bool mask_write = false; // this entry writes the stencil, not colour
        int mask_op = 0;         // Rml::ClipMaskOperation as an int
        bool stencil_test = false;
        uint8_t stencil_ref = 0;
        bool owns_texture = false; // filter result: freed once replayed
    };
    struct HostFilter { float sigma; };

public:
    using CompiledGeometryHandle = Rml::CompiledGeometryHandle;
    using TextureHandle = Rml::TextureHandle;

    Rml::CompiledGeometryHandle CompileGeometry(Rml::Span<const Rml::Vertex> vertices,
                                                Rml::Span<const int> indices) override
    {
        auto* g = new HostGeometry();
        g->vertices.assign(vertices.begin(), vertices.end());
        g->indices.assign(indices.begin(), indices.end());
        return (Rml::CompiledGeometryHandle)g;
    }

    void RenderGeometry(Rml::CompiledGeometryHandle geometry, Rml::Vector2f translation,
                        Rml::TextureHandle texture) override
    {
        auto* g = (HostGeometry*)geometry;
        if (!g) return;
        // RmlUi only calls SetScissorRegion while a scissor is enabled, so a draw
        // submitted with it off is unclipped rather than clipped to the last
        // region: `scissor_enabled` is part of the draw, not of the queue. The
        // clip-mask state travels with the draw for the same reason.
        Draw d{};
        d.vertices = g->vertices;
        d.indices = g->indices;
        d.translation = translation;
        d.transform = current_transform;
        d.texture = texture;
        d.clip = scissor;
        d.clipped = scissor_enabled;
        d.stencil_test = mask_armed;
        d.stencil_ref = (uint8_t)mask_ref;
        layers[current_layer].push_back(d);
    }

    void ReleaseGeometry(Rml::CompiledGeometryHandle geometry) override
    {
        delete (HostGeometry*)geometry;
    }

    // Loads a PNG named by a decorator or img element. The file interface has
    // already resolved the path against the document, so this is a direct read.
    Rml::TextureHandle LoadTexture(Rml::Vector2i& dims, const Rml::String& source) override
    {
        dims = { 0, 0 };

        // The app's mark, resolved from fcae_logo.h exactly as the OpenGL
        // render interface resolves it. Without this branch the decorator fails
        // and RmlUi draws its white fallback box in the title bar.
        if (source.find("fcae://logo") != Rml::String::npos)
        {
            auto* logo = new HostTexture();
            logo->width = fcae_logo::kSize;
            logo->height = fcae_logo::kSize;
            logo->rgba.assign(fcae_logo::kRgba,
                              fcae_logo::kRgba + (size_t)fcae_logo::kSize * fcae_logo::kSize * 4);
            for (size_t i = 0; i < logo->rgba.size(); i += 4) {
                const unsigned alpha = logo->rgba[i + 3];
                for (int c = 0; c < 3; ++c)
                    logo->rgba[i + c] = static_cast<unsigned char>((logo->rgba[i + c] * alpha + 127) / 255);
            }
            dims = { fcae_logo::kSize, fcae_logo::kSize };
            return (Rml::TextureHandle)logo;
        }

        // The page icons. Same contract as the mark above: fcae://icon/name,
        // resolved from fcae_icons.h, so a decorator can draw one and the patch
        // gains no image files. The registered names are the header's own.
        {
            struct Named { const char* url; const unsigned char* rgba; };
            // Mirrors src_cpp/fcae_ui/backends/rmlui_assets.h so the harness
            // draws every icon the shipped render path serves.
            static const Named named[] = {
                { "fcae://icon/nav-logs", fcae_icons::kNavLogs },
                { "fcae://icon/nav-home", fcae_icons::kNavHome },
                { "fcae://icon/nav-settings", fcae_icons::kNavSettings },
                { "fcae://icon/help", fcae_icons::kHelp },
                { "fcae://icon/close", fcae_icons::kClose },
                { "fcae://icon/chevron-down", fcae_icons::kChevronDown },
                { "fcae://icon/chevron-up", fcae_icons::kChevronUp },
                { "fcae://icon/shield", fcae_icons::kShield },
                { "fcae://icon/refresh", fcae_icons::kRefresh },
                { "fcae://icon/update", fcae_icons::kUpdate },
                { "fcae://icon/sound-on", fcae_icons::kSoundOn },
                { "fcae://icon/sound-off", fcae_icons::kSoundOff },
                { "fcae://icon/power", fcae_icons::kPower },
                { "fcae://icon/route", fcae_icons::kRoute },
                { "fcae://icon/arrow-right", fcae_icons::kArrowRight },
                { "fcae://icon/pulse", fcae_icons::kPulse },
                { "fcae://icon/link", fcae_icons::kLink },
                { "fcae://icon/globe", fcae_icons::kGlobe },
                { "fcae://icon/desktop", fcae_icons::kDesktop },
                { "fcae://icon/pin", fcae_icons::kPin },
                { "fcae://icon/caret-right", fcae_icons::kCaretRight },
                { "fcae://icon/search", fcae_icons::kSearch },
                { "fcae://icon/copy", fcae_icons::kCopy },
                { "fcae://icon/cursor", fcae_icons::kCursor },
                { "fcae://icon/warning", fcae_icons::kWarning },
                { "fcae://icon/cpu", fcae_icons::kCpu },
                { "fcae://icon/stack", fcae_icons::kStack },
                { "fcae://icon/lightning", fcae_icons::kLightning },
                { "fcae://icon/sliders", fcae_icons::kSliders },
                { "fcae://icon/tree", fcae_icons::kTree },
                { "fcae://icon/moon", fcae_icons::kMoon },
                { "fcae://icon/sun", fcae_icons::kSun },
                { "fcae://icon/plus", fcae_icons::kPlus },
                { "fcae://icon/check", fcae_icons::kCheck },
                { "fcae://icon/terminal", fcae_icons::kTerminal }, { "fcae://icon/trash", fcae_icons::kTrash },
                { "fcae://icon/palette", fcae_icons::kPalette },
                { "fcae://icon/wrench", fcae_icons::kWrench },
                { "fcae://icon/shield-check", fcae_icons::kShieldCheck },
                { "fcae://icon/star", fcae_icons::kStar },
                { "fcae://icon/lock", fcae_icons::kLock },
                { "fcae://icon/clock", fcae_icons::kClock },
                { "fcae://icon/square", fcae_icons::kSquare },
                { "fcae://icon/bell", fcae_icons::kBell },
                { "fcae://icon/sparkles", fcae_icons::kSparkles },
                { "fcae://icon/download", fcae_icons::kDownload },
                { "fcae://icon/upload", fcae_icons::kUpload },
            };
            for (const Named& one : named)
            {
                if (source.find(one.url) == Rml::String::npos)
                    continue;
                auto* icon = new HostTexture();
                icon->width = fcae_icons::kSize;
                icon->height = fcae_icons::kSize;
                icon->rgba.assign(one.rgba,
                                  one.rgba + (size_t)fcae_icons::kSize * fcae_icons::kSize * 4);
                for (size_t i = 0; i < icon->rgba.size(); i += 4) {
                    const unsigned alpha = icon->rgba[i + 3];
                    for (int c = 0; c < 3; ++c)
                        icon->rgba[i + c] = static_cast<unsigned char>((icon->rgba[i + c] * alpha + 127) / 255);
                }
                dims = { fcae_icons::kSize, fcae_icons::kSize };
                return (Rml::TextureHandle)icon;
            }
            if (source.find("fcae://icon/chart") != Rml::String::npos)
            {
                auto* icon = new HostTexture();
                icon->width = fcae_icons::kChartW;
                icon->height = fcae_icons::kChartH;
                icon->rgba.assign(fcae_icons::kChart,
                                  fcae_icons::kChart + (size_t)fcae_icons::kChartW * fcae_icons::kChartH * 4);
                for (size_t i = 0; i < icon->rgba.size(); i += 4) {
                    const unsigned alpha = icon->rgba[i + 3];
                    for (int c = 0; c < 3; ++c)
                        icon->rgba[i + c] = static_cast<unsigned char>((icon->rgba[i + c] * alpha + 127) / 255);
                }
                dims = { fcae_icons::kChartW, fcae_icons::kChartH };
                return (Rml::TextureHandle)icon;
            }
            if (source.find("fcae://portal/") != Rml::String::npos)
            {
                struct PortalImage { const char* url; const unsigned char* px; int w, h; };
                static const PortalImage portal[] = {
                    { "glow-idle", fcae_portal::kGlowIdle, fcae_portal::kGlowIdleW, fcae_portal::kGlowIdleH },
                    { "glow-busy", fcae_portal::kGlowBusy, fcae_portal::kGlowBusyW, fcae_portal::kGlowBusyH },
                    { "glow-connected", fcae_portal::kGlowConnected, fcae_portal::kGlowConnectedW, fcae_portal::kGlowConnectedH },
                    { "disc-idle", fcae_portal::kDiscIdle, fcae_portal::kDiscIdleW, fcae_portal::kDiscIdleH },
                    { "disc-busy", fcae_portal::kDiscBusy, fcae_portal::kDiscBusyW, fcae_portal::kDiscBusyH },
                    { "disc-connected", fcae_portal::kDiscConnected, fcae_portal::kDiscConnectedW, fcae_portal::kDiscConnectedH },
                    { "rings-dashed", fcae_portal::kRingsDashed, fcae_portal::kRingsDashedW, fcae_portal::kRingsDashedH },
                    { "aura2-idle", fcae_portal::kAura2Idle, fcae_portal::kAura2IdleW, fcae_portal::kAura2IdleH },
                    { "aura2-busy", fcae_portal::kAura2Busy, fcae_portal::kAura2BusyW, fcae_portal::kAura2BusyH },
                    { "aura2-connected", fcae_portal::kAura2Connected, fcae_portal::kAura2ConnectedW, fcae_portal::kAura2ConnectedH },
                };
                for (const PortalImage& one : portal)
                {
                    if (source.find(one.url) == Rml::String::npos) continue;
                    auto* icon = new HostTexture();
                    icon->width = one.w; icon->height = one.h;
                    icon->rgba.assign(one.px, one.px + (size_t)one.w * one.h * 4);
                    for (size_t i = 0; i < icon->rgba.size(); i += 4)
                    {
                        const unsigned alpha = icon->rgba[i + 3];
                        for (int c = 0; c < 3; ++c)
                            icon->rgba[i + c] = static_cast<unsigned char>((icon->rgba[i + c] * alpha + 127) / 255);
                    }
                    dims = { one.w, one.h };
                    return (Rml::TextureHandle)icon;
                }
            }
            if (source.find("fcae://orb/disc") != Rml::String::npos)
            {
                auto* icon = new HostTexture();
                icon->width = fcae_icons::kOrbDiscW;
                icon->height = fcae_icons::kOrbDiscH;
                icon->rgba.assign(fcae_icons::kOrbDisc,
                                  fcae_icons::kOrbDisc + (size_t)fcae_icons::kOrbDiscW * fcae_icons::kOrbDiscH * 4);
                for (size_t i = 0; i < icon->rgba.size(); i += 4) {
                    const unsigned alpha = icon->rgba[i + 3];
                    for (int c = 0; c < 3; ++c)
                        icon->rgba[i + c] = static_cast<unsigned char>((icon->rgba[i + c] * alpha + 127) / 255);
                }
                dims = { fcae_icons::kOrbDiscW, fcae_icons::kOrbDiscH };
                return (Rml::TextureHandle)icon;
            }
        }

        // Aurora glows and the vignette: the same procedural radial curves as
        // rmlui_assets.h make_radial_asset(), premultiplied for this renderer.
        if (source.find("fcae://generated/aurora-") != Rml::String::npos ||
            source.find("fcae://generated/vignette") != Rml::String::npos)
        {
            constexpr int size = 256;
            const bool vignette = source.find("fcae://generated/vignette") != Rml::String::npos;
            float cr = 0, cg = 0, cb = 0, peak = 0;
            if (!vignette) {
                if (source.find("aurora-cyan") != Rml::String::npos) { cr=34; cg=211; cb=238; peak=0.48f; }
                else if (source.find("aurora-blue") != Rml::String::npos) { cr=59; cg=130; cb=246; peak=0.40f; }
                else if (source.find("aurora-violet") != Rml::String::npos) { cr=139; cg=92; cb=246; peak=0.21f; }
                else return 0;
            }
            auto* tex = new HostTexture();
            tex->width = size; tex->height = size;
            tex->rgba.assign((size_t)size * size * 4, 0);
            for (int y = 0; y < size; ++y) for (int x = 0; x < size; ++x) {
                float nr = 2, ng = 6, nb = 14, alpha = 0;
                if (vignette) {
                    const float dx = ((x + 0.5f) / size - 0.5f) / 0.55f;
                    const float dy = ((y + 0.5f) / size - 0.45f) / 0.70f;
                    const float d = std::sqrt(dx * dx + dy * dy);
                    if (d < 0.5f) alpha = 0.253f * (d / 0.5f);
                    else if (d < 1.0f) alpha = 0.253f + (0.46f - 0.253f) * ((d - 0.5f) / 0.5f);
                    else alpha = 0.46f;
                } else {
                    nr = cr; ng = cg; nb = cb;
                    const float dx = (x + 0.5f) / size - 0.5f;
                    const float dy = (y + 0.5f) / size - 0.5f;
                    const float d = std::min(1.0f, std::sqrt(dx * dx + dy * dy) / 0.70710678f);
                    if (d < 0.5f) alpha = peak * (1.0f - 0.55f * (d / 0.5f));
                    else alpha = peak * 0.45f * (1.0f - (d - 0.5f) / 0.5f);
                }
                const unsigned a = (unsigned)(alpha * 255.0f + 0.5f);
                const size_t i = ((size_t)y * size + x) * 4;
                tex->rgba[i + 0] = (unsigned char)((nr * a + 127.0f) / 255.0f);
                tex->rgba[i + 1] = (unsigned char)((ng * a + 127.0f) / 255.0f);
                tex->rgba[i + 2] = (unsigned char)((nb * a + 127.0f) / 255.0f);
                tex->rgba[i + 3] = (unsigned char)a;
            }
            dims = { size, size };
            return (Rml::TextureHandle)tex;
        }

        png_load::Image image;
        if (!png_load::Load(source.c_str(), image))
        {
            if (std::getenv("RML_DEBUG"))
                std::fprintf(stderr, "TEXTURE failed: %s\n", source.c_str());
            return 0;
        }

        auto* texture = new HostTexture();
        texture->width = image.width;
        texture->height = image.height;
        // RmlUi expects premultiplied RGBA.
        texture->rgba.resize(image.rgba.size());
        for (size_t i = 0, n = image.rgba.size() / 4; i < n; i++)
        {
            const uint32_t a = image.rgba[i * 4 + 3];
            for (int c = 0; c < 3; c++)
                texture->rgba[i * 4 + c] = (uint8_t)((image.rgba[i * 4 + c] * a + 127) / 255);
            texture->rgba[i * 4 + 3] = (uint8_t)a;
        }

        dims = { texture->width, texture->height };
        if (std::getenv("RML_DEBUG"))
            std::fprintf(stderr, "TEXTURE loaded %s (%dx%d)\n", source.c_str(), dims.x, dims.y);
        return (Rml::TextureHandle)texture;
    }

    Rml::TextureHandle GenerateTexture(Rml::Span<const Rml::byte> source, Rml::Vector2i source_dims) override
    {
        auto* t = MakeTexture(source, source_dims, false);
        return (Rml::TextureHandle)t;
    }

    HostTexture* MakeTexture(Rml::Span<const Rml::byte> source, Rml::Vector2i source_dims, bool mippable)
    {
        auto* t = new HostTexture();
        t->mippable = mippable;
        t->width = source_dims.x;
        t->height = source_dims.y;
        // RmlUi hands us premultiplied RGBA8.
        t->rgba.assign(source.begin(), source.end());
        return t;
    }

    void ReleaseTexture(Rml::TextureHandle texture) override { delete (HostTexture*)texture; }

    // The box-shadow callback's snapshot: the top layer, cropped to the
    // scissor region RmlUi has in force (CallbackTexture claims exactly those
    // dimensions), with the layer's own mask writes replayed first. The
    // texture keeps the top-left origin RmlUi addresses textures by.
    Rml::TextureHandle SaveLayerAsTexture() override
    {
        if (page_w <= 0 || page_h <= 0) return 0;
        const Rml::Rectanglei region =
            scissor_enabled ? scissor : Rml::Rectanglei::FromPositionSize({ 0, 0 }, { page_w, page_h });
        const int l = std::max(0, region.Left());
        const int t = std::max(0, region.Top());
        const int r = std::min(page_w, region.Right());
        const int b = std::min(page_h, region.Bottom());
        if (r <= l || b <= t) return 0;

        soft::Bitmap temp;
        temp.w = page_w;
        temp.h = page_h;
        temp.px.assign((size_t)page_w * page_h * 4, 0.0f);
        std::vector<uint8_t> saved_stencil = std::move(stencil);
        stencil.assign((size_t)page_w * page_h, 0);
        Replay(layers[current_layer], temp);
        stencil = std::move(saved_stencil);

        auto* texture = new HostTexture();
        texture->width = r - l;
        texture->height = b - t;
        texture->rgba.resize((size_t)texture->width * texture->height * 4);
        for (int y = 0; y < texture->height; y++)
        {
            for (int x = 0; x < texture->width; x++)
            {
                const float* s = &temp.px[((size_t)(t + y) * page_w + (l + x)) * 4];
                uint8_t* d = &texture->rgba[((size_t)y * texture->width + x) * 4];
                for (int c = 0; c < 4; c++)
                {
                    float v = s[c] * 255.0f;
                    if (v < 0.0f) v = 0.0f;
                    if (v > 255.0f) v = 255.0f;
                    d[c] = (uint8_t)(v + 0.5f);
                }
            }
        }
        return (Rml::TextureHandle)texture;
    }

    void SetPageSize(int width, int height)
    {
        page_w = width;
        page_h = height;
    }

    // Separable Gaussian over the premultiplied bitmap, restricted to the
    // composition's scissor: the shadow's region is a fraction of the page,
    // and full-page passes per shadow per frame cost seconds for pixels the
    // composite never shows.
    void BlurBitmap(soft::Bitmap& bm, float sigma, Rml::Rectanglei region) const
    {
        if (sigma < 0.5f || bm.w <= 0 || bm.h <= 0) return;
        int radius = (int)std::ceil(3.0f * sigma);
        if (radius > 64) radius = 64;
        if (radius < 1) radius = 1;
        std::vector<float> weight((size_t)2 * radius + 1);
        float total = 0.0f;
        for (int i = -radius; i <= radius; i++)
        {
            const float w = std::exp(-(float)(i * i) / (2.0f * sigma * sigma));
            weight[(size_t)(i + radius)] = w;
            total += w;
        }
        int l = 0, t = 0, r = bm.w, b = bm.h;
        if (region.Valid() && region.Width() > 0 && region.Height() > 0)
        {
            l = std::max(0, region.Left());
            t = std::max(0, region.Top());
            r = std::min(bm.w, region.Right());
            b = std::min(bm.h, region.Bottom());
        }
        if (r <= l || b <= t) return;
        auto clampx = [&](int x) { return std::min(bm.w - 1, std::max(0, x)); };
        auto clampy = [&](int y) { return std::min(bm.h - 1, std::max(0, y)); };
        std::vector<float> tmp(bm.px.size(), 0.0f);
        for (int y = t; y < b; y++)
        {
            for (int x = l; x < r; x++)
            {
                for (int c = 0; c < 4; c++)
                {
                    float acc = 0.0f;
                    for (int i = -radius; i <= radius; i++)
                        acc += bm.px[((size_t)y * bm.w + clampx(x + i)) * 4 + c] * weight[(size_t)(i + radius)];
                    tmp[((size_t)y * bm.w + x) * 4 + c] = acc / total;
                }
            }
        }
        for (int y = t; y < b; y++)
        {
            for (int x = l; x < r; x++)
            {
                for (int c = 0; c < 4; c++)
                {
                    float acc = 0.0f;
                    for (int i = -radius; i <= radius; i++)
                        acc += tmp[((size_t)clampy(y + i) * bm.w + x) * 4 + c] * weight[(size_t)(i + radius)];
                    bm.px[((size_t)y * bm.w + x) * 4 + c] = acc / total;
                }
            }
        }
    }

    // A full-page quad in page coordinates, sampling the filter result 1:1.
    void PageQuad(Draw& quad)
    {
        quad.vertices.resize(4);
        const Rml::Vector2f pos[4] = { { 0, 0 }, { (float)page_w, 0 }, { 0, (float)page_h }, { (float)page_w, (float)page_h } };
        const Rml::Vector2f uv[4] = { { 0, 0 }, { 1, 0 }, { 0, 1 }, { 1, 1 } };
        for (int i = 0; i < 4; i++)
        {
            quad.vertices[i].position = pos[i];
            quad.vertices[i].tex_coord = uv[i];
            quad.vertices[i].colour = Rml::ColourbPremultiplied(255, 255, 255, 255);
        }
        const int idx[6] = { 0, 1, 2, 0, 2, 3 };
        quad.indices.assign(idx, idx + 6);
    }

    // Layers are what give translucent surfaces their correct stacking order:
    // a child's geometry must be composited into the parent at the moment the
    // parent asks, not drawn whenever it was submitted. Each layer collects its
    // own draw list; CompositeLayers() splices the source into the destination.
    Rml::LayerHandle PushLayer() override
    {
        const Rml::LayerHandle handle = next_layer++;
        layers[handle] = {};
        layer_stack.push_back(handle);
        current_layer = handle;
        return handle;
    }

    void CompositeLayers(Rml::LayerHandle source, Rml::LayerHandle destination,
                         Rml::BlendMode, Rml::Span<const Rml::CompiledFilterHandle> filters) override
    {
        auto& src = layers[source];
        auto& dst = layers[destination];
        if (filters.empty())
        {
            dst.insert(dst.end(), src.begin(), src.end());
            src.clear();
            return;
        }
        // With filters the source has to become pixels first: rasterise it
        // (mask writes and tests included), blur, and hand the destination one
        // textured quad instead of the draw list. The scissor in force now is
        // the composition's, so it rides on that quad like any other draw.
        soft::Bitmap temp;
        temp.w = page_w;
        temp.h = page_h;
        temp.px.assign((size_t)page_w * page_h * 4, 0.0f);
        std::vector<uint8_t> saved_stencil = std::move(stencil);
        stencil.assign((size_t)page_w * page_h, 0);
        Replay(src, temp);
        stencil = std::move(saved_stencil);
        for (const Rml::CompiledFilterHandle filter : filters)
        {
            const auto* f = (const HostFilter*)filter;
            if (f) BlurBitmap(temp, f->sigma, scissor_enabled ? scissor : Rml::Rectanglei());
        }
        auto* texture = new HostTexture();
        texture->width = page_w;
        texture->height = page_h;
        texture->rgba.resize(temp.px.size());
        for (size_t i = 0; i < temp.px.size(); i++)
        {
            float v = temp.px[i] * 255.0f;
            if (v < 0.0f) v = 0.0f;
            if (v > 255.0f) v = 255.0f;
            texture->rgba[i] = (uint8_t)(v + 0.5f);
        }
        Draw quad{};
        PageQuad(quad);
        quad.translation = { 0.0f, 0.0f };
        quad.transform = Rml::Matrix4f::Identity();
        quad.texture = (Rml::TextureHandle)texture;
        quad.clip = scissor;
        quad.clipped = scissor_enabled;
        quad.stencil_test = mask_armed;
        quad.stencil_ref = (uint8_t)mask_ref;
        quad.owns_texture = true;
        dst.push_back(quad);
        src.clear();
    }

    void PopLayer() override
    {
        if (layer_stack.empty()) return;
        layer_stack.pop_back();
        current_layer = layer_stack.empty() ? 0 : layer_stack.back();
    }

    // ---- clip masks --------------------------------------------------------
    // The stencil mirror of the OpenGL backend's recipe: Set clears the
    // scissored region and writes 1, SetInverse clears to 1 and writes 0,
    // Intersect increments where the mask covers, and every later draw tests
    // against the restored reference. The writes are queued like any other
    // draw so the replay sees them in the order GL would have executed them.
    void EnableClipMask(bool enable) override { mask_armed = enable; }

    void RenderToClipMask(Rml::ClipMaskOperation op, Rml::CompiledGeometryHandle geometry,
                          Rml::Vector2f translation) override
    {
        const auto* g = (const HostGeometry*)geometry;
        Draw d{};
        if (g)
        {
            d.vertices = g->vertices;
            d.indices = g->indices;
        }
        d.translation = translation;
        d.transform = current_transform;
        d.texture = (Rml::TextureHandle)0;
        d.clip = scissor;
        d.clipped = scissor_enabled;
        d.mask_write = true;
        d.mask_op = (int)op;
        layers[current_layer].push_back(d);
        if (op == Rml::ClipMaskOperation::Intersect) mask_ref = mask_ref + 1;
        else mask_ref = 1;
    }

    // ---- filters -----------------------------------------------------------
    // The only filter the stylesheet asks for is the blur inside a box-shadow.
    // Anything else is refused, and RmlUi composites without it -- the same
    // graceful fallback the application's renderer has.
    Rml::CompiledFilterHandle CompileFilter(const Rml::String& name,
                                            const Rml::Dictionary& parameters) override
    {
        if (name == "blur")
            return (Rml::CompiledFilterHandle) new HostFilter{ Rml::Get(parameters, "sigma", 1.0f) };
        std::fprintf(stderr, "rmlui_host: unsupported filter '%s'\n", name.c_str());
        return 0;
    }

    void ReleaseFilter(Rml::CompiledFilterHandle filter) override { delete (HostFilter*)filter; }

    // A transform, as RmlUi hands it over for the element it is drawing.
    //
    // The base-class default for this is a no-op, which silently drops every
    // rotation, scale and skew in a document -- there is no error and no
    // warning, the element is simply drawn where it would have been. The page
    // uses one (`transform: matrix(...)` on the rate row, which leans the three
    // bands into a wedge), so the draw queue carries the matrix and the
    // rasteriser applies it per vertex.
    void SetTransform(const Rml::Matrix4f* transform) override
    {
        current_transform = transform ? *transform : Rml::Matrix4f::Identity();
    }

    void EnableScissorRegion(bool enable) override
    {
        scissor_enabled = enable;
        if (!enable) scissor = Rml::Rectanglei::FromPositionSize({ 0, 0 }, { 100000, 100000 });
    }

    void SetScissorRegion(Rml::Rectanglei region) override { scissor = region; }

    // ---- rasterising -------------------------------------------------------
    int debug_draws = 0, debug_tris = 0;

    void Rasterise(soft::Bitmap& bm)
    {
        page_w = bm.w;
        page_h = bm.h;
        // One stencil buffer for the whole frame's replay, exactly as the GL
        // backend has one stencil attachment for the frame: mask writes from
        // one element are still there when the next element tests against them.
        stencil.assign((size_t)bm.w * bm.h, 0);
        Replay(layers[0], bm);
        layers[0].clear();
    }

    // Replays a queue in submission order: a mask write updates the stencil
    // buffer, a geometry draw tests it if it was armed when it was submitted.
    void Replay(std::vector<Draw>& queue, soft::Bitmap& bm)
    {
        debug_draws += (int)queue.size();
        for (const Draw& d : queue)
        {
            if (d.mask_write)
            {
                RasteriseMask(d, bm);
                continue;
            }
            const HostTexture* tex = (HostTexture*)d.texture;
            debug_tris += (int)(d.indices.size() / 3);
            for (size_t i = 0; i + 2 < d.indices.size(); i += 3)
            {
                const Rml::Vertex& a = d.vertices[d.indices[i + 0]];
                const Rml::Vertex& b = d.vertices[d.indices[i + 1]];
                const Rml::Vertex& c = d.vertices[d.indices[i + 2]];
                SampleTriangle(bm, tex, a, b, c, d.translation, d.transform, d.clip, d.clipped,
                               d.stencil_test ? stencil.data() : nullptr, d.stencil_ref);
            }
            if (d.owns_texture)
                delete (HostTexture*)d.texture;
        }
    }

    // The stencil half of a clip mask: clear the way GL clears (inside the
    // draw's scissor), then let the mask geometry write its value through.
    void RasteriseMask(const Draw& d, soft::Bitmap& bm)
    {
        if (stencil.empty()) return;
        const int cl = d.clipped ? std::max(0, d.clip.Left()) : 0;
        const int ct = d.clipped ? std::max(0, d.clip.Top()) : 0;
        const int cr = d.clipped ? std::min(page_w, d.clip.Right()) : page_w;
        const int cb = d.clipped ? std::min(page_h, d.clip.Bottom()) : page_h;
        if (cr <= cl || cb <= ct) return;
        const int op = d.mask_op;
        const bool clears = (op == (int)Rml::ClipMaskOperation::Set ||
                             op == (int)Rml::ClipMaskOperation::SetInverse);
        if (clears)
        {
            const uint8_t fill = (op == (int)Rml::ClipMaskOperation::SetInverse) ? 1 : 0;
            for (int y = ct; y < cb; y++)
                for (int x = cl; x < cr; x++)
                    stencil[(size_t)y * page_w + x] = fill;
        }
        // Coverage of the mask geometry, written with colour off: the same
        // triangle walk as a normal draw, touching only the stencil.
        const uint8_t write_ref = (op == (int)Rml::ClipMaskOperation::SetInverse) ? 0 : 1;
        for (size_t i = 0; i + 2 < d.indices.size(); i += 3)
        {
            const Rml::Vertex& a = d.vertices[d.indices[i + 0]];
            const Rml::Vertex& b = d.vertices[d.indices[i + 1]];
            const Rml::Vertex& c = d.vertices[d.indices[i + 2]];
            MaskTriangle(bm, a, b, c, d.translation, d.transform, d.clip, d.clipped, op, write_ref);
        }
    }

    // Coverage walk for mask writes: identical placement to SampleTriangle,
    // but the pixel loop only touches the stencil -- GL runs this draw with
    // func ALWAYS, so Set/SetInverse overwrite and Intersect increments.
    void MaskTriangle(soft::Bitmap& bm, const Rml::Vertex& a, const Rml::Vertex& b,
                      const Rml::Vertex& c, Rml::Vector2f tr, const Rml::Matrix4f& tf,
                      Rml::Rectanglei sc, bool scissor_on, int op, uint8_t write_ref)
    {
        auto place = [&](const Rml::Vector2f& p, float& x, float& y) {
            const Rml::Vector4f v = tf * Rml::Vector4f(p.x + tr.x, p.y + tr.y, 0.0f, 1.0f);
            const float w = (v[3] != 0.0f) ? v[3] : 1.0f;
            x = v[0] / w;
            y = v[1] / w;
        };
        float ax, ay, bx, by, cx, cy;
        place(a.position, ax, ay);
        place(b.position, bx, by);
        place(c.position, cx, cy);
        float minx = std::min({ ax, bx, cx }), maxx = std::max({ ax, bx, cx });
        float miny = std::min({ ay, by, cy }), maxy = std::max({ ay, by, cy });
        const int clip_l = scissor_on ? (int)std::ceil((float)sc.Left()) : 0;
        const int clip_t = scissor_on ? (int)std::ceil((float)sc.Top()) : 0;
        const int clip_r = scissor_on ? (int)std::floor((float)sc.Right()) : bm.w;
        const int clip_b = scissor_on ? (int)std::floor((float)sc.Bottom()) : bm.h;
        minx = std::max(minx, 0.0f); miny = std::max(miny, 0.0f);
        maxx = std::min(maxx, (float)bm.w); maxy = std::min(maxy, (float)bm.h);
        if (maxx <= minx || maxy <= miny) return;
        const float area = Edge(ax, ay, bx, by, cx, cy);
        if (std::fabs(area) < 1e-9f) return;
        const float inv = 1.0f / area;
        for (int y = std::max((int)miny, clip_t); y < (int)maxy + 1 && y < bm.h && y < clip_b; y++)
        {
            const float py = (float)y + 0.5f;
            for (int x = std::max((int)minx, clip_l); x < (int)maxx + 1 && x < bm.w && x < clip_r; x++)
            {
                const float px = (float)x + 0.5f;
                const float w0 = Edge(bx, by, cx, cy, px, py) * inv;
                const float w1 = Edge(cx, cy, ax, ay, px, py) * inv;
                const float w2 = Edge(ax, ay, bx, by, px, py) * inv;
                auto edge_included = [&](float w, float x0, float y0, float x1, float y1) {
                    if (w > 1e-6f) return true;
                    if (w < -1e-6f) return false;
                    if (area < 0) { std::swap(x0, x1); std::swap(y0, y1); }
                    return y0 < y1 || (y0 == y1 && x0 < x1);
                };
                if (!edge_included(w0, bx, by, cx, cy) ||
                    !edge_included(w1, cx, cy, ax, ay) ||
                    !edge_included(w2, ax, ay, bx, by)) continue;
                // GL's mask draw runs with func ALWAYS: Set and SetInverse
                // overwrite, Intersect increments whatever is under the mask
                // (clamped, as GL's INCR is). The reference only matters for
                // the draws that test against it afterwards.
                uint8_t& cell = stencil[(size_t)y * page_w + x];
                if (op == (int)Rml::ClipMaskOperation::Intersect)
                {
                    if (cell < 255) cell++;
                }
                else cell = write_ref;
            }
        }
    }

private:
    std::map<Rml::LayerHandle, std::vector<Draw>> layers;
    std::vector<Rml::LayerHandle> layer_stack;
    Rml::LayerHandle current_layer = 0;
    Rml::LayerHandle next_layer = 1;
    Rml::Rectanglei scissor = Rml::Rectanglei::FromPositionSize({ 0, 0 }, { 100000, 100000 });
    Rml::Matrix4f current_transform = Rml::Matrix4f::Identity();
    bool scissor_enabled = false;
    bool mask_armed = false;
    unsigned mask_ref = 1; // restored stencil reference after the last mask op
    std::vector<uint8_t> stencil;
    int page_w = 0, page_h = 0;

    static float Edge(float ax, float ay, float bx, float by, float px, float py)
    {
        return (px - ax) * (by - ay) - (py - ay) * (bx - ax);
    }

    static void SampleTriangle(soft::Bitmap& bm, const HostTexture* tex,
                               const Rml::Vertex& a, const Rml::Vertex& b, const Rml::Vertex& c,
                               Rml::Vector2f tr, const Rml::Matrix4f& tf, Rml::Rectanglei sc,
                               bool scissor_on, const uint8_t* stencil_buf, uint8_t stencil_ref)
    {
        auto channel = [](Rml::ColourbPremultiplied col, int i) { return col[i] / 255.0f; };

        // The element's transform, then the draw's translation -- the order
        // RmlUi's own renderers use. A 2D matrix leaves z and w alone, so the
        // perspective divide below is a no-op for every shape these pages draw.
        auto place = [&](const Rml::Vector2f& p, float& x, float& y) {
            // Vertex plus translation first, then the transform -- the order the
            // OpenGL backend's shader uses (`uTransform * (in_position +
            // uTranslation)`). The matrix is built around the element's own
            // transform-origin, so applying it to a position that has not been
            // translated yet puts the element somewhere else entirely.
            const Rml::Vector4f v = tf * Rml::Vector4f(p.x + tr.x, p.y + tr.y, 0.0f, 1.0f);
            const float w = (v[3] != 0.0f) ? v[3] : 1.0f;
            x = v[0] / w;
            y = v[1] / w;
        };
        float ax, ay, bx, by, cx, cy;
        place(a.position, ax, ay);
        place(b.position, bx, by);
        place(c.position, cx, cy);

        float minx = std::min({ ax, bx, cx }), maxx = std::max({ ax, bx, cx });
        float miny = std::min({ ay, by, cy }), maxy = std::max({ ay, by, cy });
        if (scissor_on)
        {
            minx = std::max(minx, (float)sc.Left());
            miny = std::max(miny, (float)sc.Top());
            maxx = std::min(maxx, (float)sc.Right());
            maxy = std::min(maxy, (float)sc.Bottom());
        }
        // The bounds above only narrow the loop; a pixel still has to be tested
        // against the scissor on its own, because a triangle that straddles the
        // edge of a clipped box has bounds on both sides of it. Without this
        // every `overflow: hidden` in the test host drew straight through its
        // box -- which is why the settings page appeared to spill over the
        // navigation while the same CSS behaves in the real renderer.
        const int clip_l = scissor_on ? (int)std::ceil((float)sc.Left()) : 0;
        const int clip_t = scissor_on ? (int)std::ceil((float)sc.Top()) : 0;
        const int clip_r = scissor_on ? (int)std::floor((float)sc.Right()) : bm.w;
        const int clip_b = scissor_on ? (int)std::floor((float)sc.Bottom()) : bm.h;
        minx = std::max(minx, 0.0f); miny = std::max(miny, 0.0f);
        maxx = std::min(maxx, (float)bm.w); maxy = std::min(maxy, (float)bm.h);
        if (maxx <= minx || maxy <= miny) return;

        const float area = Edge(ax, ay, bx, by, cx, cy);
        if (std::fabs(area) < 1e-9f) return;
        const float inv = 1.0f / area;
        // The barycentric weights are linear in the pixel position, so the UV
        // footprint per pixel is constant across the triangle: enough to pick
        // the mip level the way a GL sampler with LINEAR_MIPMAP_LINEAR would.
        const float dw0_dx = (cy - by) * inv, dw0_dy = (bx - cx) * inv;
        const float dw1_dx = (ay - cy) * inv, dw1_dy = (cx - ax) * inv;
        const float dw2_dx = (by - ay) * inv, dw2_dy = (ax - bx) * inv;
        const float du_dx = a.tex_coord.x * dw0_dx + b.tex_coord.x * dw1_dx + c.tex_coord.x * dw2_dx;
        const float du_dy = a.tex_coord.x * dw0_dy + b.tex_coord.x * dw1_dy + c.tex_coord.x * dw2_dy;
        const float dv_dx = a.tex_coord.y * dw0_dx + b.tex_coord.y * dw1_dx + c.tex_coord.y * dw2_dx;
        const float dv_dy = a.tex_coord.y * dw0_dy + b.tex_coord.y * dw1_dy + c.tex_coord.y * dw2_dy;


        for (int y = std::max((int)miny, clip_t); y < (int)maxy + 1 && y < bm.h && y < clip_b; y++)
        {
            const float py = (float)y + 0.5f;
            for (int x = std::max((int)minx, clip_l); x < (int)maxx + 1 && x < bm.w && x < clip_r; x++)
            {
                const float px = (float)x + 0.5f;
                const float w0 = Edge(bx, by, cx, cy, px, py) * inv;
                const float w1 = Edge(cx, cy, ax, ay, px, py) * inv;
                const float w2 = Edge(ax, ay, bx, by, px, py) * inv;
                auto edge_included = [&](float w, float x0, float y0, float x1, float y1) {
                    if (w > 1e-6f) return true;
                    if (w < -1e-6f) return false;
                    if (area < 0) { std::swap(x0, x1); std::swap(y0, y1); }
                    return y0 < y1 || (y0 == y1 && x0 < x1);
                };
                if (!edge_included(w0, bx, by, cx, cy) ||
                    !edge_included(w1, cx, cy, ax, ay) ||
                    !edge_included(w2, ax, ay, bx, by)) continue;

                // A clip mask armed at submit time tests every pixel, GL's
                // stencil EQUAL against the reference the restore left behind.
                if (stencil_buf && stencil_buf[(size_t)y * bm.w + x] != stencil_ref) continue;

                float r = channel(a.colour, 0) * w0 + channel(b.colour, 0) * w1 + channel(c.colour, 0) * w2;
                float g = channel(a.colour, 1) * w0 + channel(b.colour, 1) * w1 + channel(c.colour, 1) * w2;
                float bl = channel(a.colour, 2) * w0 + channel(b.colour, 2) * w1 + channel(c.colour, 2) * w2;
                float al = channel(a.colour, 3) * w0 + channel(b.colour, 3) * w1 + channel(c.colour, 3) * w2;
                if (al <= 0.0005f) continue;

                if (tex && tex->width > 0)
                {
                    const float u = a.tex_coord.x * w0 + b.tex_coord.x * w1 + c.tex_coord.x * w2;
                    const float v = a.tex_coord.y * w0 + b.tex_coord.y * w1 + c.tex_coord.y * w2;
                    // Trilinear over the mip chain, on the pixel centres: the
                    // icons are baked at 112 px and drawn as small as 14 dp, and
                    // bilinear on level 0 alone samples every eighth texel at
                    // that ratio, which is what made the artwork stair-step.
                    if (tex->mippable && !tex->mips_built)
                        BuildMipChain(*const_cast<HostTexture*>(tex));
                    const int max_level = (int)tex->mips.size();
                    float lod = 0.0f;
                    if (max_level > 0)
                    {
                        const float fu = std::max(std::fabs(du_dx), std::fabs(du_dy)) * (float)tex->width;
                        const float fv = std::max(std::fabs(dv_dx), std::fabs(dv_dy)) * (float)tex->height;
                        lod = std::min(std::log2(std::max(1.0f, std::max(fu, fv))), (float)max_level);
                    }
                    auto sample_level = [&](int L, float uu, float vv, float out[4]) {
                        const int lw = std::max(1, tex->width >> L);
                        const int lh = std::max(1, tex->height >> L);
                        const uint8_t* data = L == 0 ? tex->rgba.data() : tex->mips[L - 1].data();
                        const float su = uu * (float)lw - 0.5f;
                        const float sv = vv * (float)lh - 0.5f;
                        const int x0 = (int)std::floor(su), y0 = (int)std::floor(sv);
                        const float fx = su - (float)x0, fy = sv - (float)y0;
                        const auto texel = [&](int x, int y) -> const uint8_t* {
                            x = std::min(lw - 1, std::max(0, x));
                            y = std::min(lh - 1, std::max(0, y));
                            return &data[((size_t)y * lw + x) * 4];
                        };
                        const uint8_t* t00 = texel(x0, y0);
                        const uint8_t* t10 = texel(x0 + 1, y0);
                        const uint8_t* t01 = texel(x0, y0 + 1);
                        const uint8_t* t11 = texel(x0 + 1, y0 + 1);
                        for (int k = 0; k < 4; ++k)
                        {
                            const float top = t00[k] * (1.0f - fx) + t10[k] * fx;
                            const float bot = t01[k] * (1.0f - fx) + t11[k] * fx;
                            out[k] = top * (1.0f - fy) + bot * fy;
                        }
                    };
                    float tex_c[4] = { 0.0f, 0.0f, 0.0f, 0.0f };
                    if (lod <= 0.0f || tex->mips.empty())
                    {
                        sample_level(0, u, v, tex_c);
                    }
                    else
                    {
                        const int l0 = (int)std::floor(lod);
                        const int l1 = std::min(l0 + 1, max_level);
                        const float f = lod - (float)l0;
                        float c0[4] = { 0, 0, 0, 0 }, c1[4] = { 0, 0, 0, 0 };
                        sample_level(l0, u, v, c0);
                        sample_level(l1, u, v, c1);
                        for (int k = 0; k < 4; ++k) tex_c[k] = c0[k] * (1.0f - f) + c1[k] * f;
                    }
                    // texture is premultiplied too: multiply, then add the vertex colour's alpha
                    r *= tex_c[0] / 255.0f; g *= tex_c[1] / 255.0f; bl *= tex_c[2] / 255.0f;
                    al *= tex_c[3] / 255.0f;
                }
                bm.Blend(x, y, r, g, bl, al);
            }
        }
    }
};

// ---------------------------------------------------------------------------

static void dump_children(Rml::Element* el, int depth)
{
    for (Rml::Element* kid = el->GetFirstChild(); kid; kid = kid->GetNextSibling())
    {
        Rml::Vector2f o = kid->GetAbsoluteOffset(Rml::BoxArea::Border);
        Rml::Vector2f s = kid->GetBox().GetSize(Rml::BoxArea::Border);
        std::printf("%*s<%s#%s.%s> x=%.1f y=%.1f w=%.1f h=%.1f\n", depth * 2, "",
                    kid->GetTagName().c_str(), kid->GetId().c_str(),
                    kid->GetClassNames().c_str(), o.x, o.y, s.x, s.y);
        std::fflush(stdout);
        if (depth < 3) dump_children(kid, depth + 1);
    }
}

int main(int argc, char** argv)
{
    if (argc < 6)
    {
        std::fprintf(stderr, "usage: %s <document.rml> <out.ppm> <width> <height> <font_dir>\n", argv[0]);
        return 2;
    }
    const char* document = argv[1];
    const char* out_path = argv[2];
    const int width = std::atoi(argv[3]);
    const int height = std::atoi(argv[4]);
    const char* font_dir = argv[5];

    // Supersampling for the preview. This harness rasterises one sample per
    // pixel, so a 1x picture shows the stair-steps a GPU's multisampled targets
    // hide: the portal's rings and every rounded corner. FCAE_SSAA=2 (or 3)
    // renders the page at that many samples per pixel and box-filters the
    // picture back down, which is roughly what the application shows once its
    // own layers resolve.
    int ssaa = 1;
    if (const char* value = std::getenv("FCAE_SSAA"))
    {
        ssaa = std::atoi(value);
        if (ssaa < 1) ssaa = 1;
        if (ssaa > 4) ssaa = 4;
    }
    const int sample_w = width * ssaa;
    const int sample_h = height * ssaa;

    HostSystemInterface system_interface;
    HostFileInterface file_interface;
    HostRenderInterface render_interface;
    file_interface.SetFontDir(font_dir);
    {
        // the document's own directory becomes the base for relative urls
        std::string d(document);
        const size_t slash = d.find_last_of('/');
        file_interface.SetBaseDir(slash == std::string::npos ? "." : d.substr(0, slash));
    }

    Rml::SetSystemInterface(&system_interface);
    Rml::SetFileInterface(&file_interface);
    Rml::SetRenderInterface(&render_interface);
    static Rml::FontEngineInterfaceDefault font_engine;
    Rml::SetFontEngineInterface(&font_engine);

    if (!Rml::Initialise())
    {
        std::fprintf(stderr, "Rml::Initialise failed\n");
        return 1;
    }

    // The three families the theme asks for, from the repository's own files.
    // The production window loads the same faces from its embedded copies; the
    // documents carry no @font-face, so without these the host lays out with
    // no font at all and every label silently disappears.
    {
        const auto normal = Rml::Style::FontStyle::Normal;
        const Rml::String text_face =
            std::string(font_dir) + "/../../../src_cpp/imgui/misc/fonts/Roboto-Medium.ttf";
        const Rml::String code_face = std::string(font_dir) + "/../../../src_cpp/fonts/mono/FCAE-Mono.ttf";
        const Rml::String symbols_face = std::string(font_dir) + "/Symbols.ttf";
        if (!Rml::LoadFontFace(text_face, "FCAEText", normal, Rml::Style::FontWeight::Normal, false))
            std::fprintf(stderr, "rmlui_host: FCAEText face missing (%s)\n", text_face.c_str());
        if (!Rml::LoadFontFace(code_face, "FCAECode", normal, Rml::Style::FontWeight::Normal, false))
            std::fprintf(stderr, "rmlui_host: FCAECode face missing (%s)\n", code_face.c_str());
        Rml::LoadFontFace(symbols_face, false);
        // The same face again as the universal fallback, as production does.
        Rml::LoadFontFace(text_face, true, Rml::Style::FontWeight::Normal);
    }

    Rml::Context* context = Rml::CreateContext("main", Rml::Vector2i(sample_w, sample_h));
    if (!context)
    {
        std::fprintf(stderr, "CreateContext failed\n");
        return 1;
    }
    // The context is sized in physical pixels; the ratio puts the document back
    // into the requested dp box, so the layout is identical at any sample count.
    context->SetDensityIndependentPixelRatio((float)ssaa);
    // The snapshot and filter paths need the page's size while RmlUi is still
    // submitting, before the first Rasterise sees a bitmap.
    render_interface.SetPageSize(sample_w, sample_h);

    Rml::ElementDocument* doc = context->LoadDocument(document);
    if (!doc)
    {
        std::fprintf(stderr, "LoadDocument failed: %s\n", document);
        return 1;
    }
    doc->Show();

    // The application sizes #art-img to cover its box in Frame(); this harness
    // does not run Frame(), so it does the same maths here or the picture draws
    // at its natural size in the corner instead of filling the page. The maths
    // is in physical pixels: these are px properties, which the density ratio
    // does not scale, and #art covers the whole supersampled context.
    if (Rml::Element* art = doc->GetElementById("art"))
    {
        if (Rml::Element* img = doc->GetElementById("art-img"))
        {
            const float bw = (float)sample_w, bh = (float)sample_h;
            const float scale = std::max(bw / 1536.0f, bh / 1024.0f);
            const float w = 1536.0f * scale, h = 1024.0f * scale;
            char buf[32];
            std::snprintf(buf, sizeof buf, "%.1fpx", w); img->SetProperty("width", buf);
            std::snprintf(buf, sizeof buf, "%.1fpx", h); img->SetProperty("height", buf);
            std::snprintf(buf, sizeof buf, "%.1fpx", (bw - w) * 0.5f); img->SetProperty("left", buf);
            std::snprintf(buf, sizeof buf, "%.1fpx", (bh - h) * 0.5f); img->SetProperty("top", buf);
        }
    }

    soft::Bitmap bm;
    // RmlUi draws onto a transparent target; the page paints its own background.
    bm.Init(sample_w, sample_h, 0.0f, 0.0f, 0.0f);

    // An optional pointer gesture: --drag x0,y0,x1,y1. Fed through RmlUi's own
    // input path, which is the same one a platform frontend uses, so what the
    // picture shows is what the application does with a real drag -- not a
    // rectangle this harness painted itself.
    float drag[4] = { 0, 0, 0, 0 };
    bool has_drag = false;
    for (int i = 1; i + 1 < argc; i++)
    {
        if (std::strcmp(argv[i], "--drag") != 0) continue;
        if (std::sscanf(argv[i + 1], "%f,%f,%f,%f", &drag[0], &drag[1], &drag[2], &drag[3]) == 4)
            has_drag = true;
    }

    // An optional press: --click x,y. Sent through RmlUi's input path, like the
    // drag, so a state that only exists after a real press -- an open list, a
    // dialog -- can be photographed as the application draws it rather than as
    // a document hand-edited to look that way.
    float click_xy[2] = { 0, 0 };
    bool has_click = false;
    for (int i = 1; i + 1 < argc; i++)
    {
        if (std::strcmp(argv[i], "--click") != 0) continue;
        if (std::sscanf(argv[i + 1], "%f,%f", &click_xy[0], &click_xy[1]) == 2)
            has_click = true;
    }

    // Update -> Render -> rasterise, repeated so layout, font effects and the
    // scroll/nav state settle. Only the last frame is kept.
    for (int i = 0; i < 4; i++)
    {
        bm.Init(sample_w, sample_h, 0.0f, 0.0f, 0.0f);
        context->Update();
        // The application places the dock's selection capsule from the
        // buttons' boxes in Frame(); this harness does not run Frame(), so it
        // mirrors that placement once the first layout exists or the preview
        // would show a dock with no selected tab.
        if (i == 0)
        {
            Rml::Element* capsule = doc->GetElementById("nav-capsule");
            Rml::Element* nav = capsule ? capsule->GetParentNode() : nullptr;
            Rml::Element* selected = nullptr;
            if (nav)
            {
                Rml::ElementList buttons;
                nav->GetElementsByClassName(buttons, "nav-button");
                for (Rml::Element* button : buttons)
                    if (button->IsClassSet("selected")) { selected = button; break; }
            }
            if (capsule && nav && selected)
            {
                const Rml::Vector2f size = selected->GetBox().GetSize(Rml::BoxArea::Border);
                const Rml::Vector2f nav_origin = nav->GetAbsoluteOffset(Rml::BoxArea::Border);
                const Rml::Vector2f button_origin = selected->GetAbsoluteOffset(Rml::BoxArea::Border);
                const Rml::Box& nav_box = nav->GetBox();
                capsule->SetClass("ready", true);
                capsule->SetProperty(Rml::PropertyId::Opacity, Rml::Property(1.0f, Rml::Unit::NUMBER));
                capsule->SetProperty(Rml::PropertyId::Left,
                    Rml::Property(button_origin.x - nav_origin.x - nav_box.GetEdge(Rml::BoxArea::Border, Rml::BoxEdge::Left), Rml::Unit::PX));
                capsule->SetProperty(Rml::PropertyId::Top,
                    Rml::Property(button_origin.y - nav_origin.y - nav_box.GetEdge(Rml::BoxArea::Border, Rml::BoxEdge::Top), Rml::Unit::PX));
                capsule->SetProperty(Rml::PropertyId::Width, Rml::Property(size.x, Rml::Unit::PX));
                capsule->SetProperty(Rml::PropertyId::Height, Rml::Property(size.y, Rml::Unit::PX));
            }
        }
        context->Render();
        render_interface.Rasterise(bm);
    }

    if (has_click)
    {
        context->ProcessMouseMove((int)(click_xy[0] * ssaa), (int)(click_xy[1] * ssaa), 0);
        context->Update();
        context->ProcessMouseButtonDown(0, 0);
        context->ProcessMouseButtonUp(0, 0);
        for (int i = 0; i < 2; i++)
        {
            context->Update();
            context->Render();
        }
        bm.Init(sample_w, sample_h, 0.0f, 0.0f, 0.0f);
        context->Update();
        context->Render();
        render_interface.Rasterise(bm);
    }

    if (has_drag)
    {
        context->ProcessMouseMove((int)(drag[0] * ssaa), (int)(drag[1] * ssaa), 0);
        context->Update();
        context->ProcessMouseButtonDown(0, 0);
        for (int step = 1; step <= 6; step++)
        {
            const float k = (float)step / 6.0f;
            context->ProcessMouseMove((int)((drag[0] + (drag[2] - drag[0]) * k) * ssaa),
                                      (int)((drag[1] + (drag[3] - drag[1]) * k) * ssaa), 0);
            context->Update();
        }
        // Deliberately not released: the frame that is kept still shows the
        // selection, and the release is what copies it.
        bm.Init(sample_w, sample_h, 0.0f, 0.0f, 0.0f);
        context->Update();
        context->Render();
        render_interface.Rasterise(bm);
    }

    // Optional geometry dump for diagnosing layout: FCAE_DUMP_GEOM=id,id,...
    if (const char* dump = std::getenv("FCAE_DUMP_GEOM"))
    {
        std::string list(dump), id;
        size_t pos = 0;
        while (pos <= list.size())
        {
            size_t comma = list.find(',', pos);
            id = list.substr(pos, comma == std::string::npos ? std::string::npos : comma - pos);
            if (!id.empty())
                if (Rml::Element* el = doc->GetElementById(id))
                {
                    Rml::Vector2f off = el->GetAbsoluteOffset(Rml::BoxArea::Border);
                    Rml::Vector2f size = el->GetBox().GetSize(Rml::BoxArea::Border);
                    std::printf("geom %-18s x=%7.1f y=%7.1f w=%7.1f h=%7.1f\n",
                                id.c_str(), off.x, off.y, size.x, size.y);
                    std::printf("  (kids)\n"); std::fflush(stdout);
                    dump_children(el, 1);
                    if (false)
                    {
                    Rml::Element* kid = el->GetFirstChild();
                    int guard = 0;
                    while (kid && guard++ < 12)
                    {
                        Rml::Vector2f ko = kid->GetAbsoluteOffset(Rml::BoxArea::Border);
                        Rml::Vector2f ks = kid->GetBox().GetSize(Rml::BoxArea::Border);
                        std::printf("  kid <%s#%s.%s> x=%.1f y=%.1f w=%.1f h=%.1f\n",
                                    kid->GetTagName().c_str(), kid->GetId().c_str(),
                                    kid->GetClassNames().c_str(), ko.x, ko.y, ks.x, ks.y); std::fflush(stdout);
                        kid = kid->GetNextSibling();
                    }
                    }
                }
            if (comma == std::string::npos) break;
            pos = comma + 1;
        }
    }

    // Box-filter the supersampled picture down to the requested size. RmlUi
    // hands the harness premultiplied colour, and averaging premultiplied
    // samples is the correct filter for it.
    const soft::Bitmap* picture = &bm;
    soft::Bitmap filtered;
    if (ssaa > 1)
    {
        filtered.Init(width, height, 0.0f, 0.0f, 0.0f);
        const float inv = 1.0f / (float)(ssaa * ssaa);
        for (int y = 0; y < height; y++)
            for (int x = 0; x < width; x++)
            {
                float r = 0.0f, g = 0.0f, b = 0.0f, a = 0.0f;
                for (int sy = 0; sy < ssaa; sy++)
                    for (int sx = 0; sx < ssaa; sx++)
                    {
                        const float* src = &bm.px[((size_t)(y * ssaa + sy) * sample_w + (x * ssaa + sx)) * 4];
                        r += src[0]; g += src[1]; b += src[2]; a += src[3];
                    }
                float* dst = &filtered.px[((size_t)y * width + x) * 4];
                dst[0] = r * inv; dst[1] = g * inv; dst[2] = b * inv; dst[3] = a * inv;
            }
        picture = &filtered;
    }

    if (!picture->WritePPMPremultipliedOnBlack(out_path))
    {
        std::fprintf(stderr, "failed to write %s\n", out_path);
        return 1;
    }
    std::printf("wrote %s (%dx%d) draws=%d tris=%d\n", out_path, width, height,
                render_interface.debug_draws, render_interface.debug_tris);

    Rml::RemoveContext("main");
    Rml::Shutdown();
    return 0;
}
