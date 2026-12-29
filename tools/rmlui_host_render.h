#pragma once
// Shared software render interface for the FCAE RmlUi tools. Extracted verbatim
// from rmlui_host.cpp so the offline renderer and the representative preview
// (which drives the real fcae_rmlui host) rasterise identically.
#include "RmlUi/Core.h"
#include "soft_render.h"
#include "png_load.h"
#include "fcae_logo.h"
#include "fcae_ui/rml/fcae_icons.h"
#include "fcae_ui/rml/fcae_portal.h"

#include <algorithm>
#include <cmath>
#include <cstdint>
#include <cstdio>
#include <map>
#include <string>
#include <vector>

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
                { "fcae://icon/check-dark", fcae_icons::kCheckDark },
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

    // Gaussian blur over the premultiplied bitmap, restricted to the
    // composition's scissor: the shadow's region is a fraction of the page,
    // and the backdrop filter's region is its own rectangle. Three box passes
    // approximate the Gaussian (each box of radius R carries variance
    // R(R+1) ~ sigma^2/3), and prefix sums make every pass O(1) per pixel so
    // a full-console blur costs the same as a small box-shadow blur.
    void BlurBitmap(soft::Bitmap& bm, float sigma, Rml::Rectanglei region) const
    {
        if (sigma < 0.5f || bm.w <= 0 || bm.h <= 0) return;
        int l = 0, t = 0, r = bm.w, b = bm.h;
        if (region.Valid() && region.Width() > 0 && region.Height() > 0)
        {
            l = std::max(0, region.Left());
            t = std::max(0, region.Top());
            r = std::min(bm.w, region.Right());
            b = std::min(bm.h, region.Bottom());
        }
        if (r <= l || b <= t) return;
        int radius = (int)std::lround(0.5f * (std::sqrt(1.0f + (4.0f / 3.0f) * sigma * sigma) - 1.0f));
        if (radius < 1) radius = 1;
        const int rw = r - l, rh = b - t;
        const size_t cells = (size_t)rw * rh;
        std::vector<float> tmp(cells * 4), tmp2(cells * 4);
        std::vector<float> prefix((size_t)std::max(rw, rh) * 4 + 4);
        auto horizontal = [&](const std::vector<float>& src, const soft::Bitmap* bitmap,
                              int src_cols, int src_col0, std::vector<float>& dst) {
            for (int y = 0; y < rh; ++y)
            {
                float* pfx = prefix.data();
                for (int c = 0; c < 4; ++c) pfx[c] = 0.0f;
                for (int x = 0; x < src_cols; ++x)
                {
                    if (bitmap)
                    {
                        const float* s = &bitmap->px[((size_t)(t + y) * bm.w + (src_col0 + x)) * 4];
                        for (int c = 0; c < 4; ++c)
                            pfx[(size_t)(x + 1) * 4 + c] = pfx[(size_t)x * 4 + c] + s[c];
                    }
                    else
                    {
                        const float* s = &src[((size_t)y * src_cols + x) * 4];
                        for (int c = 0; c < 4; ++c)
                            pfx[(size_t)(x + 1) * 4 + c] = pfx[(size_t)x * 4 + c] + s[c];
                    }
                }
                for (int x = 0; x < rw; ++x)
                {
                    const int x0 = std::max(0, x - radius);
                    const int x1 = std::min(src_cols - 1, x + radius);
                    const float inv = 1.0f / (float)(x1 - x0 + 1);
                    float* d = &dst[((size_t)y * rw + x) * 4];
                    for (int c = 0; c < 4; ++c)
                        d[c] = (pfx[(size_t)(x1 + 1) * 4 + c] - pfx[(size_t)x0 * 4 + c]) * inv;
                }
            }
        };
        auto vertical = [&](const std::vector<float>& src, std::vector<float>& dst) {
            for (int x = 0; x < rw; ++x)
            {
                float* pfx = prefix.data();
                for (int c = 0; c < 4; ++c) pfx[c] = 0.0f;
                for (int y = 0; y < rh; ++y)
                {
                    const float* s = &src[((size_t)y * rw + x) * 4];
                    for (int c = 0; c < 4; ++c)
                        pfx[(size_t)(y + 1) * 4 + c] = pfx[(size_t)y * 4 + c] + s[c];
                }
                for (int y = 0; y < rh; ++y)
                {
                    const int y0 = std::max(0, y - radius);
                    const int y1 = std::min(rh - 1, y + radius);
                    const float inv = 1.0f / (float)(y1 - y0 + 1);
                    float* d = &dst[((size_t)y * rw + x) * 4];
                    for (int c = 0; c < 4; ++c)
                        d[c] = (pfx[(size_t)(y1 + 1) * 4 + c] - pfx[(size_t)y0 * 4 + c]) * inv;
                }
            }
        };
        // H, V, H: the first pass reads the bitmap columns inside the region,
        // the last writes the region back. The kernel window clamps to the
        // region, so no stale pixels outside it are ever sampled.
        horizontal(tmp, &bm, rw, l, tmp);
        vertical(tmp, tmp2);
        std::vector<float> result(cells * 4);
        horizontal(tmp2, nullptr, rw, 0, result);
        for (int y = 0; y < rh; ++y)
            for (int x = 0; x < rw; ++x)
                for (int c = 0; c < 4; ++c)
                    bm.px[((size_t)(t + y) * bm.w + (l + x)) * 4 + c] = result[((size_t)y * rw + x) * 4 + c];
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
        // Compositing reads the source layer; it does not consume it. A
        // backdrop filter composites the shared backdrop layer into a
        // temporary one before the filtered result comes back, so clearing the
        // source here would erase the page's own background.
        if (filters.empty())
        {
            if (&src == &dst) return;
            for (const Draw& draw : src)
            {
                Draw copy = draw;
                if (copy.owns_texture)
                {
                    // A filter result carried over by an unfiltered composite
                    // is drawn under the render state in force now -- the
                    // border-box scissor and rounded clip mask of the element
                    // it belongs to -- not the wider input scissor the filter
                    // ran in. Without this the blurred backdrop spills past
                    // its rounded corners over neighbouring content.
                    copy.clip = scissor;
                    copy.clipped = scissor_enabled;
                    copy.stencil_test = mask_armed;
                    copy.stencil_ref = (uint8_t)mask_ref;
                }
                dst.push_back(std::move(copy));
            }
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
        // Only the composition's scissor region is ever read by the blur, and
        // RmlUi already extends that region by the filter's ink overflow, so
        // rasterising the source there instead of over the whole page keeps a
        // backdrop filter the price of its own rectangle.
        const bool saved_replay_clip = replay_clip_on;
        const Rml::Rectanglei saved_clip = replay_clip;
        replay_clip_on = scissor_enabled;
        replay_clip = scissor;
        Replay(src, temp);
        replay_clip_on = saved_replay_clip;
        replay_clip = saved_clip;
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
        frame_textures.push_back(texture);
        dst.push_back(quad);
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
        for (HostTexture* texture : frame_textures) delete texture;
        frame_textures.clear();
        next_layer = 1;
    }

    // Replays a queue in submission order: a mask write updates the stencil
    // buffer, a geometry draw tests it if it was armed when it was submitted.
    // The same queue can be replayed more than once in a frame (a backdrop
    // filter reads the shared backdrop layer), so filter textures live until
    // the frame is rasterised instead of being freed by the first replay.
    void Replay(std::vector<Draw>& queue, soft::Bitmap& bm)
    {
        debug_draws += (int)queue.size();
        for (const Draw& d : queue)
        {
            Rml::Rectanglei clip = d.clip;
            bool clipped = d.clipped;
            if (replay_clip_on)
            {
                clip = clipped ? clip.Intersect(replay_clip) : replay_clip;
                clipped = true;
            }
            if (d.mask_write)
            {
                RasteriseMask(d, bm, clip, clipped);
                continue;
            }
            const HostTexture* tex = (HostTexture*)d.texture;
            debug_tris += (int)(d.indices.size() / 3);
            for (size_t i = 0; i + 2 < d.indices.size(); i += 3)
            {
                const Rml::Vertex& a = d.vertices[d.indices[i + 0]];
                const Rml::Vertex& b = d.vertices[d.indices[i + 1]];
                const Rml::Vertex& c = d.vertices[d.indices[i + 2]];
                SampleTriangle(bm, tex, a, b, c, d.translation, d.transform, clip, clipped,
                               d.stencil_test ? stencil.data() : nullptr, d.stencil_ref);
            }
        }
    }

    // The stencil half of a clip mask: clear the way GL clears (inside the
    // draw's scissor), then let the mask geometry write its value through.
    void RasteriseMask(const Draw& d, soft::Bitmap& bm, const Rml::Rectanglei& clip, bool clipped)
    {
        if (stencil.empty()) return;
        const int cl = clipped ? std::max(0, clip.Left()) : 0;
        const int ct = clipped ? std::max(0, clip.Top()) : 0;
        const int cr = clipped ? std::min(page_w, clip.Right()) : page_w;
        const int cb = clipped ? std::min(page_h, clip.Bottom()) : page_h;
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
            MaskTriangle(bm, a, b, c, d.translation, d.transform, clip, clipped, op, write_ref);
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
    std::vector<HostTexture*> frame_textures; // filter results, freed per frame
    bool replay_clip_on = false;
    Rml::Rectanglei replay_clip;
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
