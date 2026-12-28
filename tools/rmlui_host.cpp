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

#include "rmlui_host_render.h"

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
