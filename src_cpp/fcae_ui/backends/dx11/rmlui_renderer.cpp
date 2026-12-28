// Direct3D 11 adapter for FCAE's RmlUi assets. The RmlUi upstream backend
// handles geometry, transforms, scissoring and layers; this adapter resolves
// FCAE's embedded and dynamic images without a second renderer.
#include "fcae_ui/rml/fcae_rmlui_host.h"
#include "fcae_ui/backends/rmlui_assets.h"
#if defined(FCAE_RMLUI_DX11)
#include <RmlUi/Core.h>
#include "RmlUi_Renderer_DX11.h"
#include "fcae_logo.h"
#include "fcae_ui/rml/fcae_icons.h"
#include "fcae.h"
#include "ui_render.h"
#include "mountain_png.h"
#include <algorithm>
#include <memory>
#include <vector>

namespace {
ID3D11Device* device = nullptr; // borrowed; window owns device and target
ID3D11RenderTargetView* target = nullptr;
class FcaeRenderer : public RenderInterface_DX11 {
public:
    explicit FcaeRenderer(ID3D11Device* d) : RenderInterface_DX11(d) {}
    ~FcaeRenderer() override { for (auto& s : sponsor) if (s.view) RenderInterface_DX11::ReleaseTexture(s.view); }
    struct Slot { Rml::TextureHandle view=0; int w=0,h=0; uint64_t generation=0; unsigned opacity=0; } sponsor[2];
    void SponsorFrame(int i, const uint8_t* rgba, int w, int h, uint64_t generation, unsigned opacity) {
        if(i<0 || i>1 || !rgba || w<=0 || h<=0 || w>16384 || h>16384) return;
        auto& s=sponsor[i]; if(s.view && s.w==w && s.h==h && s.generation==generation && s.opacity==opacity) return;
        std::vector<Rml::byte> pixels(rgba,rgba+size_t(w)*h*4);
        for(size_t j=0;j<pixels.size();j+=4) {
            const unsigned alpha=(unsigned(pixels[j+3])*std::min(opacity,100u)+50)/100;
            for(int c=0;c<3;++c) pixels[j+c]=Rml::byte((pixels[j+c]*alpha+127)/255);
            pixels[j+3]=Rml::byte(alpha);
        }
        auto updated=GenerateTextureInternal({pixels.data(),pixels.size()},{w,h},true);
        if (!updated) return;
        if(s.view) RenderInterface_DX11::ReleaseTexture(s.view);
        s={updated,w,h,generation,opacity};
    }
    Rml::TextureHandle LoadTexture(Rml::Vector2i& dims, const Rml::String& source) override {
        if (source.find("fcae://sponsor/")!=Rml::String::npos) {
            const int i=source.find("background")!=Rml::String::npos ? 1 : 0;
            auto& s=sponsor[i]; dims={std::max(1,s.w),std::max(1,s.h)};
            return reinterpret_cast<Rml::TextureHandle>(&s);
        }
        fcae_rml_assets::Image image;
        if (!fcae_rml_assets::load(source, image)) { return RenderInterface_DX11::LoadTexture(dims,source); }
        dims={image.width,image.height};
        return GenerateTextureInternal({image.pixels.data(),image.pixels.size()},dims,true);
    }
    void RenderGeometry(Rml::CompiledGeometryHandle geometry, Rml::Vector2f translation, Rml::TextureHandle texture) override {
        for(auto& s:sponsor) if(texture==reinterpret_cast<Rml::TextureHandle>(&s)) { texture=s.view; break; }
        RenderInterface_DX11::RenderGeometry(geometry,translation,texture);
    }
    void ReleaseTexture(Rml::TextureHandle handle) override {
        for(auto& s:sponsor) if(handle==reinterpret_cast<Rml::TextureHandle>(&s)) return;
        RenderInterface_DX11::ReleaseTexture(handle);
    }
};
std::unique_ptr<FcaeRenderer> renderer;
}
namespace fcae_rmlui {
void RendererSetD3DDevice(ID3D11Device* d) { device=d; }
void RendererSetD3DTarget(ID3D11RenderTargetView* view) { target=view; }
Rml::RenderInterface* Renderer() { return renderer.get(); }
bool RendererInitialise(int w,int h) {
    if(!device) return false;
    // The upstream renderer immediately dereferences ID3D11Device1. Reject an
    // older or lost device here so the host can fall back to ImGui safely.
    ID3D11Device1* device1=nullptr;
    if (FAILED(device->QueryInterface(__uuidof(ID3D11Device1),reinterpret_cast<void**>(&device1))) || !device1) return false;
    device1->Release();
    renderer=std::make_unique<FcaeRenderer>(device);
    if (!renderer->IsValid()) { renderer.reset(); return false; }
    renderer->SetViewport(w,h); return true;
}
void RendererShutdown() { renderer.reset(); target=nullptr; }
void RendererBeginFrame(int w,int h) { if(renderer) { renderer->SetViewport(w,h); renderer->BeginFrame(); } }
void RendererEndFrame() { if(renderer && target) renderer->EndFrame(target); }
void RendererSetPixelScale(float) {}
void RendererSponsorFrame(int slot,const uint8_t* pixels,int w,int h,uint64_t generation,uint8_t opacity) { if(renderer) renderer->SponsorFrame(slot,pixels,w,h,generation,opacity); }
}
#endif
