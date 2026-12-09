#pragma once
// Shared CPU-side asset decoding for all RmlUi graphics APIs. The window/device
// is owned by the platform host; each backend uploads these premultiplied pixels
// to its own API's texture type. Animated sponsor slots remain backend-owned.
#include "fcae_logo.h"
#include "fcae_ui/rml/fcae_icons.h"
#include "fcae.h"
#include "ui_render.h"
#include "mountain_png.h"
#include <cstdint>
#include <string>
#include <vector>

namespace fcae_rml_assets {
struct Image { int width=0, height=0; std::vector<unsigned char> pixels; };
inline bool load(const std::string& source, Image& out) {
    const uint8_t* rgba=nullptr; int w=0,h=0; uint64_t generation=0;
    if (source.find("fcae://logo") != std::string::npos) { rgba=fcae_logo::kRgba; w=h=fcae_logo::kSize; }
    struct Named { const char* path; const unsigned char* pixels; };
    static const Named icons[]={
        {"fcae://icon/nav-logs",fcae_icons::kNavLogs}, {"fcae://icon/nav-home",fcae_icons::kNavHome},
        {"fcae://icon/nav-settings",fcae_icons::kNavSettings}, {"fcae://icon/help",fcae_icons::kHelp},
        {"fcae://icon/close",fcae_icons::kClose}, {"fcae://icon/chevron-down",fcae_icons::kChevronDown},
        {"fcae://icon/chevron-up",fcae_icons::kChevronUp}, {"fcae://icon/shield",fcae_icons::kShield},
        {"fcae://icon/refresh",fcae_icons::kRefresh}, {"fcae://icon/update",fcae_icons::kUpdate},
        {"fcae://icon/sound-on",fcae_icons::kSoundOn}, {"fcae://icon/sound-off",fcae_icons::kSoundOff}
    };
    for (const auto& icon: icons) if (source.find(icon.path)!=std::string::npos) {
        rgba=icon.pixels; w=h=fcae_icons::kSize; break;
    }
    if (source.find("fcae://background/custom-")!=std::string::npos &&
        !ui_background_custom_pixels(rgba,w,h,generation)) return false;
    if (source.find("fcae://firefox-captcha-")!=std::string::npos &&
        !ui_firefox_captcha_pixels(rgba,w,h,generation)) return false;
    if (source.size()>=12 && source.compare(source.size()-12,12,"mountain.png")==0) {
        uint32_t width=0,height=0;
        const auto count=fcae_decode_png_rgba(kMountainPng,kMountainPngSize,nullptr,0,&width,&height);
        if (!count || count>32u*1024*1024 || !width || !height || uint64_t(width)*height*4!=count) return false;
        out.pixels.resize(count); uint32_t actual_w=0,actual_h=0;
        if (fcae_decode_png_rgba(kMountainPng,kMountainPngSize,out.pixels.data(),count,&actual_w,&actual_h)!=count || actual_w!=width || actual_h!=height) return false;
        w=int(width); h=int(height);
    } else {
        if (!rgba || w<=0 || h<=0 || w>16384 || h>16384 || uint64_t(w)*h*4>32u*1024*1024) return false;
        out.pixels.assign(rgba,rgba+size_t(w)*h*4);
    }
    for(size_t i=0;i<out.pixels.size();i+=4)
        for(int c=0;c<3;++c) out.pixels[i+c]=static_cast<unsigned char>((unsigned(out.pixels[i+c])*out.pixels[i+3]+127)/255);
    out.width=w; out.height=h; return true;
}
}
