#pragma once
// Shared CPU-side asset decoding for all RmlUi graphics APIs. The window/device
// is owned by the platform host; each backend uploads these premultiplied pixels
// to its own API's texture type. Animated sponsor slots remain backend-owned.
#include "fcae_logo.h"
#include "fcae_ui/rml/fcae_icons.h"
#include "fcae_ui/rml/fcae_portal.h"
#include "fcae.h"
#include "ui_render.h"
#include "mountain_png.h"
#include <algorithm>
#include <cstdint>
#include <cstdio>
#include <cmath>
#include <string>
#include <vector>

namespace fcae_rml_assets {
struct Image { int width=0, height=0; std::vector<unsigned char> pixels; };

// Generate the octagonal action faces from vector-like geometry instead of
// shipping four raster files. The edge mask, bevel, shadow, and state colors
// are all computed here at load time; the render backends upload the result
// through their normal texture path.
inline bool make_hex_face(const std::string& source, Image& out) {
    struct Color { float r, g, b; };
    Color face{}, shadow{}, highlight{};
    if (source.find("fcae://generated/hex-go") != std::string::npos) {
        face={62,196,118}; shadow={30,96,58}; highlight={151,242,184};
    } else if (source.find("fcae://generated/hex-danger") != std::string::npos) {
        face={226,74,74}; shadow={116,34,34}; highlight={255,155,149};
    } else if (source.find("fcae://generated/hex-start") != std::string::npos) {
        face={58,143,224}; shadow={29,70,111}; highlight={155,208,255};
    } else if (source.find("fcae://generated/hex-stop") != std::string::npos) {
        face={240,166,60}; shadow={114,73,24}; highlight={255,218,144};
    } else return false;

    constexpr int size=400;
    struct Point { float x,y; };
    constexpr Point polygon[8]={{80,2},{320,2},{398,80},{398,320},{320,398},{80,398},{2,320},{2,80}};
    out.width=size; out.height=size;
    out.pixels.assign(size_t(size)*size*4,0);
    auto clamp01=[](float v){ return std::max(0.f,std::min(1.f,v)); };
    for(int y=0;y<size;++y) for(int x=0;x<size;++x) {
        const float px=x+0.5f, py=y+0.5f;
        bool inside=true; float min_d2=1.0e20f; int near_edge=0;
        for(int e=0;e<8;++e) {
            const Point a=polygon[e], b=polygon[(e+1)&7];
            const float vx=b.x-a.x, vy=b.y-a.y, wx=px-a.x, wy=py-a.y;
            if(vx*wy-vy*wx < 0) inside=false;
            const float denom=vx*vx+vy*vy;
            const float t=clamp01((wx*vx+wy*vy)/denom);
            const float dx=px-(a.x+t*vx), dy=py-(a.y+t*vy);
            const float d2=dx*dx+dy*dy;
            if(d2<min_d2){min_d2=d2;near_edge=e;}
        }
        const float dist=(inside?1.f:-1.f)*std::sqrt(min_d2);
        float alpha=clamp01(dist+0.5f);
        Color c=shadow;
        if(dist>=0.f) {
            const float t=float(y)/float(size-1);
            const float light=0.90f+0.13f*std::sin(3.14159265f*t);
            c={face.r*light,face.g*light,face.b*light};
            if(dist<7.f) {
                const bool light_edge=(near_edge==0 || near_edge==1 || near_edge==4 || near_edge==5 || near_edge==6 || near_edge==7);
                const float bevel=1.f-clamp01(dist/7.f);
                const float amount=bevel*(light_edge?0.82f:0.36f);
                const Color rim=light_edge?highlight:shadow;
                c={c.r*(1-amount)+rim.r*amount,c.g*(1-amount)+rim.g*amount,c.b*(1-amount)+rim.b*amount};
            }
        } else {
            alpha*=clamp01((dist+6.f)/6.f)*0.48f;
        }
        const size_t i=(size_t(y)*size+x)*4;
        out.pixels[i+0]=static_cast<unsigned char>(std::clamp(c.r,0.f,255.f)+0.5f);
        out.pixels[i+1]=static_cast<unsigned char>(std::clamp(c.g,0.f,255.f)+0.5f);
        out.pixels[i+2]=static_cast<unsigned char>(std::clamp(c.b,0.f,255.f)+0.5f);
        out.pixels[i+3]=static_cast<unsigned char>(alpha*255.f+0.5f);
    }
    return true;
}

// Aurora Orbit's background glows and vignette, generated instead of shipped:
// the design draws them as radial gradients (lib.js:576-591 -- alpha, then
// alpha*0.45, then 0; vignette 0 -> .253 -> .46 of #02060E). RmlUi's 6.3
// radial-gradient decorator needs the compiled-shader path, which the GL3
// backend here does not implement, so the same curve is baked to a small RGBA
// texture at load time -- one 256px texture per glow, smooth under bilinear
// magnification, and drawn with the ordinary image decorator.
inline bool make_radial_asset(const std::string& source, Image& out) {
    if (source.find("fcae://generated/aurora-") == std::string::npos &&
        source.find("fcae://generated/vignette") == std::string::npos)
        return false;
    constexpr int size = 256;
    out.width = size; out.height = size;
    out.pixels.assign(size_t(size) * size * 4, 0);
    const bool vignette = source.find("fcae://generated/vignette") != std::string::npos;
    float cr = 0, cg = 0, cb = 0, peak = 0;
    if (!vignette) {
        if (source.find("aurora-cyan") != std::string::npos) { cr=34; cg=211; cb=238; peak=0.48f; }
        else if (source.find("aurora-blue") != std::string::npos) { cr=59; cg=130; cb=246; peak=0.40f; }
        else if (source.find("aurora-violet") != std::string::npos) { cr=139; cg=92; cb=246; peak=0.21f; }
        else return false;
    }
    for (int y = 0; y < size; ++y) for (int x = 0; x < size; ++x) {
        float nr = 0, ng = 0, nb = 0, alpha = 0;
        if (vignette) {
            // lib.js:587-591: centre (0.5, 0.45), outer (1.05, 1.15).
            const float dx = ((x + 0.5f) / size - 0.5f) / 0.55f;
            const float dy = ((y + 0.5f) / size - 0.45f) / 0.70f;
            const float d = std::sqrt(dx * dx + dy * dy);
            if (d < 0.5f) alpha = 0.253f * (d / 0.5f);
            else if (d < 1.0f) alpha = 0.253f + (0.46f - 0.253f) * ((d - 0.5f) / 0.5f);
            else alpha = 0.46f;
            nr = 2; ng = 6; nb = 14;
        } else {
            // lib.js:578-580: centre (0.5, 0.5) to outer (1, 1) -- corner reach.
            const float dx = (x + 0.5f) / size - 0.5f;
            const float dy = (y + 0.5f) / size - 0.5f;
            const float d = std::min(1.0f, std::sqrt(dx * dx + dy * dy) / 0.70710678f);
            if (d < 0.5f) alpha = peak * (1.0f - 0.55f * (d / 0.5f));
            else alpha = peak * 0.45f * (1.0f - (d - 0.5f) / 0.5f);
            nr = cr; ng = cg; nb = cb;
        }
        const size_t i = (size_t(y) * size + x) * 4;
        out.pixels[i + 0] = static_cast<unsigned char>(nr + 0.5f);
        out.pixels[i + 1] = static_cast<unsigned char>(ng + 0.5f);
        out.pixels[i + 2] = static_cast<unsigned char>(nb + 0.5f);
        out.pixels[i + 3] = static_cast<unsigned char>(alpha * 255.0f + 0.5f);
    }
    return true;
}

inline bool load(const std::string& source, Image& out) {
    if (make_hex_face(source,out) || make_radial_asset(source,out)) {
        for(size_t i=0;i<out.pixels.size();i+=4)
            for(int c=0;c<3;++c) out.pixels[i+c]=static_cast<unsigned char>((unsigned(out.pixels[i+c])*out.pixels[i+3]+127)/255);
        return true;
    }
    const uint8_t* rgba=nullptr; int w=0,h=0; uint64_t generation=0;
    if (source.find("fcae://logo") != std::string::npos) { rgba=fcae_logo::kRgba; w=h=fcae_logo::kSize; }
    struct Named { const char* path; const unsigned char* pixels; };
    static const Named icons[]={
        {"fcae://icon/nav-logs",fcae_icons::kNavLogs}, {"fcae://icon/nav-home",fcae_icons::kNavHome},
        {"fcae://icon/nav-settings",fcae_icons::kNavSettings}, {"fcae://icon/help",fcae_icons::kHelp},
        {"fcae://icon/close",fcae_icons::kClose}, {"fcae://icon/chevron-down",fcae_icons::kChevronDown},
        {"fcae://icon/chevron-up",fcae_icons::kChevronUp}, {"fcae://icon/shield",fcae_icons::kShield},
        {"fcae://icon/refresh",fcae_icons::kRefresh}, {"fcae://icon/update",fcae_icons::kUpdate},
        {"fcae://icon/sound-on",fcae_icons::kSoundOn}, {"fcae://icon/sound-off",fcae_icons::kSoundOff},
        {"fcae://icon/power",fcae_icons::kPower}, {"fcae://icon/route",fcae_icons::kRoute},
        {"fcae://icon/arrow-right",fcae_icons::kArrowRight}, {"fcae://icon/pulse",fcae_icons::kPulse},
        {"fcae://icon/link",fcae_icons::kLink}, {"fcae://icon/globe",fcae_icons::kGlobe},
        {"fcae://icon/desktop",fcae_icons::kDesktop}, {"fcae://icon/pin",fcae_icons::kPin},
        {"fcae://icon/caret-right",fcae_icons::kCaretRight}, {"fcae://icon/search",fcae_icons::kSearch},
        {"fcae://icon/copy",fcae_icons::kCopy}, {"fcae://icon/cursor",fcae_icons::kCursor},
        {"fcae://icon/warning",fcae_icons::kWarning}, {"fcae://icon/cpu",fcae_icons::kCpu},
        {"fcae://icon/stack",fcae_icons::kStack}, {"fcae://icon/lightning",fcae_icons::kLightning},
        {"fcae://icon/sliders",fcae_icons::kSliders}, {"fcae://icon/tree",fcae_icons::kTree},
        {"fcae://icon/moon",fcae_icons::kMoon}, {"fcae://icon/sun",fcae_icons::kSun},
        {"fcae://icon/plus",fcae_icons::kPlus}, {"fcae://icon/check",fcae_icons::kCheck},
        {"fcae://icon/check-dark",fcae_icons::kCheckDark},
        {"fcae://icon/terminal",fcae_icons::kTerminal}, {"fcae://icon/trash",fcae_icons::kTrash}, {"fcae://icon/palette",fcae_icons::kPalette},
        {"fcae://icon/wrench",fcae_icons::kWrench}, {"fcae://icon/shield-check",fcae_icons::kShieldCheck},
        {"fcae://icon/star",fcae_icons::kStar}, {"fcae://icon/lock",fcae_icons::kLock},
        {"fcae://icon/clock",fcae_icons::kClock}, {"fcae://icon/square",fcae_icons::kSquare},
        {"fcae://icon/bell",fcae_icons::kBell}, {"fcae://icon/sparkles",fcae_icons::kSparkles},
        {"fcae://icon/download",fcae_icons::kDownload}, {"fcae://icon/upload",fcae_icons::kUpload}
    };
    for (const auto& icon: icons) if (source.find(icon.path)!=std::string::npos) {
        rgba=icon.pixels; w=h=fcae_icons::kSize; break;
    }
    if (source.find("fcae://icon/chart")!=std::string::npos) {
        rgba=fcae_icons::kChart; w=fcae_icons::kChartW; h=fcae_icons::kChartH;
    } else if (source.find("fcae://orb/disc")!=std::string::npos) {
        rgba=fcae_icons::kOrbDisc; w=fcae_icons::kOrbDiscW; h=fcae_icons::kOrbDiscH;
    } else if (source.find("fcae://portal/")!=std::string::npos) {
        if (source.find("glow-idle")!=std::string::npos) { rgba=fcae_portal::kGlowIdle; w=fcae_portal::kGlowIdleW; h=fcae_portal::kGlowIdleH; }
        else if (source.find("glow-busy")!=std::string::npos) { rgba=fcae_portal::kGlowBusy; w=fcae_portal::kGlowBusyW; h=fcae_portal::kGlowBusyH; }
        else if (source.find("glow-connected")!=std::string::npos) { rgba=fcae_portal::kGlowConnected; w=fcae_portal::kGlowConnectedW; h=fcae_portal::kGlowConnectedH; }
        else if (source.find("disc-idle")!=std::string::npos) { rgba=fcae_portal::kDiscIdle; w=fcae_portal::kDiscIdleW; h=fcae_portal::kDiscIdleH; }
        else if (source.find("disc-busy")!=std::string::npos) { rgba=fcae_portal::kDiscBusy; w=fcae_portal::kDiscBusyW; h=fcae_portal::kDiscBusyH; }
        else if (source.find("disc-connected")!=std::string::npos) { rgba=fcae_portal::kDiscConnected; w=fcae_portal::kDiscConnectedW; h=fcae_portal::kDiscConnectedH; }
        else if (source.find("rings-dashed")!=std::string::npos) { rgba=fcae_portal::kRingsDashed; w=fcae_portal::kRingsDashedW; h=fcae_portal::kRingsDashedH; }
        else if (source.find("aura2-idle")!=std::string::npos) { rgba=fcae_portal::kAura2Idle; w=fcae_portal::kAura2IdleW; h=fcae_portal::kAura2IdleH; }
        else if (source.find("aura2-busy")!=std::string::npos) { rgba=fcae_portal::kAura2Busy; w=fcae_portal::kAura2BusyW; h=fcae_portal::kAura2BusyH; }
        else if (source.find("aura2-connected")!=std::string::npos) { rgba=fcae_portal::kAura2Connected; w=fcae_portal::kAura2ConnectedW; h=fcae_portal::kAura2ConnectedH; }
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
    } else if (source.size()>4 && source.compare(source.size()-4,4,".png")==0 &&
               source.find("fcae://")==std::string::npos) {
        // User-selected raster backgrounds are loaded from disk with the same PNG
        // reader as the built-in mountain background.
        std::FILE* file=std::fopen(source.c_str(),"rb");
        if (!file) return false;
        std::fseek(file,0,SEEK_END);
        const long end=std::ftell(file);
        std::fseek(file,0,SEEK_SET);
        std::vector<unsigned char> bytes(size_t(end>0?end:0));
        const size_t read=bytes.empty()?0:std::fread(bytes.data(),1,bytes.size(),file);
        std::fclose(file);
        if (!read) return false;
        uint32_t width=0,height=0;
        const auto count=fcae_decode_png_rgba(bytes.data(),uint32_t(bytes.size()),nullptr,0,&width,&height);
        if (!count || count>32u*1024*1024 || !width || !height || uint64_t(width)*height*4!=count) return false;
        out.pixels.resize(count);
        uint32_t actual_w=0,actual_h=0;
        if (fcae_decode_png_rgba(bytes.data(),uint32_t(bytes.size()),out.pixels.data(),uint32_t(count),&actual_w,&actual_h)!=count ||
            actual_w!=width || actual_h!=height) return false;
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
