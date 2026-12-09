#pragma once
// RmlUi's default font engine draws code points in logical order. Reuse the
// same lightweight Persian/Arabic visual-order algorithm as the ImGui UI and
// the same embedded Vazirmatn face for the presentation-form fallback glyphs.
// The DOM retains logical text, but RmlUi's native editor and selection logic
// still use logical offsets and do not map the visual RTL caret/selection.
// Production builds resolve UAX #9 isolates with SheenBidi and apply HarfBuzz
// positioning to supported script runs. Native editor pointer placement and
// selection painting still require cluster-aware layout integration.
#include "Core/FontEngineDefault/FontEngineInterfaceDefault.h"
#include "ui_bidi.h"
#include "ui_font_ttf.h"
#include <ft2build.h>
#include FT_FREETYPE_H
#include <bitset>
#include <string>
#include <cmath>
#include <utility>
#include <RmlUi/Core/Mesh.h>

namespace fcae_rmlui_bidi {
inline const std::bitset<0x3b0>& Forms() {
    static const auto forms = [] {
        std::bitset<0x3b0> available;
        FT_Library library = nullptr; FT_Face face = nullptr;
        if (FT_Init_FreeType(&library) == 0) {
            if (FT_New_Memory_Face(library, kUiFontArabicTtf, kUiFontArabicTtfSize, 0, &face) == 0) {
                for (char32_t c=0xfb50; c<0xff00; ++c)
                    if (FT_Get_Char_Index(face, c)) available.set(c-0xfb50);
                FT_Done_Face(face);
            }
            FT_Done_FreeType(library);
        }
        return available;
    }();
    return forms;
}
inline std::string Visual(Rml::StringView text) {
    if (text.empty()) return {};
    const char* b=text.begin(); const char* e=b+text.size();
    if (!UiBidi::has_rtl(b,e) && !UiBidi::has_flag(b,e) && !UiBidi::has_emoji_sequence(b,e) && !UiBidi::has_shaping_script(b,e)) return std::string(b,e);
    std::string visual;
    UiBidi::to_visual(b,e,visual,[](char32_t c) {
        return c>=0xfb50 && c<0xff00 && Forms().test(c-0xfb50);
    });
    return visual;
}
class FontEngine final : public Rml::FontEngineInterfaceDefault {
    // Layout one visual line into OpenType-positioned glyphs and ordinary
    // segments. Leave ordinary segments intact so FreeType kerning survives.
    template<class Emit>
    float PositionedLine(Rml::FontFaceHandle h,Rml::StringView text,
                         const Rml::TextShapingContext& context,Emit emit) {
        std::vector<UiBidi::Char> chars;std::vector<int> order;
        const int base=UiBidi::paragraph(text.begin(),text.begin()+text.size(),chars,[](char32_t c){
            return c>=0xfb50 && c<0xff00 && Forms().test(c-0xfb50);
        });
        UiBidi::visual_order(chars,0,(int)chars.size(),base,order);
        const float size=(float)FontEngineInterfaceDefault::GetFontMetrics(h).size;
        float pen=0;
        for(size_t i=0;i<order.size();) {
            const auto& c=chars[(size_t)order[i]];
            if(!c.code) {++i;continue;}
            std::string run;
            if(c.positioned) {
                UiBidi::append_utf8(run,(c.level&1)?UiBidi::mirrored(c.code):c.code);
                emit(run,pen+c.x_offset*size,-c.y_offset*size);
                pen+=c.x_advance*size+context.letter_spacing;
                ++i;
            } else {
                while(i<order.size()) {
                    const auto& ordinary=chars[(size_t)order[i]];
                    if(ordinary.positioned) break;
                    if(ordinary.code) UiBidi::append_utf8(run,(ordinary.level&1)?UiBidi::mirrored(ordinary.code):ordinary.code);
                    ++i;
                }
                if(!run.empty()) {
                    emit(run,pen,0);
                    pen+=(float)FontEngineInterfaceDefault::GetStringWidth(h,run,context,Rml::Character::Null);
                }
            }
        }
        return pen;
    }
public:
    int GetStringWidth(Rml::FontFaceHandle h, Rml::StringView text,
                       const Rml::TextShapingContext& context, Rml::Character prior) override {
        if (text.empty() || (!UiBidi::has_rtl(text.begin(),text.begin()+text.size()) && !UiBidi::has_flag(text.begin(),text.begin()+text.size()) && !UiBidi::has_emoji_sequence(text.begin(),text.begin()+text.size()) && !UiBidi::has_shaping_script(text.begin(),text.begin()+text.size())))
            return FontEngineInterfaceDefault::GetStringWidth(h,text,context,prior);
        if (UiBidi::has_shaping_script(text.begin(),text.begin()+text.size())) {
            float width=PositionedLine(h,text,context,[](const std::string&,float,float){});
            return (int)std::lround(std::max(0.0f,width));
        }
        const auto visual=Visual(text);
        return FontEngineInterfaceDefault::GetStringWidth(h,visual,context,Rml::Character::Null);
    }
    int GenerateString(Rml::RenderManager& rm, Rml::FontFaceHandle h, Rml::FontEffectsHandle effects,
                       Rml::StringView text, Rml::Vector2f position, Rml::ColourbPremultiplied color,
                       float opacity, const Rml::TextShapingContext& context, Rml::TexturedMeshList& meshes) override {
        if (text.empty() || (!UiBidi::has_rtl(text.begin(),text.begin()+text.size()) && !UiBidi::has_flag(text.begin(),text.begin()+text.size()) && !UiBidi::has_emoji_sequence(text.begin(),text.begin()+text.size()) && !UiBidi::has_shaping_script(text.begin(),text.begin()+text.size())))
            return FontEngineInterfaceDefault::GenerateString(rm,h,effects,text,position,color,opacity,context,meshes);
        const auto visual=Visual(text);
        if (UiBidi::has_shaping_script(text.begin(),text.begin()+text.size())) {
            // Populate all glyphs before creating any geometry; this prevents
            // later lazy atlas additions from invalidating earlier textures.
            FontEngineInterfaceDefault::GetStringWidth(h,visual,context,Rml::Character::Null);
            meshes.clear();
            const float width=PositionedLine(h,text,context,[&](const std::string& run,float x,float y) {
                Rml::TexturedMeshList part;
                FontEngineInterfaceDefault::GenerateString(rm,h,effects,run,{position.x+x,position.y+y},color,opacity,context,part);
                // All glyphs share the same prewarmed layer configuration.
                // Append per layer/texture to retain font-effect paint order
                // and avoid a draw call per glyph.
                if (meshes.size()<part.size()) meshes.resize(part.size());
                for(size_t i=0;i<part.size();++i) {
                    auto& dst=meshes[i];auto& src=part[i];
                    dst.texture=src.texture;
                    const int base=(int)dst.mesh.vertices.size();
                    dst.mesh.vertices.insert(dst.mesh.vertices.end(),src.mesh.vertices.begin(),src.mesh.vertices.end());
                    for(int index:src.mesh.indices) dst.mesh.indices.push_back(base+index);
                }
            });
            return (int)std::lround(std::max(0.0f,width));
        }
        return FontEngineInterfaceDefault::GenerateString(rm,h,effects,visual,position,color,opacity,context,meshes);
    }
};
}
