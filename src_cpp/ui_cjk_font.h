#pragma once
#include "ui_cjk_font_data.h"
#include <vector>
#include <cstring>
inline std::vector<unsigned char> ui_decode_font(const char* const* chunks) {
    std::vector<unsigned char> data;
    auto nibble=[](char c)->unsigned { return c <= '9' ? unsigned(c-'0') : unsigned(c-'a'+10); };
    for (auto chunk=chunks; *chunk; ++chunk) {
        const char* hex=*chunk;
        const size_t n=std::strlen(hex)/2, start=data.size(); data.resize(start+n);
        for (size_t i=0; i<n; ++i) data[start+i]=(unsigned char)((nibble(hex[2*i])<<4)|nibble(hex[2*i+1]));
    }
    return data;
}
// Both renderers borrow these decoded buffers for their process-long lifetime.
inline const std::vector<unsigned char>& ui_cjk_font() { static const auto data=ui_decode_font(fcae_cjk_hex()); return data; }
inline const std::vector<unsigned char>& ui_korean_font() { static const auto data=ui_decode_font(fcae_korean_hex()); return data; }
inline const std::vector<unsigned char>& ui_hebrew_font() { static const auto data=ui_decode_font(fcae_hebrew_hex()); return data; }
inline const std::vector<unsigned char>& ui_scripts_font() { static const auto data=ui_decode_font(fcae_scripts_hex()); return data; }
inline const std::vector<unsigned char>& ui_emoji_font() { static const auto data=ui_decode_font(fcae_emoji_hex()); return data; }
inline const std::vector<unsigned char>& ui_shaping_font() { static const auto data=ui_decode_font(fcae_shaping_hex()); return data; }
