#pragma once
#include "ui_cjk_font_data.h"
#include <vector>
#include <cstring>
inline std::vector<unsigned char> ui_decode_font(const char* const* chunks) {
    // Measure first and allocate exactly once. Growing a multi-megabyte face
    // chunk by chunk left the vector's capacity up to twice its size, which is
    // megabytes of unused heap for every embedded face.
    size_t total = 0;
    for (auto chunk=chunks; *chunk; ++chunk) total += std::strlen(*chunk)/2;
    std::vector<unsigned char> data(total);
    auto nibble=[](char c)->unsigned { return c <= '9' ? unsigned(c-'0') : unsigned(c-'a'+10); };
    size_t out = 0;
    for (auto chunk=chunks; *chunk; ++chunk) {
        const char* hex=*chunk;
        const size_t n=std::strlen(hex)/2;
        for (size_t i=0; i<n; ++i) data[out+i]=(unsigned char)((nibble(hex[2*i])<<4)|nibble(hex[2*i+1]));
        out += n;
    }
    return data;
}
// These decoded buffers live for the process lifetime.
inline const std::vector<unsigned char>& ui_cjk_font() { static const auto data=ui_decode_font(fcae_cjk_hex()); return data; }
inline const std::vector<unsigned char>& ui_korean_font() { static const auto data=ui_decode_font(fcae_korean_hex()); return data; }
inline const std::vector<unsigned char>& ui_hebrew_font() { static const auto data=ui_decode_font(fcae_hebrew_hex()); return data; }
inline const std::vector<unsigned char>& ui_scripts_font() { static const auto data=ui_decode_font(fcae_scripts_hex()); return data; }
inline const std::vector<unsigned char>& ui_emoji_font() { static const auto data=ui_decode_font(fcae_emoji_hex()); return data; }
inline const std::vector<unsigned char>& ui_shaping_font() { static const auto data=ui_decode_font(fcae_shaping_hex()); return data; }
