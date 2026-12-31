#pragma once
#include "ui_cjk_font_data.h"
#include <array>
#include <cstring>
#include <vector>
inline std::vector<unsigned char> ui_decode_font(const char* const* chunks) {
    // Measure first and allocate exactly once. Growing a multi-megabyte face
    // chunk by chunk left the vector's capacity up to twice its size, which is
    // megabytes of unused heap for every embedded face.
    size_t total = 0;
    for (auto chunk=chunks; *chunk; ++chunk) total += std::strlen(*chunk)>>1;
    std::vector<unsigned char> data(total);
    // The bundled faces are ~30 MB of hex on the startup path (the UI adds its
    // fonts before the first frame). A 256-entry table turns the nibble branch
    // into two loads and keeps the loop close to memory speed; the faces are
    // pure hex produced by the build, so lowercase digits cover them.
    static const std::array<unsigned char, 256> nibble = [] {
        std::array<unsigned char, 256> table{};
        for (unsigned c = '0'; c <= '9'; ++c) table[c] = (unsigned char)(c - '0');
        for (unsigned c = 'a'; c <= 'f'; ++c) table[c] = (unsigned char)(c - 'a' + 10);
        for (unsigned c = 'A'; c <= 'F'; ++c) table[c] = (unsigned char)(c - 'A' + 10);
        return table;
    }();
    size_t out = 0;
    for (auto chunk=chunks; *chunk; ++chunk) {
        const char* hex=*chunk;
        const size_t n=std::strlen(hex)>>1;
        const unsigned char* p = reinterpret_cast<const unsigned char*>(hex);
        unsigned char* o = data.data() + out;
        for (size_t i=0; i<n; ++i)
            o[i]=(unsigned char)((nibble[p[2*i]]<<4)|nibble[p[2*i+1]]);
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
