#pragma once
// RmlUi page documents and theme, compiled into the executable.
//
// The build generates fcae_rmlui_documents_embedded.h from the files beside
// this one (home.rml, logs.rml, settings.rml, fcae_theme.rcss) and the host
// file interface serves them from memory. A release is therefore the
// executable alone: there is no fcae_ui folder to copy beside it, stage in an
// app bundle or package in an archive.
//
// The generated header supplies one fcae_rml_doc_<name>_hex() function per
// file, each returning a null-terminated list of hex chunks in the same shape
// as the embedded fonts (ui_cjk_font_data.h).
#include "fcae_rmlui_documents_embedded.h"

#include <cstddef>
#include <cstring>
#include <string>
#include <vector>

namespace fcae_rmlui_documents {

inline std::vector<unsigned char> Decode(const char* const* chunks) {
    std::vector<unsigned char> data;
    auto nibble = [](char c) -> unsigned { return c <= '9' ? unsigned(c - '0') : unsigned(c - 'a' + 10); };
    for (auto chunk = chunks; *chunk; ++chunk) {
        const char* hex = *chunk;
        const size_t n = std::strlen(hex) / 2, start = data.size();
        data.resize(start + n);
        for (size_t i = 0; i < n; ++i)
            data[start + i] = (unsigned char)((nibble(hex[2 * i]) << 4) | nibble(hex[2 * i + 1]));
    }
    return data;
}

struct Entry {
    const char* name;
    const char* const* (*chunks)();
};

inline const Entry kEntries[] = {
    {"home.rml", &fcae_rml_doc_home_rml_hex},
    {"logs.rml", &fcae_rml_doc_logs_rml_hex},
    {"settings.rml", &fcae_rml_doc_settings_rml_hex},
    {"fcae_theme.rcss", &fcae_rml_doc_fcae_theme_rcss_hex},
};

// The decoded bytes for the named document, or nullptr when the name is not
// one of the compiled-in files (the caller then falls back to the disk).
// Only the base name is compared: RmlUi asks for "<folder>/home.rml" and the
// stylesheet link arrives as ".../fcae_theme.rcss".
inline const std::vector<unsigned char>* Find(const std::string& path) {
    const size_t slash = path.find_last_of("/\\");
    const std::string name = slash == std::string::npos ? path : path.substr(slash + 1);
    constexpr size_t count = sizeof(kEntries) / sizeof(kEntries[0]);
    static std::vector<unsigned char> cache[count];
    static bool ready[count] = {};
    for (size_t i = 0; i < count; ++i) {
        if (name != kEntries[i].name) continue;
        if (!ready[i]) {
            cache[i] = Decode(kEntries[i].chunks());
            ready[i] = true;
        }
        return &cache[i];
    }
    return nullptr;
}

} // namespace fcae_rmlui_documents
