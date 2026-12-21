#pragma once
// Right-to-left text: Persian, Arabic and the other languages of that script.
//
// Dear ImGui draws a string one code point after another, left to right, each
// with the glyph the font has for it. Arabic script needs two things first:
//
//   * Shaping. A letter is drawn differently joined to the letter before it,
//     to the one after it, to both or to neither. Unicode's joining rules say
//     which, and the form is taken from the presentation forms a font carries
//     (U+FB50-FDFF, U+FE70-FEFF): ordinary code points, which ImGui can draw.
//     Lam followed by alef becomes their ligature.
//   * Order. The letters run right to left, around the numbers and the Latin
//     words among them, which keep running left to right. That is the Unicode
//     bidirectional algorithm (UAX #9). Production builds use SheenBidi for
//     paragraph levels, including embeddings and isolates. The small fallback
//     remains available for standalone tools that do not link the library.
//
// What comes out is a string in the order of its glyphs across the line, which
// ImGui draws as it is. A shaping engine would do more -- kerning, marks set
// on their letters, the letters Unicode gave no presentation form (some of
// Kurdish, Pashto and Urdu stay unjoined here) -- at the price of a text
// renderer of our own in place of ImGui's.
//
// Nothing in this file knows ImGui: ui_text_input.h puts it to use.

#include "fonts/emoji/flag_map.h"
#include "fonts/emoji/sequence_map.h"
#include <algorithm>
#include <cstring>
#include <string>
#include <utility>
#include <vector>
#if defined(FCAE_USE_SHEENBIDI)
#include <SheenBidi/SheenBidi.h>
#endif
#if defined(FCAE_USE_HARFBUZZ)
#include "ui_cjk_font.h"
#include <hb.h>
#include <hb-ot.h>
#endif

namespace UiBidi {

/// The character at `p`, which moves past it. A byte that starts no complete
/// sequence reads as U+FFFD, one byte long.
inline char32_t next_char(const char*& p, const char* end) {
    const unsigned char lead = (unsigned char)*p;
    if (lead < 0x80) { ++p; return lead; }
    int more;
    char32_t c;
    if (lead >= 0xC2 && lead < 0xE0) { more = 1; c = lead & 0x1Fu; }
    else if (lead >= 0xE0 && lead < 0xF0) { more = 2; c = lead & 0x0Fu; }
    else if (lead >= 0xF0 && lead < 0xF5) { more = 3; c = lead & 0x07u; }
    else { ++p; return 0xFFFD; }
    if (end - p <= more) { ++p; return 0xFFFD; }
    for (int i = 1; i <= more; ++i) {
        const unsigned char tail = (unsigned char)p[i];
        if ((tail & 0xC0) != 0x80) { ++p; return 0xFFFD; }
        c = (c << 6) | (tail & 0x3Fu);
    }
    p += more + 1;
    return c;
}

inline void append_utf8(std::string& out, char32_t c) {
    if (c < 0x80) out += (char)c;
    else if (c < 0x800) { out += (char)(0xC0 | (c >> 6)); out += (char)(0x80 | (c & 0x3F)); }
    else if (c < 0x10000) {
        out += (char)(0xE0 | (c >> 12)); out += (char)(0x80 | ((c >> 6) & 0x3F)); out += (char)(0x80 | (c & 0x3F));
    } else {
        out += (char)(0xF0 | (c >> 18)); out += (char)(0x80 | ((c >> 12) & 0x3F));
        out += (char)(0x80 | ((c >> 6) & 0x3F)); out += (char)(0x80 | (c & 0x3F));
    }
}

/// Whether `c` continues the character before it when text is deleted: a
/// combining mark, a variation selector, an emoji modifier or a tag. A
/// deletion removes a character whole -- a letter with its marks, an emoji
/// with its tone and presentation -- never only its last code point, which
/// is what a code-point-at-a-time editor leaves behind.
inline bool grapheme_joins(char32_t c) {
    if (c >= 0x1F3FB && c <= 0x1F3FF) return true; // Emoji skin tones.
    if (c >= 0xE0020 && c <= 0xE007F) return true; // Tag characters.
    if (c >= 0xE0100 && c <= 0xE01EF) return true; // Variation selectors.
    if (c == 0x200C || c == 0x200D) return true;   // ZWNJ and ZWJ.
    static constexpr char32_t kJoin[][2] = {
        {0x0300, 0x036F}, {0x0483, 0x0489}, {0x0591, 0x05BD}, {0x05BF, 0x05BF}, {0x05C1, 0x05C2},
        {0x05C4, 0x05C7}, {0x0610, 0x061A}, {0x064B, 0x065F}, {0x0670, 0x0670}, {0x06D6, 0x06DC},
        {0x06DF, 0x06E4}, {0x06E7, 0x06E8}, {0x06EA, 0x06ED}, {0x0711, 0x0711}, {0x0730, 0x074A},
        {0x07A6, 0x07B0}, {0x07EB, 0x07F3}, {0x0816, 0x0819}, {0x081B, 0x0823}, {0x0825, 0x0827},
        {0x0829, 0x082D}, {0x0859, 0x085B}, {0x0898, 0x089F}, {0x08CA, 0x0902}, {0x093A, 0x093A},
        {0x093C, 0x093C}, {0x0941, 0x0948}, {0x094D, 0x094D}, {0x0951, 0x0957}, {0x0962, 0x0963},
        {0x0981, 0x0981}, {0x09BC, 0x09BC}, {0x09C1, 0x09C4}, {0x09CD, 0x09CD}, {0x09E2, 0x09E3},
        {0x0A01, 0x0A02}, {0x0A3C, 0x0A3C}, {0x0A41, 0x0A42}, {0x0A47, 0x0A48}, {0x0A4B, 0x0A4D},
        {0x0A51, 0x0A51}, {0x0A70, 0x0A71}, {0x0A75, 0x0A75}, {0x0A81, 0x0A82}, {0x0ABC, 0x0ABC},
        {0x0AC1, 0x0AC5}, {0x0AC7, 0x0AC8}, {0x0ACD, 0x0ACD}, {0x0AE2, 0x0AE3}, {0x0B01, 0x0B01},
        {0x0B3C, 0x0B3C}, {0x0B3F, 0x0B3F}, {0x0B41, 0x0B44}, {0x0B4D, 0x0B4D}, {0x0B56, 0x0B56},
        {0x0B62, 0x0B63}, {0x0B82, 0x0B82}, {0x0BC0, 0x0BC0}, {0x0BCD, 0x0BCD}, {0x0C00, 0x0C00},
        {0x0C3E, 0x0C40}, {0x0C46, 0x0C48}, {0x0C4A, 0x0C4D}, {0x0C55, 0x0C56}, {0x0C62, 0x0C63},
        {0x0C81, 0x0C81}, {0x0CBC, 0x0CBC}, {0x0CBF, 0x0CBF}, {0x0CC6, 0x0CC6}, {0x0CCC, 0x0CCD},
        {0x0CE2, 0x0CE3}, {0x0D01, 0x0D01}, {0x0D41, 0x0D44}, {0x0D4D, 0x0D4D}, {0x0D62, 0x0D63},
        {0x0DCA, 0x0DCA}, {0x0DD2, 0x0DD4}, {0x0DD6, 0x0DD6}, {0x0E31, 0x0E31}, {0x0E34, 0x0E3A},
        {0x0E47, 0x0E4E}, {0x0EB1, 0x0EB1}, {0x0EB4, 0x0EB9}, {0x0EBB, 0x0EBC}, {0x0EC8, 0x0ECE},
        {0x0F18, 0x0F19}, {0x0F35, 0x0F35}, {0x0F37, 0x0F37}, {0x0F39, 0x0F39}, {0x0F71, 0x0F7E},
        {0x0F80, 0x0F84}, {0x0F86, 0x0F87}, {0x0F8D, 0x0F97}, {0x0F99, 0x0FBC}, {0x0FC6, 0x0FC6},
        {0x102D, 0x1030}, {0x1032, 0x1037}, {0x1039, 0x103A}, {0x103D, 0x103E}, {0x1058, 0x1059},
        {0x105E, 0x1060}, {0x1071, 0x1074}, {0x1082, 0x1082}, {0x1085, 0x1086}, {0x108D, 0x108D},
        {0x109D, 0x109D}, {0x1712, 0x1714}, {0x1732, 0x1734}, {0x1752, 0x1753}, {0x1772, 0x1773},
        {0x17B4, 0x17B5}, {0x17B7, 0x17BD}, {0x17C6, 0x17C6}, {0x17C9, 0x17D3}, {0x17DD, 0x17DD},
        {0x180B, 0x180D}, {0x18A9, 0x18A9}, {0x1920, 0x1922}, {0x1927, 0x1928}, {0x1932, 0x1932},
        {0x1939, 0x193B}, {0x1A17, 0x1A18}, {0x1A1B, 0x1A1B}, {0x1A56, 0x1A56}, {0x1A58, 0x1A5E},
        {0x1A60, 0x1A60}, {0x1A62, 0x1A62}, {0x1A65, 0x1A6C}, {0x1A73, 0x1A7C}, {0x1A7F, 0x1A7F},
        {0x1B00, 0x1B03}, {0x1B34, 0x1B34}, {0x1B36, 0x1B3A}, {0x1B3C, 0x1B3C}, {0x1B42, 0x1B42},
        {0x1B6B, 0x1B73}, {0x1B80, 0x1B81}, {0x1BA2, 0x1BA5}, {0x1BA8, 0x1BA9}, {0x1BAB, 0x1BAB},
        {0x1BE6, 0x1BE6}, {0x1BE8, 0x1BE9}, {0x1BED, 0x1BED}, {0x1BEF, 0x1BF1}, {0x1C2C, 0x1C33},
        {0x1C36, 0x1C37}, {0x1CD0, 0x1CD2}, {0x1CD4, 0x1CE0}, {0x1CE2, 0x1CE8}, {0x1CED, 0x1CED},
        {0x1CF4, 0x1CF4}, {0x1CF8, 0x1CF9}, {0x1DC0, 0x1DF5}, {0x1DFC, 0x1DFF}, {0x20D0, 0x20F0},
        {0x2CEF, 0x2CF1}, {0x2D7F, 0x2D7F}, {0x2DE0, 0x2DFF}, {0x302A, 0x302D}, {0x3099, 0x309A},
        {0xA66F, 0xA672}, {0xA674, 0xA67D}, {0xA69E, 0xA69F}, {0xA6F0, 0xA6F1}, {0xA802, 0xA802},
        {0xA806, 0xA806}, {0xA80B, 0xA80B}, {0xA825, 0xA826}, {0xA8C4, 0xA8C4}, {0xA8E0, 0xA8F1},
        {0xA926, 0xA92D}, {0xA947, 0xA951}, {0xA980, 0xA982}, {0xA9B3, 0xA9B3}, {0xA9B6, 0xA9B9},
        {0xA9BC, 0xA9BC}, {0xA9E5, 0xA9E5}, {0xAA29, 0xAA2E}, {0xAA31, 0xAA32}, {0xAA35, 0xAA36},
        {0xAA43, 0xAA43}, {0xAA4C, 0xAA4C}, {0xAA7C, 0xAA7C}, {0xAAB0, 0xAAB0}, {0xAAB2, 0xAAB4},
        {0xAAB7, 0xAAB8}, {0xAABE, 0xAABF}, {0xAAC1, 0xAAC1}, {0xAAEC, 0xAAED}, {0xAAF6, 0xAAF6},
        {0xABE5, 0xABE5}, {0xABE8, 0xABE8}, {0xABED, 0xABED}, {0xFB1E, 0xFB1E}, {0xFE00, 0xFE0F},
        {0xFE20, 0xFE2F}, {0x101FD, 0x101FD}, {0x102E0, 0x102E0}, {0x10376, 0x1037A}, {0x10A01, 0x10A03},
        {0x10A05, 0x10A06}, {0x10A0C, 0x10A0F}, {0x10A38, 0x10A3A}, {0x10A3F, 0x10A3F}, {0x10AE5, 0x10AE6},
        {0x11001, 0x11001}, {0x11038, 0x11046}, {0x11070, 0x11070}, {0x11073, 0x11074}, {0x110B3, 0x110B6},
        {0x110B9, 0x110BA}, {0x11100, 0x11102}, {0x11127, 0x1112B}, {0x1112D, 0x11134}, {0x11173, 0x11173},
        {0x11180, 0x11181}, {0x111B6, 0x111BE}, {0x111CA, 0x111CC}, {0x1122F, 0x11231}, {0x11234, 0x11234},
        {0x11236, 0x11237}, {0x112DF, 0x112DF}, {0x112E3, 0x112EA}, {0x11300, 0x11301}, {0x1133C, 0x1133C},
        {0x11340, 0x11340}, {0x11366, 0x1136C}, {0x11370, 0x11374}, {0x11438, 0x1143F}, {0x11442, 0x11444},
        {0x11446, 0x11446}, {0x114B3, 0x114B8}, {0x114BA, 0x114BA}, {0x114BF, 0x114C0}, {0x114C2, 0x114C3},
        {0x115B2, 0x115B5}, {0x115BC, 0x115BD}, {0x115BF, 0x115C0}, {0x115DC, 0x115DD}, {0x11633, 0x1163A},
        {0x1163D, 0x1163D}, {0x1163F, 0x11640}, {0x116AB, 0x116AB}, {0x116AD, 0x116AD}, {0x116B0, 0x116B5},
        {0x116B7, 0x116B7}, {0x1171D, 0x1171F}, {0x11722, 0x11725}, {0x11727, 0x1172B}, {0x16AF0, 0x16AF4},
        {0x16B30, 0x16B36}, {0x16F4F, 0x16F4F}, {0x16F8F, 0x16F92}, {0x16FE0, 0x16FE0}, {0x1BC9D, 0x1BC9E},
        {0x1BCA0, 0x1BCA3}, {0x1D167, 0x1D169}, {0x1D173, 0x1D182}, {0x1D185, 0x1D18B}, {0x1D1AA, 0x1D1AD},
        {0x1D242, 0x1D244}, {0x1DA00, 0x1DA36}, {0x1DA3B, 0x1DA6C}, {0x1DA75, 0x1DA75}, {0x1DA84, 0x1DA84},
        {0x1DA9B, 0x1DA9F}, {0x1DAA1, 0x1DAAF}, {0x1E8D0, 0x1E8D6},
    };
    for (const auto& range : kJoin)
        if (c >= range[0] && c <= range[1]) return true;
    return false;
}

/// Whether `c` can stand in an emoji sequence joined by a ZWJ (UAX #29's
/// Extended_Pictographic, kept to the blocks emoji are drawn from).
inline bool grapheme_pictographic(char32_t c) {
    if (c >= 0x1F000 && c <= 0x1FAFF) return true;
    if (c >= 0x2600 && c <= 0x27BF) return true;
    return c == 0x00A9 || c == 0x00AE || c == 0x203C || c == 0x2049 || c == 0x2122 || c == 0x2139 ||
           (c >= 0x2194 && c <= 0x2199) || c == 0x21A9 || c == 0x21AA ||
           (c >= 0x231A && c <= 0x231B) || c == 0x2328 || c == 0x23CF ||
           (c >= 0x23E9 && c <= 0x23F3) || (c >= 0x23F8 && c <= 0x23FA) ||
           c == 0x24C2 || (c >= 0x25AA && c <= 0x25AB) || c == 0x25B6 || c == 0x25C0 ||
           (c >= 0x25FB && c <= 0x25FE) || c == 0x2934 || c == 0x2935 ||
           c == 0x3030 || c == 0x303D || c == 0x3297 || c == 0x3299;
}

inline bool grapheme_regional(char32_t c) { return c >= 0x1F1E6 && c <= 0x1F1FF; }

/// The byte range one Backspace (`forward` false) or Delete at byte offset
/// `caret` removes: the whole character the caret touches -- an emoji with
/// its selectors, tones, joiner parts and flag pair, a letter with its
/// marks -- where a code-point-at-a-time editor removes only the last code
/// point and leaves the rest of the character behind. Returns false when
/// one code point is already the whole range, so plain text is untouched.
inline bool grapheme_delete_range(const char* begin, const char* end, int caret, bool forward,
                                  int& from, int& to) {
    if (begin >= end) return false;
    caret = std::clamp(caret, 0, (int)(end - begin));
    std::vector<char32_t> code;
    std::vector<int> start;
    for (const char* p = begin; p < end;) {
        start.push_back((int)(p - begin));
        code.push_back(next_char(p, end));
    }
    const int count = (int)code.size();
    if (count == 0) return false;
    const auto stop = [&](int i) { return i + 1 < count ? start[(size_t)i + 1] : (int)(end - begin); };
    int at = 0;
    while (at < count && stop(at) <= caret) ++at; // First character ending after the caret.
    int target;
    if (forward) {
        if (at >= count) return false;
        target = at;
    } else {
        if (caret == 0) return false;
        target = (at < count && start[(size_t)at] < caret) ? at : at - 1;
        if (target < 0) return false;
    }
    int first = target, last = target;
    while (first > 0 && grapheme_joins(code[(size_t)first])) --first;
    // A joined emoji reaches back over its joiner to the pictograph before
    // it, and over that one's joiner in turn for chained sequences.
    while (first >= 2 && code[(size_t)first - 1] == 0x200D) {
        int base = first - 2;
        while (base > 0 && grapheme_joins(code[(size_t)base]) && code[(size_t)base] != 0x200D) --base;
        if (!grapheme_pictographic(code[(size_t)base])) break;
        first = base;
    }
    if (grapheme_regional(code[(size_t)first])) {
        int run = first;
        while (run > 0 && grapheme_regional(code[(size_t)run - 1])) --run;
        if ((first - run) % 2 == 1) --first; // The second half of a flag pair.
    }
    bool grew = true;
    while (grew) {
        grew = false;
        while (last + 1 < count && grapheme_joins(code[(size_t)last + 1])) { ++last; grew = true; }
        if (code[(size_t)last] == 0x200D && last + 1 < count &&
            grapheme_pictographic(code[(size_t)last + 1])) { ++last; grew = true; }
        if (grapheme_regional(code[(size_t)last])) {
            int run = last;
            while (run > 0 && grapheme_regional(code[(size_t)run - 1])) --run;
            if ((last - run) % 2 == 0 && last + 1 < count && grapheme_regional(code[(size_t)last + 1])) {
                ++last; grew = true;
            }
        }
    }
    from = start[(size_t)first];
    to = stop(last);
    return from != start[(size_t)target] || to != stop(target);
}

// A flag's regional-indicator pair is one visual glyph in the shared font.
// This maps only known pairs; the original UTF-8 remains in all data/editors.
inline char32_t flag_glyph(char32_t a, char32_t b) {
    constexpr char32_t first=0x1F1E6;
    if(a<first || a>=first+26 || b<first || b>=first+26) return 0;
    const unsigned index=(unsigned)(a-first)*26+(unsigned)(b-first);
    return kFcaeFlagPairs[index] ? (char32_t)(0xE000+index) : 0;
}
inline bool has_flag(const char* p, const char* end) {
    while (p<end) {
        const char32_t c=next_char(p,end);
        if(p<end && c>=0x1F1E6 && c<0x1F200) {
            const char* q=p; if(flag_glyph(c,next_char(q,end))) return true;
        }
    }
    return false;
}

// Longest complete emoji ligature in the bundled Noto Emoji GSUB table. A
// variation selector is presentation-only and may appear after components.
// The returned endpoint is a byte offset into the original logical UTF-8.
inline char32_t emoji_sequence(const char* begin, const char* end, const char** matched_end) {
    const FcaeEmojiNode* node = &kFcaeEmojiTrie[0];
    const char* p=begin; const char* best=begin; char32_t glyph=0;
    while (p<end) {
        const char* after=p; const char32_t c=next_char(after,end);
        if (c==0xfe0f && p!=begin) { p=after; if (glyph) best=p; continue; }
        uint32_t lo=node->first, hi=lo+node->count;
        while (lo<hi) { const uint32_t mid=lo+(hi-lo)/2;
            if (kFcaeEmojiTrie[mid].code<c) lo=mid+1; else hi=mid; }
        if (lo>=node->first+node->count || kFcaeEmojiTrie[lo].code!=c) break;
        node=&kFcaeEmojiTrie[lo]; p=after;
        if(node->glyph) {glyph=node->glyph;best=p;}
    }
    if (matched_end) *matched_end=best;
    return glyph;
}
inline bool has_emoji_sequence(const char* p,const char* end) {
    while(p<end) { const char* after=nullptr; if(emoji_sequence(p,end,&after))return true; next_char(p,end); }
    return false;
}

// Scripts currently covered by the embedded OpenType shaping face. Different
// blocks are kept in separate HarfBuzz buffers so script inference is correct.
inline int shaping_script(char32_t c) {
    if (c>=0x0900 && c<=0x0dff) return 1+(int)((c-0x0900)/0x80);
    if (c>=0x0e00 && c<=0x0eff) return 20+(int)((c-0x0e00)/0x80);
    if (c>=0x1000 && c<=0x109f) return 22;
    if (c>=0x1780 && c<=0x17ff) return 23;
    return 0;
}
inline bool has_shaping_script(const char* p,const char* end) {
#if defined(FCAE_USE_HARFBUZZ)
    while(p<end) if(shaping_script(next_char(p,end))) return true;
#else
    (void)p;(void)end;
#endif
    return false;
}

// Bidirectional classes. Formatting controls draw no glyph; the full Unicode
// analysis still consumes them before the display string is constructed.
enum Class : unsigned char { L, R, AL, EN, ES, ET, AN, CS, NSM, BN, B, S, WS, ON };

inline Class bidi_class(char32_t c) {
#if defined(FCAE_USE_SHEENBIDI)
    switch (SBCodepointGetBidiType((SBCodepoint)c)) {
      case SBBidiTypeL: return L; case SBBidiTypeR: return R; case SBBidiTypeAL: return AL;
      case SBBidiTypeEN: return EN; case SBBidiTypeES: return ES; case SBBidiTypeET: return ET;
      case SBBidiTypeAN: return AN; case SBBidiTypeCS: return CS; case SBBidiTypeNSM: return NSM;
      case SBBidiTypeB: return B; case SBBidiTypeS: return S; case SBBidiTypeWS: return WS;
      case SBBidiTypeON: return ON; default: return BN;
    }
#else
    static const unsigned char kAscii[128] = {
        BN, BN, BN, BN, BN, BN, BN, BN, BN, S,  B,  S,  WS, B,  BN, BN,
        BN, BN, BN, BN, BN, BN, BN, BN, BN, BN, BN, BN, B,  B,  B,  S,
        WS, ON, ON, ET, ET, ET, ON, ON, ON, ON, ON, ES, CS, ES, CS, CS,
        EN, EN, EN, EN, EN, EN, EN, EN, EN, EN, CS, ON, ON, ON, ON, ON,
        ON, L,  L,  L,  L,  L,  L,  L,  L,  L,  L,  L,  L,  L,  L,  L,
        L,  L,  L,  L,  L,  L,  L,  L,  L,  L,  L,  ON, ON, ON, ON, ON,
        ON, L,  L,  L,  L,  L,  L,  L,  L,  L,  L,  L,  L,  L,  L,  L,
        L,  L,  L,  L,  L,  L,  L,  L,  L,  L,  L,  ON, ON, ON, ON, BN,
    };
    if (c < 0x80) return (Class)kAscii[c];
    // Every character that is not L in the blocks a UI string can hold: Latin
    // to Arabic (U+0080-08FF), punctuation and symbols (U+2000-2BFF,
    // U+2E00-303F) and the presentation and compatibility forms
    // (U+FB00-FFFD). From the Unicode Character Database, version 15.1.
    struct Range { unsigned short first, last; unsigned char cls; };
    static const Range kRanges[] = {
        {0x0080, 0x0084, BN}, {0x0085, 0x0085, B}, {0x0086, 0x009F, BN}, {0x00A0, 0x00A0, CS},
        {0x00A1, 0x00A1, ON}, {0x00A2, 0x00A5, ET}, {0x00A6, 0x00A9, ON}, {0x00AB, 0x00AC, ON},
        {0x00AD, 0x00AD, BN}, {0x00AE, 0x00AF, ON}, {0x00B0, 0x00B1, ET}, {0x00B2, 0x00B3, EN},
        {0x00B4, 0x00B4, ON}, {0x00B6, 0x00B8, ON}, {0x00B9, 0x00B9, EN}, {0x00BB, 0x00BF, ON},
        {0x00D7, 0x00D7, ON}, {0x00F7, 0x00F7, ON}, {0x02B9, 0x02BA, ON}, {0x02C2, 0x02CF, ON},
        {0x02D2, 0x02DF, ON}, {0x02E5, 0x02ED, ON}, {0x02EF, 0x02FF, ON}, {0x0300, 0x036F, NSM},
        {0x0374, 0x0375, ON}, {0x037E, 0x037E, ON}, {0x0384, 0x0385, ON}, {0x0387, 0x0387, ON},
        {0x03F6, 0x03F6, ON}, {0x0483, 0x0489, NSM}, {0x058A, 0x058E, ON}, {0x058F, 0x058F, ET},
        {0x0590, 0x0590, R}, {0x0591, 0x05BD, NSM}, {0x05BE, 0x05BE, R}, {0x05BF, 0x05BF, NSM},
        {0x05C0, 0x05C0, R}, {0x05C1, 0x05C2, NSM}, {0x05C3, 0x05C3, R}, {0x05C4, 0x05C5, NSM},
        {0x05C6, 0x05C6, R}, {0x05C7, 0x05C7, NSM}, {0x05C8, 0x05FF, R}, {0x0600, 0x0605, AN},
        {0x0606, 0x0607, ON}, {0x0608, 0x0608, AL}, {0x0609, 0x060A, ET}, {0x060B, 0x060B, AL},
        {0x060C, 0x060C, CS}, {0x060D, 0x060D, AL}, {0x060E, 0x060F, ON}, {0x0610, 0x061A, NSM},
        {0x061B, 0x064A, AL}, {0x064B, 0x065F, NSM}, {0x0660, 0x0669, AN}, {0x066A, 0x066A, ET},
        {0x066B, 0x066C, AN}, {0x066D, 0x066F, AL}, {0x0670, 0x0670, NSM}, {0x0671, 0x06D5, AL},
        {0x06D6, 0x06DC, NSM}, {0x06DD, 0x06DD, AN}, {0x06DE, 0x06DE, ON}, {0x06DF, 0x06E4, NSM},
        {0x06E5, 0x06E6, AL}, {0x06E7, 0x06E8, NSM}, {0x06E9, 0x06E9, ON}, {0x06EA, 0x06ED, NSM},
        {0x06EE, 0x06EF, AL}, {0x06F0, 0x06F9, EN}, {0x06FA, 0x0710, AL}, {0x0711, 0x0711, NSM},
        {0x0712, 0x072F, AL}, {0x0730, 0x074A, NSM}, {0x074B, 0x07A5, AL}, {0x07A6, 0x07B0, NSM},
        {0x07B1, 0x07BF, AL}, {0x07C0, 0x07EA, R}, {0x07EB, 0x07F3, NSM}, {0x07F4, 0x07F5, R},
        {0x07F6, 0x07F9, ON}, {0x07FA, 0x07FC, R}, {0x07FD, 0x07FD, NSM}, {0x07FE, 0x0815, R},
        {0x0816, 0x0819, NSM}, {0x081A, 0x081A, R}, {0x081B, 0x0823, NSM}, {0x0824, 0x0824, R},
        {0x0825, 0x0827, NSM}, {0x0828, 0x0828, R}, {0x0829, 0x082D, NSM}, {0x082E, 0x0858, R},
        {0x0859, 0x085B, NSM}, {0x085C, 0x085F, R}, {0x0860, 0x088F, AL}, {0x0890, 0x0891, AN},
        {0x0892, 0x0897, AL}, {0x0898, 0x089F, NSM}, {0x08A0, 0x08C9, AL}, {0x08CA, 0x08E1, NSM},
        {0x08E2, 0x08E2, AN}, {0x08E3, 0x08FF, NSM}, {0x2000, 0x200A, WS}, {0x200B, 0x200D, BN},
        {0x200F, 0x200F, R}, {0x2010, 0x2027, ON}, {0x2028, 0x2028, WS}, {0x2029, 0x2029, B}, {0x202A, 0x202E, BN},
        {0x202F, 0x202F, CS}, {0x2030, 0x2034, ET}, {0x2035, 0x2043, ON}, {0x2044, 0x2044, CS},
        {0x2045, 0x205E, ON}, {0x205F, 0x205F, WS}, {0x2060, 0x206F, BN}, {0x2070, 0x2070, EN},
        {0x2074, 0x2079, EN}, {0x207A, 0x207B, ES}, {0x207C, 0x207E, ON}, {0x2080, 0x2089, EN},
        {0x208A, 0x208B, ES}, {0x208C, 0x208F, ON}, {0x20A0, 0x20CF, ET}, {0x20D0, 0x20FF, NSM},
        {0x2100, 0x2101, ON}, {0x2103, 0x2106, ON}, {0x2108, 0x2109, ON}, {0x2114, 0x2114, ON},
        {0x2116, 0x2118, ON}, {0x211E, 0x2123, ON}, {0x2125, 0x2125, ON}, {0x2127, 0x2127, ON},
        {0x2129, 0x2129, ON}, {0x212E, 0x212E, ET}, {0x213A, 0x213B, ON}, {0x2140, 0x2144, ON},
        {0x214A, 0x214D, ON}, {0x2150, 0x215F, ON}, {0x2189, 0x2211, ON}, {0x2212, 0x2212, ES},
        {0x2213, 0x2213, ET}, {0x2214, 0x2335, ON}, {0x237B, 0x2394, ON}, {0x2396, 0x2487, ON},
        {0x2488, 0x249B, EN}, {0x24EA, 0x26AB, ON}, {0x26AD, 0x27FF, ON}, {0x2900, 0x2BFF, ON},
        {0x2E00, 0x2FFF, ON}, {0x3000, 0x3000, WS}, {0x3001, 0x3004, ON}, {0x3008, 0x3020, ON},
        {0x302A, 0x302D, NSM}, {0x3030, 0x3030, ON}, {0x3036, 0x3037, ON}, {0x303D, 0x303F, ON},
        {0xFB1D, 0xFB1D, R}, {0xFB1E, 0xFB1E, NSM}, {0xFB1F, 0xFB28, R}, {0xFB29, 0xFB29, ES}, {0xFB2A, 0xFB4F, R},
        {0xFB50, 0xFD3D, AL}, {0xFD3E, 0xFD4F, ON}, {0xFD50, 0xFDCE, AL}, {0xFDCF, 0xFDEF, ON},
        {0xFDF0, 0xFDFC, AL}, {0xFDFD, 0xFDFF, ON}, {0xFE00, 0xFE0F, NSM}, {0xFE10, 0xFE1F, ON},
        {0xFE20, 0xFE2F, NSM}, {0xFE30, 0xFE4F, ON}, {0xFE50, 0xFE50, CS}, {0xFE51, 0xFE51, ON},
        {0xFE52, 0xFE53, CS}, {0xFE54, 0xFE54, ON}, {0xFE55, 0xFE55, CS}, {0xFE56, 0xFE5E, ON},
        {0xFE5F, 0xFE5F, ET}, {0xFE60, 0xFE61, ON}, {0xFE62, 0xFE63, ES}, {0xFE64, 0xFE68, ON},
        {0xFE69, 0xFE6A, ET}, {0xFE6B, 0xFE6F, ON}, {0xFE70, 0xFEFE, AL}, {0xFEFF, 0xFF00, BN},
        {0xFF01, 0xFF02, ON}, {0xFF03, 0xFF05, ET}, {0xFF06, 0xFF0A, ON}, {0xFF0B, 0xFF0B, ES},
        {0xFF0C, 0xFF0C, CS}, {0xFF0D, 0xFF0D, ES}, {0xFF0E, 0xFF0F, CS}, {0xFF10, 0xFF19, EN},
        {0xFF1A, 0xFF1A, CS}, {0xFF1B, 0xFF20, ON}, {0xFF3B, 0xFF40, ON}, {0xFF5B, 0xFF65, ON},
        {0xFFE0, 0xFFE1, ET}, {0xFFE2, 0xFFE4, ON}, {0xFFE5, 0xFFE7, ET}, {0xFFE8, 0xFFFD, ON},
    };
    if (c <= 0xFFFF) {
        const Range* end = kRanges + sizeof(kRanges) / sizeof(kRanges[0]);
        const Range* at = std::upper_bound(kRanges, end, c, [](char32_t code, const Range& r) { return code < r.first; });
        return at != kRanges && c <= at[-1].last ? (Class)at[-1].cls : L;
    }
    if ((c >= 0x10800 && c <= 0x10FFF) || (c >= 0x1E800 && c <= 0x1EDFF)) return R;
    if (c >= 0x1EE00 && c <= 0x1EEFF) return AL;
    if (c >= 0x1F000 && c <= 0x1FAFF) return ON; // Pictographs.
    return L;
#endif
}

/// Whether there is anything to do for the text: it holds a character that
/// is written right to left. Nearly all text does not, and is told so by a
/// look at its bytes.
inline bool has_rtl(const char* p, const char* end) {
    while (p < end) {
        if ((unsigned char)*p < 0xD6) { ++p; continue; } // Below U+0580.
        const char32_t cp=next_char(p, end);
        const Class cls = bidi_class(cp);
        if (cls == R || cls == AL || cls == AN || (cp>=0x202A && cp<=0x202E) || (cp>=0x2066 && cp<=0x2069)) return true;
    }
    return false;
}

/// One character of a paragraph, in the order it was written.
struct Char {
    char32_t code;       // What to draw: a letter in the form its neighbours give it. 0 draws nothing.
    int begin, end;      // Its bytes in the paragraph.
    unsigned char cls;   // Its class as written.
    unsigned char level; // Its embedding level once resolved: odd runs right to left.
    // HarfBuzz positions normalized to the shaping font's units per em.
    // A zero advance is meaningful for marks, hence the separate flag.
    bool positioned = false;
    float x_advance = 0, x_offset = 0, y_offset = 0;
};

// A letter that has contextual forms: the isolated one, then the final, then
// for a letter that joins on both sides the initial and the medial. Unicode
// has these for the letters of Arabic, Persian and most of Urdu.
struct Letter { unsigned short code, isolated; bool dual; };

inline const Letter* find_letter(char32_t c) {
    static const Letter kLetters[] = {
        {0x0622, 0xFE81, false}, {0x0623, 0xFE83, false}, {0x0624, 0xFE85, false}, {0x0625, 0xFE87, false},
        {0x0626, 0xFE89, true}, {0x0627, 0xFE8D, false}, {0x0628, 0xFE8F, true}, {0x0629, 0xFE93, false},
        {0x062A, 0xFE95, true}, {0x062B, 0xFE99, true}, {0x062C, 0xFE9D, true}, {0x062D, 0xFEA1, true},
        {0x062E, 0xFEA5, true}, {0x062F, 0xFEA9, false}, {0x0630, 0xFEAB, false}, {0x0631, 0xFEAD, false},
        {0x0632, 0xFEAF, false}, {0x0633, 0xFEB1, true}, {0x0634, 0xFEB5, true}, {0x0635, 0xFEB9, true},
        {0x0636, 0xFEBD, true}, {0x0637, 0xFEC1, true}, {0x0638, 0xFEC5, true}, {0x0639, 0xFEC9, true},
        {0x063A, 0xFECD, true}, {0x0641, 0xFED1, true}, {0x0642, 0xFED5, true}, {0x0643, 0xFED9, true},
        {0x0644, 0xFEDD, true}, {0x0645, 0xFEE1, true}, {0x0646, 0xFEE5, true}, {0x0647, 0xFEE9, true},
        {0x0648, 0xFEED, false}, {0x0649, 0xFEEF, false}, {0x064A, 0xFEF1, true}, {0x0671, 0xFB50, false},
        {0x0679, 0xFB66, true}, {0x067A, 0xFB5E, true}, {0x067B, 0xFB52, true}, {0x067E, 0xFB56, true},
        {0x067F, 0xFB62, true}, {0x0680, 0xFB5A, true}, {0x0683, 0xFB76, true}, {0x0684, 0xFB72, true},
        {0x0686, 0xFB7A, true}, {0x0687, 0xFB7E, true}, {0x0688, 0xFB88, false}, {0x068C, 0xFB84, false},
        {0x068D, 0xFB82, false}, {0x068E, 0xFB86, false}, {0x0691, 0xFB8C, false}, {0x0698, 0xFB8A, false},
        {0x06A4, 0xFB6A, true}, {0x06A6, 0xFB6E, true}, {0x06A9, 0xFB8E, true}, {0x06AD, 0xFBD3, true},
        {0x06AF, 0xFB92, true}, {0x06B1, 0xFB9A, true}, {0x06B3, 0xFB96, true}, {0x06BA, 0xFB9E, false},
        {0x06BB, 0xFBA0, true}, {0x06BE, 0xFBAA, true}, {0x06C0, 0xFBA4, false}, {0x06C1, 0xFBA6, true},
        {0x06C5, 0xFBE0, false}, {0x06C6, 0xFBD9, false}, {0x06C7, 0xFBD7, false}, {0x06C8, 0xFBDB, false},
        {0x06C9, 0xFBE2, false}, {0x06CB, 0xFBDE, false}, {0x06CC, 0xFBFC, true}, {0x06D0, 0xFBE4, true},
        {0x06D2, 0xFBAE, false}, {0x06D3, 0xFBB0, false},
    };
    const Letter* end = kLetters + sizeof(kLetters) / sizeof(kLetters[0]);
    const Letter* at = std::lower_bound(kLetters, end, c, [](const Letter& l, char32_t code) { return l.code < code; });
    return at != end && at->code == c ? at : nullptr;
}

/// The isolated form of the ligature lam makes with `alef`; 0 when it makes
/// none. Its final form is the next code point.
inline char32_t lam_alef(char32_t alef) {
    switch (alef) {
        case 0x0622: return 0xFEF5;
        case 0x0623: return 0xFEF7;
        case 0x0625: return 0xFEF9;
        case 0x0627: return 0xFEFB;
        default: return 0;
    }
}

/// Gives every Arabic letter the form its neighbours call for. `has_glyph`
/// says whether the font can draw a form: a letter is joined only when every
/// form it may need is there, and keeps its own code point otherwise. The
/// levels are resolved by now: letters join within one directional run only.
template <class HasGlyph>
inline void shape(std::vector<Char>& chars, HasGlyph&& has_glyph) {
    // How a character takes part: it joins to the letter before it only, on
    // both sides, makes its neighbours join without changing itself (tatweel,
    // the zero-width joiner), is looked through (marks, format characters), or
    // joins nothing.
    enum : unsigned char { None, Right, Dual, Causing, Transparent };
    const int n = (int)chars.size();
    std::vector<unsigned char> join((size_t)n, (unsigned char)None);
    std::vector<const Letter*> letter((size_t)n, nullptr);
    bool any = false;
    for (int i = 0; i < n; ++i) {
        const char32_t c = chars[i].code;
        if (c == 0x0640 || c == 0x200D) join[i] = Causing;
        else if (c == 0x200C) join[i] = None; // The zero-width non-joiner.
        else if (chars[i].cls == NSM || chars[i].cls == BN || c == 0x200E || c == 0x200F || c == 0x061C) join[i] = Transparent;
        else if (const Letter* l = find_letter(c)) {
            bool drawable = true;
            for (int form = 0; form < (l->dual ? 4 : 2) && drawable; ++form) drawable = has_glyph((char32_t)(l->isolated + form));
            if (!drawable) continue;
            letter[i] = l;
            join[i] = l->dual ? Dual : Right;
            any = true;
        }
    }
    if (!any) return;
    // Characters of class BN stand outside the levels and match any.
    const auto one_run = [&](int a, int b) {
        return chars[a].cls == BN || chars[b].cls == BN || chars[a].level == chars[b].level;
    };
    int before = -1;      // The last character that is not looked through.
    bool severed = false; // A change of level since it.
    for (int i = 0; i < n; ++i) {
        if (join[i] == Transparent) {
            if (before >= 0 && !one_run(before, i)) severed = true;
            continue;
        }
        if (const Letter* l = letter[i]) {
            int after = i + 1;
            bool reached = true;
            for (; after < n && join[after] == Transparent; ++after)
                if (!one_run(i, after)) reached = false;
            reached = reached && after < n && one_run(i, after);
            const bool joins_before = before >= 0 && !severed && one_run(before, i)
                && (join[before] == Dual || join[before] == Causing);
            const char32_t ligature = l->code == 0x0644 && reached && letter[after] ? lam_alef(chars[after].code) : 0;
            if (ligature && has_glyph(ligature + (joins_before ? 1 : 0))) {
                // The alef is drawn by the ligature. It stays in the paragraph
                // as a character that takes no part, and joins nothing after
                // it, as it never does.
                chars[i].code = ligature + (joins_before ? 1 : 0);
                chars[after].code = 0;
                chars[after].cls = BN;
                letter[after] = nullptr;
            } else {
                const bool joins_after = l->dual && reached && join[after] != None;
                chars[i].code = (char32_t)(l->isolated + (joins_before ? (joins_after ? 3 : 1) : (joins_after ? 2 : 0)));
            }
        }
        before = i;
        severed = false;
    }
}

/// The direction of a paragraph: that of its first letter (rules P2 and P3).
/// 1 is right to left; 0, left to right, is also the answer without a letter.
#if defined(FCAE_USE_SHEENBIDI)
inline int unicode_levels(const char* begin,const char* end,std::vector<Char>* chars) {
    if(begin==end) return 0;
    const SBCodepointSequence text{SBStringEncodingUTF8,begin,(SBUInteger)(end-begin)};
    SBAlgorithmRef algorithm=SBAlgorithmCreate(&text);
    if(!algorithm) return -1;
    SBParagraphRef paragraph=SBAlgorithmCreateParagraph(algorithm,0,text.stringLength,SBLevelDefaultLTR);
    if(!paragraph) {SBAlgorithmRelease(algorithm);return -1;}
    const int base=(int)SBParagraphGetBaseLevel(paragraph);
    const SBLevel* levels=SBParagraphGetLevelsPtr(paragraph);
    const SBUInteger length=SBParagraphGetLength(paragraph);
    if(chars && levels) for(Char& c:*chars) if((SBUInteger)c.begin<length) c.level=levels[c.begin];
    SBParagraphRelease(paragraph); SBAlgorithmRelease(algorithm);
    return base;
}
#endif

inline int base_level(const char* p, const char* end) {
#if defined(FCAE_USE_SHEENBIDI)
    const int base=unicode_levels(p,end,nullptr);
    if(base>=0) return base;
#endif
    while (p < end) {
        const Class cls = bidi_class(next_char(p, end));
        if (cls == L) return 0;
        if (cls == R || cls == AL) return 1;
    }
    return 0;
}

/// Resolves the embedding level of every character of a paragraph whose
/// direction is `base` (rules W1-W7, N0-N2, I1 and I2).
inline void resolve_levels(std::vector<Char>& chars, int base) {
    const unsigned char embedding = base ? R : L; // Also what stands before and after the paragraph.
    // X9: characters of class BN take no part and get the level of what precedes them.
    std::vector<int> at;
    std::vector<unsigned char> t; // The class each character that takes part resolves to.
    at.reserve(chars.size());
    t.reserve(chars.size());
    for (int i = 0; i < (int)chars.size(); ++i)
        if (chars[i].cls != BN) { at.push_back(i); t.push_back(chars[i].cls); }
    const int n = (int)t.size();

    // W1: a combining mark is whatever it sits on.
    for (int k = 0; k < n; ++k)
        if (t[k] == NSM) t[k] = k ? t[k - 1] : embedding;
    // W2: European digits that follow Arabic letters are Arabic numbers.
    unsigned char strong = embedding;
    for (int k = 0; k < n; ++k) {
        if (t[k] == L || t[k] == R || t[k] == AL) strong = t[k];
        else if (t[k] == EN && strong == AL) t[k] = AN;
    }
    // W3.
    for (int k = 0; k < n; ++k)
        if (t[k] == AL) t[k] = R;
    // W4: one separator between two numbers of a kind belongs to them.
    for (int k = 1; k + 1 < n; ++k) {
        if (t[k] == ES && t[k - 1] == EN && t[k + 1] == EN) t[k] = EN;
        else if (t[k] == CS && t[k - 1] == t[k + 1] && (t[k - 1] == EN || t[k - 1] == AN)) t[k] = t[k - 1];
    }
    // W5: so do the terminators beside European digits ("100%").
    for (int k = 0; k < n;) {
        if (t[k] != ET) { ++k; continue; }
        int j = k;
        while (j < n && t[j] == ET) ++j;
        if ((k > 0 && t[k - 1] == EN) || (j < n && t[j] == EN)) std::fill(t.begin() + k, t.begin() + j, (unsigned char)EN);
        k = j;
    }
    // W6: the separators and terminators left over are neutral.
    for (int k = 0; k < n; ++k)
        if (t[k] == ES || t[k] == ET || t[k] == CS) t[k] = ON;
    // W7: European digits that follow Latin letters are part of the Latin.
    strong = embedding;
    for (int k = 0; k < n; ++k) {
        if (t[k] == L || t[k] == R) strong = t[k];
        else if (t[k] == EN && strong == L) t[k] = L;
    }

    // For the neutrals, numbers count as right to left.
    constexpr unsigned char kNone = 0xFF;
    const auto direction = [](unsigned char cls) -> unsigned char {
        return cls == L ? (unsigned char)L : (cls == R || cls == EN || cls == AN) ? (unsigned char)R : kNone;
    };
    // N0: the two brackets of a pair take one direction, from what they
    // enclose and, when that runs against the paragraph, from what precedes.
    {
        struct Open { int k; char32_t closer; };
        Open open[63];
        int depth = 0;
        std::vector<std::pair<int, int>> pairs;
        for (int k = 0; k < n; ++k) {
            if (t[k] != ON) continue;
            // The angle bracket has two code points that are one character.
            const char32_t c = chars[at[k]].code == 0x232A ? 0x3009 : chars[at[k]].code;
            const char32_t closer = c == '(' ? ')' : c == '[' ? ']' : c == '{' ? '}' : (c == 0x2329 || c == 0x3008) ? 0x3009 : 0;
            if (closer) {
                if (depth == 63) break;
                open[depth++] = {k, closer};
            } else if (c == ')' || c == ']' || c == '}' || c == 0x3009) {
                for (int d = depth - 1; d >= 0; --d) {
                    if (open[d].closer != c) continue;
                    pairs.emplace_back(open[d].k, k);
                    depth = d;
                    break;
                }
            }
        }
        std::sort(pairs.begin(), pairs.end());
        for (const auto& pair : pairs) {
            bool with = false, against = false;
            for (int k = pair.first + 1; k < pair.second; ++k) {
                const unsigned char d = direction(t[k]);
                if (d == embedding) with = true;
                else if (d != kNone) against = true;
            }
            if (!with && !against) continue;
            unsigned char to = embedding;
            if (!with) {
                unsigned char preceding = embedding;
                for (int k = pair.first - 1; k >= 0; --k) {
                    const unsigned char d = direction(t[k]);
                    if (d != kNone) { preceding = d; break; }
                }
                if (preceding != embedding) to = preceding;
            }
            // And so do the marks set on either bracket.
            for (const int bracket : {pair.first, pair.second}) {
                t[bracket] = to;
                for (int k = bracket + 1; k < n && chars[at[k]].cls == NSM; ++k) t[k] = to;
            }
        }
    }
    // N1 and N2: neutrals between two runs of one direction take it; the
    // others take the paragraph's.
    const auto neutral = [](unsigned char cls) { return cls == B || cls == S || cls == WS || cls == ON; };
    for (int k = 0; k < n;) {
        if (!neutral(t[k])) { ++k; continue; }
        int j = k;
        while (j < n && neutral(t[j])) ++j;
        const unsigned char left = k ? direction(t[k - 1]) : embedding;
        const unsigned char right = j < n ? direction(t[j]) : embedding;
        std::fill(t.begin() + k, t.begin() + j, left == right ? left : embedding);
        k = j;
    }
    // I1 and I2.
    for (int k = 0; k < n; ++k) {
        int level = base;
        if (base == 0) level += t[k] == R ? 1 : (t[k] == EN || t[k] == AN) ? 2 : 0;
        else level += t[k] == R ? 0 : 1;
        chars[at[k]].level = (unsigned char)level;
    }
    unsigned char level = (unsigned char)base;
    for (Char& c : chars) {
        if (c.cls == BN) c.level = level;
        else level = c.level;
    }
}

#if defined(FCAE_USE_HARFBUZZ)
// The bundled font has every glyph also mapped at U+100000 + glyph ID. This
// lets the existing ImGui and RmlUi renderers draw HarfBuzz substitutions
// without altering saved UTF-8. Cluster byte spans are preserved for editors.
inline hb_font_t* shaping_font() {
    static hb_font_t* font=[] {
        const auto& bytes=ui_shaping_font();
        hb_blob_t* blob=hb_blob_create(reinterpret_cast<const char*>(bytes.data()),(unsigned)bytes.size(),HB_MEMORY_MODE_READONLY,nullptr,nullptr);
        hb_face_t* face=hb_face_create(blob,0);hb_blob_destroy(blob);
        hb_font_t* result=hb_font_create(face);hb_face_destroy(face);hb_ot_font_set_funcs(result);
        return result;
    }();
    return font;
}
inline void shape_script_runs(const char* begin,std::vector<Char>& chars) {
    std::vector<Char> output;output.reserve(chars.size());
    for(size_t i=0;i<chars.size();) {
        const int script=shaping_script(chars[i].code);
        if(!script) {output.push_back(chars[i++]);continue;}
        size_t j=i+1;
        while(j<chars.size()) {
            if(shaping_script(chars[j].code)==script) {++j;continue;}
            if((chars[j].code==0x200c || chars[j].code==0x200d) && j+1<chars.size() && shaping_script(chars[j+1].code)==script) {++j;continue;}
            break;
        }
        const int start=chars[i].begin,end=chars[j-1].end;
        hb_buffer_t* buffer=hb_buffer_create();
        hb_buffer_set_cluster_level(buffer,HB_BUFFER_CLUSTER_LEVEL_MONOTONE_CHARACTERS);
        hb_buffer_set_direction(buffer,HB_DIRECTION_LTR);
        hb_buffer_add_utf8(buffer,begin+start,end-start,0,end-start);
        hb_buffer_guess_segment_properties(buffer);hb_shape(shaping_font(),buffer,nullptr,0);
        unsigned count=0;const hb_glyph_info_t* info=hb_buffer_get_glyph_infos(buffer,&count);
        const hb_glyph_position_t* positions=hb_buffer_get_glyph_positions(buffer,nullptr);
        const float units=(float)hb_face_get_upem(hb_font_get_face(shaping_font()));
        bool valid=count>0 && positions && units>0;
        for(unsigned k=0;k<count;++k) if(info[k].codepoint==0 || info[k].codepoint>0xffff || info[k].cluster>=(unsigned)(end-start)) valid=false;
        if(!valid) {output.insert(output.end(),chars.begin()+i,chars.begin()+j);hb_buffer_destroy(buffer);i=j;continue;}
        for(unsigned k=0;k<count;++k) {
            const int cluster=start+(int)info[k].cluster;
            int cluster_end=end;
            for(unsigned n=k+1;n<count;++n) if(info[n].cluster>info[k].cluster) {cluster_end=start+(int)info[n].cluster;break;}
            size_t source=i;while(source+1<j && chars[source+1].begin<=cluster)++source;
            Char c=chars[source];c.code=(char32_t)(0x100000+info[k].codepoint);c.begin=cluster;c.end=cluster_end;
            c.positioned=true;c.x_advance=positions[k].x_advance/units;
            c.x_offset=positions[k].x_offset/units;c.y_offset=positions[k].y_offset/units;
            if(c.cls==BN)c.cls=NSM;
            output.push_back(c);
        }
        hb_buffer_destroy(buffer);i=j;
    }
    chars.swap(output);
}
#endif

/// Reads one paragraph -- text without a line break in it -- into `chars`:
/// shaped, with its levels resolved. Returns its direction.
template <class HasGlyph>
inline int paragraph(const char* begin, const char* end, std::vector<Char>& chars, HasGlyph&& has_glyph) {
    chars.clear();
    for (const char* p = begin; p < end;) {
        const char* const at = p;
        char32_t c = next_char(p, end);
        if (p<end && c>=0x1F1E6 && c<0x1F200) {
            const char* next=p; const char32_t pair=flag_glyph(c,next_char(next,end));
            if (pair) { c=pair; p=next; }
        }
        if (!(c>=0xE000 && c<0xE000+676)) {
            const char* sequence_end=nullptr; const char32_t sequence=emoji_sequence(at,end,&sequence_end);
            if (sequence) { c=sequence; p=sequence_end; }
        }
        const unsigned char cls = ((c>=0xE000 && c<0xE000+676) || (c>=0xF0000 && c<0x100000)) ? (unsigned char)ON : (unsigned char)bidi_class(c);
        chars.push_back(Char{c, (int)(at - begin), (int)(p - begin), cls, 0});
    }
#if defined(FCAE_USE_SHEENBIDI)
    int base=unicode_levels(begin,end,&chars);
    if (base<0) { base=base_level(begin,end); resolve_levels(chars,base); }
#else
    const int base=base_level(begin,end);
    resolve_levels(chars, base);
#endif
    shape(chars, has_glyph);
#if defined(FCAE_USE_HARFBUZZ)
    shape_script_runs(begin,chars);
#endif
    // Format characters have done what they are for, and a font need not have
    // a glyph for them: joiners, direction marks, the dropped controls.
    for (Char& c : chars)
        if (c.cls == BN || c.code == 0x200E || c.code == 0x200F || c.code == 0x061C) c.code = 0;
    return base;
}

/// The order in which the characters [first, last) of a paragraph stand
/// across a line, left to right (rules L1 and L2).
inline void visual_order(const std::vector<Char>& chars, int first, int last, int base, std::vector<int>& order) {
    order.clear();
    if (first >= last) return;
    const size_t n = (size_t)(last - first);
    std::vector<unsigned char> level(n);
    for (size_t i = 0; i < n; ++i) level[i] = chars[(size_t)first + i].level;
    // L1: white space at the end of the line and before a tab is the paragraph's.
    const auto blank = [&](int i) { return chars[i].cls == WS || chars[i].cls == BN; };
    for (int i = last - 1; i >= first && blank(i); --i) level[(size_t)(i - first)] = (unsigned char)base;
    for (int i = first; i < last; ++i) {
        if (chars[i].cls != S && chars[i].cls != B) continue;
        level[(size_t)(i - first)] = (unsigned char)base;
        for (int j = i - 1; j >= first && blank(j); --j) level[(size_t)(j - first)] = (unsigned char)base;
    }
    // L2: from the highest level down to the lowest odd one, reverse every run at that level or above.
    order.resize(n);
    unsigned char highest = 0, lowest_odd = 0xFF;
    for (size_t i = 0; i < n; ++i) {
        order[i] = first + (int)i;
        highest = std::max(highest, level[i]);
        if (level[i] & 1) lowest_odd = std::min(lowest_odd, level[i]);
    }
    for (int run_level = highest; run_level >= lowest_odd; --run_level) {
        for (size_t i = 0; i < n;) {
            if (level[(size_t)(order[i] - first)] < run_level) { ++i; continue; }
            size_t j = i;
            while (j < n && level[(size_t)(order[j] - first)] >= run_level) ++j;
            std::reverse(order.begin() + (std::ptrdiff_t)i, order.begin() + (std::ptrdiff_t)j);
            i = j;
        }
    }
    // A mark now stands before the letter it belongs to, in a right-to-left
    // run. Rule L3 would move it behind for a renderer that wants it there.
    // This one does not: it draws glyph after glyph with nothing to set a mark
    // on its letter, and the marks of the UI's Arabic font lie to the right of
    // where they are put, taking no width. Before its letter in the line, a
    // mark comes to lie over it.
}

/// What a character is drawn as in a right-to-left run (rule L4): a bracket
/// opens the other way.
inline char32_t mirrored(char32_t c) {
    switch (c) {
        case '(': return ')';
        case ')': return '(';
        case '[': return ']';
        case ']': return '[';
        case '{': return '}';
        case '}': return '{';
        case '<': return '>';
        case '>': return '<';
        case 0x00AB: return 0x00BB;
        case 0x00BB: return 0x00AB;
        case 0x2039: return 0x203A;
        case 0x203A: return 0x2039;
        case 0x2329: return 0x232A;
        case 0x232A: return 0x2329;
        case 0x3008: return 0x3009;
        case 0x3009: return 0x3008;
        default: return c;
    }
}

/// Appends the characters `order` lists, as they are drawn.
inline void append_visual(const std::vector<Char>& chars, const std::vector<int>& order, std::string& out) {
    for (const int at : order) {
        const Char& c = chars[(size_t)at];
        if (c.code) append_utf8(out, (c.level & 1) ? mirrored(c.code) : c.code);
    }
}

/// Appends `text` as it has to be handed to a renderer that draws left to
/// right. Each line of it is a paragraph of its own.
template <class HasGlyph>
inline void to_visual(const char* text, const char* end, std::string& out, HasGlyph&& has_glyph) {
    std::vector<Char> chars;
    std::vector<int> order;
    for (const char* line = text;;) {
        const char* eol = static_cast<const char*>(memchr(line, '\n', (size_t)(end - line)));
        if (!eol) eol = end;
        const int base = paragraph(line, eol, chars, has_glyph);
        visual_order(chars, 0, (int)chars.size(), base, order);
        append_visual(chars, order, out);
        if (eol == end) break;
        out += '\n';
        line = eol + 1;
    }
}

} // namespace UiBidi
