#pragma once
#include "imgui.h"
#include "imgui_internal.h"
#include "ui_bidi.h"
#include "fcae_ui/fcae_paint.h"
#include <cstdarg>
#include <algorithm>
#include <bitset>
#include <cstring>
#include <string>
#include <vector>

namespace UiText {
// Persian and Arabic. ImGui draws a string left to right, one glyph for each
// code point; ui_bidi.h turns text of those languages into a string that reads
// right drawn that way. Whatever is not written in the source goes through
// here on its way to ImGui: a config's name, an application's, a file's, a
// log line, what a server or the system has to say.
namespace Detail {
/// Whether the UI font can draw a contextual form of an Arabic letter. Which
/// forms a font has differs from one to the next, so the font is asked, once.
inline bool has_form(char32_t c) {
    constexpr char32_t kFirst = 0xFB50, kEnd = 0xFF00;
    static std::bitset<kEnd - kFirst> forms;
    static ImFontAtlas* asked = nullptr;
    static int asked_fonts = 0;
    if (c < kFirst || c >= kEnd) return false;
    ImFontAtlas* const atlas = ImGui::GetIO().Fonts;
    if (asked != atlas || asked_fonts != atlas->Fonts.Size) {
        asked = atlas;
        asked_fonts = atlas->Fonts.Size;
        forms.reset();
        if (atlas->Fonts.Size > 0)
            for (char32_t form = kFirst; form < kEnd; ++form)
                forms[form - kFirst] = atlas->Fonts[0]->IsGlyphInFont((ImWchar)form);
    }
    return forms[c - kFirst];
}
/// The width of one character of a laid-out paragraph in the current font.
inline float advance(const UiBidi::Char& c) {
    if (!c.code) return 0.0f;
    if (c.positioned) return c.x_advance * ImGui::GetFontSize();
    return ImGui::GetFontBaked()->GetCharAdvance(
        c.code > IM_UNICODE_CODEPOINT_MAX ? (ImWchar)IM_UNICODE_CODEPOINT_INVALID : (ImWchar)c.code);
}
}
/// `text` as ImGui has to be given it for Persian or Arabic in it to read
/// right: the letters joined, the line in the order of its glyphs. Text
/// without any -- nearly all of it -- comes back as the same pointer. The
/// result is good for the call it is passed to: a few are kept, so that one
/// call can take several.
inline const char* rtl(const char* text) {
    if (!text) return text;
    const char* const end = text + strlen(text);
    if (!UiBidi::has_rtl(text, end) && !UiBidi::has_flag(text,end) && !UiBidi::has_emoji_sequence(text,end) && !UiBidi::has_shaping_script(text,end)) return text;
    static std::string kept[8];
    static unsigned next = 0;
    std::string& out = kept[next++ % 8];
    out.clear();
    UiBidi::to_visual(text, end, out, Detail::has_form);
    return out.c_str();
}
inline const char* rtl(const std::string& text) { return rtl(text.c_str()); }
/// The same for text broken into lines no wider than `width` (into none when
/// that is not positive). The lines have to be broken before they are put in
/// the order of their glyphs: a right-to-left paragraph begins at the right
/// end of its first line, not at the left end of the string.
inline void lay_out(const char* text, const char* end, float width, std::string& out) {
    std::vector<UiBidi::Char> chars;
    std::vector<int> order;
    for (const char* line = text;;) {
        const char* eol = static_cast<const char*>(memchr(line, '\n', (size_t)(end - line)));
        if (!eol) eol = end;
        const int base = UiBidi::paragraph(line, eol, chars, Detail::has_form);
        const int count = (int)chars.size();
        for (int first = 0;;) {
            // As many characters as fit, back to the last space when that cuts a word.
            int last = count;
            if (width > 0.0f) {
                float used = 0.0f;
                int after_space = -1;
                for (int i = first; i < count; ++i) {
                    const float wide = Detail::advance(chars[i]);
                    const bool space = chars[i].cls == UiBidi::WS;
                    if (!space && used + wide > width && i > first && chars[i].begin != chars[i-1].begin) {
                        last = after_space > first ? after_space : i;
                        break;
                    }
                    used += wide;
                    if (space) after_space = i + 1;
                }
            }
            int shown = last; // Less the spaces the line was broken at.
            if (last < count)
                while (shown > first && chars[shown - 1].cls == UiBidi::WS) --shown;
            UiBidi::visual_order(chars, first, shown, base, order);
            UiBidi::append_visual(chars, order, out);
            if (last >= count) break;
            out += '\n';
            first = last;
        }
        if (eol == end) break;
        out += '\n';
        line = eol + 1;
    }
}
// Positioned paragraphs for UiText::TextUnformatted, with wrapping before bidi
// reordering. Stock widget labels and the multiline editor use other paths.
inline bool positioned_text_line(const char* text,const char* end) {
    ImGuiWindow* window=ImGui::GetCurrentWindow();ImGuiContext& g=*GImGui;
    if(g.LogEnabled || !UiBidi::has_shaping_script(text,end)) return false;
    if(window->SkipItems) return true;
    struct Line { std::vector<UiBidi::Char> chars;std::vector<int> order;float width=0; };
    std::vector<Line> lines;
    const float wrap=window->DC.TextWrapPos>=0.0f ? ImGui::CalcWrapWidthForPos(window->DC.CursorPos,window->DC.TextWrapPos) : 0.0f;
    float max_width=0;
    for(const char* line=text;;) {
        const char* eol=static_cast<const char*>(memchr(line,'\n',(size_t)(end-line)));if(!eol)eol=end;
        std::vector<UiBidi::Char> chars;
        const int base=UiBidi::paragraph(line,eol,chars,Detail::has_form);const int count=(int)chars.size();
        for(int first=0;;) {
            int last=count;
            if(wrap>0) {
                float used=0;int after_space=-1;
                for(int i=first;i<count;++i) {
                    const float wide=Detail::advance(chars[(size_t)i]);const bool space=chars[(size_t)i].cls==UiBidi::WS;
                    if(!space && used+wide>wrap && i>first && chars[(size_t)i].begin!=chars[(size_t)i-1].begin) {
                        last=after_space>first?after_space:i;break;
                    }
                    used+=wide;if(space)after_space=i+1;
                }
            }
            int shown=last;if(last<count)while(shown>first && chars[(size_t)shown-1].cls==UiBidi::WS)--shown;
            lines.emplace_back();auto& out=lines.back();out.chars.assign(chars.begin()+first,chars.begin()+shown);
            UiBidi::visual_order(out.chars,0,(int)out.chars.size(),base,out.order);
            for(int i:out.order)out.width+=Detail::advance(out.chars[(size_t)i]);
            max_width=ImMax(max_width,out.width);
            if(last>=count) break;
            first=last;
        }
        if(eol==end) break;
        line=eol+1;
    }
    const ImVec2 origin(window->DC.CursorPos.x,window->DC.CursorPos.y+window->DC.CurrLineTextBaseOffset);
    const ImVec2 size(max_width,g.FontSize*(float)lines.size());
    ImGui::ItemSize(size,0.0f);
    if(!ImGui::ItemAdd(ImRect(origin,ImVec2(origin.x+size.x,origin.y+size.y)),0)) return true;
    const ImU32 color=ImGui::GetColorU32(ImGuiCol_Text);
    for(size_t row=0;row<lines.size();++row) {
        const auto& line=lines[row];float pen=0;
        for(int i:line.order) {
            const auto& c=line.chars[(size_t)i];if(!c.code)continue;
            std::string glyph;UiBidi::append_utf8(glyph,(c.level&1)?UiBidi::mirrored(c.code):c.code);
            const float dx=c.positioned?c.x_offset*g.FontSize:0.0f;
            const float dy=c.positioned?-c.y_offset*g.FontSize:0.0f;
            window->DrawList->AddText(ImVec2(origin.x+pen+dx,origin.y+(float)row*g.FontSize+dy),color,glyph.c_str(),glyph.c_str()+glyph.size());
            pen+=Detail::advance(c);
        }
    }
    return true;
}
/// ImGui::TextUnformatted for text that may be Persian or Arabic. It wraps at
/// the current wrap position, as ImGui's does.
inline void TextUnformatted(const char* text, const char* end = nullptr) {
    if (!end) end = text + strlen(text);
    if (positioned_text_line(text,end)) return;
    if (!UiBidi::has_rtl(text, end) && !UiBidi::has_flag(text,end) && !UiBidi::has_emoji_sequence(text,end) && !UiBidi::has_shaping_script(text,end)) {
        ImGui::TextUnformatted(text, end);
        return;
    }
    ImGuiWindow* const window = ImGui::GetCurrentWindow();
    if (window->SkipItems) return;
    const float wrap_pos = window->DC.TextWrapPos;
    std::string out;
    lay_out(text, end, wrap_pos >= 0.0f ? ImGui::CalcWrapWidthForPos(window->DC.CursorPos, wrap_pos) : 0.0f, out);
    ImGui::PushTextWrapPos(-1.0f); // The lines are broken already.
    ImGui::TextUnformatted(out.c_str(), out.c_str() + out.size());
    ImGui::PopTextWrapPos();
}
/// ImGui::TextWrapped for text that may be Persian or Arabic.
inline void TextWrapped(const char* format, ...) IM_FMTARGS(1);
inline void TextWrapped(const char* format, ...) {
    va_list args;
    va_start(args, format);
    const char* text;
    const char* end;
    ImFormatStringToTempBufferV(&text, &end, format, args);
    va_end(args);
    // As ImGui: a wrap position that is set already is kept.
    const bool wrap_here = ImGui::GetCurrentWindow()->DC.TextWrapPos < 0.0f;
    if (wrap_here) ImGui::PushTextWrapPos(0.0f);
    TextUnformatted(text, end);
    if (wrap_here) ImGui::PopTextWrapPos();
}

// Tooltips must be bounded by the actual viewport, not an unwrapped URL or
// desktop-sized text estimate. Long words/URLs are broken by ImGui itself.
//
// A tooltip window is not a popup as far as Dear ImGui's rounding is concerned:
// BeginTooltip() sets ImGuiWindowFlags_Tooltip but not ImGuiWindowFlags_Popup,
// so the window styles its corners with ImGuiStyleVar_WindowRounding -- and the
// page pushes that to 0 for the root window it draws into. Every hint therefore
// came out with square corners over a page of round ones, and the sponsor card's
// blue ImGuiCol_Border (pushed while the card is drawn) came along with it on
// the one tooltip opened inside that scope, as a blue outline around nothing
// else on the screen. So the tooltip states its own surface, every time: the
// card radius, the panel tone at full strength (BeginTooltipEx has already
// multiplied the style's alpha by 0.6, which made a dark page's hint grey and
// see-through), and the hairline the design system uses instead of a coloured
// border.
//
// This is the only way a hint is drawn. ImGui::SetTooltip() is never called
// directly in this tree: it reuses whatever radius, tone and border the caller
// happens to have pushed, which is what made the corners inconsistent from one
// page to the next.
inline void TooltipV(const char* format, va_list args) {
    const ImGuiViewport* viewport = ImGui::GetMainViewport();
    const float viewport_width = viewport->WorkSize.x;
    const float viewport_height = viewport->WorkSize.y;
    const auto& style = ImGui::GetStyle();
    const float outer_width = std::max(1.0f, viewport_width - 16.0f);
    const float outer_height = std::max(1.0f, viewport_height - 16.0f);
    const ImVec2 padding(10.0f, 8.0f);
    const float wrap_width = std::max(1.0f, std::min(ImGui::GetFontSize() * 35.0f,
        outer_width - padding.x * 2.0f - 1.0f * 2.0f));
    ImGui::SetNextWindowSizeConstraints(ImVec2(0, 0), ImVec2(outer_width, outer_height));
    // Do not set the next window position here. An API-supplied position makes
    // Begin() skip its viewport clamp; BeginTooltip() can instead place the
    // window near the pointer and clamp the finished rectangle to the work area.
    // This matters on phone-sized displays and for long, wrapped hints.
    // WindowRounding, not PopupRounding: a tooltip window is not a popup in
    // ImGui -- BeginTooltipEx() sets ImGuiWindowFlags_Tooltip without
    // ImGuiWindowFlags_Popup, and Begin() locks WindowRounding from
    // (Popup && !Modal) ? PopupRounding : WindowRounding, so a tooltip reads
    // the window radius. The page root pushes WindowRounding to 0 for the
    // whole frame, so without this push every hint inherited that 0 and came
    // out sharp-cornered; the popup values pushed here before were never read
    // for rounding at all. PopupBorderSize is the one popup value a tooltip
    // does read (its border size test names Tooltip explicitly).
    ImGui::PushStyleVar(ImGuiStyleVar_WindowRounding, fcae_paint::radius::kCard);
    ImGui::PushStyleVar(ImGuiStyleVar_PopupBorderSize, fcae_paint::space::kHairline);
    ImGui::PushStyleVar(ImGuiStyleVar_WindowPadding, padding);
    ImGui::PushStyleColor(ImGuiCol_PopupBg, ImGui::ColorConvertU32ToFloat4(fcae_paint::col_surface()));
    ImGui::PushStyleColor(ImGuiCol_Border, ImGui::ColorConvertU32ToFloat4(fcae_paint::col_outline_soft()));
    // The background alpha BeginTooltipEx() decided on from the style's own
    // PopupBg no longer describes the background this tooltip now paints, so it
    // is replaced, not multiplied onto it.
    ImGui::SetNextWindowBgAlpha(1.0f);
    if (ImGui::BeginTooltip()) {
        ImGui::PushTextWrapPos(ImGui::GetCursorPosX() + wrap_width);
        const char* text;
        const char* end;
        ImFormatStringToTempBufferV(&text, &end, format, args);
        TextUnformatted(text, end);
        ImGui::PopTextWrapPos();
        ImGui::EndTooltip();
    }
    ImGui::PopStyleColor(2);
    ImGui::PopStyleVar(3);
}
inline void Tooltip(const char* format, ...) {
    va_list args; va_start(args, format); TooltipV(format, args); va_end(args);
}
inline void ItemTooltip(const char* format, ...) {
    if (!ImGui::IsItemHovered(ImGuiHoveredFlags_ForTooltip)) return;
    va_list args; va_start(args, format); TooltipV(format, args); va_end(args);
}

// The two small marks a text control puts on itself when the pointer is over
// it, drawn here rather than as widgets: both have to sit inside a rectangle
// that belongs to something else (a log row, a textarea's corner), and a widget
// there would take the press the text underneath needs.
namespace Detail {
/// Where the mark sits in `bounds`, inset by one unit of `inset`.
inline ImVec2 CornerMarkPos(const ImVec2& bounds_min, const ImVec2& bounds_max, float size, float inset) {
    return ImVec2(std::max(bounds_min.x, bounds_max.x - inset - size),
                  bounds_min.y + std::max(0.0f, ((bounds_max.y - bounds_min.y) - size) * 0.5f));
}
/// Two sheets of paper, one behind the other: the copy mark, drawn the way the
/// RmlUi page's `.log-copy-mark` is drawn (two rounded outlines, no glyph), so
/// the same affordance looks the same on both layers. Hairlines, not a filled
/// shape: it sits inside text, and a solid mark there reads as a character.
inline void DrawCopyMark(ImDrawList* draw, const ImVec2& pos, float size, ImU32 colour) {
    if (!draw || size <= 2.0f) return;
    const float sheet = size * 0.72f, offset = size * 0.22f;
    const ImVec2 back(pos.x + offset, pos.y);
    const ImVec2 front(pos.x, pos.y + offset);
    draw->AddRect(back, ImVec2(back.x + sheet, back.y + sheet), colour, 2.0f, 0, 1.2f);
    draw->AddRect(front, ImVec2(front.x + sheet, front.y + sheet), colour, 2.0f, 0, 1.2f);
}
inline void DrawCopyTick(ImDrawList* draw, const ImVec2& pos, float size, ImU32 colour) {
    if (!draw || size <= 2.0f) return;
    const ImVec2 a(pos.x, pos.y + size * 0.52f);
    const ImVec2 b(pos.x + size * 0.36f, pos.y + size * 0.88f);
    const ImVec2 c(pos.x + size * 0.96f, pos.y + size * 0.16f);
    draw->AddLine(a, b, colour, 1.6f);
    draw->AddLine(b, c, colour, 1.6f);
}
} // namespace Detail

/// Whether the pointer is a finger rather than a mouse on this frame.
///
/// RmlUi does not tell its elements that a press came from a touch at all (it
/// converts one to a left mouse press), and Dear ImGui says so only on the
/// frame of the press. Both of the marks below therefore ask this, which also
/// treats the platforms whose only pointer is a finger as one.
inline bool PointerIsTouch() {
    const ImGuiIO& io = ImGui::GetIO();
#if defined(ANDROID) || defined(FCAE_IOS)
    (void)io;
    return true;
#else
    return io.MouseSource == ImGuiMouseSource_TouchScreen;
#endif
}
// Keep native, keyboard-accessible TextLink items on each visual line rather
// than shrinking long URLs to unreadable text. The original URL is untouched.
inline bool TextLinkWrapped(const char* text, bool* hovered = nullptr) {
    const float width = std::max(1.0f, ImGui::GetContentRegionAvail().x);
    const char* end = text + std::strlen(text);
    bool pressed = false, any_hovered = false;
    ImGui::PushID(text);
    ImGui::BeginGroup();
    int line = 0;
    for (const char* begin = text; begin < end;) {
        const char* next = ImGui::GetFont()->CalcWordWrapPosition(ImGui::GetFontSize(), begin, end, width);
        if (next <= begin) {
            unsigned int character;
            next = begin + std::max(1, ImTextCharFromUtf8(&character, begin, end));
        }
        ImGui::PushID(line++);
        const std::string label(begin, next);
        pressed |= ImGui::TextLink(label.c_str());
        any_hovered |= ImGui::IsItemHovered();
        ImGui::PopID();
        begin = next;
        while (begin < end && (*begin == ' ' || *begin == '\n' || *begin == '\r')) ++begin;
    }
    ImGui::EndGroup();
    ImGui::PopID();
    if (hovered) *hovered = any_hovered;
    return pressed;
}
inline void TextColoredWrapped(const ImVec4& color, const char* format, ...) {
    ImGui::PushStyleColor(ImGuiCol_Text, color);
    ImGui::PushTextWrapPos(0.0f);
    va_list args;
    va_start(args, format);
    const char* text;
    const char* end;
    ImFormatStringToTempBufferV(&text, &end, format, args);
    va_end(args);
    TextUnformatted(text, end);
    ImGui::PopTextWrapPos();
    ImGui::PopStyleColor();
}

// Host touch/clipboard hooks. Editing and menus remain entirely in ImGui.
inline bool (*touch_hold)(ImGuiID, const ImRect&) = nullptr;
inline bool (*touch_menu)(ImGuiID) = nullptr;
// Set by a host that cannot read its clipboard inside GetClipboardText() and
// keeps a copy instead (Android): asks it to read the clipboard again. The
// answer arrives on a later frame, and the host counts it in
// clipboard_revision. A host that leaves this unset reads the clipboard
// whenever it is asked for.
inline void (*refresh_clipboard)() = nullptr;
inline unsigned clipboard_revision = 0;
namespace Detail {
inline ImGuiContext* context = nullptr;
inline ImGuiID select_id = 0, menu_id = 0, popup_id = 0, restore_id = 0, collapse_id = 0;
inline int select_frame = 0, menu_frame = 0, restore_frame = 0, collapse_frame = 0;
inline int start = 0, end = 0;
inline ImGuiKey action = ImGuiKey_None;
inline ImGuiID editor_id = 0;
inline ImRect editor_rect;
}
inline void close_menu() {
    if (GImGui && Detail::context == GImGui && Detail::popup_id)
        for (int n = 0; n < GImGui->OpenPopupStack.Size; ++n)
            if (GImGui->OpenPopupStack[n].PopupId == Detail::popup_id) {
                ImGui::ClosePopupToLevel(n, true); break;
            }
    Detail::popup_id = 0;
}
inline void reset() {
    close_menu();
    Detail::context = ImGui::GetCurrentContext();
    Detail::select_id = Detail::menu_id = Detail::restore_id = Detail::collapse_id = 0;
    Detail::action = ImGuiKey_None;
    Detail::editor_id = 0;
    Detail::start = Detail::end = 0;
}
inline void reset_android_view() { reset(); }
inline bool wants_keyboard() {
    using namespace Detail;
    if (!GImGui) return false;
    if (context != GImGui) reset();
    if (menu_id && GImGui->FrameCount > menu_frame + 1) { close_menu(); menu_id = 0; }
    if (restore_id && GImGui->FrameCount > restore_frame + 6) { restore_id = 0; action = ImGuiKey_None; }
    if (collapse_id && GImGui->FrameCount > collapse_frame + 6) collapse_id = 0;
    return menu_id || restore_id || collapse_id;
}
// A tap on a text field this frame, whether it starts the editing or the field
// was being edited already. Read once the frame is submitted. A host with an
// on-screen keyboard asks for it again on this: the user can put the keyboard
// away (Back, its own hide key) while the field keeps the focus, and then a
// tap on that field changes nothing else the host could go by. A tap anywhere
// else is not one: the field that had the focus is no longer the active item.
inline bool editor_tapped() {
    const ImGuiContext* g = GImGui;
    return g && g->IO.MouseClicked[ImGuiMouseButton_Left] && g->ActiveId != 0 &&
        g->HoveredId == g->ActiveId && g->InputTextState.ID == g->ActiveId;
}
// Touch adapters call this on the physical Down, before deciding whether a
// completed gesture becomes a click. Otherwise the popup blocks hover capture
// and the adapter may suppress the very tap that should dismiss the menu.
inline void pointer_down(ImVec2 position) {
    using namespace Detail;
    if (!GImGui || context != GImGui) return;
    if (menu_id && popup_id) {
        for (const auto& popup : GImGui->OpenPopupStack)
            if (popup.PopupId == popup_id && popup.Window && popup.Window->Rect().Contains(position))
                return; // Actual menu actions keep their real selection.
    }
    const ImGuiID owner = editor_id ? editor_id : menu_id;
    const bool outside_editor = owner && (editor_id != owner || !editor_rect.Contains(position));
    if (!menu_id && !outside_editor) return;
    close_menu();
    menu_id = select_id = restore_id = collapse_id = 0;
    action = ImGuiKey_None;
    if (outside_editor) {
        // Clear the real InputText range, not merely its painted highlight.
        // Leave another control's active ID alone so its tap can complete.
        if (auto* state = ImGui::GetInputTextState(owner)) state->ClearSelection();
        if (GImGui->ActiveId == owner) ImGui::ClearActiveID();
        editor_id = 0;
        start = end = 0;
    }
}
inline void prepare(const char* label) {
    wants_keyboard(); // Also expires a pending restore if the field disappeared.
    if (ImGui::IsMouseClicked(ImGuiMouseButton_Left)) pointer_down(ImGui::GetIO().MousePos);
    const ImGuiID id = ImGui::GetID(label);
    // A text-actions popup must not turn the editor's selection into a visual
    // imitation. Keep the real InputText state active so ImGui renders and
    // operates on its own selected range (including wrapped/multiline text).
    if (id != 0 && Detail::menu_id == id && Detail::popup_id != 0 &&
        ImGui::IsPopupOpen(Detail::popup_id, ImGuiPopupFlags_None)) {
        if (auto* state = ImGui::GetInputTextState(id)) {
            if (GImGui->ActiveId == 0) {
                ImGui::SetActiveID(id, ImGui::GetCurrentWindow());
                state->SetSelection(std::clamp(Detail::start, 0, state->TextLen),
                                    std::clamp(Detail::end, 0, state->TextLen));
            }
        }
    }
    if (Detail::restore_id == id) {
        if (GImGui->ActiveId && GImGui->ActiveId != id) {
            // A button/another field owns an in-progress gesture. Never steal
            // it between press and release just to restore a text selection.
            Detail::restore_id = Detail::collapse_id = 0;
            Detail::action = ImGuiKey_None;
        } else ImGui::SetKeyboardFocusHere();
    }
}
inline void finish(ImGuiInputTextFlags flags, const char* text) {
    using namespace Detail;
    if ((flags & ImGuiInputTextFlags_ReadOnly) || (GImGui->LastItemData.ItemFlags & ImGuiItemFlags_Disabled)) return;
    const ImGuiID id = ImGui::GetItemID();
    // Clipped/omitted widgets can leave a zero LastItem ID. Zero is also our
    // "no pending action" sentinel: never dispatch hooks or open a popup for it.
    if (id == 0) return;
    auto* state = ImGui::GetInputTextState(id);
    if (state && (GImGui->ActiveId == id || menu_id == id)) {
        editor_id = id;
        editor_rect = ImRect(ImGui::GetItemRectMin(), ImGui::GetItemRectMax());
        editor_rect.ClipWith(ImGui::GetCurrentWindow()->ClipRect);
    }
    const bool restoring_action = restore_id == id;
    if (touch_hold && touch_hold(id, ImRect(ImGui::GetItemRectMin(), ImGui::GetItemRectMax()))) {
        if (refresh_clipboard) refresh_clipboard();
        select_id = id; select_frame = GImGui->FrameCount;
    }
    if (select_id == id && state && GImGui->ActiveId == id && GImGui->FrameCount > select_frame) {
        state->SelectAll(); select_id = 0;
    }
    if (collapse_id == id && state && GImGui->ActiveId == id && GImGui->FrameCount > collapse_frame) {
        state->ClearSelection(); collapse_id = 0;
    }
    if (restore_id == id && state && GImGui->ActiveId == id &&
        GImGui->ActiveIdPreviousFrame == id && GImGui->FrameCount > restore_frame) {
        state->SetSelection(std::clamp(start, 0, state->TextLen), std::clamp(end, 0, state->TextLen));
        if (action != ImGuiKey_None) {
            ImGuiIO& io = ImGui::GetIO();
            const ImGuiKey modifier = io.ConfigMacOSXBehaviors ? ImGuiMod_Super : ImGuiMod_Ctrl;
            io.AddKeyEvent(modifier, true); io.AddKeyEvent(action, true);
            io.AddKeyEvent(action, false); io.AddKeyEvent(modifier, false);
            collapse_id = id; collapse_frame = GImGui->FrameCount;
        }
        restore_id = 0; action = ImGuiKey_None;
    }
    const bool open = (touch_menu && touch_menu(id)) ||
        (ImGui::IsItemHovered() && ImGui::IsMouseReleased(ImGuiMouseButton_Right));
    ImGui::PushID((int)id);
    if (open) {
        if (refresh_clipboard) refresh_clipboard();
        start = state ? state->GetSelectionStart() : 0;
        end = state ? state->GetSelectionEnd() : 0;
        menu_id = id; menu_frame = GImGui->FrameCount;
        popup_id = ImGui::GetID("Text actions");
        ImGui::OpenPopup("Text actions");
    }
    if (menu_id == id) {
        menu_frame = GImGui->FrameCount;
        // The editor stays active for its native selection, but must not
        // block hover/press ownership of the popup's real MenuItem widgets.
        if (GImGui->ActiveId == id) GImGui->ActiveIdAllowOverlap = true;
    }
    if (menu_id == id && popup_id != 0 && ImGui::BeginPopup("Text actions", ImGuiWindowFlags_NoFocusOnAppearing)) {
        // NoFocusOnAppearing preserves native editor selection, but must not
        // leave this popup behind a multiline editor's child window.
        ImGui::BringWindowToDisplayFront(ImGui::GetCurrentWindow());
        const bool password = (flags & ImGuiInputTextFlags_Password) != 0;
        const bool selected = start != end;
        ImGuiKey key = ImGuiKey_None;
        const bool all = ImGui::MenuItem("Select all");
        if (ImGui::MenuItem("Cut", nullptr, false, selected && !password)) key = ImGuiKey_X;
        if (ImGui::MenuItem("Copy", nullptr, false, selected && !password)) key = ImGuiKey_C;
        const char* clipboard = ImGui::GetClipboardText();
        if (ImGui::MenuItem("Paste", nullptr, false, clipboard && *clipboard)) key = ImGuiKey_V;
        if (all || key != ImGuiKey_None) {
            if (all) { start = 0; end = (int)strlen(text); }
            restore_id = id; restore_frame = GImGui->FrameCount; action = key;
        }
        ImGui::EndPopup();
    }
    if (menu_id == id && !ImGui::IsPopupOpen("Text actions")) {
        menu_id = popup_id = 0;
        // Dismissing the menu without an action preserves the selection. A tap
        // on another active control must not pull focus back to this editor.
        if (!restoring_action && !restore_id && !collapse_id && (!GImGui->ActiveId || GImGui->ActiveId == id)) {
            restore_id = id; restore_frame = GImGui->FrameCount;
        }
    }
    ImGui::PopID();
}

// A one-line field with Persian or Arabic in it. ImGui draws the bytes of the
// buffer from left to right and finds a clicked character in that layout, so
// for the call it gets transparent colours for the text, the selection and the
// caret, and those are drawn here, laid out as they read; a click is placed
// here as well. A field without such text is ImGui's alone, as it always was.
namespace Detail {
struct RtlField {
    bool on = false;
    bool arrows_swapped = false;
    int cursor_before = -1;
    int anchor_before = -1;
    int visual_move = 0;
    bool extend_selection = false;
    ImU32 text = 0, caret = 0, selection = 0;
};
// How far the field being edited is scrolled: there is one at a time.
inline ImGuiID rtl_scroll_id = 0;
inline float rtl_scroll_x = 0.0f;
// One logical byte position can have two visual positions at a bidi run
// boundary. Keep the chosen visual edge across consecutive arrow presses.
inline ImGuiID visual_affinity_id=0;
inline std::string visual_affinity_text;
inline int visual_affinity_edge=-1,visual_affinity_cursor=-1;
inline float visual_affinity_x=0;

inline void swap_arrow_keys() {
    std::swap(*ImGui::GetKeyData(ImGuiKey_LeftArrow), *ImGui::GetKeyData(ImGuiKey_RightArrow));
}
/// Make a whole character -- an emoji with its parts, a letter with its
/// marks -- one edit unit for a deletion. The underlying widget owns the
/// UTF-8/undo buffer and deletes one code point at a time; widening its
/// selection to the character before the key is processed lets its normal
/// delete and undo paths remove the character whole.
inline void expand_grapheme_delete(const char* label) {
    ImGuiInputTextState* state = ImGui::GetInputTextState(ImGui::GetID(label));
    if (!state || !state->TextA.Data || GImGui->ActiveId != ImGui::GetID(label)) return;
    if (state->HasSelection() || GImGui->IO.KeyCtrl || GImGui->IO.KeyAlt || GImGui->IO.KeySuper) return;
    const bool back = ImGui::IsKeyPressed(ImGuiKey_Backspace, true);
    const bool forward = ImGui::IsKeyPressed(ImGuiKey_Delete, true);
    if (!back && !forward) return;
    int from = 0, to = 0;
    if (UiBidi::grapheme_delete_range(state->TextA.Data, state->TextA.Data + state->TextLen,
                                       state->GetCursorPos(), !back, from, to))
        state->SetSelection(from, to);
}
inline RtlField rtl_field_begin(const char* label, const char* buf, ImGuiInputTextFlags flags) {
    RtlField field;
    expand_grapheme_delete(label);
    const char* const end = buf + strlen(buf);
    if ((flags & ImGuiInputTextFlags_Password) || (!UiBidi::has_rtl(buf, end) && !UiBidi::has_flag(buf,end) && !UiBidi::has_emoji_sequence(buf,end) && !UiBidi::has_shaping_script(buf,end))) return field;
    field.on = true;
    if (ImGuiInputTextState* state=ImGui::GetInputTextState(ImGui::GetID(label))) {
        if (GImGui->ActiveId==ImGui::GetID(label) && state->TextA.Data) {
            field.cursor_before=state->GetCursorPos();
            if ((GImGui->IO.KeyShift || !state->HasSelection()) && !GImGui->IO.KeyCtrl && !GImGui->IO.KeyAlt && !GImGui->IO.KeySuper) {
                field.extend_selection=GImGui->IO.KeyShift;
                field.anchor_before=state->HasSelection() ? state->GetSelectionStart() : field.cursor_before;
                if (ImGui::IsKeyPressed(ImGuiKey_LeftArrow,true)) field.visual_move=-1;
                else if (ImGui::IsKeyPressed(ImGuiKey_RightArrow,true)) field.visual_move=1;
            }
        }
    }
    field.text = ImGui::GetColorU32(ImGuiCol_Text);
    field.caret = ImGui::GetColorU32(ImGuiCol_InputTextCursor);
    field.selection = ImGui::GetColorU32(ImGuiCol_TextSelectedBg);
    ImGui::PushStyleColor(ImGuiCol_Text, (ImU32)0);
    ImGui::PushStyleColor(ImGuiCol_InputTextCursor, (ImU32)0);
    ImGui::PushStyleColor(ImGuiCol_TextSelectedBg, (ImU32)0);
    // In a right-to-left paragraph the Left key moves on through the text and
    // Right moves back: for ImGui, which knows one direction, they change places.
    if (GImGui->ActiveId == ImGui::GetID(label) && UiBidi::base_level(buf, end)) {
        swap_arrow_keys();
        field.arrows_swapped = true;
    }
    return field;
}
inline void rtl_field_end(const RtlField& field, const char* label, const char* buf) {
    if (!field.on) return;
    if (field.arrows_swapped) swap_arrow_keys();
    ImGui::PopStyleColor(3);
    ImGuiContext& g = *GImGui;
    if (!(g.LastItemData.StatusFlags & ImGuiItemStatusFlags_Visible)) return;
    const ImGuiStyle& style = g.Style;
    const ImGuiID id = g.LastItemData.ID;
    const ImRect frame = g.LastItemData.NavRect;
    ImDrawList* const draw = ImGui::GetWindowDrawList();
    // The label beside the field went transparent with the text.
    if (const char* const label_end = ImGui::FindRenderedTextEnd(label); label_end != label)
        draw->AddText(ImVec2(frame.Max.x + style.ItemInnerSpacing.x, frame.Min.y + style.FramePadding.y),
                      field.text, label, label_end);

    // While the field is edited the text is ImGui's copy, not the caller's.
    ImGuiInputTextState* const state = ImGui::GetInputTextState(id);
    const bool active = state && g.ActiveId == id && state->TextA.Data;
    const char* const text = active ? state->TextA.Data : buf;
    const char* const text_end = text + (active ? (size_t)state->TextLen : strlen(buf));
    std::vector<UiBidi::Char> chars;
    std::vector<int> order;
    const int base = UiBidi::paragraph(text, text_end, chars, has_form);
    const int count = (int)chars.size();
    UiBidi::visual_order(chars, 0, count, base, order);
    if (active && field.cursor_before>=0 && field.visual_move) {
        // Navigate the visual boundaries rather than reversing every arrow in
        // an RTL paragraph: mixed LTR/RTL runs do not share one direction.
        std::vector<int> edges;std::vector<float> edge_x;float pen=0;
        const auto add_edge=[&](int logical,float x) {
            if(edges.empty() || edges.back()!=logical) {edges.push_back(logical);edge_x.push_back(x);}
        };
        for (int i : order) {
            const auto& c=chars[(size_t)i];
            const float w=advance(c);
            if (!c.code || w<=0.0f) continue;
            int end=c.end;
            for(int j=i+1;j<count && !chars[(size_t)j].code;++j) end=chars[(size_t)j].end;
            const bool rtl=(c.level&1)!=0;
            add_edge(rtl?end:c.begin,pen);pen+=w;add_edge(rtl?c.begin:end,pen);
        }
        int index=-1;
        if(visual_affinity_id==id && visual_affinity_text==std::string(text,text_end) &&
           visual_affinity_cursor==field.cursor_before && visual_affinity_edge>=0 &&
           visual_affinity_edge<(int)edges.size() && edges[(size_t)visual_affinity_edge]==field.cursor_before)
            index=visual_affinity_edge;
        else {
            auto at=std::find(edges.begin(),edges.end(),field.cursor_before);
            if(at!=edges.end()) index=(int)(at-edges.begin());
        }
        if(index>=0) {
            const int candidate=index+field.visual_move;
            const int pos=candidate>=0 && candidate<(int)edges.size()?candidate:index;
            const int target=edges[(size_t)pos];
            state->SetSelection(field.extend_selection ? field.anchor_before : target,target);
            visual_affinity_id=id;visual_affinity_text.assign(text,text_end);
            visual_affinity_edge=pos;visual_affinity_cursor=target;visual_affinity_x=edge_x[(size_t)pos];
        }
    }
    // Where each character stands on the line.
    std::vector<float> left((size_t)count), wide((size_t)count);
    float total = 0.0f;
    for (const int at : order) {
        left[(size_t)at] = total;
        wide[(size_t)at] = advance(chars[(size_t)at]);
        total += wide[(size_t)at];
    }
    // The caret stands at the far edge of the character it follows: the left
    // edge when that one runs right to left. A mark and the alef of a ligature
    // have no width of their own and go with the letter before them.
    const auto caret_at = [&](int cursor) -> float {
        if (active && visual_affinity_id==id && visual_affinity_cursor==cursor && visual_affinity_text==std::string(text,text_end)) return visual_affinity_x;
        if (count == 0) return 0.0f;
        int before = -1;
        for (int i = 0; i < count && chars[(size_t)i].end <= cursor; ++i) before = i;
        while (before > 0 && wide[(size_t)before] <= 0.0f) --before;
        if (before < 0) return (chars[0].level & 1) ? left[0] + wide[0] : left[0];
        const size_t at = (size_t)before;
        return (chars[at].level & 1) ? left[at] : left[at] + wide[at];
    };
    // The cursor for a point on the line: before or after the character under
    // it, by the half of it the point is in.
    const auto cursor_at = [&](float x) -> int {
        int under = -1;
        for (const int at : order) {
            if (wide[(size_t)at] <= 0.0f) continue;
            under = at;
            if (x < left[(size_t)at] + wide[(size_t)at]) break;
        }
        if (under < 0) return 0;
        const bool right_half = x >= left[(size_t)under] + wide[(size_t)under] * 0.5f;
        if (right_half == ((chars[(size_t)under].level & 1) != 0)) return chars[(size_t)under].begin;
        int last = under;
        while (last + 1 < count && wide[(size_t)last + 1] <= 0.0f) ++last;
        return chars[(size_t)last].end;
    };

    const float inner = ImMax(1.0f, frame.GetWidth() - style.FramePadding.x * 2.0f);
    // A right-to-left line that does not fit shows its beginning: the right end.
    float scroll = base && total > inner ? total - inner : 0.0f;
    if (active) {
        if (rtl_scroll_id != id) {
            rtl_scroll_id = id;
            rtl_scroll_x = scroll;
        }
        // ImGui has placed the click in its own layout of the text. Place it in this one.
        const ImGuiIO& io = g.IO;
        const float mouse = io.MousePos.x - frame.Min.x - style.FramePadding.x + rtl_scroll_x;
        if (!state->SelectedAllMouseLock) {
            // Where a selection being extended began. Without one ImGui leaves
            // its two ends wherever they last were, and it begins at the cursor.
            const int anchor = state->HasSelection() ? state->GetSelectionStart() : state->GetCursorPos();
            if (io.MouseClicked[0] && g.HoveredId == id) {
                visual_affinity_id=0;
                const int at = cursor_at(mouse);
                if (io.KeyShift) state->SetSelection(anchor, at);
                else if (io.MouseClickedCount[0] == 1) state->SetSelection(at, at);
                else if (io.MouseClickedCount[0] % 2 == 0) {
                    // The second click takes the word: letters, digits and what joins them.
                    const auto in_word = [](const UiBidi::Char& c) {
                        return c.cls == UiBidi::L || c.cls == UiBidi::R || c.cls == UiBidi::AL || c.cls == UiBidi::EN
                            || c.cls == UiBidi::AN || c.cls == UiBidi::NSM || c.cls == UiBidi::BN;
                    };
                    int first = 0;
                    while (first < count && chars[(size_t)first].end <= at) ++first;
                    int last = first;
                    while (first > 0 && in_word(chars[(size_t)first - 1])) --first;
                    while (last < count && in_word(chars[(size_t)last])) ++last;
                    if (first < last) state->SetSelection(chars[(size_t)first].begin, chars[(size_t)last - 1].end);
                }
            } else if (io.MouseDown[0] && !io.MouseClicked[0] && (io.MouseDelta.x != 0.0f || io.MouseDelta.y != 0.0f)) {
                visual_affinity_id=0;
                state->SetSelection(anchor, cursor_at(mouse));
            }
        }
        // Keep the caret in view, by the same step ImGui scrolls with.
        const float caret = caret_at(state->GetCursorPos());
        if (caret < rtl_scroll_x) rtl_scroll_x = caret - inner * 0.25f;
        else if (caret > rtl_scroll_x + inner) rtl_scroll_x = caret - inner * 0.75f;
        rtl_scroll_x = IM_TRUNC(ImClamp(rtl_scroll_x, 0.0f, ImMax(0.0f, total - inner)));
        scroll = rtl_scroll_x;
    } else if (rtl_scroll_id == id) {
        rtl_scroll_id = 0;
    }

    // Drawn where and how ImGui draws them: the selection a little taller than
    // the line, the caret a little shorter.
    const ImVec2 origin(frame.Min.x + style.FramePadding.x - scroll, frame.Min.y + style.FramePadding.y);
    draw->PushClipRect(frame.Min, frame.Max, true);
    if (active && state->HasSelection()) {
        const int from = ImMin(state->GetSelectionStart(), state->GetSelectionEnd());
        const int to = ImMax(state->GetSelectionStart(), state->GetSelectionEnd());
        // One rectangle for each stretch of selected characters standing side by side.
        bool open = false;
        float x0 = 0.0f, x1 = 0.0f;
        const auto close = [&] {
            if (open) draw->AddRectFilled(ImVec2(origin.x + x0, origin.y - 1.0f), ImVec2(origin.x + x1, origin.y + g.FontSize + 2.0f), field.selection);
            open = false;
        };
        for (const int at : order) {
            const UiBidi::Char& c = chars[(size_t)at];
            if (wide[(size_t)at] <= 0.0f) continue;
            if (c.end <= from || c.begin >= to) { close(); continue; }
            if (!open) x0 = left[(size_t)at];
            open = true;
            x1 = left[(size_t)at] + wide[(size_t)at];
        }
        close();
    }
    // Draw the shaped glyphs at the positions returned by HarfBuzz. ImGui's
    // ordinary AddText uses cmap advances and would drop the GPOS adjustments.
    for (const int at : order) {
        const auto& c=chars[(size_t)at];
        if (!c.code) continue;
        std::string glyph;
        UiBidi::append_utf8(glyph,(c.level&1) ? UiBidi::mirrored(c.code) : c.code);
        const float dx=c.positioned ? c.x_offset*g.FontSize : 0.0f;
        const float dy=c.positioned ? -c.y_offset*g.FontSize : 0.0f;
        draw->AddText(ImVec2(origin.x+left[(size_t)at]+dx,origin.y+dy),field.text,glyph.c_str(),glyph.c_str()+glyph.size());
    }
    if (active && (!g.IO.ConfigInputTextCursorBlink || state->CursorAnim <= 0.0f || ImFmod(state->CursorAnim, 1.20f) <= 0.80f)) {
        const float x = IM_TRUNC(origin.x + caret_at(state->GetCursorPos()));
        draw->AddRectFilled(ImVec2(x, origin.y + 1.0f), ImVec2(x + ImMax(1.0f, style.InputTextCursorSize), origin.y + g.FontSize - 1.0f), field.caret);
    }
    draw->PopClipRect();
}
}

/// The look of a field, for the duration of one widget.
///
/// Stock Dear ImGui draws every frame -- a text input, a combo box, a check
/// box, a slider, a number box -- from the FrameBg colours, which the theme
/// sets, and from ImGuiCol_Border at FrameBorderSize, which it does not: that
/// border colour is shared with windows, child windows, tabs, images and radio
/// buttons, and the theme keeps its size at zero so that none of them is
/// outlined. The hairline a field needs is therefore pushed around the widget
/// itself: a search box is a box, and nothing else in the window changes.
struct FieldStyle {
    FieldStyle() {
        ImGui::PushStyleColor(ImGuiCol_Border, ImGui::ColorConvertU32ToFloat4(fcae_paint::col_field_edge()));
        ImGui::PushStyleVar(ImGuiStyleVar_FrameBorderSize, 1.0f);
    }
    ~FieldStyle() { ImGui::PopStyleVar(); ImGui::PopStyleColor(); }
    FieldStyle(const FieldStyle&) = delete;
    FieldStyle& operator=(const FieldStyle&) = delete;
};

/// A field that can hold a hint. The hint is drawn in ImGuiCol_TextDisabled,
/// which is the caption colour everywhere else and too dim to be an invitation
/// to type; for the field the hint gets the muted ink instead. Nothing else
/// inside one of these widgets reads that colour.
struct TextFieldStyle : FieldStyle {
    TextFieldStyle() {
        ImGui::PushStyleColor(ImGuiCol_TextDisabled, ImGui::ColorConvertU32ToFloat4(fcae_paint::col_ink_muted()));
    }
    ~TextFieldStyle() { ImGui::PopStyleColor(); }
};

inline bool InputText(const char* label, char* buf, size_t size, ImGuiInputTextFlags flags = 0) {
    prepare(label);
    const Detail::RtlField rtl_field = Detail::rtl_field_begin(label, buf, flags);
    bool changed;
    {
        const TextFieldStyle field;
        changed = ImGui::InputText(label, buf, size, flags);
    }
    Detail::rtl_field_end(rtl_field, label, buf);
    finish(flags, buf);
    return changed;
}
inline bool InputTextWithHint(const char* label, const char* hint, char* buf, size_t size, ImGuiInputTextFlags flags = 0) {
    prepare(label);
    const Detail::RtlField rtl_field = Detail::rtl_field_begin(label, buf, flags);
    bool changed;
    {
        const TextFieldStyle field;
        changed = ImGui::InputTextWithHint(label, hint, buf, size, flags);
    }
    Detail::rtl_field_end(rtl_field, label, buf);
    finish(flags, buf);
    return changed;
}
/// The fixed-width font, which the frontends add after the UI's own
/// (ui_font.h); null where only one font was added. A field of several lines
/// holds a config, bridge lines or routes: text whose columns and indentation
/// matter.
inline ImFont* code_font() {
    const ImVector<ImFont*>& fonts = ImGui::GetIO().Fonts->Fonts;
    return fonts.Size > 1 ? fonts[1] : nullptr;
}
inline bool InputTextMultiline(const char* label, char* buf, size_t size, const ImVec2& dimensions = ImVec2(), ImGuiInputTextFlags flags = 0) {
    prepare(label);
    Detail::expand_grapheme_delete(label);
    bool changed;
    {
        const TextFieldStyle field;
        ImFont* const code = code_font();
        if (code) ImGui::PushFont(code, 0.0f);
        changed = ImGui::InputTextMultiline(label, buf, size, dimensions, flags);
        if (code) ImGui::PopFont();
    }
    finish(flags, buf);
    return changed;
}
inline bool InputTextMultilineWithHint(const char* label, const char* hint, char* buf, size_t size,
                                       const ImVec2& dimensions, ImGuiInputTextFlags flags = 0) {
    prepare(label);
    Detail::expand_grapheme_delete(label);
    bool changed;
    {
        // The hint below is drawn by hand, so it has to be inside the field's
        // own colours as well.
        const TextFieldStyle field;
        ImFont* const code = code_font();
        if (code) ImGui::PushFont(code, 0.0f);
        changed = ImGui::InputTextMultiline(label, buf, size, dimensions, flags);
        if (code) ImGui::PopFont();
        if (!buf[0] && !ImGui::IsItemActive() && ImGui::IsItemVisible()) {
            const auto& children = ImGui::GetCurrentWindow()->DC.ChildWindows;
            ImGuiWindow* child = children.empty() ? nullptr : children.back();
            if (child && child->ChildId == ImGui::GetItemID()) {
                const ImVec2 padding = ImGui::GetStyle().FramePadding;
                const ImVec2 start(child->InnerRect.Min.x + padding.x, child->InnerRect.Min.y + padding.y);
                const ImVec2 end(child->InnerRect.Max.x - padding.x, child->InnerRect.Max.y - padding.y);
                if (end.x > start.x && end.y > start.y) {
                    ImDrawList* draw = child->DrawList;
                    draw->PushClipRect(start, end, true);
                    draw->AddText(ImGui::GetFont(), ImGui::GetFontSize() * 0.85f, start,
                                  ImGui::GetColorU32(ImGuiCol_TextDisabled), hint, nullptr, end.x - start.x);
                    draw->PopClipRect();
                }
            }
        }
    }
    finish(flags, buf);
    return changed;
}

}
