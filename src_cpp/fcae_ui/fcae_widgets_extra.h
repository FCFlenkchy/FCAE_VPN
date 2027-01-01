// FCAE additive widgets: controls Dear ImGui does not have, built on top of a
// stock Dear ImGui.
//
// These namespaced controls add switches, segmented controls, pills and tiles
// without replacing or modifying Dear ImGui's own widgets. They use ImGui's
// internal interaction primitives as well as its public draw-list API, so the
// pinned Dear ImGui version remains an important compatibility boundary.
//
// The point of writing them this way rather than painting in application code is
// that application code has no id, no hit rectangle and no keyboard path. These
// do, which is what makes them controls rather than decorations.
//
// Usage, from any application that already has a Dear ImGui context:
//
//     fcae::Switch("autoupdate", &g_app.auto_update);
//     fcae::Segmented("ipver", labels, 3, &g_app.ip_version);
//     fcae::Pill("up to date", fcae::PillState::Good);

#ifndef FCAE_WIDGETS_EXTRA_H
#define FCAE_WIDGETS_EXTRA_H

#include "imgui.h"
#include "imgui_internal.h"
#include "fcae_paint.h"
#include "ui_text_input.h"

void ui_request_redraw();

#include <algorithm>
#include <cmath>
#include <cstdlib>

namespace fcae {

namespace detail {

// ImGui's ImVec2 arithmetic operators only exist when IMGUI_DEFINE_MATH_OPERATORS
// is set before imgui.h is first included, which this header cannot control.
// These two helpers do the same job and are safe wherever it is included.
inline ImVec2 Offset(const ImVec2& p, float x, float y) { return ImVec2(p.x + x, p.y + y); }
inline ImVec2 Add(const ImVec2& a, const ImVec2& b) { return ImVec2(a.x + b.x, a.y + b.y); }
inline float MaxF(float a, float b) { return a > b ? a : b; }

// Colours are the same tokens as fcae_paint.h, so an additive control sits on a
// page next to a restyled one without a seam. Kept here as plain constants so
// this header does not depend on the paint layer.
inline ImU32 Rgb(int r, int g, int b, int a = 255) { return IM_COL32(r, g, b, a); }
inline ImU32 Track() { return Rgb(255, 255, 255, 30); }
inline ImU32 TrackHover() { return Rgb(255, 255, 255, 48); }
inline ImU32 Accent() { return Rgb(94, 234, 212); }
inline ImU32 AccentHover() { return Rgb(125, 240, 225); }
inline ImU32 AccentLow() { return Rgb(45, 212, 191); }
inline ImU32 AccentEdge() { return Rgb(155, 248, 235); }
inline ImU32 AccentRim() { return Rgb(125, 211, 252); }
inline ImU32 Outline() { return Rgb(255, 255, 255, 30); }
inline ImU32 InkOnAccent() { return Rgb(246, 255, 253); }
inline ImU32 InkMuted() { return Rgb(159, 178, 206); }
inline ImU32 KnobOff() { return Rgb(221, 232, 248); }
inline ImU32 InkFaint() { return Rgb(112, 134, 166); }
inline ImU32 Good() { return Rgb(94, 234, 212); }
inline ImU32 Warn() { return Rgb(251, 191, 36); }
inline ImU32 Bad() { return Rgb(251, 113, 133); }

} // namespace detail

// Apply the existing FCAE ButtonBody painter to stock ImGui's button behavior,
// layout, label, IDs, clipping, keyboard focus and accessibility. The stock
// widget implementation stays untouched and is still usable independently.
inline bool PaintedButton(const char* label, const ImVec2& size = ImVec2(0,0), bool small = false) {
    ImGuiWindow* window = ImGui::GetCurrentWindow();
    if (window->SkipItems) return false;
    ImGuiContext& g=*GImGui;
    bool tinted=false;
    for (const auto& color : g.ColorStack) if (color.Col==ImGuiCol_Button) { tinted=true; break; }
    fcae_paint::Tint tint;
    if (tinted) {
        tint.present=true;
        tint.base=ImGui::ColorConvertFloat4ToU32(g.Style.Colors[ImGuiCol_Button]);
        tint.hover=ImGui::ColorConvertFloat4ToU32(g.Style.Colors[ImGuiCol_ButtonHovered]);
        tint.active=ImGui::ColorConvertFloat4ToU32(g.Style.Colors[ImGuiCol_ButtonActive]);
    }
    ImDrawList* draw=window->DrawList;
    const char* label_end=ImGui::FindRenderedTextEnd(label);
    const bool shaped_label=!g.LogEnabled && UiBidi::has_shaping_script(label,label_end);
    const ImU32 label_color=ImGui::GetColorU32(ImGuiCol_Text);
    ImDrawListSplitter splitter; splitter.Split(draw,2); splitter.SetCurrentChannel(draw,1);
    ImGui::PushStyleColor(ImGuiCol_Button,ImVec4(0,0,0,0));
    ImGui::PushStyleColor(ImGuiCol_ButtonHovered,ImVec4(0,0,0,0));
    ImGui::PushStyleColor(ImGuiCol_ButtonActive,ImVec4(0,0,0,0));
    ImGui::PushStyleVar(ImGuiStyleVar_FrameBorderSize,0.0f);
    if(shaped_label)ImGui::PushStyleColor(ImGuiCol_Text,ImVec4(0,0,0,0));
    const bool pressed=small ? ImGui::SmallButton(label) : ImGui::Button(label,size);
    if(shaped_label)ImGui::PopStyleColor();
    ImGui::PopStyleVar(); ImGui::PopStyleColor(3);
    const bool visible=ImGui::IsItemVisible();
    const ImVec2 lo=ImGui::GetItemRectMin(), hi=ImGui::GetItemRectMax();
    if(visible && shaped_label) {
        std::vector<UiBidi::Char> chars;std::vector<int> order;
        const int base=UiBidi::paragraph(label,label_end,chars,UiText::Detail::has_form);
        UiBidi::visual_order(chars,0,(int)chars.size(),base,order);
        float width=0;for(int i:order)width+=UiText::Detail::advance(chars[(size_t)i]);
        const ImVec2 pad(g.Style.FramePadding.x,small?0.0f:g.Style.FramePadding.y);
        const float available_x=ImMax(0.0f,hi.x-lo.x-2*pad.x),available_y=ImMax(0.0f,hi.y-lo.y-2*pad.y);
        const ImVec2 start(lo.x+pad.x+ImMax(0.0f,available_x-width)*g.Style.ButtonTextAlign.x,
                           lo.y+pad.y+ImMax(0.0f,available_y-g.FontSize)*g.Style.ButtonTextAlign.y);
        draw->PushClipRect(lo,hi,true);float pen=0;
        for(int i:order) {
            const auto& c=chars[(size_t)i];if(!c.code)continue;
            std::string glyph;UiBidi::append_utf8(glyph,(c.level&1)?UiBidi::mirrored(c.code):c.code);
            draw->AddText(ImVec2(start.x+pen+(c.positioned?c.x_offset*g.FontSize:0),
                                 start.y-(c.positioned?c.y_offset*g.FontSize:0)),label_color,glyph.c_str(),glyph.c_str()+glyph.size());
            pen+=UiText::Detail::advance(c);
        }
        draw->PopClipRect();
    }
    fcae_paint::Interaction interaction;
    interaction.hovered=ImGui::IsItemHovered(); interaction.held=ImGui::IsItemActive();
    interaction.focused=ImGui::IsItemFocused();
    interaction.disabled=(g.LastItemData.ItemFlags & ImGuiItemFlags_Disabled)!=0;
    {
        // Ease hover and press when motion is on; snap when it is off.
        const ImGuiID item_id = window->GetID(label);
        const ImGuiID hover_id = ImHashStr("btn_h", 0, item_id);
        const ImGuiID held_id = ImHashStr("btn_d", 0, item_id);
        const float target_h = interaction.hovered ? 1.0f : 0.0f;
        const float target_d = interaction.held ? 1.0f : 0.0f;
        float hv = ImGui::GetStateStorage()->GetFloat(hover_id, target_h);
        float hd = ImGui::GetStateStorage()->GetFloat(held_id, target_d);
        if (fcae_paint::AnimationsEnabled()) {
            const float dt = std::min(0.1f, std::max(0.0f, ImGui::GetIO().DeltaTime));
            const float k = 1.0f - std::exp(-dt * 18.0f);
            hv += (target_h - hv) * k;
            hd += (target_d - hd) * k;
            if (std::fabs(target_h - hv) < 0.002f) hv = target_h;
            if (std::fabs(target_d - hd) < 0.002f) hd = target_d;
        } else {
            hv = target_h; hd = target_d;
        }
        ImGui::GetStateStorage()->SetFloat(hover_id, hv);
        ImGui::GetStateStorage()->SetFloat(held_id, hd);
        if (hv != target_h || hd != target_d) ui_request_redraw();
        interaction.hover_t = hv;
        interaction.held_t = hd;
    }
    splitter.SetCurrentChannel(draw,0);
    if (visible) fcae_paint::ButtonBody(draw,{lo,hi},interaction,fcae_paint::Button_Default,g.Style.FrameRounding,tint);
    splitter.Merge(draw);
    return pressed;
}
inline bool Button(const char* label, const ImVec2& size=ImVec2(0,0)) { return PaintedButton(label,size); }
inline bool SmallButton(const char* label) { return PaintedButton(label,ImVec2(0,0),true); }

/// The stock controls that take a value, with the field look a text input
/// gets from UiText::FieldStyle. A combo box, a check box, a radio button, a
/// slider and a number box are fields too: each is drawn as a frame from the
/// same colours, so each needs the same hairline, or a dialog's search box is
/// a box and the combo beside it is not. Only the widget's own frame is
/// affected -- the border colour is pushed for the duration of the call.
// ---- Unified Aurora dropdown ------------------------------------------------
//
// Every combo box in the app (saved-core backend pickers, transport, log level,
// region, destination routing, Firefox settings...) draws the same Aurora
// glass field and opens the same animated glass menu the Home pickers use:
// the menu slides in below the field, the hovered row eases to a lighter
// tint, and the selected row is the only one framed and ticked in mint. The
// field carries a chevron that turns mint while the menu is open, so a closed
// figure always reads as something you can open.
//
// ImGui still owns the hit box, focus, keyboard navigation, popup stacking
// and closing; only the painting and the menu layout are ours.
namespace detail {

inline float EaseFloat(ImGuiID id, float target, float speed = 18.0f) {
    ImGuiStorage* storage = ImGui::GetStateStorage();
    const float start = storage->GetFloat(id, target);
    if (!fcae_paint::AnimationsEnabled()) {
        storage->SetFloat(id, target);
        return target;
    }
    const float dt = std::min(0.1f, std::max(0.0f, ImGui::GetIO().DeltaTime));
    float v = start + (target - start) * (1.0f - std::exp(-dt * speed));
    const bool settled = std::fabs(target - v) < 0.002f;
    if (settled) v = target;
    storage->SetFloat(id, v);
    if (!settled) ui_request_redraw();
    return v;
}

inline ImU32 FadeColor(ImU32 col, float alpha) {
    const int a = (int)std::lround(((col >> IM_COL32_A_SHIFT) & 0xFF) * std::clamp(alpha, 0.0f, 1.0f));
    return (col & ~IM_COL32_A_MASK) | ((ImU32)a << IM_COL32_A_SHIFT);
}

struct ActiveCombo {
    bool open = false;
    ImGuiID popup_id = 0;
    float q = 1.0f;
    float menu_pad = 0.0f;
    float row_h = 0.0f;
    float row_gap = 0.0f;
    float row_w = 0.0f;
    float reveal = 1.0f;
    int index = 0;
};
inline ActiveCombo& CurrentCombo() { static ActiveCombo state; return state; }

// The screen rectangle the open combo was last drawn at. When the field
// scrolls out of its parent's clip rect the menu stays open and anchored to
// the last place the field was seen instead of disappearing with it.
struct ComboAnchor {
    ImGuiID popup_id = 0;
    ImVec2 min{};
    ImVec2 max{};
};
inline ComboAnchor& CurrentComboAnchor() { static ComboAnchor anchor; return anchor; }

// A destroyed view can leave a combo half-open: the popup belonged to an ImGui
// context that no longer exists, so the next one would resume from stale
// geometry. Reset it with the rest of the per-view UI state.
inline void ResetComboState() {
    CurrentCombo() = ActiveCombo{};
    CurrentComboAnchor() = ComboAnchor{};
}

struct MenuPlacement {
    float x = 0.0f;
    float y = 0.0f;
    float w = 0.0f;
    float h = 0.0f;
    bool above = false;
};

// A dropdown menu sits below its field when there is room, flips above when
// the room below is smaller and the room above is larger, and is always kept
// inside the work area. Both fcae::BeginCombo and the hand-painted Aurora
// popups use this so placement and the slide direction match everywhere.
inline MenuPlacement PlaceDropdownMenu(const ImVec2& anchor_min, const ImVec2& anchor_max,
                                       float want_w, float want_h, float q, float min_h) {
    const ImGuiViewport* const vp = ImGui::GetMainViewport();
    MenuPlacement mp;
    mp.w = std::min(want_w, std::max(1.0f, vp->WorkSize.x - 24.0f * q));
    mp.h = want_h;
    const float work_x0 = vp->WorkPos.x + 8.0f * q;
    const float work_x1 = vp->WorkPos.x + vp->WorkSize.x - mp.w - 8.0f * q;
    mp.x = std::max(work_x0, std::min(anchor_min.x, std::max(work_x0, work_x1)));
    const float work_top = vp->WorkPos.y + 8.0f * q;
    const float work_bottom = vp->WorkPos.y + vp->WorkSize.y - 8.0f * q;
    const float below_y = anchor_max.y + 6.0f * q;
    const float room_below = work_bottom - below_y;
    mp.y = below_y;
    if (mp.h > room_below) {
        const float room_above = anchor_min.y - 6.0f * q - work_top;
        if (room_above > room_below && room_above > min_h) {
            mp.above = true;
            mp.h = std::min(mp.h, room_above);
            mp.y = anchor_min.y - 6.0f * q - mp.h;
        } else {
            mp.h = std::max(min_h, room_below);
        }
    }
    mp.y = std::max(work_top, std::min(mp.y, work_bottom - mp.h));
    return mp;
}

inline void PaintDropdownMenu(ImDrawList* mdraw, const ImVec2& pmin, const ImVec2& pmax,
                              float q, float radius, float reveal) {
    mdraw->PushClipRect(ImVec2(pmin.x - 40.0f * q, pmin.y - 40.0f * q),
                        ImVec2(pmax.x + 40.0f * q, pmax.y + 40.0f * q), false);
    for (int i = 3; i >= 1; --i) {
        const float grow = (float)i * 5.0f * q;
        mdraw->AddRectFilled(ImVec2(pmin.x - grow, pmin.y - grow + 6.0f * q),
                             ImVec2(pmax.x + grow, pmax.y + grow + 8.0f * q),
                             FadeColor(IM_COL32(0, 0, 0, 34 - i * 7), reveal),
                             radius + grow);
    }
    mdraw->PopClipRect();
    mdraw->AddRectFilled(pmin, pmax, FadeColor(IM_COL32(12, 20, 36, 250), reveal), radius);
    mdraw->AddLine(ImVec2(pmin.x + radius, pmin.y + 1.2f),
                   ImVec2(pmax.x - radius, pmin.y + 1.2f),
                   FadeColor(IM_COL32(255, 255, 255, 34), reveal), 1.0f);
    mdraw->AddRect(pmin, pmax, FadeColor(IM_COL32(255, 255, 255, 46), reveal), radius, 0, 1.0f);
}

// One line of text starting at pos, trimmed with an ellipsis on a UTF-8 glyph
// boundary when it is wider than max_w. Explicit font and size so callers can
// draw labels at any scale; the cut never slices a glyph in half.
inline void DrawDropdownText(ImDrawList* draw, ImFont* font, float size, const ImVec2& pos,
                             float max_w, ImU32 col, const char* text) {
    if (!draw || !font || !text || !*text || max_w <= 0.0f) return;
    const char* end = ImGui::FindRenderedTextEnd(text);
    if (end <= text) return;
    const float full = font->CalcTextSizeA(size, FLT_MAX, 0.0f, text, end).x;
    if (full <= max_w) {
        draw->AddText(font, size, pos, col, text, end);
        return;
    }
    const bool uni = font->EllipsisChar != 0;
    const char* const ell = uni ? "\xE2\x80\xA6" : "...";
    const float ell_w = font->CalcTextSizeA(size, FLT_MAX, 0.0f, ell, ell + 3).x;
    const float avail = std::max(0.0f, max_w - ell_w);
    const char* cut = text;
    float cut_w = 0.0f;
    for (const char* p = text; p < end;) {
        const char* next = p + 1;
        while (next < end && (((unsigned char)*next) & 0xC0) == 0x80) ++next;
        const float w = font->CalcTextSizeA(size, FLT_MAX, 0.0f, text, next).x;
        if (w > avail) break;
        cut = next;
        cut_w = w;
        p = next;
    }
    if (cut > text) draw->AddText(font, size, pos, col, text, cut);
    draw->AddText(font, size, ImVec2(pos.x + cut_w, pos.y), col, ell, ell + 3);
}

} // namespace detail

inline bool BeginCombo(const char* label, const char* preview_value, ImGuiComboFlags flags = 0,
                       int item_count = 0) {
    ImGuiWindow* window = ImGui::GetCurrentWindow();
    if (!window || window->SkipItems) return false;
    ImGuiContext& g = *GImGui;
    const ImGuiStyle& style = g.Style;
    const ImGuiID id = window->GetID(label);
    const char* label_end = ImGui::FindRenderedTextEnd(label);
    const ImVec2 label_size = ImGui::CalcTextSize(label, label_end, false);
    const float arrow_size = (flags & ImGuiComboFlags_NoArrowButton) ? 0.0f : ImGui::GetFrameHeight();
    const float preview_width = ((flags & ImGuiComboFlags_WidthFitPreview) && preview_value)
        ? ImGui::CalcTextSize(preview_value, nullptr, false).x : 0.0f;
    const float w = (flags & ImGuiComboFlags_NoPreview) ? arrow_size
        : ((flags & ImGuiComboFlags_WidthFitPreview)
            ? (arrow_size + preview_width + style.FramePadding.x * 2.0f)
            : ImGui::CalcItemWidth());
    const ImVec2 pos = window->DC.CursorPos;
    const ImRect bb(pos, ImVec2(pos.x + w, pos.y + label_size.y + style.FramePadding.y * 2.0f));
    const ImRect total_bb(bb.Min, ImVec2(bb.Max.x + (label_size.x > 0.0f
        ? style.ItemInnerSpacing.x + label_size.x : 0.0f), bb.Max.y));
    // The popup must keep being submitted while it is open, even when the
    // field has scrolled outside its parent's clip rectangle: ItemAdd reports
    // clipped items with false, and returning here used to drop BeginPopupEx
    // and close the menu the instant its field left the viewport. Remember
    // the last on-screen rectangle so the menu stays anchored where the field
    // was last seen.
    const ImGuiID popup_id = ImHashStr("##ComboPopup", 0, id);
    bool popup_open = ImGui::IsPopupOpen(popup_id, ImGuiPopupFlags_None);
    ImGui::ItemSize(total_bb, style.FramePadding.y);
    const bool item_visible = ImGui::ItemAdd(total_bb, id, &bb);
    if (!item_visible && !popup_open) return false;

    bool hovered = false, held = false;
    bool pressed = false;
    if (item_visible) {
        pressed = ImGui::ButtonBehavior(bb, id, &hovered, &held);
        if (pressed && !popup_open) {
            ImGui::OpenPopupEx(popup_id, ImGuiPopupFlags_None);
            popup_open = true;
        }
    }
    detail::ComboAnchor& saved_anchor = detail::CurrentComboAnchor();
    if (popup_open && item_visible)
        saved_anchor = { popup_id, bb.Min, bb.Max };
    const bool have_saved_anchor = !item_visible && popup_open
        && saved_anchor.popup_id == popup_id;
    const ImVec2 anchor_min = have_saved_anchor ? saved_anchor.min : bb.Min;
    const ImVec2 anchor_max = have_saved_anchor ? saved_anchor.max : bb.Max;

    const float q = std::max(0.5f, g.FontSize / 22.0f);
    const float radius = style.FrameRounding > 0.0f
        ? std::min(bb.GetHeight() * 0.5f, style.FrameRounding)
        : std::min(bb.GetHeight() * 0.5f, 10.0f * q);
    if (item_visible) {
        ImDrawList* const draw = window->DrawList;
        const float hv = detail::EaseFloat(id ^ 0x27D4EB2Fu, (hovered || popup_open) ? 1.0f : 0.0f, 18.0f);
        const ImU32 fill = fcae_paint::Mix(IM_COL32(255, 255, 255, 16),
                                           IM_COL32(255, 255, 255, 26), hv);
        const ImU32 border = fcae_paint::Mix(IM_COL32(255, 255, 255, 34),
            popup_open ? IM_COL32(94, 234, 212, 150) : IM_COL32(255, 255, 255, 62),
            std::max(hv, popup_open ? 1.0f : 0.0f));
        draw->AddRectFilled(bb.Min, bb.Max, fill, radius);
        draw->AddRect(bb.Min, bb.Max, border, radius, 0, 1.0f);
        if (g.IO.NavVisible && ImGui::IsItemFocused())
            draw->AddRect(ImVec2(bb.Min.x - 2.0f, bb.Min.y - 2.0f),
                          ImVec2(bb.Max.x + 2.0f, bb.Max.y + 2.0f),
                          IM_COL32(173, 220, 255, 210), radius + 2.0f, 0, 1.2f);

        const float arrow_w = (flags & ImGuiComboFlags_NoArrowButton) ? 10.0f * q : 28.0f * q;
        if (preview_value && !(flags & ImGuiComboFlags_NoPreview)) {
            const float text_y = std::floor(bb.Min.y + (bb.GetHeight() - g.FontSize) * 0.5f);
            const float text_x = bb.Min.x + 12.0f * q;
            detail::DrawDropdownText(draw, g.Font, g.FontSize,
                                     ImVec2(text_x, text_y),
                                     std::max(1.0f, bb.Max.x - arrow_w - text_x),
                                     IM_COL32(243, 248, 255, 255), preview_value);
        }
        if (!(flags & ImGuiComboFlags_NoArrowButton)) {
            const ImVec2 c(bb.Max.x - 15.0f * q, bb.Min.y + bb.GetHeight() * 0.5f);
            const float s = 4.0f * q;
            const float t = std::max(1.3f, 1.5f * q);
            const ImU32 col = popup_open ? IM_COL32(155, 248, 235, 255)
                : (hv > 0.01f ? fcae_paint::Mix(IM_COL32(159, 178, 206, 255),
                                                IM_COL32(243, 248, 255, 255), hv)
                              : IM_COL32(159, 178, 206, 255));
            if (popup_open) {
                draw->AddLine(ImVec2(c.x - s, c.y + s * 0.45f), ImVec2(c.x, c.y - s * 0.65f), col, t);
                draw->AddLine(ImVec2(c.x, c.y - s * 0.65f), ImVec2(c.x + s, c.y + s * 0.45f), col, t);
            } else {
                draw->AddLine(ImVec2(c.x - s, c.y - s * 0.45f), ImVec2(c.x, c.y + s * 0.65f), col, t);
                draw->AddLine(ImVec2(c.x, c.y + s * 0.65f), ImVec2(c.x + s, c.y - s * 0.45f), col, t);
            }
        }
        if (label_size.x > 0.0f)
            ImGui::RenderText(ImVec2(bb.Max.x + style.ItemInnerSpacing.x, bb.Min.y + style.FramePadding.y),
                              label, label_end, false);
        if (hovered) ImGui::SetMouseCursor(ImGuiMouseCursor_Hand);
    }

    detail::ActiveCombo& ac = detail::CurrentCombo();
    ac.open = false;
    if (!popup_open) return false;

    const int count = item_count > 0 ? item_count : 4;
    const float menu_pad = 8.0f * q;
    const float row_h = std::max(ImGui::GetFrameHeight(), 34.0f * q);
    const float row_gap = 4.0f * q;
    const float body_h = count * row_h + std::max(0, count - 1) * row_gap;
    const float min_h = row_h + menu_pad * 2.0f;
    // The menu is at least wide enough for the longer option labels ("Preview
    // engine", "Dual-Stack"...) so a choice is never cut mid-glyph.
    const detail::MenuPlacement mp = detail::PlaceDropdownMenu(
        anchor_min, anchor_max,
        std::max(anchor_max.x - anchor_min.x, 220.0f * q),
        menu_pad * 2.0f + body_h, q, min_h);
    const float menu_x = mp.x;
    const float menu_y = mp.y;
    const float menu_w = mp.w;
    const float menu_h = mp.h;
    const bool scrolling = menu_h + 0.5f < menu_pad * 2.0f + body_h;
    const float scroll_reserve = scrolling ? style.ScrollbarSize : 0.0f;

    ImGuiStorage* const storage = ImGui::GetStateStorage();
    float reveal_t = storage->GetFloat(popup_id, 0.0f);
    if (fcae_paint::AnimationsEnabled()) {
        reveal_t = std::min(1.0f, reveal_t + std::min(0.05f, std::max(0.0f, g.IO.DeltaTime)) / 0.16f);
        if (reveal_t < 1.0f) ui_request_redraw();
    } else {
        reveal_t = 1.0f;
    }
    storage->SetFloat(popup_id, reveal_t);
    const float inv = 1.0f - reveal_t;
    const float reveal = 1.0f - inv * inv * inv;
    // A menu that opened upwards slides down into place from above, the
    // mirror of one that opens below.
    const float slide = (1.0f - reveal) * 8.0f * q * (mp.above ? 1.0f : -1.0f);

    ImGui::SetNextWindowPos(ImVec2(menu_x, menu_y + slide),
                            ImGuiCond_Always, ImVec2(0.0f, 0.0f));
    ImGui::SetNextWindowSize(ImVec2(menu_w, menu_h), ImGuiCond_Always);
    ImGui::PushStyleColor(ImGuiCol_PopupBg, ImVec4(0, 0, 0, 0));
    ImGui::PushStyleColor(ImGuiCol_Border, ImVec4(0, 0, 0, 0));
    ImGui::PushStyleVar(ImGuiStyleVar_WindowPadding, ImVec2(0, 0));
    ImGui::PushStyleVar(ImGuiStyleVar_WindowRounding, 0.0f);
    ImGui::PushStyleVar(ImGuiStyleVar_PopupRounding, 0.0f);
    ImGui::PushStyleVar(ImGuiStyleVar_PopupBorderSize, 0.0f);
    const bool visible = ImGui::BeginPopupEx(popup_id,
        ImGuiWindowFlags_NoTitleBar | ImGuiWindowFlags_NoSavedSettings | ImGuiWindowFlags_NoMove);
    if (!visible) {
        ImGui::PopStyleVar(4);
        ImGui::PopStyleColor(2);
        return false;
    }

    ImDrawList* const mdraw = ImGui::GetWindowDrawList();
    const ImVec2 pmin = ImGui::GetWindowPos();
    const ImVec2 pmax(pmin.x + menu_w, pmin.y + menu_h);
    const float menu_radius = 20.0f * q;
    detail::PaintDropdownMenu(mdraw, pmin, pmax, q, menu_radius, reveal);

    ac.open = true;
    ac.popup_id = popup_id;
    ac.q = q;
    ac.menu_pad = menu_pad;
    ac.row_h = row_h;
    ac.row_gap = row_gap;
    ac.row_w = std::max(1.0f, menu_w - menu_pad * 2.0f - scroll_reserve);
    ac.reveal = reveal;
    ac.index = 0;
    return true;
}

// One option in an Aurora combo menu. Selected rows are mint-tinted, ringed
// and ticked; every other row keeps a hollow ring so the list reads as a
// single-choice menu, and the hovered row eases to a lighter glass.
inline bool ComboItem(const char* label, bool selected, bool disabled_arg = false) {
    detail::ActiveCombo& ac = detail::CurrentCombo();
    if (!ac.open) return false;
    if (!label) label = "";
    const float q = ac.q;
    const int idx = ac.index++;
    const float y = ac.menu_pad + (float)idx * (ac.row_h + ac.row_gap);
    ImGui::SetCursorPos(ImVec2(ac.menu_pad, y));
    ImGui::PushID(idx);
    const bool clicked = ImGui::InvisibleButton("##row",
        ImVec2(ac.row_w, ac.row_h), ImGuiButtonFlags_EnableNav);
    ImGuiContext& g = *GImGui;
    const bool disabled = disabled_arg || (g.LastItemData.ItemFlags & ImGuiItemFlags_Disabled) != 0;
    const ImVec2 rmin = ImGui::GetItemRectMin();
    const ImVec2 rmax = ImGui::GetItemRectMax();
    const float rh = ac.row_h;
    const bool rhover = !disabled && ImGui::IsItemHovered();
    const bool rfocus = !disabled && ImGui::IsItemFocused();
    if (rhover) ImGui::SetMouseCursor(ImGuiMouseCursor_Hand);
    const float hv = detail::EaseFloat(ac.popup_id ^ (uint32_t)(0x9E3779B9u * (idx + 1)),
                                       rhover ? 1.0f : 0.0f, 18.0f);
    const float reveal = ac.reveal;
    ImDrawList* const mdraw = ImGui::GetWindowDrawList();
    const float row_radius = 14.0f * q;
    ImU32 row_fill = selected
        ? IM_COL32(94, 234, 212, 28 + (int)std::lround(22.0f * hv))
        : IM_COL32(255, 255, 255, 10 + (int)std::lround(16.0f * hv));
    if (disabled) row_fill = detail::FadeColor(row_fill, 0.45f);
    mdraw->AddRectFilled(rmin, rmax, detail::FadeColor(row_fill, reveal), row_radius);
    if (selected)
        mdraw->AddRect(rmin, rmax, detail::FadeColor(IM_COL32(94, 234, 212, 110), reveal),
                       row_radius, 0, 1.0f);
    else if (rfocus && g.IO.NavVisible)
        mdraw->AddRect(ImVec2(rmin.x - 2.0f, rmin.y - 2.0f),
                       ImVec2(rmax.x + 2.0f, rmax.y + 2.0f),
                       detail::FadeColor(IM_COL32(173, 220, 255, 210), reveal),
                       row_radius + 2.0f, 0, 1.2f);

    const float check_x = rmax.x - 22.0f * q;
    const float text_x = rmin.x + 14.0f * q;
    const ImU32 title_col = disabled ? IM_COL32(140, 156, 180, 220)
        : (selected ? IM_COL32(236, 253, 248, 255)
                    : fcae_paint::Mix(fcae_paint::col_ink(), IM_COL32(255, 255, 255, 255), hv));
    const float ty = std::floor(rmin.y + (rh - g.FontSize) * 0.5f);
    const float text_max_w = std::max(1.0f, check_x - 14.0f * q - text_x);
    detail::DrawDropdownText(mdraw, g.Font, g.FontSize, ImVec2(text_x, ty), text_max_w,
                             detail::FadeColor(title_col, reveal), label);
    if (selected)
        detail::DrawDropdownText(mdraw, g.Font, g.FontSize,
                                 ImVec2(text_x + std::max(0.4f, q * 0.5f), ty), text_max_w,
                                 detail::FadeColor(title_col, reveal), label);

    const ImVec2 ck(check_x, rmin.y + rh * 0.5f);
    if (selected) {
        mdraw->AddCircleFilled(ck, 10.0f * q, detail::FadeColor(IM_COL32(94, 234, 212, 40), reveal), 24);
        mdraw->AddCircle(ck, 10.0f * q, detail::FadeColor(IM_COL32(94, 234, 212, 180), reveal), 24, 1.2f);
        const float ts = 6.2f * q;
        const float tw = std::max(1.5f, 1.8f * q);
        const ImU32 tick = detail::FadeColor(IM_COL32(190, 246, 235, 255), reveal);
        mdraw->AddLine(ImVec2(ck.x - ts * 0.62f, ck.y + ts * 0.02f),
                       ImVec2(ck.x - ts * 0.14f, ck.y + ts * 0.5f), tick, tw);
        mdraw->AddLine(ImVec2(ck.x - ts * 0.14f, ck.y + ts * 0.5f),
                       ImVec2(ck.x + ts * 0.68f, ck.y - ts * 0.5f), tick, tw);
    } else {
        mdraw->AddCircle(ck, 10.0f * q, detail::FadeColor(IM_COL32(255, 255, 255, 64), reveal), 24, 1.2f);
    }
    ImGui::PopID();
    if (clicked && !disabled) ImGui::CloseCurrentPopup();
    return clicked && !disabled;
}

inline void EndCombo() {
    detail::ActiveCombo& ac = detail::CurrentCombo();
    if (!ac.open) return;
    const ImVec2 pmin = ImGui::GetWindowPos();
    const ImVec2 size = ImGui::GetWindowSize();
    ImGui::SetCursorScreenPos(ImVec2(pmin.x + size.x - 1.0f, pmin.y + size.y - 1.0f));
    ImGui::Dummy(ImVec2(1.0f, 1.0f));
    ImGui::EndPopup();
    ImGui::PopStyleVar(4);
    ImGui::PopStyleColor(2);
    ac.open = false;
}

inline bool Combo(const char* label, int* current_item, const char* const items[], int items_count,
                  int popup_max_height_in_items = -1) {
    ImGuiContext& g = *GImGui;
    const char* preview = (*current_item >= 0 && *current_item < items_count)
        ? items[*current_item] : nullptr;
    const int height_rows = (popup_max_height_in_items > 0)
        ? std::min(items_count, popup_max_height_in_items) : items_count;
    if (!BeginCombo(label, preview, ImGuiComboFlags_None, height_rows))
        return false;
    bool changed = false;
    for (int i = 0; i < items_count; ++i) {
        const char* item_text = items[i] ? items[i] : "*Unknown item*";
        const bool selected = (i == *current_item);
        if (ComboItem(item_text, selected) && *current_item != i) {
            changed = true;
            *current_item = i;
        }
        if (selected) ImGui::SetItemDefaultFocus();
    }
    EndCombo();
    if (changed) ImGui::MarkItemEdited(ImGui::GetItemID());
    return changed;
}

// ---- Shared Aurora captions -------------------------------------------------
//
// Section captions and field captions for screens that build their controls in
// headers outside ui_render.cpp (routing, URnetwork, destination editor). Same
// dot, size and spacing as the Settings page so every surface reads alike.

inline void SectionCaption(const char* title, ImU32 dot_col = detail::Accent()) {
    if (!title || !*title) return;
    const float q = std::max(0.5f, ImGui::GetFontSize() / 22.0f);
    const ImVec2 pos = ImGui::GetCursorScreenPos();
    ImDrawList* const draw = ImGui::GetWindowDrawList();
    ImFont* const font = ImGui::GetFont();
    const float size = 10.0f * q;
    const ImVec2 ts = font->CalcTextSizeA(size, FLT_MAX, 0.0f, title);
    const float dot_r = 2.2f * q;
    const float mid_y = pos.y + std::ceil(ts.y * 0.5f);
    const ImVec2 dc(pos.x + 4.0f * q + dot_r, mid_y);
    draw->AddCircleFilled(dc, dot_r * 2.6f,
        (dot_col & ~IM_COL32_A_MASK) | (44u << IM_COL32_A_SHIFT), 16);
    draw->AddCircleFilled(dc, dot_r, dot_col, 16);
    const float text_x = dc.x + dot_r + 7.0f * q;
    const ImU32 ink = IM_COL32(147, 169, 200, 255);
    draw->AddText(font, size, ImVec2(text_x, pos.y), ink, title);
    draw->AddText(font, size, ImVec2(text_x + std::max(0.45f, size * 0.022f), pos.y), ink, title);
    ImGui::SetCursorScreenPos(ImVec2(pos.x, pos.y + std::ceil(ts.y) + 7.0f * q));
    ImGui::Dummy(ImVec2(0, 0));
}

inline void FieldCaption(const char* text, ImU32 col = IM_COL32(173, 194, 222, 255)) {
    if (!text || !*text) return;
    const float q = std::max(0.5f, ImGui::GetFontSize() / 22.0f);
    const float sz = 12.5f * q;
    ImFont* const font = ImGui::GetFont();
    const ImVec2 ts = font->CalcTextSizeA(sz, FLT_MAX, 0.0f, text);
    ImDrawList* const draw = ImGui::GetWindowDrawList();
    const ImVec2 pos = ImGui::GetCursorScreenPos();
    draw->AddText(font, sz, pos, col, text);
    draw->AddText(font, sz, ImVec2(pos.x + std::max(0.45f, sz * 0.022f), pos.y), col, text);
    ImGui::SetCursorScreenPos(ImVec2(pos.x, pos.y + ts.y + 5.0f * q));
    ImGui::Dummy(ImVec2(0, 0));
}

// ---- Aurora selection controls ----------------------------------------------
//
// The checkbox and the radio button paint with fcae_paint's bodies: the
// selected state is filled with the mint accent (radio: ring + dot, tick
// square: filled square + tick) and the unselected state is a dim hollow
// outline, so which option is chosen is visible at a glance and in colour.
// Interaction, layout, navigation, logging and test-engine hooks stay ImGui's.

inline bool Checkbox(const char* label, bool* v) {
    ImGuiWindow* window = ImGui::GetCurrentWindow();
    if (!window || window->SkipItems) return false;
    ImGuiContext& g = *GImGui;
    const ImGuiStyle& style = g.Style;
    const ImGuiID id = window->GetID(label);
    const char* label_end = ImGui::FindRenderedTextEnd(label);
    const ImVec2 label_size = ImGui::CalcTextSize(label, label_end, false);
    const float square_sz = ImGui::GetFrameHeight();
    const ImVec2 pos = window->DC.CursorPos;
    const ImRect total_bb(pos, ImVec2(pos.x + square_sz + (label_size.x > 0.0f
        ? style.ItemInnerSpacing.x + label_size.x : 0.0f),
        pos.y + label_size.y + style.FramePadding.y * 2.0f));
    ImGui::ItemSize(total_bb, style.FramePadding.y);
    const bool is_visible = ImGui::ItemAdd(total_bb, id);
    const bool is_multi_select = (g.LastItemData.ItemFlags & ImGuiItemFlags_IsMultiSelect) != 0;
    if (!is_visible)
        if (!is_multi_select || !g.BoxSelectState.UnclipMode
                || !g.BoxSelectState.UnclipRect.Overlaps(total_bb)) {
            IMGUI_TEST_ENGINE_ITEM_INFO(id, label,
                g.LastItemData.StatusFlags | ImGuiItemStatusFlags_Checkable
                    | (*v ? ImGuiItemStatusFlags_Checked : 0));
            return false;
        }

    bool checked = *v;
    if (is_multi_select) ImGui::MultiSelectItemHeader(id, &checked, nullptr);
    bool hovered = false, held = false;
    bool pressed = ImGui::ButtonBehavior(total_bb, id, &hovered, &held);
    if (is_multi_select)
        ImGui::MultiSelectItemFooter(id, &checked, &pressed, ImGuiMultiSelectFlags_CheckboxMode_);
    else if (pressed)
        checked = !checked;
    if (*v != checked) {
        *v = checked;
        pressed = true;
        ImGui::MarkItemEdited(id);
    }

    const ImRect check_bb(pos, ImVec2(pos.x + square_sz, pos.y + square_sz));
    const bool mixed_value = (g.LastItemData.ItemFlags & ImGuiItemFlags_MixedValue) != 0;
    if (is_visible) {
        ImGui::RenderNavCursor(total_bb, id);
        fcae_paint::Interaction s;
        s.hovered = hovered;
        s.held = held;
        s.focused = ImGui::IsItemFocused();
        s.disabled = (g.LastItemData.ItemFlags & ImGuiItemFlags_Disabled) != 0;
        const ImGuiID hov_id = ImHashStr("ck_h", 0, id);
        const ImGuiID held_id = ImHashStr("ck_d", 0, id);
        s.hover_t = detail::EaseFloat(hov_id, hovered ? 1.0f : 0.0f, 20.0f);
        s.held_t = detail::EaseFloat(held_id, held ? 1.0f : 0.0f, 24.0f);
        fcae_paint::CheckBody(window->DrawList,
            fcae_paint::Rect(check_bb.Min, check_bb.Max), *v, mixed_value, s);
    }
    const ImVec2 label_pos(check_bb.Max.x + style.ItemInnerSpacing.x,
                           check_bb.Min.y + style.FramePadding.y);
    if (g.LogEnabled)
        ImGui::LogRenderedText(&label_pos, mixed_value ? "[~]" : *v ? "[x]" : "[ ]");
    if (is_visible && label_size.x > 0.0f)
        ImGui::RenderText(label_pos, label, label_end, false);

    IMGUI_TEST_ENGINE_ITEM_INFO(id, label,
        g.LastItemData.StatusFlags | ImGuiItemStatusFlags_Checkable
            | (*v ? ImGuiItemStatusFlags_Checked : 0));
    return pressed;
}

inline bool RadioButton(const char* label, bool active) {
    ImGuiWindow* window = ImGui::GetCurrentWindow();
    if (!window || window->SkipItems) return false;
    ImGuiContext& g = *GImGui;
    const ImGuiStyle& style = g.Style;
    const ImGuiID id = window->GetID(label);
    const char* label_end = ImGui::FindRenderedTextEnd(label);
    const ImVec2 label_size = ImGui::CalcTextSize(label, label_end, false);
    const float square_sz = ImGui::GetFrameHeight();
    const ImVec2 pos = window->DC.CursorPos;
    const ImRect check_bb(pos, ImVec2(pos.x + square_sz, pos.y + square_sz));
    const ImRect total_bb(pos, ImVec2(pos.x + square_sz + (label_size.x > 0.0f
        ? style.ItemInnerSpacing.x + label_size.x : 0.0f),
        pos.y + label_size.y + style.FramePadding.y * 2.0f));
    ImGui::ItemSize(total_bb, style.FramePadding.y);
    if (!ImGui::ItemAdd(total_bb, id)) return false;

    bool hovered = false, held = false;
    const bool pressed = ImGui::ButtonBehavior(total_bb, id, &hovered, &held);
    if (pressed) ImGui::MarkItemEdited(id);
    ImGui::RenderNavCursor(total_bb, id);
    fcae_paint::Interaction s;
    s.hovered = hovered;
    s.held = held;
    s.focused = ImGui::IsItemFocused();
    s.disabled = (g.LastItemData.ItemFlags & ImGuiItemFlags_Disabled) != 0;
    s.hover_t = detail::EaseFloat(ImHashStr("rb_h", 0, id), hovered ? 1.0f : 0.0f, 20.0f);
    s.held_t = detail::EaseFloat(ImHashStr("rb_d", 0, id), held ? 1.0f : 0.0f, 24.0f);
    const bool mixed_value = (g.LastItemData.ItemFlags & ImGuiItemFlags_MixedValue) != 0;
    fcae_paint::RadioBody(window->DrawList,
        fcae_paint::Rect(check_bb.Min, check_bb.Max), active && !mixed_value, s);

    const ImVec2 label_pos(check_bb.Max.x + style.ItemInnerSpacing.x,
                           check_bb.Min.y + style.FramePadding.y);
    if (g.LogEnabled) ImGui::LogRenderedText(&label_pos, active ? "(x)" : "( )");
    if (label_size.x > 0.0f) ImGui::RenderText(label_pos, label, label_end, false);
    IMGUI_TEST_ENGINE_ITEM_INFO(id, label, g.LastItemData.StatusFlags);
    return pressed;
}
inline bool RadioButton(const char* label, int* v, int v_button) {
    const bool pressed = RadioButton(label, *v == v_button);
    if (pressed) *v = v_button;
    return pressed;
}
/// A slider drawn the way the switches are: a recessed pill track, the accent
/// filling it up to the thumb, and a round thumb that grows while it is held.
///
/// The interaction is Dear ImGui's own, step for step -- the same activation,
/// the same SliderBehavior (drag, nav keys, mouse wheel, logarithmic and
/// clamp flags), and the same Ctrl+click temp input the stock widget offers --
/// because a settings slider that cannot be tabbed to or typed into is a
/// decoration, not a control. Only the drawing is replaced: the stock one's
/// filled frame and rectangular grab are what read as dated next to the rest
/// of the page.
///
/// The value is read, not dragged, so it is not printed across the track the
/// way the stock widget prints it: a number over the middle of a thin track
/// and a round thumb crosses both. It has a column of its own at the right of
/// the frame, as wide as the widest value the range can format, so it never
/// moves while the value changes and the thumb never runs under it.
inline bool SliderInt(const char* label, int* v, int v_min, int v_max, const char* format = "%d",
                      ImGuiSliderFlags flags = 0) {
    const UiText::FieldStyle field;
    ImGuiWindow* window = ImGui::GetCurrentWindow();
    if (window->SkipItems)
        return false;

    ImGuiContext& g = *GImGui;
    const ImGuiStyle& style = g.Style;
    const ImGuiID id = window->GetID(label);
    const float w = ImGui::CalcItemWidth();

    const char* label_end = ImGui::FindRenderedTextEnd(label);
    const ImVec2 label_size = ImGui::CalcTextSize(label, label_end, false);
    const ImRect frame_bb(window->DC.CursorPos,
                          detail::Offset(window->DC.CursorPos, w, label_size.y + style.FramePadding.y * 2.0f));
    const ImRect total_bb(frame_bb.Min,
                          detail::Offset(frame_bb.Max, label_size.x > 0.0f ? style.ItemInnerSpacing.x + label_size.x : 0.0f, 0.0f));
    if (format == nullptr)
        format = "%d";

    char value_buf[64];
    const char* value_buf_end = value_buf + ImGui::DataTypeFormatString(value_buf, IM_COUNTOF(value_buf),
                                                                        ImGuiDataType_S32, v, format);
    char bound_buf[64];
    const float readout_w = detail::MaxF(
        ImGui::CalcTextSize(value_buf, value_buf_end).x,
        detail::MaxF(ImGui::CalcTextSize(bound_buf, bound_buf + ImGui::DataTypeFormatString(
                                             bound_buf, IM_COUNTOF(bound_buf), ImGuiDataType_S32, &v_min, format)).x,
                     ImGui::CalcTextSize(bound_buf, bound_buf + ImGui::DataTypeFormatString(
                                             bound_buf, IM_COUNTOF(bound_buf), ImGuiDataType_S32, &v_max, format)).x));
    // Fixed readout column: without it a 0-32 slider's track ran longer than
    // the 0-100 sliders' tracks beside it, so the rows looked misaligned.
    const float min_readout_w = ImGui::CalcTextSize("100%").x;
    const float readout_column = detail::MaxF(readout_w, min_readout_w);
    // Keep the frame-sized touch target, but draw a smaller knob than the
    // old near-frame-height thumb. The pressed growth is visual only.
    const float thumb_rest_scale = 0.30f;
    const float thumb_active_scale = 0.34f;
    const float thumb_reach = frame_bb.GetHeight() * thumb_active_scale;
    ImRect slider_bb(frame_bb.Min, detail::Offset(frame_bb.Max, -readout_column - thumb_reach - 3.0f, 0.0f));
    // A slider too narrow to spare a column keeps the whole frame for the
    // track, and the value goes back over it -- all a slider that small can do.
    const bool readout = slider_bb.GetWidth() >= frame_bb.GetHeight() * 2.0f;
    if (!readout)
        slider_bb = frame_bb;

    const bool temp_input_allowed = (flags & ImGuiSliderFlags_NoInput) == 0;
    ImGui::ItemSize(total_bb, style.FramePadding.y);
    if (!ImGui::ItemAdd(total_bb, id, &slider_bb, temp_input_allowed ? ImGuiItemFlags_Inputable : 0))
        return false;

    const bool hovered = ImGui::ItemHoverable(slider_bb, id, g.LastItemData.ItemFlags);
    bool temp_input_is_active = temp_input_allowed && ImGui::TempInputIsActive(id);
    if (!temp_input_is_active)
    {
        const bool clicked = hovered && ImGui::IsMouseClicked(0, ImGuiInputFlags_None, id);
        const bool make_active = (clicked || g.NavActivateId == id);
        if (make_active && clicked)
            ImGui::SetKeyOwner(ImGuiKey_MouseLeft, id);
        if (make_active && temp_input_allowed)
            if ((clicked && g.IO.KeyCtrl) || (g.NavActivateId == id && (g.NavActivateFlags & ImGuiActivateFlags_PreferInput)))
                temp_input_is_active = true;
        if (make_active)
            memcpy(&g.ActiveIdValueOnActivation, v, sizeof(int));
        if (make_active && !temp_input_is_active)
        {
            ImGui::SetActiveID(id, window);
            ImGui::SetFocusID(id, window);
            ImGui::FocusWindow(window);
            g.ActiveIdUsingNavDirMask |= (1 << ImGuiDir_Left) | (1 << ImGuiDir_Right);
        }
    }

    if (temp_input_is_active)
    {
        // Only clamp Ctrl+Click input when ImGuiSliderFlags_ClampOnInput is set.
        const bool clamp_enabled = (flags & ImGuiSliderFlags_ClampOnInput) != 0;
        return ImGui::TempInputScalar(frame_bb, id, label, ImGuiDataType_S32, v, format,
                                      clamp_enabled ? &v_min : nullptr, clamp_enabled ? &v_max : nullptr);
    }

    ImGui::RenderNavCursor(slider_bb, id);

    ImRect grab_bb;
    const bool value_changed = ImGui::SliderBehavior(slider_bb, id, ImGuiDataType_S32, v, &v_min, &v_max,
                                                     format, flags, &grab_bb);
    if (value_changed)
        ImGui::MarkItemEdited(id);

    const bool active = g.ActiveId == id;
    const bool disabled = (g.LastItemData.ItemFlags & ImGuiItemFlags_Disabled) != 0;
    ImDrawList* draw = window->DrawList;
    const float center_y = frame_bb.GetCenter().y;
    const float track_h = detail::MaxF(4.0f, frame_bb.GetHeight() * 0.26f);
    const ImRect track_bb(ImVec2(slider_bb.Min.x, center_y - track_h * 0.5f),
                          ImVec2(slider_bb.Max.x, center_y + track_h * 0.5f));
    draw->AddRectFilled(track_bb.Min, track_bb.Max,
                        disabled ? detail::Track() : (active || hovered ? detail::TrackHover() : detail::Track()),
                        track_h * 0.5f);
    const float grab_x = grab_bb.Max.x > grab_bb.Min.x ? grab_bb.GetCenter().x : slider_bb.Min.x;
    if (!disabled && grab_x > track_bb.Min.x)
        draw->AddRectFilled(track_bb.Min, ImVec2(grab_x, track_bb.Max.y),
                            active ? detail::AccentLow() : (hovered ? detail::AccentHover() : detail::Accent()),
                            track_h * 0.5f);
    const float thumb_r = frame_bb.GetHeight() * (active ? thumb_active_scale : thumb_rest_scale);
    if (!disabled)
        draw->AddCircleFilled(ImVec2(grab_x, center_y), thumb_r + 3.0f,
                              detail::Rgb(94, 234, 212, active || hovered ? 56 : 34), 32);
    draw->AddCircleFilled(ImVec2(grab_x, center_y), thumb_r,
                          disabled ? detail::InkFaint() : detail::Rgb(244, 250, 255), 32);
    draw->AddCircle(ImVec2(grab_x, center_y), thumb_r,
                    (disabled || (!active && !hovered)) ? detail::Outline() : detail::AccentEdge(), 32, 1.5f);

    if (g.LogEnabled)
        ImGui::LogSetNextTextDecoration("{", "}");
    if (readout) {
        const ImU32 ink = disabled ? detail::InkFaint() : (active || hovered ? detail::AccentEdge() : detail::Accent());
        ImGui::PushStyleColor(ImGuiCol_Text, ImGui::ColorConvertU32ToFloat4(ink));
        ImGui::RenderTextClipped(ImVec2(frame_bb.Max.x - readout_column, frame_bb.Min.y), frame_bb.Max,
                                 value_buf, value_buf_end, nullptr, ImVec2(1.0f, 0.5f));
        ImGui::PopStyleColor();
    } else {
        ImGui::RenderTextClipped(frame_bb.Min, frame_bb.Max, value_buf, value_buf_end, nullptr, ImVec2(0.5f, 0.5f));
    }

    if (label_size.x > 0.0f)
        ImGui::RenderText(ImVec2(frame_bb.Max.x + style.ItemInnerSpacing.x, frame_bb.Min.y + style.FramePadding.y),
                          label, label_end, false);

    IMGUI_TEST_ENGINE_ITEM_INFO(id, label, g.LastItemData.StatusFlags | (temp_input_allowed ? ImGuiItemStatusFlags_Inputable : 0));
    return value_changed;
}
inline bool InputScalar(const char* label, ImGuiDataType data_type, void* p_data, const void* p_step = nullptr,
                        const void* p_step_fast = nullptr, const char* format = nullptr,
                        ImGuiInputTextFlags flags = 0) {
    const UiText::FieldStyle field;
    return ImGui::InputScalar(label, data_type, p_data, p_step, p_step_fast, format, flags);
}

/// Switch: an on/off control whose state is the position of a knob.
///
/// Dear ImGui has no switch; its Checkbox() is a ticked box. The two are not
/// interchangeable: a tick has to be read, a knob position can be seen from
/// across the page. Returns true on the frame the value changes.
inline bool Switch(const char* label, bool* v, float scale = 1.0f)
{
    ImGuiWindow* window = ImGui::GetCurrentWindow();
    if (window->SkipItems)
        return false;

    ImGuiContext& g = *GImGui;
    const ImGuiStyle& style = g.Style;
    const ImGuiID id = window->GetID(label);
    const char* label_end = ImGui::FindRenderedTextEnd(label);
    const ImVec2 natural_label_size = ImGui::CalcTextSize(label, label_end, false);

    // A capsule: slightly shorter than a frame so it lines up with the inputs
    // beside it, and long enough (1.9:1) that the knob has somewhere to travel.
    const float height = ImGui::GetFrameHeight() * 0.90f * scale;
    const float width = height * 1.90f;
    const float label_width = detail::MaxF(1.0f, ImGui::GetContentRegionAvail().x - width - style.ItemInnerSpacing.x);
    const bool wrap_label = natural_label_size.x > label_width;
    const ImVec2 label_size = wrap_label ? ImGui::CalcTextSize(label, label_end, false, label_width) : natural_label_size;
    const ImVec2 pos = window->DC.CursorPos;
    const ImRect total_bb(pos, detail::Offset(pos, width + (label_size.x > 0.0f ? style.ItemInnerSpacing.x + label_size.x : 0.0f),
                                              detail::MaxF(height, label_size.y + style.FramePadding.y * 2.0f)));
    ImGui::ItemSize(total_bb, style.FramePadding.y);
    if (!ImGui::ItemAdd(total_bb, id))
    {
        IMGUI_TEST_ENGINE_ITEM_INFO(id, label, g.LastItemData.StatusFlags | ImGuiItemStatusFlags_Checkable |
                                                   (*v ? ImGuiItemStatusFlags_Checked : 0));
        return false;
    }

    // Interaction is ImGui's own: same hover, same held, same keyboard
    // activation through the active id, same nav highlight.
    bool hovered = false, held = false;
    bool pressed = ImGui::ButtonBehavior(total_bb, id, &hovered, &held);
    if (pressed)
        *v = !*v;

    const ImRect track_bb(pos, detail::Offset(pos, width, height));
    ImGui::RenderNavCursor(total_bb, id);

    // Track. The radius is half the height, so the ends are true semicircles;
    // the border is a hairline in the track's own hue rather than the bright
    // accent, which was reading as a hard rim instead of a rounded edge.
    const float radius = height * 0.5f;
    // The knob glides between ends instead of snapping, and the fill and rim
    // cross-fade with it. The value is per-widget state, so every switch in
    // the app gets the same motion without changing its API.
    const float target = *v ? 1.0f : 0.0f;
    float anim = ImGui::GetStateStorage()->GetFloat(id, target);
    if (fcae_paint::AnimationsEnabled()) {
        const float dt = std::min(0.1f, std::max(0.0f, ImGui::GetIO().DeltaTime));
        anim += (target - anim) * (1.0f - std::exp(-dt * 20.0f));
        if (std::fabs(target - anim) < 0.002f) anim = target;
    } else {
        anim = target;
    }
    ImGui::GetStateStorage()->SetFloat(id, anim);
    if (anim != target) ui_request_redraw();
    const ImU32 off_fill = held ? detail::TrackHover() : (hovered ? detail::TrackHover() : detail::Track());
    const ImU32 on_fill = held ? detail::AccentLow() : (hovered ? detail::AccentHover() : detail::Accent());
    const ImU32 fill = fcae_paint::Mix(off_fill, on_fill, anim);
    window->DrawList->AddRectFilled(track_bb.Min, track_bb.Max, fill, radius);
    window->DrawList->AddRectFilled(track_bb.Min, track_bb.Max,
                                    detail::Rgb(255, 255, 255, 14), radius);
    const ImU32 rim = fcae_paint::Mix(detail::Rgb(255, 255, 255, 52), detail::AccentRim(), anim);
    window->DrawList->AddRect(track_bb.Min, track_bb.Max, rim, radius, 0, 1.0f);
    window->DrawList->AddRectFilled(
        ImVec2(track_bb.Min.x + radius, track_bb.Min.y + 1.0f),
        ImVec2(track_bb.Max.x - radius, track_bb.Min.y + 1.6f),
        detail::Rgb(255, 255, 255, (int)(38.0f + 22.0f * anim)));
    if (anim > 0.01f) {
        // Aurora glow around an on switch.
        const float g = 2.5f;
        window->DrawList->AddRectFilled(
            ImVec2(track_bb.Min.x - g, track_bb.Min.y - g),
            ImVec2(track_bb.Max.x + g, track_bb.Max.y + g),
            detail::Rgb(94, 234, 212, (int)(26.0f * anim)), radius + g);
        window->DrawList->AddRect(track_bb.Min, track_bb.Max,
                                  fcae_paint::Mix(IM_COL32(0, 0, 0, 0), detail::AccentRim(), anim * 0.55f),
                                  radius, 0, 1.2f);
    }

    // Knob. White when on, muted when off: the position is the primitive signal
    // and the colour only reinforces it, so the control survives a colour-blind
    // reader or a monochrome screenshot. A larger inset circle is more legible
    // at phone scale while staying entirely within the rounded track.
    const float inset = height * 0.15f;
    const float knob_radius = radius - inset;
    const float knob_off = track_bb.Min.x + inset + knob_radius;
    const float knob_on = track_bb.Max.x - inset - knob_radius;
    const float knob_x = knob_off + (knob_on - knob_off) * anim;
    const ImVec2 knob(knob_x, track_bb.GetCenter().y);
    window->DrawList->AddCircleFilled(ImVec2(knob.x, knob.y + 1.0f), knob_radius,
                                      detail::Rgb(0, 0, 0, (int)(70.0f * anim)), 48);
    window->DrawList->AddCircleFilled(knob, knob_radius,
                                      fcae_paint::Mix(detail::KnobOff(), detail::InkOnAccent(), anim), 48);

    if (g.LogEnabled)
        ImGui::LogRenderedText(&total_bb.Min, *v ? "[on]" : "[off]");
    if (label_size.x > 0.0f) {
        const ImVec2 text_pos(track_bb.Max.x + style.ItemInnerSpacing.x, track_bb.Min.y + style.FramePadding.y);
        if (wrap_label) ImGui::RenderTextWrapped(text_pos, label, label_end, label_width);
        else ImGui::RenderText(text_pos, label, label_end, false);
    }

    IMGUI_TEST_ENGINE_ITEM_INFO(id, label, g.LastItemData.StatusFlags | ImGuiItemStatusFlags_Checkable |
                                               (*v ? ImGuiItemStatusFlags_Checked : 0));
    return pressed;
}

/// Segmented control: mutually exclusive choices as one track, the selection
/// carried by a filled segment. Unlike a row of RadioButtons it states that the
/// choices belong to one setting, and it cannot grow into a second line.
/// Returns true on the frame the value changes.
inline bool Segmented(const char* id_str, const char* const labels[], int count, int* v,
                      float segment_padding = 14.0f)
{
    ImGuiWindow* window = ImGui::GetCurrentWindow();
    if (window->SkipItems)
        return false;

    const ImGuiStyle& style = GImGui->Style;
    const float height = ImGui::GetFrameHeight();

    // Width is the sum of the segments, which is what makes the control honest:
    // a long label gets a wide segment instead of an ellipsis.
    float width = 0.0f;
    for (int i = 0; i < count; i++)
        width += ImGui::CalcTextSize(labels[i]).x + segment_padding * 2.0f;

    const ImVec2 pos = window->DC.CursorPos;
    const ImRect total_bb(pos, detail::Offset(pos, width, height));
    ImGui::ItemSize(total_bb, style.FramePadding.y);

    const ImGuiID group_id = window->GetID(id_str);
    if (!ImGui::ItemAdd(total_bb, group_id))
        return false;

    bool changed = false;
    const float radius = height * 0.5f;
    window->DrawList->AddRectFilled(total_bb.Min, total_bb.Max, detail::Track(), radius);
    window->DrawList->AddRect(total_bb.Min, total_bb.Max, detail::Outline(), radius, 0, 1.0f);

    float x = total_bb.Min.x;
    for (int i = 0; i < count; i++)
    {
        const ImVec2 text_size = ImGui::CalcTextSize(labels[i]);
        const float segment_w = text_size.x + segment_padding * 2.0f;
        const ImRect segment(ImVec2(x, total_bb.Min.y), ImVec2(x + segment_w, total_bb.Max.y));

        // Each segment is its own item, so each gets its own hover and its own
        // keyboard stop -- the same as a real radio group.
        window->DC.CursorPos = ImVec2(segment.Min.x, segment.Min.y);
        ImGui::PushID(i);
        const ImGuiID segment_id = window->GetID(labels[i]);
        ImGui::ItemSize(segment, 0.0f);
        if (ImGui::ItemAdd(segment, segment_id))
        {
            bool hovered = false, held = false;
            if (ImGui::ButtonBehavior(segment, segment_id, &hovered, &held) && *v != i)
            {
                *v = i;
                changed = true;
                ImGui::MarkItemEdited(segment_id);
            }

            if (*v == i)
            {
                const ImRect pill(ImVec2(segment.Min.x + 2.0f, segment.Min.y + 2.0f),
                                  ImVec2(segment.Max.x - 2.0f, segment.Max.y - 2.0f));
                window->DrawList->AddRectFilled(pill.Min, pill.Max, detail::Accent(), radius - 2.0f);
            }
            else if (hovered)
            {
                const ImRect pill(ImVec2(segment.Min.x + 2.0f, segment.Min.y + 2.0f),
                                  ImVec2(segment.Max.x - 2.0f, segment.Max.y - 2.0f));
                window->DrawList->AddRectFilled(pill.Min, pill.Max, detail::TrackHover(), radius - 2.0f);
            }

            const ImVec2 text_pos(segment.Min.x + segment_padding,
                                  segment.Min.y + (height - text_size.y) * 0.5f);
            window->DrawList->AddText(text_pos, *v == i ? detail::InkOnAccent() : detail::InkMuted(), labels[i]);
        }
        ImGui::PopID();

        x += segment_w;
    }

    // Leave the cursor after the whole control, not after the last segment.
    window->DC.CursorPos = ImVec2(total_bb.Min.x, total_bb.Max.y);
    return changed;
}

enum class PillState { Neutral, Good, Warn, Bad };

/// Status pill: a dot and a short phrase, for a state the page reports but the
/// user does not act on here. Not a button -- it takes no input at all.
inline void Pill(const char* text, PillState state = PillState::Good)
{
    ImGuiWindow* window = ImGui::GetCurrentWindow();
    if (window->SkipItems)
        return;

    const ImGuiStyle& style = GImGui->Style;
    const ImVec2 text_size = ImGui::CalcTextSize(text);
    // Sized from the text, not from a fraction of the frame: a pill that clips
    // a descender reads as a bug, and the font size is the page's to choose.
    const float height = text_size.y + style.FramePadding.y * 1.6f + 4.0f;
    const float dot = 6.0f;
    const ImVec2 pos = window->DC.CursorPos;

    const ImRect bb(pos, detail::Offset(pos, 12.0f + dot + 8.0f + text_size.x + 12.0f, height));
    ImGui::ItemSize(bb, style.FramePadding.y);
    if (!ImGui::ItemAdd(bb, window->GetID(text)))
        return;

    ImU32 colour = detail::InkFaint();
    switch (state)
    {
    case PillState::Good: colour = detail::Good(); break;
    case PillState::Warn: colour = detail::Warn(); break;
    case PillState::Bad: colour = detail::Bad(); break;
    case PillState::Neutral: break;
    }

    const float radius = height * 0.5f;
    // A tint of the state colour, not the colour itself: the pill is a label,
    // not a call to action, and a saturated pill would compete with the button.
    const ImU32 tint = (colour & 0x00FFFFFF) | ((ImU32)(255 * 0.14f) << IM_COL32_A_SHIFT);
    window->DrawList->AddRectFilled(bb.Min, bb.Max, tint, radius);
    window->DrawList->AddRect(bb.Min, bb.Max, (colour & 0x00FFFFFF) | ((ImU32)(255 * 0.40f) << IM_COL32_A_SHIFT),
                              radius, 0, 1.0f);
    window->DrawList->AddCircleFilled(ImVec2(bb.Min.x + 12.0f + dot * 0.5f, bb.GetCenter().y), dot * 0.5f,
                                      colour, 12);
    window->DrawList->AddText(ImVec2(bb.Min.x + 12.0f + dot + 8.0f, bb.Min.y + (height - text_size.y) * 0.5f),
                              colour, text);
}

/// Stat tile: a caption, a large value and a quieter unit, in the shape the
/// Home page uses for throughput. Composed rather than painted so the value
/// can be right-aligned and clipped like any other item.
inline void StatTile(const char* caption, const char* value, const char* unit, ImVec2 size,
                     ImU32 value_colour)
{
    ImGuiWindow* window = ImGui::GetCurrentWindow();
    if (window->SkipItems)
        return;

    const ImGuiStyle& style = GImGui->Style;
    const ImVec2 pos = window->DC.CursorPos;
    const ImVec2 caption_size = ImGui::CalcTextSize(caption);
    const ImVec2 value_size = ImGui::CalcTextSize(value);
    const float pad = 14.0f;
    const float gap = 6.0f;
    // Content drives the height; the caller only suggests it.
    const float height = detail::MaxF(size.y, pad + caption_size.y + gap + value_size.y + pad);
    const ImRect bb(pos, detail::Offset(pos, size.x, height));
    ImGui::ItemSize(bb, style.FramePadding.y);
    if (!ImGui::ItemAdd(bb, window->GetID(caption)))
        return;

    window->DrawList->AddRectFilled(bb.Min, bb.Max, detail::Track(), 10.0f);
    window->DrawList->AddRect(bb.Min, bb.Max, detail::Outline(), 10.0f, 0, 1.0f);

    window->DrawList->AddText(detail::Offset(bb.Min, pad, pad), detail::InkFaint(), caption);

    const ImVec2 value_at = detail::Offset(bb.Min, pad, pad + caption_size.y + gap);
    window->DrawList->AddText(value_at, value_colour, value);

    // The unit sits on the value's baseline, a little to its right.
    const ImVec2 unit_at = detail::Offset(value_at, value_size.x + 6.0f,
                                          value_size.y - ImGui::CalcTextSize(unit).y);
    window->DrawList->AddText(unit_at, detail::InkFaint(), unit);
}

// ---------------------------------------------------------------------------
// ConnectDial: the one control the Home page exists for.
//
// Dear ImGui has no circular button, and the Home page had grown two
// rectangles side by side for what is a single decision: connect or disconnect.
// A disc with a word on it is the shape the action wants -- one target, one
// meaning, and the whole circle is the hit area rather than a ring that has to
// be aimed at.
//
// It is a real widget, not a picture: ButtonBehavior gives it hover, press,
// hold, keyboard and gamepad activation, and ItemAdd gives it a hit rectangle
// and an id, so it participates in navigation and gets the accent-coloured
// rectangle this interface draws round every focused control.
/// Which half of the disc a press landed on, or `DialHit::None`.
enum class DialHit { None, Top, Bottom };

/// One circle, two verbs.
///
/// The upper half is the session (connect / disconnect), the lower half is the
/// tunnel (start / stop), and a hairline across the middle says so. It used to
/// be a disc with a button under it, which made the tunnel look like a footnote
/// to the connect decision -- two rectangles for what the page draws as one
/// control. Here the circle *is* the control: one shape, one accent,
/// two halves that answer the two halves of the same question.
struct DialStyle
{
    ImU32 fill        = IM_COL32(14, 20, 32, 240);
    ImU32 fill_hover  = IM_COL32(24, 34, 52, 245);
    ImU32 fill_active = IM_COL32(10, 15, 24, 250);
    ImU32 ring        = IM_COL32(77, 156, 245, 140);
    ImU32 ring_hover  = IM_COL32(77, 156, 245, 230);
    ImU32 ink         = IM_COL32(255, 255, 255, 255);
    ImU32 caption     = IM_COL32(124, 138, 162, 255);
    /// The wash a half takes when the pointer is over it. There is no divider
    /// any more: the two halves are separate shapes with a gap between them,
    /// and a line drawn on top of that gap only made it read as one disc again.
    ImU32 half_hover  = IM_COL32(255, 255, 255, 30);
    /// Each half is washed in the colour of the action it performs, the two
    /// colours the Dear ImGui buttons used before the verbs moved into the
    /// circle: green to bring something up, red to take it down. A tint rather
    /// than a fill -- the disc is still one control, and the artwork stays
    /// behind it -- but the difference is meant to be seen, not inferred.
    /// The two action colours, and which half currently takes which. The caller
    /// sets them, because only it knows what pressing a half would do: the
    /// upper half is green while it would connect and red while it would
    /// disconnect, and the lower half is the mirror of that for the tunnel.
    /// Each half is filled solid with its action's colour, not washed with it:
    /// the artwork behind the disc is gone from these two shapes, so the disc
    /// reads at a glance from across a desk instead of at arm's length.
    /// Four actions, four colours, read left to right as the states they move
    /// between: red is "this will take the session down", green "this will bring
    /// it up", amber "this will stop the tunnel", blue "this will start it".
    /// Connect and disconnect are the session's pair; start and stop are the
    /// tunnel's. Both halves of the rhombus take their own half's colour, so a
    /// connected, running session is red over amber and a disconnected, stopped
    /// one is green over blue -- the two states are told apart from across a desk.
    ImU32 connect_tint    = IM_COL32(62, 196, 118, 255);   // bring the session up
    ImU32 disconnect_tint = IM_COL32(226, 74, 74, 255);    // take the session down
    ImU32 start_tint      = IM_COL32(58, 143, 224, 255);   // bring the tunnel up
    ImU32 stop_tint       = IM_COL32(240, 166, 60, 255);   // take the tunnel down
    ImU32 top_tint    = IM_COL32(58, 143, 224, 255);
    ImU32 bottom_tint = IM_COL32(240, 166, 60, 255);
    /// Ink for each half's own fill. The state line is the face's own colour
    /// lifted towards white -- bright enough to read on the fill, dim enough to
    /// stay under the verb. It is computed from the fill rather than fixed,
    /// because the fill is now one of four colours instead of two.
    ImU32 TopCaptionInk() const    { return Lift(top_tint, 0.62f); }
    ImU32 BottomCaptionInk() const { return Lift(bottom_tint, 0.62f); }

    /// `colour` mixed with white, by `amount`.
    static ImU32 Lift(ImU32 colour, float amount)
    {
        const int r = (int)((colour >> IM_COL32_R_SHIFT) & 0xFF);
        const int g = (int)((colour >> IM_COL32_G_SHIFT) & 0xFF);
        const int b = (int)((colour >> IM_COL32_B_SHIFT) & 0xFF);
        const int channels[3] = { r, g, b };
        int out[3];
        for (int i = 0; i < 3; i++)
            out[i] = (int)(channels[i] + (255 - channels[i]) * amount);
        return IM_COL32(out[0], out[1], out[2], (colour >> IM_COL32_A_SHIFT) & 0xFF);
    }
    /// The gap between the two halves, in pixels, and the radius of the small
    /// disc each one keeps while the pointer is on it.
    float half_gap    = 8.0f;
    /// The lower line never sits wider than this fraction of the diameter. The
    /// address of a peer plus a transport plus a session age is a long sentence;
    /// drawn at the body size it ran straight out of the circle, so the disc
    /// keeps its type inside itself by shrinking the caption rather than by
    /// truncating what it says.
    float caption_fill = 0.80f;
    float caption_min  = 8.0f;
};

/// The halves, as one item. The two labels and the caption lines are what the
/// page has always shown; `bottom_enabled` is false when there is no tunnel
/// state to act on, and the lower half is then drawn as a plain caption rather
/// than a target.
inline DialHit SplitDial(const char* id,
                         const char* top_label, const char* top_state,
                         const char* bottom_label, const char* bottom_state,
                         float diameter, const DialStyle& dial = DialStyle(),
                         bool top_enabled = true, bool bottom_enabled = true)
{
    ImGuiWindow* window = ImGui::GetCurrentWindow();
    if (window->SkipItems)
        return DialHit::None;

    ImGuiContext& g = *GImGui;
    const ImGuiStyle& style = g.Style;
    const ImGuiID item_id = window->GetID(id);
    const ImVec2 pos = window->DC.CursorPos;
    const float d = diameter;
    // The item is the square the control is drawn in, but the row it advances
    // is the pill's own height: a pill is about a third the height of the box
    // it is centred in, and reserving the box cost the page a band of empty
    // space above and below it.
    const float pill_h = 2.0f * (d * 0.5f * 0.58f) + 6.0f;
    const ImRect bb(pos, ImVec2(pos.x + d, pos.y + ImMax(pill_h, d * 0.5f)));
    const ImRect item_bb(pos, ImVec2(pos.x + d, pos.y + d));
    ImGui::ItemSize(bb, style.FramePadding.y);
    if (!ImGui::ItemAdd(item_bb, item_id))
        return DialHit::None;

    // With no tunnel to act on there is no lower half: the disc is one verb, so
    // it drops the rule and centres its pair on the circle instead of leaving a
    // dead quadrant under a line that promises a control.
    const bool has_bottom = (bottom_state != nullptr && bottom_state[0] != '\0'
                             && bottom_label != nullptr && bottom_label[0] != '\0');

    bool hovered = false, held = false;
    const bool pressed = ImGui::ButtonBehavior(bb, item_id, &hovered, &held,
                                               ImGuiButtonFlags_PressedOnClickRelease
                                               | ImGuiButtonFlags_AllowOverlap);

    const ImVec2 centre((bb.Min.x + bb.Max.x) * 0.5f, (bb.Min.y + bb.Max.y) * 0.5f);
    const float radius = d * 0.5f;
    ImDrawList* draw = window->DrawList;

    // Which half, if any, the pointer is over. Measured against the circle, not
    // the rectangle: a press in the empty corner of the item box must not count
    // as a press on the nearest half.
    DialHit hot = DialHit::None;
    if (hovered && g.IO.MousePos.x != 0.0f)
    {
        const float dx = g.IO.MousePos.x - centre.x;
        const float dy = g.IO.MousePos.y - centre.y;
        // The control is a rhombus, so its edge is |dx|/r + |dy|/r = 1, not a
        // circle: a press in the corner of the item box is outside the shape,
        // and a press near the left or right tip is inside it.
        const bool inside = ImFabs(dx) <= radius && ImFabs(dy) <= radius;
        if (inside && ImFabs(dy) > 2.0f) // the seam is a few pixels of dead band
            hot = (dy < 0.0f) ? DialHit::Top : DialHit::Bottom;
        if (hot == DialHit::Bottom && !has_bottom)
            hot = DialHit::None;
        if (hot == DialHit::Top && !top_enabled)
            hot = DialHit::None;
        if (hot == DialHit::Bottom && !bottom_enabled)
            hot = DialHit::None;
    }

    // One pill, split across its waist: the upper half is the session, the
    // lower half the tunnel.
    //
    // It was a rhombus -- two triangles meeting on a diagonal -- for a while,
    // and before that two half discs. A rhombus is a shape nothing else in this
    // app is: every panel, field and button on the page is a rounded rectangle,
    // so the one control the eye should find first was the one made of points.
    // It also spent most of its box on empty corners: the verbs had to be
    // pushed down against the seam to stay on the shape, which left the top and
    // bottom thirds of the silhouette doing nothing. A pill is the same two
    // targets in a shape the page already speaks.
    //
    // The seam is a real gap, not a line drawn over a fill: two rounded halves
    // `gap` apart, each with its own top and bottom rounding, so the control
    // reads as two buttons that belong together rather than one button with a
    // scratch on it.
    const float gap = has_bottom ? ImMax(0.0f, dial.half_gap) : 0.0f;
    // Each half's height, the pitch of the whole control: `diameter` is the
    // height of one half, so a two-face pill stands two of them tall plus the
    // seam. A pill's two halves do not need to be as tall as it is wide, and
    // making them so is what turns a control into a billboard.
    const float half_h = has_bottom ? radius * 0.58f : radius * 2.0f;
    const float w = radius;                       // half the pill's width
    const float x0 = centre.x - w, x1 = centre.x + w;
    // The radius is capped at half the half's height. A rounded rectangle whose
    // radius is larger than half its height does not *look* rounder -- ImGui
    // draws it, and because the two corner arcs on each side no longer meet,
    // the path bulges: that, and not a shadow, is what put a grey fin past each
    // shoulder of the pill for two rounds of this.
    const float round = ImMin(w, half_h * 0.5f);

    // The two halves' rectangles, in the widget's own frame.
    const ImVec2 top_min(x0, centre.y - gap * 0.5f - half_h);
    const ImVec2 top_max(x1, centre.y - gap * 0.5f);
    const ImVec2 bot_min(x0, centre.y + gap * 0.5f);
    const ImVec2 bot_max(x1, centre.y + gap * 0.5f + (has_bottom ? half_h : 0.0f));

    const ImU32 top_fill = top_enabled ? dial.top_tint
        : ImGui::GetColorU32(ImVec4(0.30f, 0.34f, 0.42f, 1.0f));
    const ImU32 bottom_fill = (has_bottom && bottom_enabled) ? dial.bottom_tint
        : ImGui::GetColorU32(ImVec4(0.30f, 0.34f, 0.42f, 1.0f));

    // A dark keyline under the pill, before either half is filled: two shapes,
    // each a half's silhouette grown by a pixel and a half, overlapping at the
    // seam.
    //
    // One rectangle for the whole control was wrong for a reason a screenshot
    // found and the code did not: a rectangle rounded at the top has a corner
    // curve that starts below the shape's own, so a band of it showed above each
    // shoulder as a grey shark fin. Per half there is nothing to stick out --
    // each keyline follows the half it belongs to -- and the seam is covered
    // because the two halves' boxes overlap there.
    // The keyline is back now that the grey blobs above it are explained:
    // they were the *item's* background -- the row's own panel, sized to the
    // widget's square and rounding over its top corners -- showing above a pill
    // that no longer fills the square. Not a shadow from this function at all.
    const ImU32 keyline = IM_COL32(6, 9, 16, 120);
    const float key_round = ImMin(round + 1.5f, half_h * 0.5f + 1.5f);
    draw->AddRectFilled(ImVec2(top_min.x - 1.5f, top_min.y - 1.5f),
                        ImVec2(top_max.x + 1.5f, top_max.y + gap * 0.5f + 1.5f),
                        keyline, key_round, ImDrawFlags_RoundCornersTop);
    if (has_bottom)
        draw->AddRectFilled(ImVec2(bot_min.x - 1.5f, bot_min.y - gap * 0.5f - 1.5f),
                            ImVec2(bot_max.x + 1.5f, bot_max.y + 1.5f),
                            keyline, key_round, ImDrawFlags_RoundCornersBottom);

    auto fill_half = [&](const ImVec2& a, const ImVec2& b, bool upper, ImU32 colour) {
        const ImDrawFlags corners = upper ? ImDrawFlags_RoundCornersTop
                                          : ImDrawFlags_RoundCornersBottom;
        draw->AddRectFilled(a, b, colour, round, corners);
        // The gloss: a translucent band across the half's own upper edge. One
        // rectangle, not a gradient -- the draw list has no gradient for a
        // rounded shape, and a low-alpha band on a flat fill is what a raised
        // surface looks like at this size.
        // The band is a thin rectangle, and its corner radius has to be clamped
        // to *its own* height: a rounded rect whose radius is larger than half
        // its height has arcing corners that bulge outside the rectangle, which
        // is how this band drew a grey fin past each shoulder of the pill.
        const float band = ImMin((b.y - a.y) * 0.42f, round * 0.8f);
        const float band_round = ImMin(round, band * 0.5f);
        const ImU32 gloss = (DialStyle::Lift(colour, 0.18f) & 0x00FFFFFFu) | (IM_COL32_A_MASK / 5);
        draw->AddRectFilled(a, ImVec2(b.x, a.y + band), gloss, band_round,
                            upper ? ImDrawFlags_RoundCornersTop : ImDrawFlags_RoundCornersNone);
        // The rim: the fill lifted, around the whole half. It is what stops a
        // saturated pill from bleeding into the artwork behind it.
        draw->AddRect(a, b, DialStyle::Lift(colour, 0.40f), round, corners, 1.3f);
    };

    fill_half(top_min, top_max, true, top_fill);
    if (has_bottom)
        fill_half(bot_min, bot_max, false, bottom_fill);

    // The wash a face takes under the pointer, and a slight dim while it is
    // held. Drawn inside the face's own shape, so the seam survives.
    if (hot == DialHit::Top || (hot == DialHit::Bottom && !has_bottom))
        draw->AddRectFilled(top_min, top_max, held ? IM_COL32(0, 0, 0, 46) : dial.half_hover,
                            round, ImDrawFlags_RoundCornersTop);
    else if (hot == DialHit::Bottom)
        draw->AddRectFilled(bot_min, bot_max, held ? IM_COL32(0, 0, 0, 46) : dial.half_hover,
                            round, ImDrawFlags_RoundCornersBottom);

    // Text, measured rather than assumed. Each half gets its verb and its state
    // line, centred on its own half of the disc, so a raised text scale grows
    // the disc instead of pushing a line out of it.
    struct Half
    {
        const char* verb;
        const char* state;
        float centre_y;
        bool enabled;
    };
    // A face's usable height is half the rhombus, so its text sits on the
    // centroid of its own triangle -- a third of the way down from the tip --
    // rather than on the quarter point of a disc.
    const float spread = has_bottom ? radius * 0.29f : 0.0f;
    // Both faces read verb then state, and both put the verb nearest the seam.
    // The upper face's text block is pushed down and the lower face's up, so the
    // seam is the baseline the pair hangs from on either side -- the diamond is
    // a point at top and bottom and full width only at the seam, so the longer
    // line has to be the one drawn there. (Flipping the order on one face to
    // achieve the same thing made the two halves read differently, which is
    // worse than a line crossing a slope.)
    const Half halves[2] = {
        { top_label, top_state, centre.y - spread, top_enabled },
        { bottom_label, bottom_state, centre.y + spread, bottom_enabled },
    };

    ImFont* font = g.Font;
    const float base = g.FontSize;
    // A line at `offset` from the middle of the rhombus has this much width: the
    // shape is two triangles meeting at the seam, so it is widest exactly where
    // the caption starts and narrows towards the tip.
    // A pill is the same width all the way down, so every line gets the whole
    // box less its insets. The lambda stays: the callers below measure a line's
    // *whole* height, and that habit is what kept text off a shape's edge when
    // the shape still sloped.
    auto width_at = [&](float /*offset*/) {
        return ImMax(0.0f, (radius - 6.0f) * 2.0f);
    };

    for (const Half& half : halves)
    {
        if (!half.state || half.state[0] == '\0')
            continue;
        const ImVec2 verb_size = ImGui::CalcTextSize(half.verb);
        const ImVec2 natural = ImGui::CalcTextSize(half.state);
        const float gap_y = 4.0f;
        const float total = verb_size.y + gap_y + natural.y;
        float y = ImFloor(half.centre_y - total * 0.5f);
        // Line middles, measured from the middle of the rhombus. (Not named
        // `offset_of`: that is a macro in <cstddef> on this toolchain.)
        const float verb_mid = y + ImGui::GetTextLineHeight() * 0.5f - centre.y;
        const float state_mid = y + verb_size.y + gap_y + ImGui::GetTextLineHeight() * 0.5f - centre.y;
        // Room for a line is the narrowest the shape is *over that line's whole
        // height*, not at its middle: measuring the middle let a caption's ends
        // sit on the slope, because the slope falls away under the line box.
        auto room_for = [&](float mid) {
            const float h = ImGui::GetTextLineHeight() * 0.5f;
            return ImMin(width_at(mid - h), ImMin(width_at(mid), width_at(mid + h))) - 10.0f;
        };
        // Both lines now sit in a box with straight sides, so they share one
        // measure instead of each being squeezed by the shape at its own
        // height -- which used to shrink the state line alone and leave the
        // block looking broken rather than narrow.
        const float verb_room = ImMin(room_for(verb_mid), room_for(state_mid));
        const float state_room = verb_room;
        const float verb_font = verb_size.x > verb_room && verb_size.x > 0.0f
            ? ImMax(dial.caption_min, ImFloor(base * verb_room / verb_size.x)) : base;
        // Shrink the caption to its line of the shape, never below the floor.
        float state_font = base;
        if (natural.x > state_room)
            state_font = ImMax(dial.caption_min, ImFloor(base * state_room / natural.x));
        const float state_w = natural.x * (state_font / base);
        const float verb_w = verb_size.x * (verb_font / base);
        const bool upper = (&half == &halves[0]);
        const ImU32 verb_ink = half.enabled ? dial.ink : IM_COL32(226, 232, 242, 210);
        const ImU32 state_ink = half.enabled
            ? (upper ? dial.TopCaptionInk() : dial.BottomCaptionInk())
            : IM_COL32(226, 232, 242, 190);
        // The upper face narrows towards its top, so its state line goes above
        // its verb, nearest the seam, where the diamond is widest; the lower
        // face is the mirror of that. On the page the pair still reads
        // state-over-verb on top and verb-over-state below, and each face keeps
        // its longer line where the shape can hold it.
        // `y` is the top of the block; the verb is its first line on both faces.
        const float state_y = y + verb_size.y + gap_y;
        const float verb_y = y;
        draw->AddText(font, verb_font, ImVec2(ImFloor(centre.x - verb_w * 0.5f), verb_y), verb_ink, half.verb);
        draw->AddText(font, state_font, ImVec2(ImFloor(centre.x - state_w * 0.5f), state_y),
                      state_ink, half.state);
    }

    // The interface draws its own focus marks; this keeps the disc in step with
    // every other control when it is navigated to by keyboard.
    // Keyboard focus keeps a ring: it is the one case where an outline is
    // carrying information the two colours cannot.
    if (g.NavActivateId == item_id || (g.NavId == item_id && g.NavCursorVisible))
    {
        const ImU32 focus_ink = ImGui::GetColorU32(ImGuiCol_NavCursor);
        const float f = half_h + (has_bottom ? gap * 0.5f + half_h : 0.0f);
        draw->AddRect(ImVec2(centre.x - radius + 1.0f, centre.y - f + 1.0f),
                      ImVec2(centre.x + radius - 1.0f, centre.y + f - 1.0f),
                      focus_ink, round, ImDrawFlags_RoundCornersAll, 2.0f);
    }

    if (!pressed)
        return DialHit::None;

    // Keyboard activation has no pointer position, and it means the session:
    // the upper half is what the disc is for.
    if (hot == DialHit::None)
        return top_enabled ? DialHit::Top : DialHit::None;
    return hot;
}

/// Kept for the pages that still want a single-verb disc; it is the split dial
/// with no lower half.
inline bool ConnectDial(const char* id, const char* label, const char* caption,
                        float diameter, const DialStyle& dial = DialStyle(),
                        bool enabled = true)
{
    if (!enabled)
        ImGui::BeginDisabled();
    const DialHit hit = SplitDial(id, label, caption, "", nullptr, diameter, dial, enabled, false);
    if (!enabled)
        ImGui::EndDisabled();
    return hit == DialHit::Top;
}

} // namespace fcae

#endif // FCAE_WIDGETS_EXTRA_H
