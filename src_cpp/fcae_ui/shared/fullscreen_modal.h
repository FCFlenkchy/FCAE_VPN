#pragma once
#include "imgui.h"
#include "imgui_internal.h"
#include "fcae_paint.h"
#include <algorithm>
#include <cmath>
#include <vector>

void ui_request_redraw();

// Aurora dialogs, shared by every modal on every host.
//
// Presentation follows the room the window has rather than one shape forced on
// every platform:
//
//   * Desktop / large window: a centred dark-glass card sized to `preferred`
//     (preferred.y <= 0 lets the height follow the content), capped to the
//     work area less a margin, with rounded corners, a hairline border, a
//     light scrim over the page and a soft shadow behind it.
//   * Phone / small window: dialogs that edit or list things fill the work
//     area edge to edge, with square corners and page-level padding, so forms,
//     lists and the keyboard get the whole screen.
//   * Phone / small window, `fcae_dialog_sheet`: short alerts stay centred as
//     a rounded glass card that wraps its content (max 85% of the screen), so
//     an info/alert dialog is never stranded at the bottom of the screen.
//
// `preferred` is the desktop width/height in pixels; a phone sheet uses its
// content height and ignores `preferred.y`. The dialog surface stays opaque
// whatever the page's UI opacity says, so controls never blend with the
// wallpaper.
namespace fcae_dialog_detail {

// Opening animation: every dialog fades in, rises a few pixels and brings its
// scrim up together. The popup window's draw list (and its child lists) are
// transformed once the caller has finished building the dialog for this frame.
struct AnimatedDialog {
    ImGuiWindow* window = nullptr;
    float dx = 0.0f;
    float dy = 0.0f;
    float alpha = 1.0f;
    // Scale about the dialog's centre: a card grows from 96% to full size as
    // it rises and fades in. Full-screen sheets keep 1.0.
    float scale = 1.0f;
    ImVec2 center{};
};

inline std::vector<AnimatedDialog>& animated_dialogs() {
    static std::vector<AnimatedDialog> list;
    return list;
}

inline void begin_frame() {
    animated_dialogs().clear();
}

// Move (and optionally scale) a draw list's clip rectangles with its vertices.
// Without this a dialog or page sliding in keeps its old scissor rectangle, so
// child content is clipped to where it used to sit and the motion flickers at
// the edges on the frame the animation ends.
inline void transform_draw_list_clips(ImDrawList* dl, const ImVec2& center, float scale,
                                      float dx, float dy) {
    if (!dl) return;
    const auto tf = [&](ImVec4& r) {
        const float x1 = center.x + (r.x - center.x) * scale + dx;
        const float y1 = center.y + (r.y - center.y) * scale + dy;
        const float x2 = center.x + (r.z - center.x) * scale + dx;
        const float y2 = center.y + (r.w - center.y) * scale + dy;
        r = ImVec4(x1, y1, x2, y2);
    };
    for (int i = 0; i < dl->_ClipRectStack.Size; ++i) tf(dl->_ClipRectStack[i]);
    tf(dl->_CmdHeader.ClipRect);
    for (int i = 0; i < dl->CmdBuffer.Size; ++i) tf(dl->CmdBuffer[i].ClipRect);
}

inline void finish_frame() {
    ImGuiContext& g = *GImGui;
    for (const AnimatedDialog& d : animated_dialogs()) {
        if (!d.window) continue;
        const bool full = d.alpha >= 0.999f && d.dx == 0.0f && d.dy == 0.0f
            && std::fabs(d.scale - 1.0f) < 0.0005f;
        if (full) continue;
        const ImU32 a255 = (ImU32)std::lround(std::clamp(d.alpha, 0.0f, 1.0f) * 255.0f);
        for (int wi = 0; wi < g.Windows.Size; ++wi) {
            ImGuiWindow* w = g.Windows[wi];
            if (!w || !w->Active || !w->DrawList) continue;
            bool mine = false;
            for (ImGuiWindow* p = w; p; p = p->ParentWindow) {
                if (p == d.window) { mine = true; break; }
            }
            if (!mine) continue;
            ImDrawList* dl = w->DrawList;
            for (int i = 0; i < dl->VtxBuffer.Size; ++i) {
                ImDrawVert& v = dl->VtxBuffer[i];
                if (d.scale != 1.0f) {
                    v.pos.x = d.center.x + (v.pos.x - d.center.x) * d.scale;
                    v.pos.y = d.center.y + (v.pos.y - d.center.y) * d.scale;
                }
                v.pos.x += d.dx;
                v.pos.y += d.dy;
                const ImU32 a = (v.col >> IM_COL32_A_SHIFT) & 0xFFu;
                const ImU32 na = (a * a255 + 127u) / 255u;
                v.col = (v.col & ~IM_COL32_A_MASK) | (na << IM_COL32_A_SHIFT);
            }
            transform_draw_list_clips(dl, d.center, d.scale, d.dx, d.dy);
        }
    }
    animated_dialogs().clear();
}

inline bool begin(const char* name, const ImVec2& preferred, bool* open,
                  ImGuiWindowFlags flags, bool phone_sheet) {
    const ImGuiViewport* vp = ImGui::GetMainViewport();
    const float q = std::max(0.5f, ImGui::GetFontSize() / 22.0f);
    const ImVec2 work(std::max(1.0f, vp->WorkSize.x), std::max(1.0f, vp->WorkSize.y));
    // Same breakpoint as the page layout (render_ui's `narrow`), plus a short
    // landscape window: a dialog that cannot sit as a card fills the work area.
    const bool phone = work.x < 640.0f * q || work.y < 480.0f * q;
    const bool full_screen = phone && !phone_sheet;
    const bool sheet = phone_sheet;

    const float margin = full_screen ? 0.0f : (sheet ? 12.0f * q : 24.0f * q);
    const float room_w = std::max(1.0f, work.x - margin * 2.0f);
    const float room_h = std::max(1.0f, work.y - margin * 2.0f);
    const ImVec2 center(vp->WorkPos.x + work.x * 0.5f, vp->WorkPos.y + work.y * 0.5f);
    // Reveal progress for the opening transition. Stored per dialog in the
    // host window's state; animations off snaps to fully open.
    const ImGuiID dialog_id = ImGui::GetID(name);
    const ImGuiID reveal_key = dialog_id ^ 0x4B1D7E29u;
    const bool requested = (open && *open)
        || ImGui::IsPopupOpen(dialog_id, ImGuiPopupFlags_AnyPopupLevel);
    ImGuiStorage* const anim_store = ImGui::GetStateStorage();
    float reveal = 0.0f;
    if (requested) {
        if (fcae_paint::AnimationsEnabled()) {
            const float dt = std::clamp(ImGui::GetIO().DeltaTime, 0.0f, 0.05f);
            reveal = std::min(1.0f, anim_store->GetFloat(reveal_key, 0.0f) + dt / 0.20f);
            if (reveal < 1.0f) ui_request_redraw();
        } else {
            reveal = 1.0f;
        }
        anim_store->SetFloat(reveal_key, reveal);
    } else if (anim_store->GetFloat(reveal_key, 0.0f) != 0.0f) {
        anim_store->SetFloat(reveal_key, 0.0f);
    }
    const float inv = 1.0f - reveal;
    const float open_ease = 1.0f - inv * inv * inv;
    const bool auto_height = sheet || preferred.y <= 0.0f;
    float card_w = preferred.x > 0.0f ? preferred.x : 480.0f * q;
    card_w = std::clamp(card_w, std::min(room_w, 280.0f * q), room_w);
    float card_h = auto_height ? 0.0f
                               : std::clamp(preferred.y, std::min(room_h, 180.0f * q), room_h);

    if (full_screen) {
        ImGui::SetNextWindowPos(vp->WorkPos, ImGuiCond_Always);
        ImGui::SetNextWindowSize(work, ImGuiCond_Always);
        ImGui::SetNextWindowSizeConstraints(work, work);
        flags &= ~ImGuiWindowFlags_AlwaysAutoResize;
    } else if (sheet) {
        // Phone info/alert: a centred glass card, wrapping its content; a long
        // alert scrolls instead of growing past 85% of the screen.
        ImGui::SetNextWindowPos(center, ImGuiCond_Always, ImVec2(0.5f, 0.5f));
        ImGui::SetNextWindowSize(ImVec2(card_w, 0.0f), ImGuiCond_Always);
        ImGui::SetNextWindowSizeConstraints(ImVec2(card_w, 1.0f),
                                            ImVec2(card_w, work.y * 0.85f));
        flags |= ImGuiWindowFlags_AlwaysAutoResize;
    } else {
        ImGui::SetNextWindowPos(center, ImGuiCond_Always, ImVec2(0.5f, 0.5f));
        if (auto_height) {
            // width fixed by the API, height measured from the content and
            // clamped to the room left on screen.
            ImGui::SetNextWindowSize(ImVec2(card_w, 0.0f), ImGuiCond_Always);
            ImGui::SetNextWindowSizeConstraints(ImVec2(card_w, 1.0f), ImVec2(card_w, room_h));
            flags |= ImGuiWindowFlags_AlwaysAutoResize;
        } else {
            ImGui::SetNextWindowSize(ImVec2(card_w, card_h), ImGuiCond_Always);
            ImGui::SetNextWindowSizeConstraints(ImVec2(card_w, card_h), ImVec2(card_w, card_h));
            flags &= ~ImGuiWindowFlags_AlwaysAutoResize;
        }
    }
    // Dialogs are not dragged or resized; the close and action buttons are the
    // way out, on a phone and a desktop alike.
    flags |= ImGuiWindowFlags_NoMove | ImGuiWindowFlags_NoResize | ImGuiWindowFlags_NoCollapse;

    // Keep a caller's chosen surface colour (e.g. the connection error's
    // rose-tinted card) but force it opaque. The title strip shares the body
    // colour, so the dialog reads as one glass sheet.
    ImVec4 background = ImGui::GetStyleColorVec4(ImGuiCol_PopupBg);
    background.w = 1.0f;
    const float rounding = full_screen ? 0.0f : 20.0f * q;
    const ImVec2 padding(full_screen ? 20.0f * q : 24.0f * q,
                         full_screen ? 16.0f * q : 20.0f * q);

    ImGui::PushStyleColor(ImGuiCol_PopupBg, background);
    ImGui::PushStyleColor(ImGuiCol_TitleBg, background);
    ImGui::PushStyleColor(ImGuiCol_TitleBgActive, background);
    ImGui::PushStyleColor(ImGuiCol_TitleBgCollapsed, background);
    ImGui::PushStyleVar(ImGuiStyleVar_PopupRounding, rounding);
    ImGui::PushStyleVar(ImGuiStyleVar_WindowRounding, rounding);
    ImGui::PushStyleVar(ImGuiStyleVar_PopupBorderSize, full_screen ? 0.0f : 1.0f);
    ImGui::PushStyleVar(ImGuiStyleVar_WindowPadding, padding);
    const bool visible = ImGui::BeginPopupModal(name, open, flags);
    ImGui::PopStyleVar(4);
    ImGui::PopStyleColor(4);

    if (visible) {
        const ImVec2 pos = ImGui::GetWindowPos();
        const ImVec2 size = ImGui::GetWindowSize();
        ImDrawList* const bg = ImGui::GetBackgroundDrawList();
        if (!full_screen) {
            // A soft scrim so the page steps back behind the card or sheet.
            const int scrim_a = (int)std::lround((sheet ? 110.0f : 82.0f) * open_ease);
            bg->AddRectFilled(vp->WorkPos, ImVec2(vp->WorkPos.x + work.x, vp->WorkPos.y + work.y),
                              IM_COL32(6, 9, 16, scrim_a));
            // Soft shadow close under the card. Three passes keep it cheap and
            // stay on the background list, behind every window.
            for (int i = 3; i >= 1; --i) {
                const float grow = (float)i * 4.0f * q;
                bg->AddRectFilled(ImVec2(pos.x - grow, pos.y - grow + 6.0f * q),
                                  ImVec2(pos.x + size.x + grow, pos.y + size.y + grow + 8.0f * q),
                                  IM_COL32(0, 0, 0, (int)std::lround((26 - i * 5) * open_ease)),
                                  rounding + grow);
            }
        }
        if (reveal < 0.999f && fcae_paint::AnimationsEnabled()) {
            AnimatedDialog anim;
            anim.window = ImGui::GetCurrentWindow();
            anim.dy = (1.0f - open_ease) * 16.0f * q;
            anim.alpha = open_ease;
            anim.scale = full_screen ? 1.0f : (0.955f + 0.045f * open_ease);
            anim.center = ImVec2(pos.x + size.x * 0.5f, pos.y + size.y * 0.5f);
            animated_dialogs().push_back(anim);
        }
    }
    return visible;
}

} // namespace fcae_dialog_detail

// Responsive: centred card on desktop, full work area on a phone.
inline bool fcae_dialog(const char* name, const ImVec2& preferred,
                        bool* open = nullptr, ImGuiWindowFlags flags = 0) {
    return fcae_dialog_detail::begin(name, preferred, open, flags, false);
}

// Responsive, with short alerts kept centred as a compact glass card on a phone.
inline bool fcae_dialog_sheet(const char* name, const ImVec2& preferred,
                              bool* open = nullptr, ImGuiWindowFlags flags = 0) {
    return fcae_dialog_detail::begin(name, preferred, open, flags, true);
}
