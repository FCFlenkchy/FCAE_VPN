#pragma once
#include "imgui.h"
#include <algorithm>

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
//   * Phone / small window, `fcae_dialog_sheet`: short alerts dock as a
//     bottom sheet that wraps its content (max 85% of the screen), so an alert
//     is answered where the thumb already is instead of stretching a sentence
//     across a full-screen black page.
//
// `preferred` is the desktop width/height in pixels; a phone sheet uses its
// content height and ignores `preferred.y`. The dialog surface stays opaque
// whatever the page's UI opacity says, so controls never blend with the
// wallpaper.
namespace fcae_dialog_detail {

inline bool begin(const char* name, const ImVec2& preferred, bool* open,
                  ImGuiWindowFlags flags, bool phone_sheet) {
    const ImGuiViewport* vp = ImGui::GetMainViewport();
    const float q = std::max(0.5f, ImGui::GetFontSize() / 22.0f);
    const ImVec2 work(std::max(1.0f, vp->WorkSize.x), std::max(1.0f, vp->WorkSize.y));
    // Same breakpoint as the page layout (render_ui's `narrow`), plus a short
    // landscape window: a dialog that cannot sit as a card fills the work area.
    const bool phone = work.x < 640.0f * q || work.y < 480.0f * q;
    const bool full_screen = phone && !phone_sheet;
    const bool sheet = phone && phone_sheet;

    const float margin = full_screen ? 0.0f : (sheet ? 12.0f * q : 24.0f * q);
    const float room_w = std::max(1.0f, work.x - margin * 2.0f);
    const float room_h = std::max(1.0f, work.y - margin * 2.0f);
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
        const float sheet_w = std::max(1.0f, work.x - margin * 2.0f);
        // Bottom docked, wrapping its content; a long alert scrolls instead of
        // growing past the screen.
        ImGui::SetNextWindowPos(ImVec2(vp->WorkPos.x + work.x * 0.5f,
                                       vp->WorkPos.y + work.y - margin),
                                ImGuiCond_Always, ImVec2(0.5f, 1.0f));
        ImGui::SetNextWindowSize(ImVec2(sheet_w, 0.0f), ImGuiCond_Always);
        ImGui::SetNextWindowSizeConstraints(ImVec2(sheet_w, 1.0f),
                                            ImVec2(sheet_w, work.y * 0.85f));
        flags |= ImGuiWindowFlags_AlwaysAutoResize;
    } else {
        ImGui::SetNextWindowPos(ImVec2(vp->WorkPos.x + work.x * 0.5f,
                                       vp->WorkPos.y + work.y * 0.5f),
                                ImGuiCond_Always, ImVec2(0.5f, 0.5f));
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

    if (visible && !full_screen) {
        const ImVec2 pos = ImGui::GetWindowPos();
        const ImVec2 size = ImGui::GetWindowSize();
        ImDrawList* const bg = ImGui::GetBackgroundDrawList();
        // A soft scrim so the page steps back behind the card or sheet.
        bg->AddRectFilled(vp->WorkPos, ImVec2(vp->WorkPos.x + work.x, vp->WorkPos.y + work.y),
                          IM_COL32(6, 9, 16, sheet ? 110 : 82));
        // Soft shadow close under the card. Three passes keep it cheap and
        // stay on the background list, behind every window.
        for (int i = 3; i >= 1; --i) {
            const float grow = (float)i * 4.0f * q;
            bg->AddRectFilled(ImVec2(pos.x - grow, pos.y - grow + 6.0f * q),
                              ImVec2(pos.x + size.x + grow, pos.y + size.y + grow + 8.0f * q),
                              IM_COL32(0, 0, 0, 26 - i * 5), rounding + grow);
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

// Responsive, with short alerts docked as a bottom sheet on a phone.
inline bool fcae_dialog_sheet(const char* name, const ImVec2& preferred,
                              bool* open = nullptr, ImGuiWindowFlags flags = 0) {
    return fcae_dialog_detail::begin(name, preferred, open, flags, true);
}
