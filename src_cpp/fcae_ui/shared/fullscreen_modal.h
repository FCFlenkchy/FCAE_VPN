#pragma once
#include "imgui.h"
#include <algorithm>

// Explicit screens fill the work area; on narrow screens dialogs do too.
// On desktop it remains a centered modal, using the caller's requested size.
inline bool fcae_fullscreen_modal(const char* name, bool* open = nullptr,
                                  ImGuiWindowFlags flags = 0, bool screen = false) {
    const ImGuiViewport* viewport = ImGui::GetMainViewport();
    if (screen || viewport->WorkSize.x < 600.0f) {
        const ImVec2 size(std::max(1.0f, viewport->WorkSize.x),
                          std::max(1.0f, viewport->WorkSize.y));
        ImGui::SetNextWindowPos(viewport->WorkPos, ImGuiCond_Always);
        ImGui::SetNextWindowSize(size, ImGuiCond_Always);
        ImGui::SetNextWindowSizeConstraints(size, size);
        flags &= ~ImGuiWindowFlags_AlwaysAutoResize;
    }
    // UI surface opacity controls the page, not a dialog covering that page.
    // Preserve a dialog's chosen colour (e.g. connection error) but make its
    // body and title opaque so controls cannot blend with the wallpaper.
    ImVec4 background = ImGui::GetStyleColorVec4(ImGuiCol_PopupBg);
    ImVec4 title = ImGui::GetStyleColorVec4(ImGuiCol_TitleBg);
    ImVec4 active_title = ImGui::GetStyleColorVec4(ImGuiCol_TitleBgActive);
    ImVec4 collapsed_title = ImGui::GetStyleColorVec4(ImGuiCol_TitleBgCollapsed);
    background.w = title.w = active_title.w = collapsed_title.w = 1.0f;
    ImGui::PushStyleColor(ImGuiCol_PopupBg, background);
    ImGui::PushStyleColor(ImGuiCol_TitleBg, title);
    ImGui::PushStyleColor(ImGuiCol_TitleBgActive, active_title);
    ImGui::PushStyleColor(ImGuiCol_TitleBgCollapsed, collapsed_title);
    const bool visible = ImGui::BeginPopupModal(name, open, flags | ImGuiWindowFlags_NoMove | ImGuiWindowFlags_NoResize);
    ImGui::PopStyleColor(4);
    return visible;
}
