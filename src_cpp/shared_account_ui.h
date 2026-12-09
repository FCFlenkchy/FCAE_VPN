#pragma once
#include "fcae_ui/fcae_widgets_extra.h"
#include "fcae_ui/shared/fullscreen_modal.h"

// Shared by the Firefox and URnetwork account/settings dialogs on every host.
static bool begin_account_dialog(const char* title, float width) {
    const auto* viewport = ImGui::GetMainViewport();
    ImGui::SetNextWindowPos(viewport->GetWorkCenter(), ImGuiCond_Always, ImVec2(.5f, .5f));
    ImGui::SetNextWindowSize(ImVec2(std::min(width, viewport->WorkSize.x - 24.0f), 0), ImGuiCond_Appearing);
    ImGui::SetNextWindowSizeConstraints(ImVec2(1, 1), ImVec2(viewport->WorkSize.x - 24.0f, viewport->WorkSize.y - 24.0f));
    return fcae_fullscreen_modal(title, nullptr, ImGuiWindowFlags_NoMove | ImGuiWindowFlags_AlwaysAutoResize);
}
/// A dialog's quieter action (Cancel, Close, Later): the shape of the primary
/// button without competing with it for the eye.
static bool secondary_button(const char* label, const ImVec2& size = ImVec2(0, 0)) {
    ImGui::PushStyleColor(ImGuiCol_Button, ImVec4(0.20f, 0.25f, 0.34f, 0.90f));
    ImGui::PushStyleColor(ImGuiCol_ButtonHovered, ImVec4(0.27f, 0.34f, 0.46f, 1.0f));
    ImGui::PushStyleColor(ImGuiCol_ButtonActive, ImVec4(0.17f, 0.22f, 0.30f, 1.0f));
    const bool pressed = fcae::Button(label, size);
    ImGui::PopStyleColor(3);
    return pressed;
}
/// Continue a row of buttons with `next_label` while it fits, and start a new
/// row when it does not: a dialog is as narrow as a phone lets it be.
static void button_row_next(const char* next_label) {
    const float needed = ImGui::CalcTextSize(next_label, nullptr, true).x + ImGui::GetStyle().FramePadding.x * 2.0f;
    ImGui::SameLine();
    if (ImGui::GetContentRegionAvail().x < needed) ImGui::NewLine();
}
/// Email over password, each as wide as the dialog. Returns true when Enter was
/// pressed in either field, so the caller can submit the form from the keyboard.
static bool account_identity_fields(char* email, size_t email_size, char* password, size_t password_size,
        const char* password_hint = "Password") {
    bool submitted = false;
    ImGui::SetNextItemWidth(-FLT_MIN);
    submitted |= UiText::InputTextWithHint("##account_email", "Email", email, email_size,
        ImGuiInputTextFlags_EnterReturnsTrue);
    ImGui::SetNextItemWidth(-FLT_MIN);
    submitted |= UiText::InputTextWithHint("##account_password", password_hint, password, password_size,
        ImGuiInputTextFlags_Password | ImGuiInputTextFlags_EnterReturnsTrue);
    return submitted;
}
static bool account_region_combo(const char* id, std::string& selected,
        const std::vector<std::pair<std::string, std::string>>& options) {
    std::string preview = selected.empty() ? "Auto" : selected;
    for (const auto& row : options) if (row.first == selected) preview = RegionUi::display(row.first, row.second);
    preview = UiText::rtl(preview);
    ImGui::PushID(id);
    ImGui::TextUnformatted("Region");
    ImGui::SetNextItemWidth(-FLT_MIN);
    bool changed = false;
    const bool open = ImGui::BeginCombo("##region", preview.c_str());
    if (ImGui::IsItemHovered()) ImGui::SetTooltip("%s", preview.c_str());
    if (open) {
        auto choice = [&](const std::string& value, const std::string& label) {
            ImGui::PushID(value.c_str());
            const float width = std::max(40.0f, ImGui::GetContentRegionAvail().x);
            const ImVec2 text = ImGui::CalcTextSize(label.c_str(), nullptr, false, width - 8);
            if (ImGui::Selectable("##choice", selected == value, 0, ImVec2(0, text.y + 6))) {
                selected = value; changed = true;
            }
            const ImVec2 min = ImGui::GetItemRectMin();
            ImGui::GetWindowDrawList()->AddText(nullptr, 0, ImVec2(min.x + 4, min.y + 3),
                ImGui::GetColorU32(ImGuiCol_Text), label.c_str(), nullptr, width - 8);
            ImGui::PopID();
        };
        choice("", "Auto");
        for (const auto& row : options) if (!row.first.empty()) choice(row.first, UiText::rtl(RegionUi::display(row.first, row.second)));
        ImGui::EndCombo();
    }
    ImGui::PopID();
    return changed;
}

static void backend_log_combo(const char* label, uint32_t backend, int& level) {
    static const char* const levels[] = {"Silent", "Error", "Warning", "Info", "Debug"};
    ImGui::TextUnformatted(label);
    ImGui::PushID(label);
    ImGui::SetNextItemWidth(-FLT_MIN);
    if (ImGui::Combo("##log_level", &level, levels, 5))
        fcae_backend_set_log_level(backend, (uint32_t)level);
    ImGui::PopID();
}
