#pragma once
#include "fcae_ui/fcae_widgets_extra.h"
#include "fcae_ui/shared/fullscreen_modal.h"

// Shared by the Firefox and URnetwork account/settings dialogs on every host.
static bool begin_account_dialog(const char* title, float width) {
    // Desktop: a centred card `width` wide whose height follows the form.
    // Phone: full-screen sheet (fcae_dialog chooses from the work area).
    return fcae_dialog(title, ImVec2(width, 0.0f), nullptr, 0);
}
/// A dialog's quieter action (Cancel, Close, Later): the shape of the primary
/// button without competing with it for the eye.
static bool secondary_button(const char* label, const ImVec2& size = ImVec2(0, 0)) {
    ImGui::PushStyleColor(ImGuiCol_Button, ImVec4(0.137f, 0.184f, 0.263f, 0.92f));
    ImGui::PushStyleColor(ImGuiCol_ButtonHovered, ImVec4(0.196f, 0.255f, 0.349f, 1.0f));
    ImGui::PushStyleColor(ImGuiCol_ButtonActive, ImVec4(0.110f, 0.153f, 0.227f, 1.0f));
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
    fcae::FieldCaption("Region");
    ImGui::SetNextItemWidth(-FLT_MIN);
    bool changed = false;
    int region_rows = 1;
    for (const auto& row : options) if (!row.first.empty()) ++region_rows;
    const bool open = fcae::BeginCombo("##region", preview.c_str(), ImGuiComboFlags_None, region_rows);
    if (ImGui::IsItemHovered()) UiText::Tooltip("%s", preview.c_str());
    if (open) {
        auto choice = [&](const std::string& value, const std::string& label) {
            if (fcae::ComboItem(label.c_str(), selected == value)) {
                selected = value; changed = true;
            }
        };
        choice("", "Auto");
        for (const auto& row : options) if (!row.first.empty()) choice(row.first, UiText::rtl(RegionUi::display(row.first, row.second)));
        fcae::EndCombo();
    }
    ImGui::PopID();
    return changed;
}

static void backend_log_combo(const char* label, uint32_t backend, int& level) {
    static const char* const levels[] = {"Silent", "Error", "Warning", "Info", "Debug"};
    fcae::FieldCaption(label);
    ImGui::PushID(label);
    ImGui::SetNextItemWidth(-FLT_MIN);
    if (fcae::Combo("##log_level", &level, levels, 5))
        fcae_backend_set_log_level(backend, (uint32_t)level);
    ImGui::PopID();
}
