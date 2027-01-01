#pragma once
#include "fcae_ui/fcae_widgets_extra.h"
#include "ui_text_input.h"
#include "destination_routing_ui.h"

#include "ui_render.h"
#include "imgui_internal.h"
#include <functional>
#include <unordered_set>

class AppRoutingUi {
public:
    struct App { std::string id, label, search; };
    using Command = std::function<void(const char*, const std::string&)>;
    using Fold = std::function<std::string(const std::string&)>;
    using Icon = std::function<ImTextureID(const std::string&)>;
    using ApplicationAction = std::function<void(const App&)>;

    AppRoutingUi(Command command, Fold fold, Icon icon)
        : command_(std::move(command)), fold_(std::move(fold)), icon_(std::move(icon)) {}

    void refresh() {
        requested_ = true;
        command_("load", std::to_string(revision_));
    }

    bool state(uint64_t revision, int mode, std::vector<std::string> selected) {
        if (revision != revision_) return false;
        mode_ = std::clamp(mode, 0, 2);
        selected_.clear();
        selected_.insert(selected.begin(), selected.end());
        loaded_ = requested_ = true;
        saved_mode_ = mode_;
        saved_selected_ = selected_;
        dirty_ = false;
        retain_selected_rows();
        filter_dirty_ = true;
        return true;
    }

    void apps(std::vector<App> values) {
        apps_ = std::move(values);
        retain_selected_rows();
        loading_apps_ = false;
        filter_dirty_ = true;
    }

    // Inventory is re-discoverable; keep the selected policy and unsaved draft.
    // If the picker was open when the view hid, refresh it on its next frame.
    void discard_inventory() {
        std::vector<App>{}.swap(apps_);
        std::vector<size_t>{}.swap(filtered_);
        loading_apps_ = false;
        inventory_stale_ = true;
        filter_dirty_ = true;
    }

    // A visible picker is not proof of an installed enforcement mechanism.
    void capabilities(bool editable, bool inventory, const char* reason) {
        if (editable_ != editable) filter_dirty_ = true;
        editable_ = editable;
        inventory_ = inventory;
        capability_reason_ = reason ? reason : "";
    }
    void allowed_modes(unsigned mask) { allowed_modes_ = mask & 7u; }
    void draft_only(bool enabled) { draft_only_ = enabled; }
    void deferred_apply(bool enabled) { deferred_apply_ = enabled; }
    void accepted() { saved_mode_ = mode_; saved_selected_ = selected_; dirty_ = false; }
    // Desktop and iOS policy writes acknowledge synchronously. Do not leave a
    // rejected draft looking like the active policy.
    bool restore_if_unaccepted() {
        if (mode_ == saved_mode_ && selected_ == saved_selected_) return true;
        mode_ = saved_mode_; selected_ = saved_selected_; dirty_ = false;
        retain_selected_rows(); filter_dirty_ = true;
        return false;
    }
    void manual_executable_selection(bool enabled) { manual_executable_ = enabled; }
    int mode() const { return mode_; }
    std::vector<std::string> selected() const { return {selected_.begin(), selected_.end()}; }
    bool loaded() const { return loaded_; }
    void ensure_loaded() { if (!requested_) refresh(); }
    void commit() { save(); }
    void inventory_status(std::string message) { inventory_status_ = std::move(message); }
    // Optional platform action reuses this picker without granting policy-write
    // capability. Choosing a launch target is not an enforced include/exclude rule.
    void application_action(const char* label, ApplicationAction action) {
        action_label_ = label ? label : ""; application_action_ = std::move(action);
    }
    void platform_controls(std::function<void()> render) { platform_controls_ = std::move(render); }
    void renderer_open() { ensure_loaded(); if(inventory_ && !loading_apps_){loading_apps_=true;command_("appsLoad", "");} }
    UiAppRoutingSnapshot renderer_snapshot() const {
        UiAppRoutingSnapshot out;out.loaded=loaded_;out.editable=editable_;out.loading=loading_apps_;out.draft_only=draft_only_;out.mode=mode_;out.message=inventory_status_.empty()?capability_reason_:inventory_status_;
        for(const auto& app:apps_)out.apps.push_back({app.id,app.label,app.search,selected_.count(app.id)!=0});
        return out;
    }
    bool renderer_mode(int mode) { if(!loaded_||!editable_||mode<0||mode>2||!(allowed_modes_&(1u<<mode)))return false;mode_=mode;save();return true; }
    bool renderer_toggle(const std::string& id) {
        if(!loaded_||!editable_||std::none_of(apps_.begin(),apps_.end(),[&](const App& app){return app.id==id;}))return false;
        if(selected_.count(id))selected_.erase(id);else selected_.insert(id);filter_dirty_=true;save();return true;
    }
    bool renderer_add(const std::string& id) {
        if(!loaded_||!editable_||!manual_executable_||id.empty()||id.size()>4096)return false;
        selected_.insert(id);retain_selected_rows();filter_dirty_=true;save();return true;
    }


    float routing(float width = -1.0f) {
        ensure_loaded();
        const float q = std::max(0.5f, ImGui::GetFontSize() / 22.0f);
        const float avail = width > 0.0f ? width : std::max(1.0f, ImGui::GetContentRegionAvail().x);
        // Standalone callers get their own heading; the Settings page provides
        // the section title above the glass sheet and skips this one.
        if (width <= 0.0f)
            fcae::SectionCaption(draft_only_ ? "App-selection draft" : "Split tunneling",
                                 fcae::detail::Accent());
        fcae::FieldCaption("Routing mode");
        ImGui::BeginDisabled(!loaded_ || !editable_);
        static const char* live_modes[] = {"Off", "Only Selected Apps (Whitelist)", "Bypass Selected Apps (Blacklist)"};
        static const char* draft_modes[] = {"Off (draft)", "Only selected apps (draft)", "Bypass selected apps (draft)"};
        const char* const* modes = draft_only_ ? draft_modes : live_modes;
        ImGui::SetNextItemWidth(avail);
        if (allowed_modes_ == 7u) {
            if (fcae::Combo("##split_tunnel_mode", &mode_, modes, 3)) save();
        } else if (fcae::BeginCombo("##split_tunnel_mode", modes[mode_], ImGuiComboFlags_None, 3)) {
            for (int mode = 0; mode < 3; ++mode) {
                const bool blocked = (allowed_modes_ & (1u << mode)) == 0;
                if (fcae::ComboItem(modes[mode], mode_ == mode, blocked) && !blocked) { mode_ = mode; save(); }
            }
            fcae::EndCombo();
        }
        ImGui::EndDisabled();
        const bool stack_buttons = avail < 460.0f * q;
        if (inventory_) {
            const std::string label = editable_ ? std::string(draft_only_ ? "Edit app draft (" : "Select Apps (") + std::to_string(selected_.size()) + ")"
                                               : (application_action_ ? "Choose application for controlled launch" : "View running applications");
            if (stack_buttons) {
                if (fcae::Button(label.c_str(), ImVec2(avail, 0.0f))) open_picker_ = true;
            } else {
                if (fcae::Button(label.c_str())) open_picker_ = true;
                ImGui::SameLine();
            }
        }
        destination_routing_ui(!stack_buttons, avail);
        if (!capability_reason_.empty())
            UiText::TextColoredWrapped(ImGui::GetStyleColorVec4(ImGuiCol_TextDisabled), "%s", capability_reason_.c_str());
        if (platform_controls_) platform_controls_();
        return ImGui::GetCursorScreenPos().y;
    }

    void picker() {
        constexpr const char* title = "Applications##app_routing_picker";
        if (open_picker_) {
            open_picker_ = false;
            query_[0] = 0;
            folded_query_.clear();
            filter_dirty_ = true;
            loading_apps_ = true;
            inventory_stale_ = false;
            command_("appsLoad", "");
            ImGui::OpenPopup(title);
        }
        // No close box in the title bar: like every other dialog, this one is
        // left by its Close button.
        if (!fcae_dialog(title, ImVec2(560.0f, 640.0f), nullptr, 0)) return;
        if (inventory_stale_) {
            inventory_stale_ = false;
            loading_apps_ = true;
            retain_selected_rows();
            command_("appsLoad", "");
        }
        ImGui::SetNextItemWidth(-FLT_MIN);
        if (UiText::InputTextWithHint("##app_search", "Search", query_, sizeof(query_))) {
            folded_query_ = fold_(query_);
            filter_dirty_ = true;
            reset_scroll_ = true;
        }
        if (editable_) {
            if (manual_executable_ && draft_only_) {
                ImGui::SetNextItemWidth(-FLT_MIN);
                UiText::InputTextWithHint("##manual_app", "Bundle identifier", manual_path_, sizeof(manual_path_));
                ImGui::BeginDisabled(!manual_path_[0]);
                if (fcae::Button("Add bundle identifier")) {
                    selected_.insert(manual_path_);
                    retain_selected_rows(); manual_path_[0] = 0; filter_dirty_ = true; save();
                }
                ImGui::EndDisabled();
            }
        }
        if (filter_dirty_) refilter();
        if (editable_) ImGui::Text("%zu selected | %zu shown", selected_.size(), filtered_.size());
        else ImGui::Text("%zu executable identities shown (policy read-only)", filtered_.size());
        if (!editable_ && application_action_) UiText::TextWrapped("%s", action_label_.c_str());
        if (!inventory_status_.empty())
            UiText::TextColoredWrapped(ImGui::GetStyleColorVec4(ImGuiCol_TextDisabled), "%s", inventory_status_.c_str());
        if (loading_apps_) ImGui::TextDisabled("Loading apps...");
        const float footer = ImGui::GetFrameHeightWithSpacing();
        ImGui::BeginChild("##app_list", ImVec2(0, -footer), ImGuiChildFlags_Borders);
        if (reset_scroll_) { ImGui::SetScrollY(0); reset_scroll_ = false; }
        const float row_height = std::max(36.0f, ImGui::GetTextLineHeight() * 2 + 4) + 8;
        int toggled = -1, action_index = -1;
        ImGuiListClipper clipper;
        clipper.Begin(static_cast<int>(filtered_.size()), row_height + ImGui::GetStyle().ItemSpacing.y);
        while (clipper.Step()) {
            for (int row = clipper.DisplayStart; row < clipper.DisplayEnd; ++row) {
                const size_t index = filtered_[row];
                const App& app = apps_[index];
                ImGui::PushID(app.id.c_str());
                const bool selected = editable_ ? selected_.count(app.id) != 0 : action_identity_ == app.id;
                const ImVec2 start = ImGui::GetCursorScreenPos();
                const float width = ImGui::GetContentRegionAvail().x;
                if (ImGui::Selectable("##app", selected, (editable_ || application_action_) ? ImGuiSelectableFlags_None : ImGuiSelectableFlags_Disabled,
                                      ImVec2(width, row_height))) {
                    if (editable_) toggled = static_cast<int>(index);
                    else if (application_action_) action_index = static_cast<int>(index);
                }
                ImDrawList* draw = ImGui::GetWindowDrawList();
                const ImTextureID texture = icon_(app.id);
                if (texture) draw->AddImage(texture, ImVec2(start.x + 4, start.y + 4), ImVec2(start.x + 40, start.y + 40));
                const float check_size = ImGui::GetFontSize();
                const ImVec2 check(start.x + width - check_size - 6, start.y + (row_height - check_size) * 0.5f);
                if (editable_) {
                    // The same edge a field has: the window border colour this
                    // used to take is the faintest line in the theme, and a
                    // box drawn in it is not a box you can see.
                    draw->AddRect(check, ImVec2(check.x + check_size, check.y + check_size), fcae_paint::col_field_edge(), 3);
                    if (selected) ImGui::RenderCheckMark(draw, check, ImGui::GetColorU32(ImGuiCol_CheckMark), check_size);
                }
                draw->PushClipRect(ImVec2(start.x + 48, start.y), ImVec2(check.x - 6, start.y + row_height), true);
                draw->AddText(ImVec2(start.x + 48, start.y + 4), ImGui::GetColorU32(ImGuiCol_Text), UiText::rtl(app.label));
                draw->AddText(ImVec2(start.x + 48, start.y + 6 + ImGui::GetTextLineHeight()), ImGui::GetColorU32(ImGuiCol_TextDisabled), UiText::rtl(app.id));
                draw->PopClipRect();
                if (ImGui::IsItemHovered(ImGuiHoveredFlags_DelayNormal | ImGuiHoveredFlags_AllowWhenDisabled)) UiText::Tooltip("%s\n%s", app.label.c_str(), app.id.c_str());
                ImGui::PopID();
            }
        }
        if (!loading_apps_ && filtered_.empty()) ImGui::TextDisabled("No matching apps");
        ImGui::EndChild();
        if (toggled >= 0) {
            const std::string& id = apps_[toggled].id;
            if (selected_.count(id)) selected_.erase(id); else selected_.insert(id);
            filter_dirty_ = true;
            save();
        }
        if (action_index >= 0 && application_action_) {
            // Copy before invoking a platform callback, which may replace inventory.
            const App app = apps_[action_index];
            action_identity_ = app.id;
            application_action_(app);
            ImGui::CloseCurrentPopup();
        }
        if (fcae::Button("Close")) ImGui::CloseCurrentPopup();
        ImGui::EndPopup();
    }

private:
    Command command_;
    Fold fold_;
    Icon icon_;
    ApplicationAction application_action_;
    std::function<void()> platform_controls_;
    std::string action_label_, action_identity_;
    std::vector<App> apps_;
    std::vector<size_t> filtered_;
    std::unordered_set<std::string> selected_;
    std::string folded_query_;
    char query_[256]{};
    char manual_path_[4096]{};
    bool manual_executable_ = false;
    uint64_t revision_ = 0;
    unsigned allowed_modes_ = 7u;
    int mode_ = 0;
    bool draft_only_ = false;
    bool deferred_apply_ = false, dirty_ = false;
    int saved_mode_ = 0;
    std::unordered_set<std::string> saved_selected_;
    bool editable_ = false, inventory_ = false;
    std::string capability_reason_, inventory_status_;
    bool loaded_ = false, requested_ = false, loading_apps_ = false;
    bool open_picker_ = false, filter_dirty_ = false, reset_scroll_ = false;
    bool inventory_stale_ = false;

    void retain_selected_rows() {
        for (const auto& id : selected_) {
            if (std::none_of(apps_.begin(), apps_.end(), [&](const App& app) { return app.id == id; }))
                apps_.push_back({id, id, fold_(id)});
        }
    }
    void refilter() {
        filtered_.clear();
        // Inventory is already alphabetic, so stable selected-first partitioning
        // needs no sort or PackageManager calls on a render/search frame.
        for (bool selected : {true, false})
            for (size_t index = 0; index < apps_.size(); ++index)
                if ((selected_.count(apps_[index].id) != 0) == selected &&
                    (folded_query_.empty() || apps_[index].search.find(folded_query_) != std::string::npos))
                    filtered_.push_back(index);
        filter_dirty_ = false;
    }

    void save() {
        if (!loaded_ || !editable_) return;
        if (deferred_apply_) { dirty_ = mode_ != saved_mode_ || selected_ != saved_selected_; return; }
        dispatch_save();
    }
    void dispatch_save() {
        if (!loaded_ || !editable_) return;
        ++revision_;
        std::string payload = "{\"revision\":" + std::to_string(revision_) + ",\"mode\":" + std::to_string(mode_)
            + ",\"apps\":[";
        bool first = true;
        for (const std::string& id : selected_) {
            if (!first) payload += ',';
            first = false;
            payload += '"'; core_json_escape_into(payload, id); payload += '"';
        }
        payload += "]}";
        command_("save", payload);
    }
};
