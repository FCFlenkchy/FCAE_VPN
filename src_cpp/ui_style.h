#pragma once
#include "imgui.h"
#include "fcae_paint.h"

// FCAE style: map Dear ImGui's *chrome* palette (windows, popups, scrollbars,
// titles, tables, modal veil) onto the FCAE design tokens so that the surfaces
// ImGui itself still draws sit in the same system as the FCAE widgets.
//
// Widgets do not read these colours -- they paint from fcae_paint directly -- so
// this is about the surroundings, and about keeping any rarely used stock path
// from flashing a grey ImGui default.
//
// Measurements below are intentionally unchanged: every screen was laid out
// against these, so nothing that was positioned around them moves.
inline void ui_apply_style(float base_font_size) {
    ImGui::StyleColorsDark();
    ImGuiStyle& style = ImGui::GetStyle();
    style.FontScaleDpi = 1.0f;
    style.FontSizeBase = base_font_size;
    style.WindowRounding   = 10.0f;
    style.FrameRounding    = fcae_paint::radius::kControl;
    style.GrabRounding     = 4.0f;
    style.ScrollbarRounding = 6.0f;
    // Corners only. None of these changes what an item measures, so nothing
    // that was laid out around the old style moves.
    style.ChildRounding    = 8.0f;
    style.PopupRounding    = fcae_paint::radius::kCard;
    style.TabRounding      = 6.0f;
    style.FramePadding     = ImVec2(10, 6);
    style.WindowPadding    = ImVec2(16, 12);
    style.ButtonTextAlign  = ImVec2(0.5f, 0.5f);
    // Hairlines read as part of the design system, not as a 1px frame.
    style.FrameBorderSize  = 0.0f;
    style.TabBorderSize    = 0.0f;
    style.WindowBorderSize = 0.0f;

    ImVec4* colors = style.Colors;
    const auto c = [](ImU32 v) { return ImGui::ColorConvertU32ToFloat4(v); };

    // Canvas and panels.
    colors[ImGuiCol_WindowBg]        = c(fcae_paint::col_canvas());
    colors[ImGuiCol_ChildBg]         = ImVec4(0.0f, 0.0f, 0.0f, 0.0f);
    colors[ImGuiCol_PopupBg]         = c(fcae_paint::Mix(fcae_paint::col_surface(), fcae_paint::col_canvas(), 0.25f));
    colors[ImGuiCol_Border]          = c(fcae_paint::col_outline());
    colors[ImGuiCol_BorderShadow]    = ImVec4(0.0f, 0.0f, 0.0f, 0.0f);

    // Title bars: the canvas tone, so a window reads as a panel on the canvas.
    colors[ImGuiCol_TitleBg]         = c(fcae_paint::col_canvas());
    colors[ImGuiCol_TitleBgActive]   = c(fcae_paint::col_surface());
    colors[ImGuiCol_TitleBgCollapsed]= c(fcae_paint::col_canvas());
    colors[ImGuiCol_MenuBarBg]       = c(fcae_paint::col_surface());

    // Frames and inputs.
    colors[ImGuiCol_FrameBg]         = c(fcae_paint::col_surface_lo());
    colors[ImGuiCol_FrameBgHovered]  = c(fcae_paint::col_surface());
    colors[ImGuiCol_FrameBgActive]   = c(fcae_paint::col_surface_hi());

    // Buttons and headers.
    colors[ImGuiCol_Button]          = c(fcae_paint::col_surface());
    colors[ImGuiCol_ButtonHovered]   = c(fcae_paint::col_surface_hi());
    colors[ImGuiCol_ButtonActive]    = c(fcae_paint::col_accent_lo());
    colors[ImGuiCol_Header]          = c(fcae_paint::col_accent_soft());
    colors[ImGuiCol_HeaderHovered]   = c(fcae_paint::Mix(fcae_paint::col_surface(), fcae_paint::col_surface_hi(), 0.55f));
    colors[ImGuiCol_HeaderActive]    = c(fcae_paint::col_accent_lo());

    // Accents.
    colors[ImGuiCol_CheckMark]           = c(fcae_paint::col_ink_on_accent());
    colors[ImGuiCol_CheckboxSelectedBg]  = c(fcae_paint::col_accent());
    colors[ImGuiCol_SliderGrab]          = c(fcae_paint::col_ink());
    colors[ImGuiCol_SliderGrabActive]    = c(fcae_paint::col_accent_lo());
    colors[ImGuiCol_TextLink]            = c(fcae_paint::col_accent_hi());
    colors[ImGuiCol_NavCursor]           = c(fcae_paint::col_accent_soft());
    colors[ImGuiCol_DragDropTarget]      = c(fcae_paint::col_accent_rail());

    // Tabs.
    colors[ImGuiCol_Tab]                 = c(fcae_paint::col_surface_lo());
    colors[ImGuiCol_TabHovered]          = c(fcae_paint::col_surface_hi());
    colors[ImGuiCol_TabSelected]         = c(fcae_paint::col_accent());
    colors[ImGuiCol_TabDimmed]           = c(fcae_paint::col_surface_lo());
    colors[ImGuiCol_TabDimmedSelected]   = c(fcae_paint::col_accent_lo());
    colors[ImGuiCol_TabSelectedOverline] = c(fcae_paint::col_accent_rail());
    colors[ImGuiCol_TabDimmedSelectedOverline] = c(fcae_paint::col_accent_lo());

    // Scrollbar colors for stock Dear ImGui windows.
    colors[ImGuiCol_ScrollbarBg]          = c(fcae_paint::col_surface_lo());
    colors[ImGuiCol_ScrollbarGrab]        = c(fcae_paint::Cv(255, 255, 255, 72));
    colors[ImGuiCol_ScrollbarGrabHovered] = c(fcae_paint::Cv(255, 255, 255, 120));
    colors[ImGuiCol_ScrollbarGrabActive]  = c(fcae_paint::col_accent());

    // Separators, grips, tables.
    colors[ImGuiCol_Separator]            = c(fcae_paint::col_outline());
    colors[ImGuiCol_SeparatorHovered]     = c(fcae_paint::col_accent_soft());
    colors[ImGuiCol_SeparatorActive]      = c(fcae_paint::col_accent());
    colors[ImGuiCol_ResizeGrip]           = c(fcae_paint::col_outline_soft());
    colors[ImGuiCol_ResizeGripHovered]    = c(fcae_paint::col_accent_soft());
    colors[ImGuiCol_ResizeGripActive]     = c(fcae_paint::col_accent());
    colors[ImGuiCol_TableHeaderBg]        = c(fcae_paint::col_surface());
    colors[ImGuiCol_TableBorderStrong]    = c(fcae_paint::col_outline());
    colors[ImGuiCol_TableBorderLight]     = c(fcae_paint::col_outline_soft());
    colors[ImGuiCol_TableRowBg]           = ImVec4(0.0f, 0.0f, 0.0f, 0.0f);
    colors[ImGuiCol_TableRowBgAlt]        = c(fcae_paint::Mix(fcae_paint::col_surface(), IM_COL32(0, 0, 0, 0), 0.75f));

    // Text.
    colors[ImGuiCol_Text]                 = c(fcae_paint::col_ink());
    // Captions are read over the background picture as well as over panels.
    colors[ImGuiCol_TextDisabled]         = c(fcae_paint::col_ink_faint());
    colors[ImGuiCol_TextSelectedBg]       = c(fcae_paint::col_accent_soft());

    // Plots.
    colors[ImGuiCol_PlotLines]            = c(fcae_paint::col_accent());
    colors[ImGuiCol_PlotLinesHovered]     = c(fcae_paint::col_accent_rail());
    colors[ImGuiCol_PlotHistogram]        = c(fcae_paint::col_accent());
    colors[ImGuiCol_PlotHistogramHovered] = c(fcae_paint::Mix(fcae_paint::col_accent(), IM_COL32(255, 255, 255, 40), 0.30f));

    // Windowing / docking visuals that can appear transiently.
    colors[ImGuiCol_NavWindowingHighlight] = c(fcae_paint::col_accent_rail());
    colors[ImGuiCol_NavWindowingDimBg]     = ImVec4(0.0f, 0.0f, 0.0f, 0.45f);
    // What is behind a dialog goes dark, not pale: the stock veil is a light
    // grey that washed the page out and left the dialog no easier to find.
    colors[ImGuiCol_ModalWindowDimBg]      = c(IM_COL32(8, 10, 18, 128));
}
