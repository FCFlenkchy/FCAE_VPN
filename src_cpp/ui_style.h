#pragma once
#include <algorithm>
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
    // A tooltip is a plain window to Dear ImGui -- BeginTooltip() sets
    // ImGuiWindowFlags_Tooltip but not ImGuiWindowFlags_Popup, so the window
    // radius, not the popup radius, is what rounds it. The page draws its root
    // window at radius 0, and a tooltip opened inside that scope inherited the
    // 0: square hints over a page of round corners. The card radius is the
    // surface radius every other raised panel uses.
    style.WindowRounding   = fcae_paint::radius::kCard;
    style.FrameRounding    = fcae_paint::radius::kControl;
    style.GrabRounding     = fcae_paint::radius::kControl;
    style.GrabMinSize      = 18.0f;
    // A scrollbar grab is a pill: its ends are semicircles, which means the
    // radius is exactly half the grab's thickness (ScrollbarSize less the
    // padding on both sides). It has to be exact, not "large": Dear ImGui
    // clamps a rounding to the side length less one pixel, not to half of it,
    // so a bigger number does not round the end further -- it makes the two
    // corner arcs of one end overlap. Deriving it keeps it a pill if the size
    // is ever changed.
    style.ScrollbarRounding = std::max(1.0f, (style.ScrollbarSize - 2.0f * style.ScrollbarPadding) * 0.5f);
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

    // Frames and inputs. A frame's fill is a field body: a clear step above
    // the canvas and above a dialog, so a search box or a combo does not sink
    // into the surface behind it. The hairline around it is not set here --
    // ImGuiCol_Border is shared with windows, child windows, tabs, images and
    // radio buttons -- but scoped to each field, by UiText::FieldStyle.
    colors[ImGuiCol_FrameBg]         = c(fcae_paint::col_field());
    colors[ImGuiCol_FrameBgHovered]  = c(fcae_paint::col_field_hover());
    colors[ImGuiCol_FrameBgActive]   = c(fcae_paint::col_field_active());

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

    // Scrollbar colors for stock Dear ImGui windows. The grab is the whole
    // control: the track behind it is not drawn at all. The window is
    // transparent whenever the background picture is on, so an opaque track
    // was the only thing that showed -- a dark strip with square corners down
    // the side of the page, with the rounded grab inside it, which read as a
    // scrollbar that was not rounded. The RmlUi theme leaves the track
    // transparent for the same reason.
    colors[ImGuiCol_ScrollbarBg]          = ImVec4(0.0f, 0.0f, 0.0f, 0.0f);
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
