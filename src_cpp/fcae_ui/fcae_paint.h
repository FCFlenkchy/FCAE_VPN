// FCAE UI -- paint layer.
//
// Every control the application draws goes through this header. It deliberately
// does not read ImGuiStyle::Colors: the palette below is the FCAE design system,
// and the point of this layer is that the application's look is owned here
// instead of inherited from the ImGui defaults. Layout metrics (padding, frame
// height, spacing) still come from ImGuiStyle so that nothing an existing screen
// laid out against moves.
//
// Shapes are described in one place so that a button, a combo box and a slider
// groove read as the same family:
//
//   surface   recessed: hard dark fill, hairline outline, no inner highlight
//   raised    interactive: lighter fill, 1px inner highlight along the top edge
//   pressed   same fill, highlight removed, sits visually lower
//
// Depth is built from layered rounded rectangles rather than gradients, because
// AddRectFilledMultiColor() cannot round its corners; the 1px inner highlight it
// produces is what reads as a bevel.
#pragma once

#include "imgui.h"

// This header includes only imgui.h so the application's style layer can share
// the same tokens as the widgets. Everything that would otherwise need
// imgui_internal.h (ImRect and the scalar helpers) is provided locally.
namespace fcae_paint
{
    inline float Min(float a, float b) { return a < b ? a : b; }
    inline float Max(float a, float b) { return a > b ? a : b; }
    inline float Clamp(float v, float lo, float hi) { return v < lo ? lo : (v > hi ? hi : v); }
    inline float Sat(float v) { return Clamp(v, 0.0f, 1.0f); }
    inline float Lerp(float a, float b, float t) { return a + (b - a) * t; }

    // Minimal axis-aligned rectangle: enough for painting, avoids depending on
    // ImGui's internal ImRect from application code.
    struct Rect
    {
        ImVec2 Min;
        ImVec2 Max;

        Rect() : Min(0.0f, 0.0f), Max(0.0f, 0.0f) {}
        Rect(const ImVec2& min, const ImVec2& max) : Min(min), Max(max) {}

        ImVec2 GetCenter() const { return ImVec2((Min.x + Max.x) * 0.5f, (Min.y + Max.y) * 0.5f); }
        float GetWidth() const { return Max.x - Min.x; }
        float GetHeight() const { return Max.y - Min.y; }
    };

    // ---------------------------------------------------------------------
    // Design tokens
    // ---------------------------------------------------------------------
    namespace radius
    {
        constexpr float kNone      = 0.0f;
        constexpr float kHairline  = 3.0f;   // ticks, tiny chips
        constexpr float kControl   = 8.0f;   // buttons, fields, combos
        constexpr float kCard      = 12.0f;  // panels, popups
        constexpr float kPill      = 999.0f; // switches, primary calls to action
    }

    namespace space
    {
        constexpr float kHairline   = 1.0f;
        constexpr float kFocusRing  = 2.0f;
        constexpr float kInset      = 1.0f;
    }

    // The application identity is a dark navy-blue: a cool near-black canvas,
    // raised navy surfaces, one bright blue accent.
    inline ImU32 Cv(int r, int g, int b, int a = 255) { return IM_COL32(r, g, b, a); }

    inline ImU32 col_canvas()        { return Cv(6, 16, 28); }
    inline ImU32 col_surface()       { return Cv(19, 29, 48); }
    inline ImU32 col_surface_hi()    { return Cv(28, 42, 66); }
    inline ImU32 col_surface_lo()    { return Cv(12, 21, 37); }
    inline ImU32 col_outline()       { return Cv(255, 255, 255, 26); }
    inline ImU32 col_outline_soft()  { return Cv(255, 255, 255, 14); }
    inline ImU32 col_outline_strong() { return Cv(255, 255, 255, 42); }

    // The body of a field: a text input, a combo box, a check box, a radio
    // button, a slider, a number box. It has to be findable on every surface a
    // field can land on -- the canvas, a card, a dialog, which is the lightest
    // of them -- so it is a clear step above that dialog rather than a tone
    // that only reads against the canvas, and it carries the same hairline a
    // button does. A control that cannot be found cannot be used.
    inline ImU32 col_field()        { return Cv(24, 38, 62); }
    inline ImU32 col_field_hover()  { return Cv(34, 52, 82); }
    inline ImU32 col_field_active() { return Cv(42, 64, 98); }
    inline ImU32 col_field_edge()   { return Cv(125, 160, 196, 150); }
    inline ImU32 col_highlight()     { return Cv(255, 255, 255, 28); }
    inline ImU32 col_shadow()        { return Cv(0, 0, 0, 96); }

    // Aurora Glass accent: mint, with sky/violet as the supporting aurora hues.
    inline ImU32 col_accent()        { return Cv(94, 234, 212); }
    inline ImU32 col_accent_hi()     { return Cv(155, 248, 235); }
    inline ImU32 col_accent_lo()     { return Cv(45, 212, 191); }
    inline ImU32 col_accent_soft()   { return Cv(94, 234, 212, 56); }
    inline ImU32 col_accent_rail()   { return Cv(125, 211, 252); }

    inline ImU32 col_ink()           { return Cv(243, 248, 255); }
    inline ImU32 col_ink_muted()     { return Cv(159, 178, 206); }
    inline ImU32 col_ink_faint()     { return Cv(112, 134, 166); }
    inline ImU32 col_ink_on_accent() { return Cv(5, 24, 36); }

    inline int& SurfaceOpacity() { static int opacity = 40; return opacity; }
    inline void SetSurfaceOpacity(int opacity) { SurfaceOpacity() = opacity < 0 ? 0 : (opacity > 100 ? 100 : opacity); }
    inline ImU32 BlackSurface() { return Cv(0, 0, 0, (SurfaceOpacity() * 255 + 50) / 100); }

    // Optional frosted backdrop for buttons drawn over the wallpaper. The
    // application installs the painter (it owns the blurred thumbnail); the
    // default no-op keeps this header self-contained for other users. The
    // painter returns false when it cannot paint (no wallpaper, or a popup
    // whose own opaque surface would be covered), and the button then keeps
    // its opaque body. `surface_tint` is the tint of the glass card the button
    // sits on, or 0 when it sits straight on the blurred picture.
    using BackdropBlurFn = bool (*)(ImDrawList*, const Rect&, float, ImU32);
    inline BackdropBlurFn& BackdropBlur() { static BackdropBlurFn fn = nullptr; return fn; }
    inline bool& FrostedButtons() { static bool enabled = false; return enabled; }
    // The glass tint of the panel a control currently sits on. Zero means the
    // control is directly over the wallpaper. The application sets it while a
    // glass card is being drawn so a frosted control restores the same tint.
    inline ImU32& BackdropTint() { static ImU32 tint = 0; return tint; }
    // Off snaps every transition instead of easing; set from the app setting.
    inline bool& AnimationsEnabled() { static bool enabled = true; return enabled; }

    // ---------------------------------------------------------------------
    // Small helpers
    // ---------------------------------------------------------------------
    inline ImU32 Mix(ImU32 a, ImU32 b, float t)
    {
        if (t <= 0.0f) return a;
        if (t >= 1.0f) return b;
        const int a_r = (int)((a >> IM_COL32_R_SHIFT) & 0xFF), a_g = (int)((a >> IM_COL32_G_SHIFT) & 0xFF);
        const int a_b = (int)((a >> IM_COL32_B_SHIFT) & 0xFF), a_a = (int)((a >> IM_COL32_A_SHIFT) & 0xFF);
        const int b_r = (int)((b >> IM_COL32_R_SHIFT) & 0xFF), b_g = (int)((b >> IM_COL32_G_SHIFT) & 0xFF);
        const int b_b = (int)((b >> IM_COL32_B_SHIFT) & 0xFF), b_a = (int)((b >> IM_COL32_A_SHIFT) & 0xFF);
        return IM_COL32((int)(a_r + (b_r - a_r) * t), (int)(a_g + (b_g - a_g) * t),
                        (int)(a_b + (b_b - a_b) * t), (int)(a_a + (b_a - a_a) * t));
    }

    inline float Clamp01(float t) { return t < 0.0f ? 0.0f : (t > 1.0f ? 1.0f : t); }

    // Active/held and hovered are mutually exclusive: a held control keeps the
    // pressed look even while the pointer is over it.
    struct Interaction
    {
        bool hovered = false;
        bool held    = false;
        bool focused = false;
        bool disabled = false;
        // Eased 0..1 values when the caller animates hover/press; negative
        // means "use the boolean state directly" (no animation).
        float hover_t = -1.0f;
        float held_t  = -1.0f;

        static Interaction From(bool hovered, bool held, bool focused = false)
        {
            Interaction s;
            s.hovered = hovered;
            s.held = held;
            s.focused = focused;
            return s;
        }
        float Hover() const { return hover_t >= 0.0f ? hover_t : (hovered ? 1.0f : 0.0f); }
        float Held()  const { return held_t  >= 0.0f ? held_t  : (held    ? 1.0f : 0.0f); }
        float Lift() const { return Clamp01(Hover() * 0.5f + Held() * 0.5f); }
    };

    // ---------------------------------------------------------------------
    // Surfaces
    // ---------------------------------------------------------------------

    // Fills a rounded rectangle and outlines it with a hairline, with an
    // optional 1px inner highlight along the top edge (the "raised" bevel).
    inline void Fill(ImDrawList* dl, const Rect& r, ImU32 fill, float rounding,
                     bool outline = true, ImU32 outline_col = 0)
    {
        if (r.Max.x <= r.Min.x || r.Max.y <= r.Min.y)
            return;
        const float thin = Min(r.GetWidth(), r.GetHeight());
        // A hairline stroke on a small chip renders as a ragged, dashed edge, and
        // the corner arcs fold into each other. Small controls (inline chips,
        // ticks, grooves) carry their edge with the fill alone; only real
        // surfaces -- fields, buttons, panels -- get an outline.
        if (outline && outline_col == 0 && thin < 26.0f)
            outline = false;
        const float fit = thin * 0.5f;
        if (rounding > fit)
            rounding = fit;
        if ((fill >> IM_COL32_A_SHIFT) & 0xFF)
            dl->AddRectFilled(r.Min, r.Max, fill, rounding);
        if (outline)
        {
            dl->AddRect(r.Min, r.Max, outline_col ? outline_col : col_outline(), rounding, space::kHairline);
        }
    }

    // A raised control body: darker base, lighter top inset, hairline outline.
    // `up` is how far the top inset shines (1px at rest, gone when pressed).
    inline void Raised(ImDrawList* dl, const Rect& r, ImU32 base, float rounding,
                       const Interaction& s, ImU32 outline_col = 0)
    {
        Fill(dl, r, base, rounding, true, outline_col);
        // The top highlight is a 1px-tall fill. On short chips its corner radius
        // would be several times its height and collapse into a beaded line, so it
        // is only drawn on controls tall enough to carry a bevel.
        if (!s.held && r.GetHeight() >= 20.0f && r.GetWidth() > 8.0f)
        {
            const Rect inner(ImVec2(r.Min.x + space::kInset, r.Min.y + space::kInset),
                             ImVec2(r.Max.x - space::kInset, r.Min.y + space::kInset + 1.0f));
            const float inner_round = Min(Max(rounding - space::kInset, 0.0f), inner.GetHeight() * 0.5f);
            dl->AddRectFilled(inner.Min, inner.Max, Mix(col_highlight(), base, 0.35f), inner_round);
        }
    }

    // A recessed field body (text input, slider groove, combo frame).
    inline void Recessed(ImDrawList* dl, const Rect& r, float rounding, const Interaction& s,
                         ImU32 outline_col = 0)
    {
        const ImU32 fill = s.held ? col_field_active() : (s.hovered ? col_field_hover() : col_field());
        Fill(dl, r, fill, rounding, true, outline_col ? outline_col :
             (s.hovered || s.held ? Cv(125, 191, 248, 220) : col_field_edge()));
    }

    // Accent ring drawn outside the item so it never covers the widget content.
    inline void FocusRing(ImDrawList* dl, const Rect& r, float rounding, ImU32 col = 0)
    {
        const Rect ring(ImVec2(r.Min.x - space::kFocusRing, r.Min.y - space::kFocusRing),
                          ImVec2(r.Max.x + space::kFocusRing, r.Max.y + space::kFocusRing));
        dl->AddRect(ring.Min, ring.Max, col ? col : col_accent_soft(), rounding + space::kFocusRing,
                    space::kFocusRing * 0.5f + 0.5f);
    }

    // Soft drop shadow under floating/raised elements. ImDrawList has no blur, so
    // this is a single offset rounded rect at low alpha: enough to lift a control
    // off the canvas without looking like a smudge.
    inline void Shadow(ImDrawList* dl, const Rect& r, float rounding, float strength = 1.0f)
    {
        const int a = (int)(Clamp(70.0f * strength, 0.0f, 120.0f));
        const Rect sh(ImVec2(r.Min.x, r.Min.y + 2.0f), ImVec2(r.Max.x, r.Max.y + 3.0f));
        dl->AddRectFilled(sh.Min, sh.Max, IM_COL32(0, 0, 0, a), rounding);
    }

    // ---------------------------------------------------------------------
    // Glyphs
    // ---------------------------------------------------------------------

    // Checkbox tick: a two-segment polyline with square-ish ends, which stays
    // crisp at every font size unlike the stock filled-triangle check.
    inline void Tick(ImDrawList* dl, const ImVec2& center, ImU32 col, float size, float thickness)
    {
        const ImVec2 p0 = ImVec2(center.x - size * 0.42f, center.y + size * 0.02f);
        const ImVec2 p1 = ImVec2(center.x - size * 0.10f, center.y + size * 0.32f);
        const ImVec2 p2 = ImVec2(center.x + size * 0.44f, center.y - size * 0.30f);
        dl->AddLine(p0, p1, col, thickness);
        dl->AddLine(p1, p2, col, thickness);
    }

    // Chevron / disclosure arrow drawn as two lines, used by combos, trees and
    // collapsible headers. dir: 0 right, 1 left, 2 down, 3 up.
    inline void Chevron(ImDrawList* dl, const ImVec2& center, ImU32 col, float size,
                        int dir, float thickness)
    {
        const float h = size * 0.5f;
        ImVec2 a, m, b;
        switch (dir)
        {
        case 0:  a = ImVec2(center.x - h * 0.5f, center.y - h); m = ImVec2(center.x + h * 0.5f, center.y); b = ImVec2(center.x - h * 0.5f, center.y + h); break;
        case 1:  a = ImVec2(center.x + h * 0.5f, center.y - h); m = ImVec2(center.x - h * 0.5f, center.y); b = ImVec2(center.x + h * 0.5f, center.y + h); break;
        case 3:  a = ImVec2(center.x - h, center.y + h * 0.5f); m = ImVec2(center.x, center.y - h * 0.5f); b = ImVec2(center.x + h, center.y + h * 0.5f); break;
        default: a = ImVec2(center.x - h, center.y - h * 0.5f); m = ImVec2(center.x, center.y + h * 0.5f); b = ImVec2(center.x + h, center.y - h * 0.5f); break;
        }
        dl->AddLine(a, m, col, thickness);
        dl->AddLine(m, b, col, thickness);
    }

    // ---------------------------------------------------------------------
    // Widget bodies
    // ---------------------------------------------------------------------

    // The application marks a button's meaning by pushing ImGuiCol_Button (green
    // for CONNECT, red for DISCONNECT, blue for the selected nav tab). Those have
    // to survive the redesign, so the FCAE body takes them as a tint over its own
    // surface: with the stock style the tint equals the surface and the FCAE look
    // is unchanged; when the application overrides it, the meaning comes through.
    struct Tint
    {
        ImU32 base = 0;
        ImU32 hover = 0;
        ImU32 active = 0;
        bool present = false;
    };

    enum ButtonKind
    {
        Button_Default = 0,
        Button_Primary = 1,  // the single affirmative action on a surface
        Button_Quiet   = 2,  // inline/tertiary action
        Button_Danger  = 3
    };

    inline void ButtonBody(ImDrawList* dl, const Rect& r, const Interaction& s,
                           ButtonKind kind, float rounding, const Tint& tint = Tint())
    {
        const float hv = s.Hover();
        const float hd = s.Held();
        ImU32 fill;
        ImU32 outline;
        float round = rounding;
        bool glass = false;
        switch (kind)
        {
        case Button_Primary:
            fill = Mix(col_accent(), Mix(col_accent(), col_accent_hi(), 0.55f), hv);
            fill = Mix(fill, col_accent_lo(), hd);
            outline = Mix(Mix(col_accent_hi(), IM_COL32(255, 255, 255, 40), 0.35f),
                          Cv(255, 255, 255, 120), hv * 0.55f);
            round = Min(rounding, radius::kPill);
            if (hv > 0.02f)
                Shadow(dl, r, round, 0.8f * hv * (1.0f - hd));
            break;
        case Button_Quiet:
            fill = Mix(IM_COL32(0, 0, 0, 0), col_surface_hi(), hv);
            fill = Mix(fill, col_accent_soft(), hd);
            outline = Mix(IM_COL32(0, 0, 0, 0), col_outline_soft(), Max(hv, hd));
            break;
        case Button_Danger:
            fill = Mix(Cv(140, 44, 56), Cv(178, 56, 70), hv);
            fill = Mix(fill, Cv(150, 46, 58), hd);
            outline = Mix(Cv(224, 106, 118, 120), Cv(255, 150, 160, 170), hv);
            break;
        default:
            // Frosted glass controls: blurred wallpaper, a translucent navy
            // body, white hairline and a top specular edge -- the same family
            // as the cards and the dock. Without a backdrop the fill is solid.
            if (!tint.present && FrostedButtons()) {
                if (BackdropBlurFn fn = BackdropBlur(); fn && fn(dl, r, round, BackdropTint())) {
                    glass = true;
                    const ImU32 base = Cv(22, 46, 80, 148);
                    const ImU32 hovc = Cv(42, 82, 130, 186);
                    const ImU32 heldc = Cv(20, 44, 76, 212);
                    fill = Mix(Mix(base, hovc, hv), heldc, hd);
                }
            }
            if (!glass) {
                fill = Mix(Cv(38, 54, 76), Cv(52, 74, 99), hv);
                fill = Mix(fill, Cv(34, 61, 86), hd);
            }
            outline = glass
                ? Mix(Cv(255, 255, 255, 48), Cv(255, 255, 255, 96), Max(hv, hd))
                : Mix(Cv(135, 174, 211, 155), Cv(125, 191, 248, 220), Max(hv, hd));
            if (tint.present)
            {
                const ImU32 t = Mix(Mix(tint.base, tint.hover ? tint.hover : tint.base, hv),
                                    tint.active ? tint.active : tint.base, hd);
                fill = Mix(fill, t, 0.88f);
                outline = Mix(outline, t, 0.55f);
            }
            break;
        }
        if (s.disabled)
            fill = Mix(fill, col_canvas(), 0.55f);
        Fill(dl, r, fill, round, true, outline);
        if (glass)
        {
            dl->AddRectFilled(r.Min, r.Max, Cv(255, 255, 255, (int)(8.0f + 8.0f * hv)), round);
            if (r.GetHeight() >= 22.0f)
                dl->AddRectFilled(ImVec2(r.Min.x + round, r.Min.y + 1.0f),
                                  ImVec2(r.Max.x - round, r.Min.y + 1.6f),
                                  Cv(255, 255, 255, 52));
        }
        else if (kind == Button_Primary && r.GetHeight() >= 22.0f)
        {
            dl->AddRectFilled(ImVec2(r.Min.x + round, r.Min.y + 1.0f),
                              ImVec2(r.Max.x - round, r.Min.y + 1.6f),
                              Cv(255, 255, 255, 26));
        }
    }

    // Checkbox: a rounded square that fills with the accent when checked, with a
    // tick drawn inside. Mixed state shows a short dash.
    inline void CheckBody(ImDrawList* dl, const Rect& box, bool checked, bool mixed,
                          const Interaction& s)
    {
        const float round = radius::kHairline;
        const bool on = checked || mixed;
        const float hv = s.Hover();
        const float hd = s.Held();
        ImU32 fill;
        if (s.disabled)
            fill = on ? Mix(col_accent(), col_canvas(), 0.55f) : col_surface_lo();
        else if (on)
        {
            fill = Mix(col_accent(), col_accent_hi(), hv * 0.55f);
            fill = Mix(fill, col_accent_lo(), hd);
        }
        else
        {
            fill = Mix(col_surface_lo(), col_surface_hi(), Max(hv * 0.7f, hd));
        }

        Fill(dl, box, fill, round, true, on ? Mix(col_accent_hi(), IM_COL32(255, 255, 255, 46), 0.4f) : col_outline_strong());
        if (on && hd < 0.5f)
        {
            const Rect inner(ImVec2(box.Min.x + 1.0f, box.Min.y + 1.0f), ImVec2(box.Max.x - 1.0f, box.Min.y + 2.0f));
            dl->AddRectFilled(inner.Min, inner.Max, col_highlight(), Max(round - 1.0f, 0.0f));
        }
        const ImVec2 c = box.GetCenter();
        if (mixed)
        {
            dl->AddRectFilled(ImVec2(c.x - box.GetWidth() * 0.24f, c.y - 1.0f),
                              ImVec2(c.x + box.GetWidth() * 0.24f, c.y + 1.0f),
                              s.disabled ? col_ink_faint() : col_ink_on_accent(), 1.0f);
        }
        else if (checked)
        {
            Tick(dl, c, s.disabled ? col_ink_faint() : col_ink_on_accent(),
                 box.GetHeight() * 0.78f, Max(1.5f, box.GetHeight() * 0.14f));
        }
    }

    // Switch: a track and a travelling knob. Used where a control reads as an
    // on/off setting rather than as a choice, which is most of the settings
    // page: a switch tells you the state from across the panel, a tick does
    // not. The knob position carries the state; the fill only reinforces it,
    // so the control stays legible for colour-blind readers.
    inline void SwitchBody(ImDrawList* dl, const Rect& box, bool on, const Interaction& s)
    {
        const float height = box.GetHeight();
        const float radius = height * 0.5f;
        const float knob_radius = radius - 3.0f;
        const float inset = 3.0f;

        ImU32 track;
        if (s.disabled)
            track = on ? Mix(col_accent(), col_canvas(), 0.55f) : col_surface_lo();
        else if (on)
            track = s.held ? col_accent_lo() : (s.hovered ? Mix(col_accent(), col_accent_hi(), 0.5f) : col_accent());
        else
            track = s.held ? col_surface_hi() : (s.hovered ? Mix(col_surface_lo(), col_surface_hi(), 0.6f) : col_surface_lo());

        Fill(dl, box, track, radius, true,
             on ? Mix(col_accent_hi(), IM_COL32(255, 255, 255, 46), 0.4f) : col_outline_strong());

        // Knob: white when on, muted grey when off -- the same convention as
        // every platform switch, so it needs no legend.
        const float knob_x = on ? (box.Max.x - inset - knob_radius) : (box.Min.x + inset + knob_radius);
        const ImVec2 knob(knob_x, box.GetCenter().y);
        const ImU32 knob_colour = s.disabled ? col_ink_faint()
                                  : (on ? col_ink_on_accent() : col_ink_muted());
        if (!s.disabled)
            dl->AddCircleFilled(ImVec2(knob.x, knob.y + 0.5f), knob_radius, col_shadow(), 20);
        dl->AddCircleFilled(knob, knob_radius, knob_colour, 20);
        if (on && !s.disabled)
            dl->AddCircleFilled(ImVec2(knob.x, knob.y - knob_radius * 0.35f),
                                knob_radius * 0.45f, Cv(255, 255, 255, 40), 16);
    }

    // Radio button: ring plus filled core, never a square with a tick.
    inline void RadioBody(ImDrawList* dl, const Rect& box, bool active, const Interaction& s)
    {
        const ImVec2 c = box.GetCenter();
        const float r = Min(box.GetWidth(), box.GetHeight()) * 0.5f;
        const float hv = s.Hover();
        const float hd = s.Held();
        const ImU32 ring = s.disabled ? col_ink_faint()
            : (active ? Mix(col_accent(), col_accent_hi(), hv)
                      : Mix(col_outline(), col_outline_strong(), hv));
        if (active || hv > 0.01f) {
            const ImU32 halo = active
                ? Mix(col_accent_soft(), col_accent_soft(), Max(hd, 0.6f))
                : Mix(IM_COL32(0, 0, 0, 0), col_accent_soft(), hv * 0.6f);
            dl->AddCircleFilled(c, r, halo, 24);
        }
        dl->AddCircle(c, r - space::kHairline, ring, 24, space::kHairline + (active ? 0.5f : 0.0f));
        if (active)
            dl->AddCircleFilled(c, r * 0.52f, s.disabled ? col_ink_faint() : col_accent_hi(), 20);
    }

    // Slider groove: recessed track, accent fill up to the grab, pill handle.
    inline void SliderBody(ImDrawList* dl, const Rect& bb, float t, bool vertical,
                           const Interaction& s)
    {
        t = Clamp01(t);
        const float thickness = 4.0f;
        const float handle_r = Max(6.0f, (vertical ? bb.GetWidth() : bb.GetHeight()) * 0.30f);
        Rect groove;
        if (vertical)
            groove = Rect(ImVec2(bb.GetCenter().x - thickness * 0.5f, bb.Min.y + handle_r),
                          ImVec2(bb.GetCenter().x + thickness * 0.5f, bb.Max.y - handle_r));
        else
        {
            const float y = bb.GetCenter().y - thickness * 0.5f;
            groove = Rect(ImVec2(bb.Min.x + handle_r, y), ImVec2(bb.Max.x - handle_r, y + thickness));
        }

        dl->AddRectFilled(groove.Min, groove.Max, col_surface_lo(), thickness * 0.5f);
        dl->AddRect(groove.Min, groove.Max, col_outline_soft(), thickness * 0.5f, space::kHairline);

        Rect filled = groove;
        if (vertical)
            filled.Min.y = Lerp(groove.Max.y, groove.Min.y, t);
        else
            filled.Max.x = Lerp(groove.Min.x, groove.Max.x, t);
        if (filled.Max.x > filled.Min.x && filled.Max.y > filled.Min.y)
            dl->AddRectFilled(filled.Min, filled.Max, s.held ? col_accent_lo() : col_accent(), thickness * 0.5f);

        const ImVec2 handle = vertical ? ImVec2(bb.GetCenter().x, Lerp(groove.Max.y, groove.Min.y, t))
                                       : ImVec2(Lerp(groove.Min.x, groove.Max.x, t), groove.GetCenter().y);
        if (s.hovered || s.held)
            dl->AddCircleFilled(handle, handle_r + 3.0f, col_accent_soft(), 24);
        dl->AddCircleFilled(handle, handle_r, s.held ? col_accent_lo() : col_ink(), 24);
        dl->AddCircle(handle, handle_r, col_accent(), 24, space::kHairline);
    }

    // Tab strip: the bar is a recessed track; the selected tab is an accent pill.
    inline void TabBarBody(ImDrawList* dl, const Rect& bb, float rounding)
    {
        dl->AddRectFilled(bb.Min, bb.Max, Mix(col_surface_lo(), col_canvas(), 0.35f), rounding);
        dl->AddRect(bb.Min, bb.Max, col_outline_soft(), rounding, space::kHairline);
    }

    inline void TabBody(ImDrawList* dl, const Rect& bb, bool selected, bool hovered,
                        bool held, float rounding)
    {
        if (selected)
        {
            const Rect pill(ImVec2(bb.Min.x + 2.0f, bb.Min.y + 2.0f), ImVec2(bb.Max.x - 2.0f, bb.Max.y - 2.0f));
            Raised(dl, pill, held ? col_accent_lo() : col_accent(), rounding, Interaction::From(hovered, held),
                   Mix(col_accent_hi(), IM_COL32(255, 255, 255, 40), 0.4f));
        }
        else if (hovered || held)
        {
            const Rect pill(ImVec2(bb.Min.x + 2.0f, bb.Min.y + 2.0f), ImVec2(bb.Max.x - 2.0f, bb.Max.y - 2.0f));
            Fill(dl, pill, held ? col_surface_hi() : Mix(col_surface(), col_surface_hi(), 0.6f), rounding, false);
        }
    }

    // Separator: hairline that fades out at both ends so panels read as grouped
    // rather than divided.
    inline void SeparatorLine(ImDrawList* dl, const Rect& bb, bool vertical)
    {
        const ImU32 c = col_outline();
        const ImU32 edge = (c & ~IM_COL32_A_MASK);
        if (vertical)
        {
            const float x = (bb.Min.x + bb.Max.x) * 0.5f;
            dl->AddRectFilledMultiColor(ImVec2(x, bb.Min.y), ImVec2(x + space::kHairline, bb.Max.y),
                                        edge, c, c, edge);
        }
        else
        {
            const float y = (bb.Min.y + bb.Max.y) * 0.5f;
            dl->AddRectFilledMultiColor(ImVec2(bb.Min.x, y), ImVec2(bb.Max.x, y + space::kHairline),
                                        edge, edge, c, c);
        }
    }

    // Row highlight for Selectable/MenuItem: rounded wash, plus an accent rail on
    // the leading edge when the row is the current choice.
    inline void RowBody(ImDrawList* dl, const Rect& bb, bool selected, bool hovered,
                        bool held, float rounding, bool rail)
    {
        if (selected)
        {
            dl->AddRectFilled(bb.Min, bb.Max, held ? col_accent_soft() : Mix(col_accent_soft(), IM_COL32(0, 0, 0, 0), 0.25f), rounding);
            if (rail)
                dl->AddRectFilled(ImVec2(bb.Min.x, bb.Min.y + 3.0f),
                                  ImVec2(bb.Min.x + 2.0f, bb.Max.y - 3.0f), col_accent_rail(), 1.0f);
        }
        else if (hovered || held)
        {
            dl->AddRectFilled(bb.Min, bb.Max, held ? col_surface_hi() : Mix(col_surface(), col_surface_hi(), 0.55f), rounding);
        }
    }
}
