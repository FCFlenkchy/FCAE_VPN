# FCAE UI implementation

Dear ImGui uses upstream imgui_widgets.cpp; it is not replaced or modified.
FCAE-specific switches and the FCAE button-paint adapter live in
fcae_widgets_extra.h, and the existing visual helpers in fcae_paint.h. Ordinary
buttons use stock ImGui layout, behavior and label rendering with FCAE's existing
ButtonBody painter; special session, navigation and icon buttons retain their
purpose-specific drawing. Stock ImGui buttons remain available unchanged.

The saved-config library and application routing are full-screen surfaces. On
viewports narrower than 600 pixels, dialogs also occupy the available screen.
Wider viewports use centered, bounded modal dialogs for other workflows. The underlying
modal still blocks input until closed on both sizes.

## Structure and graphics ownership

- `imgui/ui_render.cpp` is the application UI entry point. It contains the
  application state, actions and Dear ImGui screens. The third-party Dear ImGui
  checkout remains `src_cpp/imgui` and is unmodified.
- `shared/` holds application helpers and generated assets shared by the UI and
  platform hosts, including the icon sheet and update-state classifier.
- Profile test execution, sequential worker scheduling, in-memory test result
  caches for profiles and built-in routes, and their shared exclusive lease live
  in Rust `core/fcae-ffi/`. `shared/profile_test_ui_state.h` is a thin FFI and
  redraw adapter. C++ maintains settings snapshots for config persistence;
  full-route Auto orchestration and cancellation still have UI-side coordination
  in `imgui/ui_render.cpp`. The cache itself is process-local, not disk storage.
