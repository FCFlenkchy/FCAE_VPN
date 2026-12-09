# FCAE UI implementation

Dear ImGui uses upstream imgui_widgets.cpp; it is not replaced or modified.
FCAE-specific switches and the FCAE button-paint adapter live in
fcae_widgets_extra.h, and the existing visual helpers in fcae_paint.h. Ordinary
buttons use stock ImGui layout, behavior and label rendering with FCAE's existing
ButtonBody painter; special session, navigation and icon buttons retain their
purpose-specific drawing. Stock ImGui buttons remain available unchanged. The RmlUi layer uses its own RML/RCSS
documents. Both layers share the same fonts and application settings/state.

The saved-config library and application routing are full-screen surfaces. On
viewports narrower than 600 pixels, dialogs also occupy the available screen.
Wider viewports use centered, bounded modal dialogs for other workflows. The underlying
modal still blocks input until closed on both sizes.

RmlUi shares the existing lightweight Persian/Arabic bidi display algorithm;
its native editor does not yet map RTL caret and selection positions correctly.
The separate tests archive contains test tools and fixture renderers.

## Structure and graphics ownership

- `imgui/ui_render.cpp` is the application ImGui entry point. It still contains
  shared application state and actions used by RmlUi; moving the file does not
  pretend those responsibilities have already been separated. The third-party
  Dear ImGui checkout remains `src_cpp/imgui` and is unmodified.
- `rml/` contains RmlUi documents, bindings and lifecycle integration.
- `backends/{dx11,gl3,metal}/` groups the RmlUi GPU adapters by graphics API.
  Platform hosts create one device/context/window and hand it to whichever UI
  is active; Dear ImGui retains its upstream backend, RmlUi has a separate
  adapter for its different draw commands. The adapters share the CPU-side
  asset loader in `backends/rmlui_assets.h`.
- DX11 derives from the pinned upstream RmlUi renderer, with local shader-failure
  handling and initialization validation retained so a broken GPU/driver can
  fall back to ImGui. GL3/GLES and Metal retain their FCAE adapters; they are not
  interchangeable with ImGui's backends. The GL adapter supports the subset of
  RmlUi features used by these pages, not every upstream visual effect.
- Profile test execution, sequential worker scheduling, in-memory test result
  caches for profiles and built-in routes, and their shared exclusive lease live
  in Rust `core/fcae-ffi/`. `shared/profile_test_ui_state.h` is a thin FFI and
  redraw adapter. C++ maintains settings snapshots for config persistence;
  full-route Auto orchestration and cancellation still have UI-side coordination
  in `imgui/ui_render.cpp`. The cache itself is process-local, not disk storage.
