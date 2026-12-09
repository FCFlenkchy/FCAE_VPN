# C++ frontend layout

The application shares one state and engine interface across its frontends. The
platform files create the native window, own input and graphics resources, and
call into the shared UI; they are not separate VPN engines.

- `main_linux_glfw.cpp`, `main_win32_dx11.cpp`, `main_macos_metal.mm`,
  `main_android_gles.cpp`: platform window and rendering hosts.
- `ui_render.cpp`, `ui_render.h`: shared application state and Dear ImGui
  screens, actions, persistence and lifecycle integration.
- `ui_style.h`, `ui_font.h`, `ui_text_input.h`, `ui_bidi.h`,
  `ui_frame_pacing.h`, `ui_media_fit.h`: shared UI presentation helpers.
- `fcae_ui/fcae_ui_layer.h`: interface selection and host-facing lifecycle.
- `fcae_ui/fcae_widgets_extra.h`, `fcae_ui/fcae_paint.h`: additive FCAE
  controls and painting helpers; stock ImGui widgets remain available. See `fcae_ui/README.md` before updating the pinned ImGui version.
- `fcae_ui/shared/profile_test_ui_state.h`: thin FFI and redraw adapter for
  tests; the result cache and test lease live in Rust `core/fcae-ffi/`.
  The runtime enforces session and engine safety rules.
- `fcae_ui/rml/`: RmlUi documents, styling, bindings and render/host adapters.
  RmlUi is optional and does not yet implement every ImGui workflow.
- `*_ui.h`, `*_routing_*.h`, `*_account_*.h`, `android_*.h`: feature and
  platform helpers; several are included by multiple platform hosts.
- `imgui/`, `rmlui/`: pinned third-party Git submodules. Keep local application
  code outside these directories.
- `fonts/`, `icon*`, `app.manifest`, `version_rc.h.in`: platform assets and
  generated-resource inputs.

The scoped UI tests and headless preview harnesses are in `tools/` and
`tools/live/`. They use stubbed engine responses and do not prove end-to-end
VPN functionality. Consult the root CMake file before moving files: multiple
platforms and optional UI configurations consume this tree.
