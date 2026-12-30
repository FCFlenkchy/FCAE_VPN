# C++ frontend layout

The application shares one state and engine interface across its platform
hosts. The platform files create the native window, own input and graphics
resources, and call into the shared UI; they are not separate VPN engines.

- `main_linux_glfw.cpp`, `main_win32_dx11.cpp`, `main_macos_metal.mm`,
  `main_android_gles.cpp`: platform window and rendering hosts.
- `ui_render.cpp`, `ui_render.h`: shared application state and Dear ImGui
  screens, actions, persistence and lifecycle integration.
- `ui_style.h`, `ui_font.h`, `ui_text_input.h`, `ui_bidi.h`,
  `ui_frame_pacing.h`, `ui_media_fit.h`: shared UI presentation helpers.
- `fcae_ui/fcae_widgets_extra.h`, `fcae_ui/fcae_paint.h`: additive FCAE
  controls and painting helpers; stock ImGui widgets remain available. See `fcae_ui/README.md` before updating the pinned ImGui version.
- `fcae_ui/shared/profile_test_ui_state.h`: thin FFI and redraw adapter for
  tests; the result cache and test lease live in Rust `core/fcae-ffi/`.
  The runtime enforces session and engine safety rules.
- `*_ui.h`, `*_routing_*.h`, `*_account_*.h`, `android_*.h`: feature and
  platform helpers; several are included by multiple platform hosts.
- `imgui/`: pinned third-party Git submodule. Keep local application code
  outside this directory.
- `fonts/`, `icon*`, `app.manifest`, `version_rc.h.in`: platform assets and
  generated-resource inputs.

The scoped UI tests and headless preview harnesses are kept outside this tree.
They use stubbed engine responses and do not prove end-to-end VPN functionality.
Consult the root CMake file before moving files: multiple platforms consume
this tree.
