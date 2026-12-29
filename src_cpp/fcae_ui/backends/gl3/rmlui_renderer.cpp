// FCAE VPN -- OpenGL renderer for the RmlUi layer.
//
// RmlUi's RenderInterface is a leaf: a backend supplies geometry compilation,
// texture upload and scissor state, and RmlUi does the rest. The pages are
// rectangles, rounded corners, text and images, so the base is the small
// complete subset: compile, draw, release, upload, scissor, and one matrix for
// the transforms the rate row leans with.
//
// The Aurora stylesheet added box-shadow, which in RmlUi 6.3 renders through
// the advanced half of the interface: the shadow callback draws into a layer,
// masks it with the stencil clip mask, blurs it with a compiled filter, and
// asks for the layer back as a texture (SaveLayerAsTexture). The base-class
// defaults for all of those are no-ops, and a no-op layer stack turns every
// shadow into a white rectangle drawn wherever the callback happened to run.
// So this file also carries the layer stack, the stencil clip mask and the
// blur filter, ported from RmlUi's own MIT-licensed GL3 backend to this
// renderer's single-program structure. Only the filter these documents use
// (blur, from box-shadow and from the glass panels' backdrop-filter) is
// compiled; anything else warns and is dropped.
//
// It shares the App's GL context with the Dear ImGui backend. Nothing here
// calls ImGui, and nothing in ImGui calls this; the two never draw in the same
// frame because the layer is chosen once at startup (see fcae_ui_layer.h).
//
// If a document ever grows a filter or a non-axis-aligned transform, this file
// has to grow with it: the base-class defaults for those are no-ops, which
// silently drops the effect rather than failing.

#include "RmlUi/Core.h"
#include "fcae_logo.h"
#include "fcae_ui/rml/fcae_icons.h"

#include "fcae_ui/rml/fcae_rmlui_host.h"
#include "fcae_ui/backends/rmlui_assets.h"

#if defined(FCAE_RMLUI_GL)

// Linux's GL headers declare modern entry points only when requested. This
// renderer is a separate translation unit from the GLFW host, so it must make
// the request itself instead of relying on the host's preprocessor defines.
#if defined(__linux__) && !defined(GL_GLEXT_PROTOTYPES)
#define GL_GLEXT_PROTOTYPES 1
#endif
#if defined(__ANDROID__)
#include <GLES3/gl3.h>
#else
#include <GL/gl.h>
#endif
#include "fcae.h"
#include "ui_render.h"
#include "mountain_png.h"

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <cmath>
#include <chrono>
#include <cstdio>
#include <string>
#include <vector>

namespace {

// ---------------------------------------------------------------------------
// Shaders. Text is premultiplied: RmlUi hands over RGBA in which the colour is
// already multiplied by alpha, and the blend below expects that.
// ---------------------------------------------------------------------------
const char* kVertexShader =
#if defined(__ANDROID__)
"#version 300 es\n"
#else
"#version 330 core\n"
#endif
R"(
layout (location = 0) in vec2 in_position;
layout (location = 1) in vec2 in_uv;
layout (location = 2) in vec4 in_colour;
uniform vec2 u_translation;
uniform mat4 u_transform;
out vec2 v_uv;
out vec4 v_colour;
void main() {
    v_uv = in_uv;
    v_colour = in_colour;
    // The vertex is placed first and then taken through the matrix, which is
    // the order RmlUi's own backend uses: a transformed element's matrix is
    // about its box, and the translation is where that box was laid out.
    gl_Position = u_transform * vec4(in_position + u_translation, 0.0, 1.0);
}
)";

const char* kFragmentShader =
#if defined(__ANDROID__)
"#version 300 es\nprecision mediump float;\n"
#else
"#version 330 core\n"
#endif
R"(
uniform sampler2D u_texture;
in vec2 v_uv;
in vec4 v_colour;
out vec4 out_colour;
void main() {
    out_colour = v_colour * texture(u_texture, v_uv);
}
)";

// Procedural blue aurora used by the RmlUi shader decorator. This is evaluated
// per-fragment on the GPU (no downloaded images, external assets, or CPU paint).
const char* kAuroraFragmentShader =
#if defined(__ANDROID__)
"#version 300 es\nprecision highp float;\n"
#else
"#version 330 core\n"
#endif
R"(
uniform float u_time;
in vec2 v_uv;
in vec4 v_colour;
out vec4 out_colour;
void main() {
    vec2 p = v_uv - vec2(0.5);
    float t = u_time * 0.24;
    float a = length(p - vec2(0.19 * sin(t), 0.10 * cos(t * 0.8)));
    float b = length(p - vec2(-0.21 * cos(t * 0.72), -0.12 * sin(t)));
    float g1 = exp(-a * a * 18.0);
    float g2 = exp(-b * b * 14.0);
    float wave = 0.5 + 0.5 * sin(p.x * 8.0 + p.y * 5.0 + t * 2.0);
    float alpha = clamp((g1 * 0.28 + g2 * 0.18) * (0.74 + 0.26 * wave), 0.0, 0.42) * v_colour.a;
    vec3 blue = vec3(0.10, 0.39, 0.82);
    vec3 cyan = vec3(0.17, 0.72, 0.91);
    vec3 rgb = mix(blue, cyan, clamp(g2 / max(g1 + g2, 0.001), 0.0, 1.0));
    out_colour = vec4(rgb * alpha, alpha);
}
)";

// Fullscreen passes: compositing a layer and the two blur directions. These
// take clip-space corners directly, so they ignore the element program's
// translation and transform uniforms.
const char* kFullscreenVs =
#if defined(__ANDROID__)
"#version 300 es\n"
#else
"#version 330 core\n"
#endif
R"(
layout (location = 0) in vec2 in_position;
layout (location = 1) in vec2 in_uv;
out vec2 v_uv;
void main() {
    v_uv = in_uv;
    gl_Position = vec4(in_position, 0.0, 1.0);
}
)";

const char* kFullscreenFs =
#if defined(__ANDROID__)
"#version 300 es\nprecision mediump float;\n"
#else
"#version 330 core\n"
#endif
R"(
uniform sampler2D u_src;
in vec2 v_uv;
out vec4 out_colour;
void main() {
    out_colour = texture(u_src, v_uv);
}
)";

// Separable Gaussian. Both passes write only inside the active scissor, which
// is the region RmlUi asked for; reads stay unrestricted so pixels just
// outside the region still contribute to the blur at its edge.
const char* kBlurFs =
#if defined(__ANDROID__)
"#version 300 es\nprecision mediump float;\n"
#else
"#version 330 core\n"
#endif
R"(
uniform sampler2D u_src;
uniform vec2 u_step;
uniform float u_sigma;
uniform int u_radius;
in vec2 v_uv;
out vec4 out_colour;
void main() {
    vec4 sum = vec4(0.0);
    float total = 0.0;
    for (int i = -u_radius; i <= u_radius; ++i) {
        float weight = exp(-float(i * i) / (2.0 * u_sigma * u_sigma));
        sum += texture(u_src, v_uv + u_step * float(i)) * weight;
        total += weight;
    }
    out_colour = sum / total;
}
)";

struct Geometry {
    GLuint vao = 0;
    GLuint vbo = 0;
    GLuint ibo = 0;
    GLsizei index_count = 0;
};

struct AuroraShaderData {
    GLuint program = 0;
    GLint translation = -1;
    GLint transform = -1;
    GLint time = -1;
};

// One compiled box-shadow blur: the sigma RmlUi derived from the blur radius.
struct CompiledFilterData {
    float sigma = 1.0f;
};

GLuint Compile(GLenum type, const char* source, const char* what) {
    GLuint shader = glCreateShader(type);
    glShaderSource(shader, 1, &source, nullptr);
    glCompileShader(shader);
    GLint ok = 0;
    glGetShaderiv(shader, GL_COMPILE_STATUS, &ok);
    if (!ok) {
        char log[1024];
        GLsizei length = 0;
        glGetShaderInfoLog(shader, sizeof(log), &length, log);
        std::fprintf(stderr, "fcae_rmlui: %s shader: %.*s\n", what, (int)length, log);
        glDeleteShader(shader);
        return 0;
    }
    return shader;
}

// Multisampling for the layer targets. RmlUi tessellates every rounded corner
// and ring into triangles, and a single-sample target shows their stair-steps
// -- the DX11 renderer resolves two samples for the same reason. FCAE_RMLUI_MSAA
// =0 builds the single-sample path every earlier version used; a driver without
// multisampled renderbuffers falls back to it at runtime instead of drawing
// nothing.
#ifndef FCAE_RMLUI_MSAA
#define FCAE_RMLUI_MSAA 2
#endif

class RendererGL : public Rml::RenderInterface {
public:
    bool Initialise() {
        GLuint vs = Compile(GL_VERTEX_SHADER, kVertexShader, "vertex");
        GLuint fs = Compile(GL_FRAGMENT_SHADER, kFragmentShader, "fragment");
        if (!vs || !fs) {
            if (vs) glDeleteShader(vs);
            if (fs) glDeleteShader(fs);
            return false;
        }

        program = glCreateProgram();
        glAttachShader(program, vs);
        glAttachShader(program, fs);
        glBindAttribLocation(program, 0, "in_position");
        glBindAttribLocation(program, 1, "in_uv");
        glBindAttribLocation(program, 2, "in_colour");
        glLinkProgram(program);
        glDeleteShader(vs);
        glDeleteShader(fs);

        GLint ok = 0;
        glGetProgramiv(program, GL_LINK_STATUS, &ok);
        if (!ok) {
            glDeleteProgram(program);
            program = 0;
            return false;
        }

        u_translation = glGetUniformLocation(program, "u_translation");
        u_transform = glGetUniformLocation(program, "u_transform");
        u_texture = glGetUniformLocation(program, "u_texture");

        if (!CompileFullscreenPasses()) return false;

        // RmlUi binds texture handle 0 to mean "untextured"; a white pixel makes
        // the multiply in the fragment shader an identity.
        const unsigned char white[4] = { 255, 255, 255, 255 };
        glGenTextures(1, &white_texture);
        glBindTexture(GL_TEXTURE_2D, white_texture);
        glTexImage2D(GL_TEXTURE_2D, 0, GL_RGBA, 1, 1, 0, GL_RGBA, GL_UNSIGNED_BYTE, white);
        glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_MIN_FILTER, GL_NEAREST);
        glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_MAG_FILTER, GL_NEAREST);
        glBindTexture(GL_TEXTURE_2D, 0);
        return true;
    }

    void Shutdown() {
        // Geometry and textures are owned by RmlUi: every one it compiled it
        // also releases through ReleaseGeometry()/ReleaseTexture(), including on
        // shutdown. Only the objects this class made itself are freed here.
        for (auto& frame : sponsor) {
            if (frame.texture) glDeleteTextures(1, &frame.texture);
            frame = {};
        }
        if (white_texture) glDeleteTextures(1, &white_texture);
        white_texture = 0;
        DestroyLayerTargets();
        if (fs_vao) glDeleteVertexArrays(1, &fs_vao);
        if (fs_vbo) glDeleteBuffers(1, &fs_vbo);
        if (fs_ibo) glDeleteBuffers(1, &fs_ibo);
        fs_vao = fs_vbo = fs_ibo = 0;
        if (fs_program) glDeleteProgram(fs_program);
        fs_program = 0;
        if (blur_program) glDeleteProgram(blur_program);
        blur_program = 0;
        if (program) glDeleteProgram(program);
        program = 0;
    }

    static void ClearLayerColor() {
        const GLboolean scissor_enabled = glIsEnabled(GL_SCISSOR_TEST);
        if (scissor_enabled) glDisable(GL_SCISSOR_TEST);
        const GLfloat transparent[4] = {0.f, 0.f, 0.f, 0.f};
        glClearBufferfv(GL_COLOR, 0, transparent);
        if (scissor_enabled) glEnable(GL_SCISSOR_TEST);
    }

    void BeginFrame(int width, int height) {
        // Everything RmlUi draws goes into the base layer; EndFrame() puts it
        // on the default framebuffer. The viewport the host set is remembered
        // so the final blit and any state the layer stack moved can go back to
        // exactly what it was.
        GLint host_vp[4] = {0, 0, 0, 0};
        glGetIntegerv(GL_VIEWPORT, host_vp);
        for (int i = 0; i < 4; ++i) host_viewport[i] = host_vp[i];

        const int fb_w = (int)(width * pixel_scale);
        const int fb_h = (int)(height * pixel_scale);
        if (fb_w != framebuffer_width || fb_h != framebuffer_height) {
            DestroyLayerTargets();
            framebuffer_width = fb_w;
            framebuffer_height = fb_h;
        }
        if (!EnsureLayerTargets()) {
            // Without framebuffers there is nowhere to draw; keep the old
            // direct-to-window path rather than showing nothing.
            layers_size = 0;
        } else {
            layers_size = 1;
            BindLayerDraw(layer_targets[0]);
            // Transparent, so pixels no element covers keep whatever the host
            // cleared the window to -- the same result as drawing nothing
            // there, which is what the direct path produced. The stencil goes
            // too: a clip mask belongs to the element that wrote it, not to the
            // next frame.
            ClearLayerColor();
            glClear(GL_STENCIL_BUFFER_BIT);
        }

        glUseProgram(program);
        active_program = ProgramId::Element;
        glUniform1i(u_texture, 0);
        // Pixels in, clip space out, y downwards, and taken through the same
        // matrix slot a transform writes to. Until this existed the renderer
        // ignored SetTransform() and every transformed element -- the rate
        // row's lean, among them -- drew flat.
        projection = Rml::Matrix4f::ProjectOrtho(0.0f, (float)width, (float)height, 0.0f,
                                                -10000.0f, 10000.0f);
        current_transform = nullptr;
        transform_dirty = true;
        glBindVertexArray(0);
        glBindBuffer(GL_ARRAY_BUFFER, 0);
        glBindBuffer(GL_ELEMENT_ARRAY_BUFFER, 0);
        glEnable(GL_BLEND);
        // Premultiplied alpha, which is what RmlUi generates.
        glBlendFunc(GL_ONE, GL_ONE_MINUS_SRC_ALPHA);
        glDisable(GL_DEPTH_TEST);
        glDisable(GL_CULL_FACE);
        glEnable(GL_SCISSOR_TEST);
        glScissor(0, 0, (int)(width * pixel_scale), (int)(height * pixel_scale));
    }

    void EndFrame() {
        if (layers_size > 0) {
            ResolveLayer(layer_targets[0]);
            glBindFramebuffer(GL_FRAMEBUFFER, 0);
            glViewport(host_viewport[0], host_viewport[1], host_viewport[2], host_viewport[3]);
            glDisable(GL_SCISSOR_TEST);
            glDisable(GL_STENCIL_TEST);
            glEnable(GL_BLEND);
            glBlendFunc(GL_ONE, GL_ONE_MINUS_SRC_ALPHA);
            DrawFullscreen(layer_targets[0].color, fs_program);
        }
        glDisable(GL_SCISSOR_TEST);
        glBindVertexArray(0);
        glUseProgram(0);
        active_program = ProgramId::None;
    }

    void SetViewport(int width, int height) {
        viewport_width = width;
        viewport_height = height;
    }

    void SubmitTransform() {
        const Rml::Matrix4f* active = current_transform ? current_transform : &Rml::Matrix4f::Identity();
        const bool same = (active == last_submitted && !transform_dirty);
        if (!same) {
            const Rml::Matrix4f m = projection * (*active);
            glUniformMatrix4fv(u_transform, 1, false, m.data());
            last_submitted = active;
            transform_dirty = false;
        }
    }

    // -- RenderInterface ----------------------------------------------------
    Rml::CompiledGeometryHandle CompileGeometry(Rml::Span<const Rml::Vertex> vertices,
                                                Rml::Span<const int> indices) override {
        // A handle of 0 means "nothing to draw" to RmlUi, so the pointer is only
        // handed back once the buffers are real.
        Geometry geometry;
        glGenVertexArrays(1, &geometry.vao);
        glGenBuffers(1, &geometry.vbo);
        glGenBuffers(1, &geometry.ibo);

        glBindVertexArray(geometry.vao);
        glBindBuffer(GL_ARRAY_BUFFER, geometry.vbo);
        glBufferData(GL_ARRAY_BUFFER,
                     (GLsizeiptr)(vertices.size() * sizeof(Rml::Vertex)),
                     vertices.data(), GL_STATIC_DRAW);

        const GLsizei stride = sizeof(Rml::Vertex);
        glEnableVertexAttribArray(0);
        glVertexAttribPointer(0, 2, GL_FLOAT, GL_FALSE, stride, (void*)offsetof(Rml::Vertex, position));
        glEnableVertexAttribArray(1);
        glVertexAttribPointer(1, 2, GL_FLOAT, GL_FALSE, stride, (void*)offsetof(Rml::Vertex, tex_coord));
        glEnableVertexAttribArray(2);
        glVertexAttribPointer(2, 4, GL_UNSIGNED_BYTE, GL_TRUE, stride, (void*)offsetof(Rml::Vertex, colour));

        glBindBuffer(GL_ELEMENT_ARRAY_BUFFER, geometry.ibo);
        glBufferData(GL_ELEMENT_ARRAY_BUFFER,
                     (GLsizeiptr)(indices.size() * sizeof(int)),
                     indices.data(), GL_STATIC_DRAW);
        geometry.index_count = (GLsizei)indices.size();

        glBindVertexArray(0);
        glBindBuffer(GL_ARRAY_BUFFER, 0);
        glBindBuffer(GL_ELEMENT_ARRAY_BUFFER, 0);

        auto* stored = new Geometry(geometry);
        return (Rml::CompiledGeometryHandle)stored;
    }

    // One clip rectangle, set by the application for the settings sheet.
    //
    // RmlUi does not clip an element that is taller than its box: it draws the
    // whole sheet and lets the scissor it never set decide nothing. Rather than
    // teach RmlUi about the page, the layer asks for one rectangle before the
    // document is drawn and clears it afterwards. Every other page is unaffected
    // because nothing sets it.
    Rml::Rectanglei app_clip;
    bool app_clip_active = false;

    void SetAppClip(Rml::Rectanglei region) {
        app_clip = region;
        app_clip_active = true;
        EnableScissorRegion(true);
        SetScissorRegion(region);
    }

    void ClearAppClip() {
        if (!app_clip_active) return;
        app_clip_active = false;
        EnableScissorRegion(false);
    }

    void RenderGeometry(Rml::CompiledGeometryHandle handle, Rml::Vector2f translation,
                        Rml::TextureHandle texture) override {
        auto* geometry = (Geometry*)handle;
        if (!geometry || !geometry->index_count) return;

        // A composite or blur pass may have left another program bound; the
        // transform cache only means anything while the element program is the
        // one in use.
        if (active_program != ProgramId::Element) {
            glUseProgram(program);
            active_program = ProgramId::Element;
            transform_dirty = true;
        }

        glUniform2f(u_translation, translation.x, translation.y);

        glActiveTexture(GL_TEXTURE0);
        GLuint id = texture ? (GLuint)(uintptr_t)texture : white_texture;
        glBindTexture(GL_TEXTURE_2D, id);

        SubmitTransform();

        glBindVertexArray(geometry->vao);
        glDrawElements(GL_TRIANGLES, geometry->index_count, GL_UNSIGNED_INT, nullptr);
        glBindVertexArray(0);
    }

    Rml::CompiledShaderHandle CompileShader(const Rml::String& name, const Rml::Dictionary& parameters) override {
        if (name != "shader" || Rml::Get(parameters, "value", Rml::String()) != "fcae-aurora")
            return {};
        auto* data = new AuroraShaderData{};
        GLuint vs = Compile(GL_VERTEX_SHADER, kVertexShader, "aurora vertex");
        GLuint fs = Compile(GL_FRAGMENT_SHADER, kAuroraFragmentShader, "aurora fragment");
        if (!vs || !fs) {
            if (vs) glDeleteShader(vs);
            if (fs) glDeleteShader(fs);
            delete data;
            return {};
        }
        data->program = glCreateProgram();
        glAttachShader(data->program, vs);
        glAttachShader(data->program, fs);
        glBindAttribLocation(data->program, 0, "in_position");
        glBindAttribLocation(data->program, 1, "in_uv");
        glBindAttribLocation(data->program, 2, "in_colour");
        glLinkProgram(data->program);
        glDeleteShader(vs);
        glDeleteShader(fs);
        GLint ok = 0;
        glGetProgramiv(data->program, GL_LINK_STATUS, &ok);
        if (!ok) {
            char log[1024]; GLsizei length = 0;
            glGetProgramInfoLog(data->program, sizeof(log), &length, log);
            std::fprintf(stderr, "fcae_rmlui: aurora program: %.*s\n", (int)length, log);
            glDeleteProgram(data->program);
            delete data;
            return {};
        }
        data->translation = glGetUniformLocation(data->program, "u_translation");
        data->transform = glGetUniformLocation(data->program, "u_transform");
        data->time = glGetUniformLocation(data->program, "u_time");
        return reinterpret_cast<Rml::CompiledShaderHandle>(data);
    }

    void RenderShader(Rml::CompiledShaderHandle shader_handle, Rml::CompiledGeometryHandle geometry_handle,
                      Rml::Vector2f translation, Rml::TextureHandle /*texture*/) override {
        auto* shader = reinterpret_cast<AuroraShaderData*>(shader_handle);
        auto* geometry = reinterpret_cast<Geometry*>(geometry_handle);
        if (!shader || !geometry || !geometry->index_count) return;
        glUseProgram(shader->program);
        active_program = ProgramId::None;
        glUniform2f(shader->translation, translation.x, translation.y);
        const Rml::Matrix4f* active = current_transform ? current_transform : &Rml::Matrix4f::Identity();
        const Rml::Matrix4f matrix = projection * (*active);
        glUniformMatrix4fv(shader->transform, 1, false, matrix.data());
        const float seconds = std::chrono::duration<float>(std::chrono::steady_clock::now().time_since_epoch()).count();
        glUniform1f(shader->time, seconds);
        glBindVertexArray(geometry->vao);
        glDrawElements(GL_TRIANGLES, geometry->index_count, GL_UNSIGNED_INT, nullptr);
        glBindVertexArray(0);
        glUseProgram(program);
        active_program = ProgramId::Element;
        transform_dirty = true;
    }

    void ReleaseShader(Rml::CompiledShaderHandle shader_handle) override {
        auto* shader = reinterpret_cast<AuroraShaderData*>(shader_handle);
        if (!shader) return;
        if (shader->program) glDeleteProgram(shader->program);
        delete shader;
    }

    void SetTransform(const Rml::Matrix4f* new_transform) override {
        // Sentinels so two differently transformed elements in a row cannot
        // share the last matrix, and two consecutive untransformed ones need
        // no upload at all.
        current_transform = new_transform;
        transform_dirty = true;
    }

    void ReleaseGeometry(Rml::CompiledGeometryHandle handle) override {
        auto* geometry = (Geometry*)handle;
        if (!geometry) return;
        if (geometry->ibo) glDeleteBuffers(1, &geometry->ibo);
        if (geometry->vbo) glDeleteBuffers(1, &geometry->vbo);
        if (geometry->vao) glDeleteVertexArrays(1, &geometry->vao);
        delete geometry;
    }

    // -- Clip masks ---------------------------------------------------------
    // RmlUi writes the mask through the geometry with the colour channels off
    // and then lets later draws test against it. All layers share one stencil
    // buffer, so a mask written while a shadow layer is active is still there
    // when that layer is composited, which is what the callback relies on.
    void EnableClipMask(bool enable) override {
        if (enable) glEnable(GL_STENCIL_TEST);
        else glDisable(GL_STENCIL_TEST);
    }

    void RenderToClipMask(Rml::ClipMaskOperation operation, Rml::CompiledGeometryHandle handle,
                          Rml::Vector2f translation) override {
        using Rml::ClipMaskOperation;
        GLint stencil_write_value = 1;
        GLint stencil_test_value = 1;
        switch (operation) {
        case ClipMaskOperation::Set:
            glClear(GL_STENCIL_BUFFER_BIT);
            glStencilOp(GL_KEEP, GL_KEEP, GL_REPLACE);
            break;
        case ClipMaskOperation::SetInverse:
            glClearStencil(1);
            glClear(GL_STENCIL_BUFFER_BIT);
            glClearStencil(0);
            glStencilOp(GL_KEEP, GL_KEEP, GL_REPLACE);
            stencil_write_value = 0;
            break;
        case ClipMaskOperation::Intersect:
            glStencilOp(GL_KEEP, GL_KEEP, GL_INCR);
            glGetIntegerv(GL_STENCIL_REF, &stencil_test_value);
            stencil_test_value += 1;
            break;
        }

        glColorMask(GL_FALSE, GL_FALSE, GL_FALSE, GL_FALSE);
        glStencilFunc(GL_ALWAYS, stencil_write_value, GLuint(-1));
        RenderGeometry(handle, translation, {});

        glColorMask(GL_TRUE, GL_TRUE, GL_TRUE, GL_TRUE);
        glStencilOp(GL_KEEP, GL_KEEP, GL_KEEP);
        glStencilFunc(GL_EQUAL, stencil_test_value, GLuint(-1));
    }

    // -- Layers -------------------------------------------------------------
    // Each layer is a window-sized framebuffer; the stack index is the handle
    // RmlUi gave back. Drawing always targets the top of the stack.
    Rml::LayerHandle PushLayer() override {
        if (!EnsureLayerTargets()) return 0;
        if ((size_t)layers_size >= layer_targets.size()) {
            if (!CreateLayerTarget(layer_targets.emplace_back(), framebuffer_width, framebuffer_height,
                                   layer_draw_stencil, layer_resolve_stencil)) {
                layer_targets.pop_back();
                return 0;
            }
        }
        layers_size += 1;
        BindLayerDraw(layer_targets[(size_t)layers_size - 1]);
        // Only the colour buffer: the stencil is shared and its contents are
        // still in force for the draws that follow.
        ClearLayerColor();
        return (Rml::LayerHandle)(layers_size - 1);
    }

    void PopLayer() override {
        if (layers_size <= 1) return;
        // The layer being left is read back as a texture by whoever composited
        // it, so it resolves on the way out rather than at the end of the frame.
        ResolveLayer(layer_targets[(size_t)layers_size - 1]);
        layers_size -= 1;
        BindLayerDraw(layer_targets[(size_t)layers_size - 1]);
    }

    void CompositeLayers(Rml::LayerHandle source_handle, Rml::LayerHandle destination_handle,
                         Rml::BlendMode blend_mode,
                         Rml::Span<const Rml::CompiledFilterHandle> filters) override {
        if (!EnsureLayerTargets()) return;
        if ((size_t)source_handle >= (size_t)layers_size || (size_t)destination_handle >= (size_t)layers_size)
            return;

        // Whatever the source layer drew lives in its multisampled target until
        // it is resolved; the blit and the texture read below both want the
        // single-sample one.
        if ((size_t)source_handle < layer_targets.size())
            ResolveLayer(layer_targets[(size_t)source_handle]);

        GLint scissor_box[4] = {0, 0, 0, 0};
        const GLboolean scissor_was_on = glIsEnabled(GL_SCISSOR_TEST);
        glGetIntegerv(GL_SCISSOR_BOX, scissor_box);
        const GLboolean stencil_was_on = glIsEnabled(GL_STENCIL_TEST);

        glDisable(GL_SCISSOR_TEST);
        glDisable(GL_STENCIL_TEST);

        GLuint source_texture = 0;
        if (filters.empty()) {
            source_texture = layer_targets[(size_t)source_handle].color;
        } else {
            // Copy the source into the postprocess pair, then run the filters
            // over it; blur is separable, so each pass reads one target and
            // writes the other, both restricted to the active scissor. The
            // copy is scissor-limited too: RmlUi extends the scissor by the
            // filter's ink overflow, so every pixel the blur reads (and every
            // pixel the destination composite can show) is inside it. A glass
            // panel therefore costs a panel-sized blit, not a screen-sized one.
            int bx = 0, by = 0, bw = framebuffer_width, bh = framebuffer_height;
            if (scissor_was_on == GL_TRUE) {
                const int x0 = std::clamp(scissor_box[0], 0, framebuffer_width);
                const int y0 = std::clamp(scissor_box[1], 0, framebuffer_height);
                const int x1 = std::clamp(scissor_box[0] + scissor_box[2], 0, framebuffer_width);
                const int y1 = std::clamp(scissor_box[1] + scissor_box[3], 0, framebuffer_height);
                bx = x0; by = y0; bw = x1 - x0; bh = y1 - y0;
            }
            if (bw > 0 && bh > 0) {
                glBindFramebuffer(GL_READ_FRAMEBUFFER, layer_targets[(size_t)source_handle].fbo);
                glBindFramebuffer(GL_DRAW_FRAMEBUFFER, post_targets[0].fbo);
                glBlitFramebuffer(bx, by, bx + bw, by + bh, bx, by, bx + bw, by + bh,
                                  GL_COLOR_BUFFER_BIT, GL_NEAREST);
            }
            for (const Rml::CompiledFilterHandle filter_handle : filters) {
                const auto* filter = reinterpret_cast<const CompiledFilterData*>(filter_handle);
                if (!filter) continue;
                BlurPostprocess(filter->sigma, scissor_box, scissor_was_on == GL_TRUE);
            }
            source_texture = post_targets[0].color;
        }

        BindLayerDraw(layer_targets[(size_t)destination_handle]);
        // The scissor applies to the composition itself, not to the filtering
        // that preceded it.
        if (scissor_was_on == GL_TRUE) {
            glEnable(GL_SCISSOR_TEST);
            glScissor(scissor_box[0], scissor_box[1], scissor_box[2], scissor_box[3]);
        }
        glBlendFunc(GL_ONE, GL_ONE_MINUS_SRC_ALPHA);
        if (blend_mode == Rml::BlendMode::Replace) glDisable(GL_BLEND);
        DrawFullscreen(source_texture, fs_program);
        if (blend_mode == Rml::BlendMode::Replace) glEnable(GL_BLEND);

        glDisable(GL_SCISSOR_TEST);
        if (stencil_was_on == GL_TRUE) glEnable(GL_STENCIL_TEST);
        if (scissor_was_on == GL_TRUE) {
            glEnable(GL_SCISSOR_TEST);
            glScissor(scissor_box[0], scissor_box[1], scissor_box[2], scissor_box[3]);
        }
        BindLayerDraw(layer_targets[(size_t)layers_size - 1]);
    }

    Rml::TextureHandle SaveLayerAsTexture() override {
        GLint scissor_box[4] = {0, 0, 0, 0};
        glGetIntegerv(GL_SCISSOR_BOX, scissor_box);
        const int width = scissor_box[2];
        const int height = scissor_box[3];
        if (width <= 0 || height <= 0 || layers_size <= 0) return {};

        const GLboolean scissor_was_on = glIsEnabled(GL_SCISSOR_TEST);
        const GLboolean stencil_was_on = glIsEnabled(GL_STENCIL_TEST);
        glDisable(GL_SCISSOR_TEST);
        glDisable(GL_STENCIL_TEST);

        // Resolve first: ResolveLayer rebinds the read and draw framebuffers,
        // and the temporary texture framebuffer below has to be bound after it.
        ResolveLayer(layer_targets[(size_t)layers_size - 1]);

        GLuint texture = 0;
        glGenTextures(1, &texture);
        glBindTexture(GL_TEXTURE_2D, texture);
        glTexImage2D(GL_TEXTURE_2D, 0, GL_RGBA8, width, height, 0, GL_RGBA, GL_UNSIGNED_BYTE, nullptr);
        glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_MIN_FILTER, GL_LINEAR);
        glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_MAG_FILTER, GL_LINEAR);
        glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_WRAP_S, GL_CLAMP_TO_EDGE);
        glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_WRAP_T, GL_CLAMP_TO_EDGE);

        GLuint framebuffer = 0;
        glGenFramebuffers(1, &framebuffer);
        glBindFramebuffer(GL_DRAW_FRAMEBUFFER, framebuffer);
        glFramebufferTexture2D(GL_FRAMEBUFFER, GL_COLOR_ATTACHMENT0, GL_TEXTURE_2D, texture, 0);

        // Copy the scissor region out of the top layer, flipped, because
        // RmlUi addresses textures with the image's top-left at (0, 0) while a
        // framebuffer's rows start at the bottom.
        glBindFramebuffer(GL_READ_FRAMEBUFFER, layer_targets[(size_t)layers_size - 1].fbo);
        glBlitFramebuffer(                                            //
            scissor_box[0], framebuffer_height - (scissor_box[1] + height),  // src0
            scissor_box[0] + width, framebuffer_height - scissor_box[1],      // src1
            0, height, 0, 0,                                          // dst, flipped
            GL_COLOR_BUFFER_BIT, GL_NEAREST);

        glDeleteFramebuffers(1, &framebuffer);
        // Hand the stack back its draw target: the temporary texture framebuffer
        // is gone, and the layer RmlUi returns to is the multisampled one.
        BindLayerDraw(layer_targets[(size_t)layers_size - 1]);

        if (stencil_was_on == GL_TRUE) glEnable(GL_STENCIL_TEST);
        if (scissor_was_on == GL_TRUE) {
            glEnable(GL_SCISSOR_TEST);
            glScissor(scissor_box[0], scissor_box[1], scissor_box[2], scissor_box[3]);
        }
        return (Rml::TextureHandle)(uintptr_t)texture;
    }

    // -- Filters ------------------------------------------------------------
    // The stylesheet asks only for blur: inside box-shadows and as the
    // backdrop-filter that frosts the glass panels. Anything else is reported
    // once and composited without it, which is what RmlUi does with a handle
    // it was refused.
    Rml::CompiledFilterHandle CompileFilter(const Rml::String& name,
                                            const Rml::Dictionary& parameters) override {
        if (name == "blur") {
            auto* filter = new CompiledFilterData();
            filter->sigma = Rml::Get(parameters, "sigma", 1.0f);
            return (Rml::CompiledFilterHandle)filter;
        }
        Rml::Log::Message(Rml::Log::LT_WARNING, "fcae_rmlui: unsupported filter '%s'.", name.c_str());
        return {};
    }

    void ReleaseFilter(Rml::CompiledFilterHandle filter_handle) override {
        delete reinterpret_cast<CompiledFilterData*>(filter_handle);
    }

    void SponsorFrame(int slot, const uint8_t* rgba, int width, int height, uint64_t generation, uint8_t opacity) {
        if (slot < 0 || slot > 1) return;
        SponsorTexture& frame = sponsor[slot];
        if (!rgba || width <= 0 || height <= 0) return;
        if (frame.texture && frame.generation == generation && frame.width == width && frame.height == height && frame.opacity == opacity) return;
        const size_t count = static_cast<size_t>(width) * static_cast<size_t>(height) * 4;
        std::vector<unsigned char> pixels(rgba, rgba + count);
        for (size_t i = 0; i < count; i += 4) {
            const unsigned alpha = (pixels[i + 3] * static_cast<unsigned>(opacity) + 50) / 100;
            for (int c = 0; c < 3; ++c)
                pixels[i + c] = static_cast<unsigned char>((pixels[i + c] * alpha + 127) / 255);
            pixels[i + 3] = static_cast<unsigned char>(alpha);
        }
        if (!frame.texture) glGenTextures(1, &frame.texture);
        glBindTexture(GL_TEXTURE_2D, frame.texture);
        glPixelStorei(GL_UNPACK_ALIGNMENT, 1);
        if (frame.width == width && frame.height == height)
            glTexSubImage2D(GL_TEXTURE_2D, 0, 0, 0, width, height, GL_RGBA, GL_UNSIGNED_BYTE, pixels.data());
        else
            glTexImage2D(GL_TEXTURE_2D, 0, GL_RGBA, width, height, 0, GL_RGBA, GL_UNSIGNED_BYTE, pixels.data());
        glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_MIN_FILTER, GL_LINEAR);
        glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_MAG_FILTER, GL_LINEAR);
        glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_WRAP_S, GL_CLAMP_TO_EDGE);
        glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_WRAP_T, GL_CLAMP_TO_EDGE);
        glBindTexture(GL_TEXTURE_2D, 0);
        frame.width = width; frame.height = height; frame.generation = generation; frame.opacity = opacity;
    }

    Rml::TextureHandle LoadTexture(Rml::Vector2i& dimensions, const Rml::String& source) override {
        if (source.find("fcae://sponsor/background") != Rml::String::npos ||
            source.find("fcae://sponsor/foreground") != Rml::String::npos) {
            const int slot = source.find("fcae://sponsor/background") != Rml::String::npos ? 1 : 0;
            SponsorTexture& frame = sponsor[slot];
            if (!frame.texture) {
                const uint8_t transparent[4] = {0, 0, 0, 0};
                SponsorFrame(slot, transparent, 1, 1, 0, 100);
            }
            dimensions = {frame.width, frame.height};
            return (Rml::TextureHandle)(uintptr_t)frame.texture;
        }

        fcae_rml_assets::Image image;
        if (fcae_rml_assets::load(source, image)) {
            dimensions = {image.width, image.height};
            return UploadImageTexture(Rml::Span<const Rml::byte>(image.pixels.data(), image.pixels.size()), dimensions);
        }
        // Invalid dynamic assets must not fall through to filesystem lookup.
        if (source.find("fcae://") != Rml::String::npos ||
            (source.size()>=12 && source.compare(source.size()-12,12,"mountain.png")==0)) return 0;

        // Documents reference their images relative to the executable, which is
        // also where RmlUi resolved the font paths. Reading them here keeps the
        // dependency to the C standard library.
        std::FILE* file = std::fopen(source.c_str(), "rb");
        if (!file && !directory.empty() && source[0] != '/') {
            file = std::fopen((directory + "/" + source).c_str(), "rb");
        }
        if (!file) {
            std::fprintf(stderr, "fcae_rmlui: cannot open texture %s\n", source.c_str());
            return 0;
        }
        std::fseek(file, 0, SEEK_END);
        const long size = std::ftell(file);
        std::fseek(file, 0, SEEK_SET);
        std::vector<unsigned char> bytes((size_t)(size > 0 ? size : 0));
        const size_t read = bytes.empty() ? 0 : std::fread(bytes.data(), 1, bytes.size(), file);
        std::fclose(file);
        if (!read) return 0;

        // PNG/JPEG decoding belongs to the image backend, not here; the pages
        // ship no raster images (the background is a gradient), so a texture
        // that is not there is reported once and drawn as nothing.
        std::fprintf(stderr, "fcae_rmlui: image decoding is not compiled in (%s)\n", source.c_str());
        return 0;
    }

    // Artwork and generated radial assets: full mip chain + trilinear filtering
    // so the 1536x1024 wallpaper is smooth when a window shrinks below it, and
    // stays crisp with a linear magnification filter above it. The font atlas
    // deliberately skips this (GenerateTexture below): mip-filtering an atlas
    // bleeds each glyph's ink across its cell.
    Rml::TextureHandle UploadImageTexture(Rml::Span<const Rml::byte> source, Rml::Vector2i dimensions) {
        if (source.empty() || dimensions.x <= 0 || dimensions.y <= 0) return 0;

        GLuint id = 0;
        glGenTextures(1, &id);
        glBindTexture(GL_TEXTURE_2D, id);
        glPixelStorei(GL_UNPACK_ALIGNMENT, 1);
        glTexImage2D(GL_TEXTURE_2D, 0, GL_RGBA, dimensions.x, dimensions.y, 0,
                     GL_RGBA, GL_UNSIGNED_BYTE, source.data());
        glGenerateMipmap(GL_TEXTURE_2D);
        glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_MIN_FILTER, GL_LINEAR_MIPMAP_LINEAR);
        glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_MAG_FILTER, GL_LINEAR);
        glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_WRAP_S, GL_CLAMP_TO_EDGE);
        glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_WRAP_T, GL_CLAMP_TO_EDGE);
        glBindTexture(GL_TEXTURE_2D, 0);
        return (Rml::TextureHandle)(uintptr_t)id;
    }

    Rml::TextureHandle GenerateTexture(Rml::Span<const Rml::byte> source, Rml::Vector2i dimensions) override {
        if (source.empty() || dimensions.x <= 0 || dimensions.y <= 0) return 0;

        GLuint id = 0;
        glGenTextures(1, &id);
        glBindTexture(GL_TEXTURE_2D, id);
        glTexImage2D(GL_TEXTURE_2D, 0, GL_RGBA, dimensions.x, dimensions.y, 0,
                     GL_RGBA, GL_UNSIGNED_BYTE, source.data());
        // Plain bilinear, no mip chain: GenerateTexture serves RmlUi's font
        // atlas as well as the page artwork, and mip-filtering an atlas bleeds
        // each glyph's ink across its cell -- at a 0.4 blend that is a grey
        // block behind every letter. A 2x downscale of the disc reads smooth
        // under bilinear anyway; the chain belongs to the headless host, which
        // knows which textures are artwork.
        glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_MIN_FILTER, GL_LINEAR);
        glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_MAG_FILTER, GL_LINEAR);
        glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_WRAP_S, GL_CLAMP_TO_EDGE);
        glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_WRAP_T, GL_CLAMP_TO_EDGE);
        glBindTexture(GL_TEXTURE_2D, 0);
        return (Rml::TextureHandle)(uintptr_t)id;
    }

    void ReleaseTexture(Rml::TextureHandle handle) override {
        GLuint id = (GLuint)(uintptr_t)handle;
        for (auto& frame : sponsor) {
            if (id && frame.texture == id) { frame = {}; break; }
        }
        if (id) glDeleteTextures(1, &id);
    }

    void EnableScissorRegion(bool enable) override {
        // Kept on for the whole frame; "disabled" widens the region instead of
        // turning the test off, so geometry can never escape the window.
        if (enable) {
            glEnable(GL_SCISSOR_TEST);
        } else {
            glDisable(GL_SCISSOR_TEST);
        }
    }

    void SetScissorRegion(Rml::Rectanglei region) override {
        // RmlUi works in a top-left origin; GL scissors from the bottom-left.
        const int y = viewport_height - region.Top() - region.Height();
        glScissor((int)(region.Left() * pixel_scale), (int)(y * pixel_scale),
                  (int)(region.Width() * pixel_scale), (int)(region.Height() * pixel_scale));
    }

    std::string directory;

private:
    struct SponsorTexture { GLuint texture = 0; int width = 0, height = 0; uint64_t generation = 0; uint8_t opacity = 0; };
    SponsorTexture sponsor[2];
    GLuint program = 0;
    GLuint white_texture = 0;
    GLint u_translation = -1;
    GLint u_transform = -1;
    GLint u_texture = -1;
    int viewport_width = 0;
    int viewport_height = 0;

    enum class ProgramId { None, Element, Fullscreen, Blur };
    ProgramId active_program = ProgramId::None;

    // Layer stack: window-sized colour targets that share one stencil
    // renderbuffer, plus a postprocess pair the blur ping-pongs between.
    // `fbo`/`color` are the single-sample resolve target the compositor and the
    // shadow callback read; `draw`/`msaa_color` are what RmlUi draws into when
    // the driver supports multisampled renderbuffers. `dirty` says the draw
    // target holds pixels the resolve target has not yet.
    struct LayerTarget {
        GLuint fbo = 0;
        GLuint color = 0;
        GLuint draw = 0;
        GLuint msaa_color = 0;
        bool dirty = false;
    };
    std::vector<LayerTarget> layer_targets;
    std::vector<LayerTarget> post_targets;
    GLuint shared_stencil = 0;
    // Single-sample sibling of the above: the resolve target carries it so a
    // driver without multisampled renderbuffers still has a stencil to clip
    // against instead of drawing masks into nothing.
    GLuint shared_stencil_ss = 0;
    // Whichever of the two each layer target gets, decided when the stack is
    // built: the multisampled one for the draw target, the single-sample one
    // for the resolve target (and for the fallback when a driver has no
    // multisampled renderbuffers).
    GLuint layer_draw_stencil = 0;
    GLuint layer_resolve_stencil = 0;
    int framebuffer_width = 0;
    int framebuffer_height = 0;
    int layers_size = 0;
    int host_viewport[4] = {0, 0, 0, 0};

    GLuint fs_program = 0;
    GLuint blur_program = 0;
    GLuint fs_vao = 0;
    GLuint fs_vbo = 0;
    GLuint fs_ibo = 0;
    GLint u_fs_src = -1;
    GLint u_blur_src = -1;
    GLint u_blur_step = -1;
    GLint u_blur_sigma = -1;
    GLint u_blur_radius = -1;

    static bool CompilePass(GLuint program_id, const char* vertex_source, const char* fragment_source,
                            const char* what) {
        GLuint vs = Compile(GL_VERTEX_SHADER, vertex_source, what);
        GLuint fs = Compile(GL_FRAGMENT_SHADER, fragment_source, what);
        if (!vs || !fs) {
            if (vs) glDeleteShader(vs);
            if (fs) glDeleteShader(fs);
            return false;
        }
        glAttachShader(program_id, vs);
        glAttachShader(program_id, fs);
        glLinkProgram(program_id);
        glDeleteShader(vs);
        glDeleteShader(fs);
        GLint ok = 0;
        glGetProgramiv(program_id, GL_LINK_STATUS, &ok);
        if (!ok) {
            char log[1024];
            GLsizei length = 0;
            glGetProgramInfoLog(program_id, sizeof(log), &length, log);
            std::fprintf(stderr, "fcae_rmlui: %s link: %.*s\n", what, (int)length, log);
            return false;
        }
        return true;
    }

    bool CompileFullscreenPasses() {
        fs_program = glCreateProgram();
        if (!CompilePass(fs_program, kFullscreenVs, kFullscreenFs, "fullscreen")) return false;
        u_fs_src = glGetUniformLocation(fs_program, "u_src");

        blur_program = glCreateProgram();
        if (!CompilePass(blur_program, kFullscreenVs, kBlurFs, "blur")) return false;
        u_blur_src = glGetUniformLocation(blur_program, "u_src");
        u_blur_step = glGetUniformLocation(blur_program, "u_step");
        u_blur_sigma = glGetUniformLocation(blur_program, "u_sigma");
        u_blur_radius = glGetUniformLocation(blur_program, "u_radius");

        // One quad, drawn with either pass program: clip-space corners with
        // the matching texture coordinates.
        const float vertices[] = {
            -1.0f, -1.0f, 0.0f, 0.0f,
             1.0f, -1.0f, 1.0f, 0.0f,
             1.0f,  1.0f, 1.0f, 1.0f,
            -1.0f,  1.0f, 0.0f, 1.0f,
        };
        const int indices[] = {0, 1, 2, 0, 2, 3};
        glGenVertexArrays(1, &fs_vao);
        glGenBuffers(1, &fs_vbo);
        glGenBuffers(1, &fs_ibo);
        glBindVertexArray(fs_vao);
        glBindBuffer(GL_ARRAY_BUFFER, fs_vbo);
        glBufferData(GL_ARRAY_BUFFER, sizeof(vertices), vertices, GL_STATIC_DRAW);
        glEnableVertexAttribArray(0);
        glVertexAttribPointer(0, 2, GL_FLOAT, GL_FALSE, 4 * sizeof(float), (void*)0);
        glEnableVertexAttribArray(1);
        glVertexAttribPointer(1, 2, GL_FLOAT, GL_FALSE, 4 * sizeof(float), (void*)(2 * sizeof(float)));
        glBindBuffer(GL_ELEMENT_ARRAY_BUFFER, fs_ibo);
        glBufferData(GL_ELEMENT_ARRAY_BUFFER, sizeof(indices), indices, GL_STATIC_DRAW);
        glBindVertexArray(0);
        glBindBuffer(GL_ARRAY_BUFFER, 0);
        glBindBuffer(GL_ELEMENT_ARRAY_BUFFER, 0);
        return true;
    }

    static void DestroyLayerTarget(LayerTarget& target) {
        if (target.color) glDeleteTextures(1, &target.color);
        if (target.fbo) glDeleteFramebuffers(1, &target.fbo);
        if (target.draw) glDeleteFramebuffers(1, &target.draw);
        if (target.msaa_color) glDeleteRenderbuffers(1, &target.msaa_color);
        target = {};
    }

    void DestroyLayerTargets() {
        for (LayerTarget& target : layer_targets) DestroyLayerTarget(target);
        layer_targets.clear();
        for (LayerTarget& target : post_targets) DestroyLayerTarget(target);
        post_targets.clear();
        if (shared_stencil) glDeleteRenderbuffers(1, &shared_stencil);
        shared_stencil = 0;
        if (shared_stencil_ss) glDeleteRenderbuffers(1, &shared_stencil_ss);
        shared_stencil_ss = 0;
        layers_size = 0;
    }

    static bool CreateLayerTarget(LayerTarget& target, int width, int height, GLuint draw_stencil,
                                  GLuint resolve_stencil, bool multisample = true) {
        glGenTextures(1, &target.color);
        glBindTexture(GL_TEXTURE_2D, target.color);
        glTexImage2D(GL_TEXTURE_2D, 0, GL_RGBA8, width, height, 0, GL_RGBA, GL_UNSIGNED_BYTE, nullptr);
        glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_MIN_FILTER, GL_LINEAR);
        glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_MAG_FILTER, GL_LINEAR);
        glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_WRAP_S, GL_CLAMP_TO_EDGE);
        glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_WRAP_T, GL_CLAMP_TO_EDGE);
        glGenFramebuffers(1, &target.fbo);
        glBindFramebuffer(GL_FRAMEBUFFER, target.fbo);
        glFramebufferTexture2D(GL_FRAMEBUFFER, GL_COLOR_ATTACHMENT0, GL_TEXTURE_2D, target.color, 0);
        // The resolve target carries the single-sample stencil: clip masks are
        // scratch and never composited, but the fallback path draws into this
        // target and needs somewhere to write them.
        if (resolve_stencil) {
            glFramebufferRenderbuffer(GL_FRAMEBUFFER, GL_DEPTH_STENCIL_ATTACHMENT, GL_RENDERBUFFER,
                                      resolve_stencil);
        }
        const bool complete = glCheckFramebufferStatus(GL_FRAMEBUFFER) == GL_FRAMEBUFFER_COMPLETE;
        if (!complete) {
            std::fprintf(stderr, "fcae_rmlui: layer framebuffer incomplete\n");
            DestroyLayerTarget(target);
            glBindFramebuffer(GL_FRAMEBUFFER, 0);
            return false;
        }

#if FCAE_RMLUI_MSAA > 0
        // The postprocess pair only ever reads and writes resolved textures, so
        // it never needs a multisampled target of its own.
        if (multisample) {
            glGenRenderbuffers(1, &target.msaa_color);
            glBindRenderbuffer(GL_RENDERBUFFER, target.msaa_color);
            glRenderbufferStorageMultisample(GL_RENDERBUFFER, FCAE_RMLUI_MSAA, GL_RGBA8, width, height);
            glGenFramebuffers(1, &target.draw);
            glBindFramebuffer(GL_FRAMEBUFFER, target.draw);
            glFramebufferRenderbuffer(GL_FRAMEBUFFER, GL_COLOR_ATTACHMENT0, GL_RENDERBUFFER,
                                      target.msaa_color);
            if (draw_stencil) {
                glFramebufferRenderbuffer(GL_FRAMEBUFFER, GL_DEPTH_STENCIL_ATTACHMENT, GL_RENDERBUFFER,
                                          draw_stencil);
            }
            if (glCheckFramebufferStatus(GL_FRAMEBUFFER) != GL_FRAMEBUFFER_COMPLETE) {
                // No multisampled renderbuffers on this driver: keep the aliased
                // single-sample path rather than losing the layer.
                std::fprintf(stderr, "fcae_rmlui: multisample layer incomplete, using single-sample\n");
                glDeleteFramebuffers(1, &target.draw);
                target.draw = 0;
                glDeleteRenderbuffers(1, &target.msaa_color);
                target.msaa_color = 0;
            }
        }
#endif
        glBindFramebuffer(GL_FRAMEBUFFER, 0);
        glBindRenderbuffer(GL_RENDERBUFFER, 0);
        return complete;
    }

    // Bind whatever this layer draws into, and remember that it now holds pixels
    // the resolve target has not seen.
    void BindLayerDraw(LayerTarget& target) {
        glBindFramebuffer(GL_FRAMEBUFFER, target.draw ? target.draw : target.fbo);
        glViewport(0, 0, framebuffer_width, framebuffer_height);
        target.dirty = true;
    }

    // Resolve a drawn layer into the texture the compositor and the shadow
    // callback read. Colour only: the stencil is clip-mask scratch and is never
    // composited. The scissor is off for the blit because a scissor region would
    // resolve only part of the layer.
    void ResolveLayer(LayerTarget& target) {
        if (!target.draw || !target.dirty)
            return;
        target.dirty = false;
        const GLboolean scissor_was_on = glIsEnabled(GL_SCISSOR_TEST);
        if (scissor_was_on)
            glDisable(GL_SCISSOR_TEST);
        glBindFramebuffer(GL_READ_FRAMEBUFFER, target.draw);
        glBindFramebuffer(GL_DRAW_FRAMEBUFFER, target.fbo);
        glBlitFramebuffer(0, 0, framebuffer_width, framebuffer_height,
                          0, 0, framebuffer_width, framebuffer_height,
                          GL_COLOR_BUFFER_BIT, GL_NEAREST);
        glBindFramebuffer(GL_FRAMEBUFFER, target.draw);
        if (scissor_was_on)
            glEnable(GL_SCISSOR_TEST);
    }

    bool EnsureLayerTargets() {
        if (framebuffer_width <= 0 || framebuffer_height <= 0) return false;
        if (layer_targets.empty()) {
            glGenRenderbuffers(1, &shared_stencil);
            glBindRenderbuffer(GL_RENDERBUFFER, shared_stencil);
#if FCAE_RMLUI_MSAA > 0
            // One stencil for the whole stack, as before, but multisampled so it
            // can sit beside the multisampled colour buffers.
            glRenderbufferStorageMultisample(GL_RENDERBUFFER, FCAE_RMLUI_MSAA, GL_DEPTH24_STENCIL8,
                                             framebuffer_width, framebuffer_height);
            glGenRenderbuffers(1, &shared_stencil_ss);
            glBindRenderbuffer(GL_RENDERBUFFER, shared_stencil_ss);
            glRenderbufferStorage(GL_RENDERBUFFER, GL_DEPTH24_STENCIL8, framebuffer_width,
                                  framebuffer_height);
#else
            glRenderbufferStorage(GL_RENDERBUFFER, GL_DEPTH24_STENCIL8, framebuffer_width,
                                  framebuffer_height);
#endif
            glBindRenderbuffer(GL_RENDERBUFFER, 0);
#if FCAE_RMLUI_MSAA > 0
            layer_draw_stencil = shared_stencil;
            layer_resolve_stencil = shared_stencil_ss;
#else
            // Single-sample build: there is no draw target, so the one stencil
            // rides on the target RmlUi draws into, exactly as before.
            layer_draw_stencil = 0;
            layer_resolve_stencil = shared_stencil;
#endif
            // All or nothing: a half-built stack must not look initialized on
            // the next call, or composites would index targets that were never
            // created.
            if (!CreateLayerTarget(layer_targets.emplace_back(), framebuffer_width, framebuffer_height,
                                   layer_draw_stencil, layer_resolve_stencil)) {
                DestroyLayerTargets();
                return false;
            }
            for (int i = 0; i < 2; ++i) {
                if (!CreateLayerTarget(post_targets.emplace_back(), framebuffer_width, framebuffer_height,
                                       0, 0, false)) {
                    DestroyLayerTargets();
                    return false;
                }
            }
        }
        return true;
    }

    void DrawFullscreen(GLuint texture, GLuint pass_program) {
        if (!pass_program || !fs_vao) return;
        if (active_program != (pass_program == blur_program ? ProgramId::Blur : ProgramId::Fullscreen)) {
            glUseProgram(pass_program);
            active_program = pass_program == blur_program ? ProgramId::Blur : ProgramId::Fullscreen;
        }
        glActiveTexture(GL_TEXTURE0);
        glBindTexture(GL_TEXTURE_2D, texture);
        glUniform1i(pass_program == blur_program ? u_blur_src : u_fs_src, 0);
        glBindVertexArray(fs_vao);
        glDrawElements(GL_TRIANGLES, 6, GL_UNSIGNED_INT, nullptr);
        glBindVertexArray(0);
    }

    // Two separable passes over the postprocess pair: horizontal into the
    // second target, vertical back into the first. Blend and the clip mask
    // are off for the duration; the scissor, if RmlUi has one, limits the
    // writes of both passes.
    void BlurPostprocess(float sigma, const GLint scissor_box[4], bool scissor_on) {
        if (sigma < 0.5f) return;
        int radius = (int)std::ceil(3.0f * sigma);
        if (radius > 64) radius = 64;
        if (radius < 1) radius = 1;

        const GLboolean blend_was_on = glIsEnabled(GL_BLEND);
        glDisable(GL_BLEND);
        if (scissor_on) {
            glEnable(GL_SCISSOR_TEST);
            glScissor(scissor_box[0], scissor_box[1], scissor_box[2], scissor_box[3]);
        }
        glUseProgram(blur_program);
        active_program = ProgramId::Blur;
        glUniform1f(u_blur_sigma, sigma);
        glUniform1i(u_blur_radius, radius);
        glBindVertexArray(fs_vao);
        glBindBuffer(GL_ELEMENT_ARRAY_BUFFER, fs_ibo);

        glBindFramebuffer(GL_FRAMEBUFFER, post_targets[1].fbo);
        glViewport(0, 0, framebuffer_width, framebuffer_height);
        glUniform2f(u_blur_step, 1.0f / (float)framebuffer_width, 0.0f);
        glActiveTexture(GL_TEXTURE0);
        glBindTexture(GL_TEXTURE_2D, post_targets[0].color);
        glUniform1i(u_blur_src, 0);
        glDrawElements(GL_TRIANGLES, 6, GL_UNSIGNED_INT, nullptr);

        glBindFramebuffer(GL_FRAMEBUFFER, post_targets[0].fbo);
        glUniform2f(u_blur_step, 0.0f, 1.0f / (float)framebuffer_height);
        glBindTexture(GL_TEXTURE_2D, post_targets[1].color);
        glDrawElements(GL_TRIANGLES, 6, GL_UNSIGNED_INT, nullptr);

        glBindVertexArray(0);
        if (blend_was_on == GL_TRUE) glEnable(GL_BLEND);
    }

public:
    float pixel_scale = 1.0f;
private:

    // The transform of the element being drawn, as the render interface last
    // reported it, and the projection it is composed with. Both are the same
    // pair the reference backend keeps.
    Rml::Matrix4f projection;
    const Rml::Matrix4f* current_transform = nullptr;
    const Rml::Matrix4f* last_submitted = nullptr;
    bool transform_dirty = true;
};

RendererGL g_renderer;

} // namespace

namespace fcae_rmlui {

bool RendererInitialise(int width, int height) {
    if (!g_renderer.Initialise()) return false;
    g_renderer.SetViewport(width, height);
    return true;
}

void RendererShutdown() { g_renderer.Shutdown(); }

void RendererBeginFrame(int width, int height) {
    g_renderer.SetViewport(width, height);
    g_renderer.BeginFrame(width, height);
}

void RendererEndFrame() { g_renderer.EndFrame(); }

void RendererSetPixelScale(float scale) { g_renderer.pixel_scale = scale > 0.0f ? scale : 1.0f; }

void RendererSponsorFrame(int slot, const uint8_t* rgba, int width, int height, uint64_t generation, uint8_t opacity) {
    g_renderer.SponsorFrame(slot, rgba, width, height, generation, opacity);
}

Rml::RenderInterface* Renderer() { return &g_renderer; }

} // namespace fcae_rmlui

#endif // FCAE_RMLUI_GL
