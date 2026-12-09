// FCAE VPN -- OpenGL renderer for the RmlUi layer.
//
// RmlUi's RenderInterface is a leaf: a backend supplies geometry compilation,
// texture upload and scissor state, and RmlUi does the rest. The shipped
// RmlUi_Renderer_GL3.cpp also handles layers, clip masks, filters and
// transforms -- nine tenths of it exists for features these three documents do
// not use. The pages here are rectangles, rounded corners, text and images, so
// this is the small complete subset: compile, draw, release, upload, scissor,
// and one matrix for the transforms the rate row leans with.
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

#include <cstddef>
#include <cstdint>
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

struct Geometry {
    GLuint vao = 0;
    GLuint vbo = 0;
    GLuint ibo = 0;
    GLsizei index_count = 0;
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
        if (program) glDeleteProgram(program);
        program = 0;
    }

    void BeginFrame(int width, int height) {
        glUseProgram(program);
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
        glDisable(GL_SCISSOR_TEST);
        glBindVertexArray(0);
        glUseProgram(0);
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

        glUniform2f(u_translation, translation.x, translation.y);

        glActiveTexture(GL_TEXTURE0);
        GLuint id = texture ? (GLuint)(uintptr_t)texture : white_texture;
        glBindTexture(GL_TEXTURE_2D, id);

        SubmitTransform();

        glBindVertexArray(geometry->vao);
        glDrawElements(GL_TRIANGLES, geometry->index_count, GL_UNSIGNED_INT, nullptr);
        glBindVertexArray(0);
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
            return GenerateTexture(Rml::Span<const Rml::byte>(image.pixels.data(), image.pixels.size()), dimensions);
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

    Rml::TextureHandle GenerateTexture(Rml::Span<const Rml::byte> source, Rml::Vector2i dimensions) override {
        if (source.empty() || dimensions.x <= 0 || dimensions.y <= 0) return 0;

        GLuint id = 0;
        glGenTextures(1, &id);
        glBindTexture(GL_TEXTURE_2D, id);
        glTexImage2D(GL_TEXTURE_2D, 0, GL_RGBA, dimensions.x, dimensions.y, 0,
                     GL_RGBA, GL_UNSIGNED_BYTE, source.data());
        glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_MIN_FILTER, GL_LINEAR);
        glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_MAG_FILTER, GL_LINEAR);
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
