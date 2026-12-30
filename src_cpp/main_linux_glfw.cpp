#include "ui_style.h"
#include "ui_frame_pacing.h"
#include "imgui_internal.h"
#include <cstdio>
#include <cstdlib>
#include <cstddef>
#include <cerrno>
#include <atomic>
#include <thread>
#include <chrono>

#define GL_GLEXT_PROTOTYPES 1
#include <GLFW/glfw3.h>

// X11 dark title bar support
#ifdef __linux__
#define GLFW_EXPOSE_NATIVE_X11
#include <GLFW/glfw3native.h>
#include <X11/Xlib.h>
#include <X11/Xatom.h>
// One running copy: instance_hand_over()
#include <sys/socket.h>
#include <sys/time.h>
#include <sys/un.h>
#include <unistd.h>
#endif

#include "imgui.h"
#if defined(FCAE_HAVE_FREETYPE)
#include "imgui_freetype.h"
#endif
#include "imgui_impl_glfw.h"
#include "imgui_impl_opengl3.h"

#include "ui_render.h"
#include "fcae_ui_layer.h"
#if FCAE_RMLUI_COMPILED
#include <RmlUi/Core/Context.h>
#include "RmlUi_Platform_GLFW.h"
#endif
#include "ui_font.h"

// Window / taskbar icon, embedded so it is right even when the app runs
// straight from the extracted archive.
#include "fcae_logo.h"
#include "icon_data.h"

#include <dlfcn.h>
#include <unordered_map>
#include <filesystem>
#include "app_icon_hints.h"
static std::unordered_map<std::string,GLuint> app_icon_textures;
static void release_app_icons(){for(const auto& entry:app_icon_textures)if(entry.second)glDeleteTextures(1,&entry.second);app_icon_textures.clear();}
// The window a document's copy goes out through; see the RmlUi startup below.
static GLFWwindow* g_clipboard_window = nullptr;
#if FCAE_RMLUI_COMPILED
// GLFW reports window coordinates in screen points and framebuffer coordinates
// in physical pixels. Keep both the context dimensions and the dp ratio in the
// same physical-pixel model; the cursor helper below already does this for input.
static void sync_rml_geometry(GLFWwindow* window) {
    auto* context=fcae_rmlui::Context();
    if(!context) return;
    int window_w=0,window_h=0,framebuffer_w=0,framebuffer_h=0;
    glfwGetWindowSize(window,&window_w,&window_h);
    glfwGetFramebufferSize(window,&framebuffer_w,&framebuffer_h);
    if(framebuffer_w<=0 || framebuffer_h<=0) return;
    const float scale=window_w>0 ? (float)framebuffer_w/(float)window_w : 1.0f;
    context->SetDensityIndependentPixelRatio(scale);
    context->SetDimensions({framebuffer_w,framebuffer_h});
}

static int rml_modifiers(GLFWwindow* w) {
    int mods = 0;
    if (glfwGetKey(w, GLFW_KEY_LEFT_SHIFT) == GLFW_PRESS || glfwGetKey(w, GLFW_KEY_RIGHT_SHIFT) == GLFW_PRESS) mods |= GLFW_MOD_SHIFT;
    if (glfwGetKey(w, GLFW_KEY_LEFT_CONTROL) == GLFW_PRESS || glfwGetKey(w, GLFW_KEY_RIGHT_CONTROL) == GLFW_PRESS) mods |= GLFW_MOD_CONTROL;
    if (glfwGetKey(w, GLFW_KEY_LEFT_ALT) == GLFW_PRESS || glfwGetKey(w, GLFW_KEY_RIGHT_ALT) == GLFW_PRESS) mods |= GLFW_MOD_ALT;
    if (glfwGetKey(w, GLFW_KEY_LEFT_SUPER) == GLFW_PRESS || glfwGetKey(w, GLFW_KEY_RIGHT_SUPER) == GLFW_PRESS) mods |= GLFW_MOD_SUPER;
    return mods;
}
// Installed before the ImGui backend, which chains these callbacks. Events are
// delivered only to the active RmlUi context, never to a destroyed document.
static void install_rml_input(GLFWwindow* window) {
    glfwSetCursorPosCallback(window, [](GLFWwindow* w, double x, double y) {
        if (!fcae_ui_layer::UsingRmlUi()) return;
        int ww = 0, wh = 0; glfwGetWindowSize(w, &ww, &wh);
        if (ww > 0 && wh > 0) RmlGLFW::ProcessCursorPosCallback(fcae_rmlui::Context(), w, x, y, rml_modifiers(w));
        ui_request_redraw();
    });
    glfwSetCursorEnterCallback(window, [](GLFWwindow*, int entered) {
        if (fcae_ui_layer::UsingRmlUi()) { RmlGLFW::ProcessCursorEnterCallback(fcae_rmlui::Context(), entered); ui_request_redraw(); }
    });
    glfwSetMouseButtonCallback(window, [](GLFWwindow*, int button, int action, int mods) {
        if (fcae_ui_layer::UsingRmlUi()) { RmlGLFW::ProcessMouseButtonCallback(fcae_rmlui::Context(), button, action, mods); ui_request_redraw(); }
    });
    glfwSetScrollCallback(window, [](GLFWwindow* w, double, double y) {
        if (fcae_ui_layer::UsingRmlUi()) {
            const int mods = rml_modifiers(w);
            // Shift with the wheel is the sideways wheel, as it is on the Dear
            // ImGui page. The RmlUi helper forwards only the vertical one, and
            // a log line wider than its panel is reached sideways.
            // RmlUi scrolls right for a positive x delta; Shift+wheel-up is
            // positive y from GLFW and must scroll left, matching ImGui's
            // axis swap, so negate it as the vertical helper does.
            if (mods & GLFW_MOD_SHIFT)
                fcae_rmlui::Context()->ProcessMouseWheel(Rml::Vector2f(-(float)y, 0.0f), RmlGLFW::ConvertKeyModifiers(mods));
            else
                RmlGLFW::ProcessScrollCallback(fcae_rmlui::Context(), y, mods);
            ui_request_redraw();
        }
    });
    glfwSetKeyCallback(window, [](GLFWwindow*, int key, int, int action, int mods) {
        if (fcae_ui_layer::UsingRmlUi()) { RmlGLFW::ProcessKeyCallback(fcae_rmlui::Context(), key, action, mods); ui_request_redraw(); }
    });
    glfwSetCharCallback(window, [](GLFWwindow*, unsigned int character) {
        if (fcae_ui_layer::UsingRmlUi()) { RmlGLFW::ProcessCharCallback(fcae_rmlui::Context(), character); ui_request_redraw(); }
    });
#ifdef GLFW_VERSION_3_3
    glfwSetWindowContentScaleCallback(window, [](GLFWwindow* w, float, float) {
        if (fcae_ui_layer::UsingRmlUi()) { sync_rml_geometry(w); ui_request_redraw(); }
    });
#endif
}
#endif

ImTextureID app_routing_icon(const std::string& executable) {
    auto found=app_icon_textures.find(executable);if(found!=app_icon_textures.end())return (ImTextureID)(intptr_t)found->second;
    if(app_icon_textures.size()>=512)return ImTextureID{};
    static void* gtk=dlopen("libgtk-3.so.0",RTLD_LAZY|RTLD_LOCAL);
    if(!gtk)return ImTextureID{};
    using Init=int(*)(int*,char***);using Theme=void*(*)();using Load=void*(*)(void*,const char*,int,int,void**);
    using File=void*(*)(const char*,int,int,int,void**);using Int=int(*)(void*);using Pixels=unsigned char*(*)(void*);using Unref=void(*)(void*);
    static auto init=(Init)dlsym(gtk,"gtk_init_check");static auto theme=(Theme)dlsym(gtk,"gtk_icon_theme_get_default");static auto load=(Load)dlsym(gtk,"gtk_icon_theme_load_icon");
    static auto file=(File)dlsym(gtk,"gdk_pixbuf_new_from_file_at_scale");static auto width=(Int)dlsym(gtk,"gdk_pixbuf_get_width");static auto height=(Int)dlsym(gtk,"gdk_pixbuf_get_height");
    static auto stride=(Int)dlsym(gtk,"gdk_pixbuf_get_rowstride");static auto channels=(Int)dlsym(gtk,"gdk_pixbuf_get_n_channels");static auto pixels=(Pixels)dlsym(gtk,"gdk_pixbuf_get_pixels");static auto unref=(Unref)dlsym(gtk,"g_object_unref");
    static bool ready=[&]{
        auto disable_locale=(void(*)())dlsym(gtk,"gtk_disable_setlocale");if(disable_locale)disable_locale();
        return init&&theme&&load&&file&&width&&height&&stride&&channels&&pixels&&unref&&init(nullptr,nullptr);
    }();
    if(!ready)return ImTextureID{};
    std::string name=AppIconHints::get(executable);if(name.empty())name=std::filesystem::path(executable).filename().string();
    void* bitmap=!name.empty()&&name[0]=='/'?file(name.c_str(),48,48,1,nullptr):load(theme(),name.c_str(),48,0,nullptr);
    GLuint texture=0;
    if(bitmap){
        int w=width(bitmap),h=height(bitmap),row=stride(bitmap),n=channels(bitmap);auto data=pixels(bitmap);
        if(w>0&&h>0&&w<=256&&h<=256&&(n==3||n==4)&&row>=w*n&&data){
            std::vector<unsigned char> rgba(w*h*4);
            for(int y=0;y<h;++y)for(int x=0;x<w;++x){auto src=data+y*row+x*n;auto dst=rgba.data()+(y*w+x)*4;dst[0]=src[0];dst[1]=src[1];dst[2]=src[2];dst[3]=n==4?src[3]:255;}
            glGenTextures(1,&texture);glBindTexture(GL_TEXTURE_2D,texture);glTexParameteri(GL_TEXTURE_2D,GL_TEXTURE_MIN_FILTER,GL_LINEAR);glTexParameteri(GL_TEXTURE_2D,GL_TEXTURE_MAG_FILTER,GL_LINEAR);
            glPixelStorei(GL_UNPACK_ALIGNMENT,1);glTexImage2D(GL_TEXTURE_2D,0,GL_RGBA8,w,h,0,GL_RGBA,GL_UNSIGNED_BYTE,rgba.data());
        }
        unref(bitmap);
    }
    app_icon_textures.emplace(executable,texture);return (ImTextureID)(intptr_t)texture;
}

static GLuint sponsor_textures[kUiTextureSlotCount] = {};
static uint64_t sponsor_loaded[kUiTextureSlotCount] = {};
static int sponsor_width[kUiTextureSlotCount] = {};
static int sponsor_height[kUiTextureSlotCount] = {};

static void release_cached_visuals() {
    release_app_icons();
    for (int i = 0; i < kUiTextureSlotCount; ++i) {
        if (sponsor_textures[i]) glDeleteTextures(1, &sponsor_textures[i]);
        sponsor_textures[i] = 0;
        sponsor_loaded[i] = 0;
        sponsor_width[i] = sponsor_height[i] = 0;
    }
    // The mark is a named object like the rest, so it goes with them: a name
    // kept across a context that is recreated names nothing until the next
    // texture the driver creates lands on it.
    ui_logo_texture_release();
}

// The app's mark, as one GL texture, created on first use.
static GLuint g_logo_texture = 0;

ImTextureID ui_logo_texture() {
    if (!g_logo_texture) {
        glGenTextures(1, &g_logo_texture);
        glBindTexture(GL_TEXTURE_2D, g_logo_texture);
        glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_MIN_FILTER, GL_LINEAR);
        glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_MAG_FILTER, GL_LINEAR);
        glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_WRAP_S, GL_CLAMP_TO_EDGE);
        glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_WRAP_T, GL_CLAMP_TO_EDGE);
        glPixelStorei(GL_UNPACK_ALIGNMENT, 1);
        glTexImage2D(GL_TEXTURE_2D, 0, GL_RGBA8, fcae_logo::kSize, fcae_logo::kSize, 0,
                     GL_RGBA, GL_UNSIGNED_BYTE, fcae_logo::kRgba);
    }
    return (ImTextureID)(intptr_t)g_logo_texture;
}

void ui_logo_texture_release() {
    if (g_logo_texture) glDeleteTextures(1, &g_logo_texture);
    g_logo_texture = 0;
}

// A mouse drags sliders by itself; there is no touch adapter to tell.
void ui_touch_horizontal_drag_item() {}

ImTextureID sponsor_texture_update(const uint8_t* rgba, int width, int height, uint64_t generation, int slot) {
    const int index = slot >= 0 && slot < kUiTextureSlotCount ? slot : 0;
    GLuint& texture = sponsor_textures[index];
    if (!rgba || width <= 0 || height <= 0) return (ImTextureID)0;
    if (!texture) {
        glGenTextures(1, &texture);
        glBindTexture(GL_TEXTURE_2D, texture);
        glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_MIN_FILTER, GL_LINEAR);
        glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_MAG_FILTER, GL_LINEAR);
        glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_WRAP_S, GL_CLAMP_TO_EDGE);
        glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_WRAP_T, GL_CLAMP_TO_EDGE);
    } else {
        glBindTexture(GL_TEXTURE_2D, texture);
    }
    if (sponsor_loaded[index] != generation) {
        glPixelStorei(GL_UNPACK_ALIGNMENT, 1);
        if (sponsor_width[index] != width || sponsor_height[index] != height) {
            glTexImage2D(GL_TEXTURE_2D, 0, GL_RGBA8, width, height, 0, GL_RGBA,
                         GL_UNSIGNED_BYTE, rgba);
            sponsor_width[index] = width;
            sponsor_height[index] = height;
        } else {
            // Keep the GPU allocation and upload only the changed frame.
            glTexSubImage2D(GL_TEXTURE_2D, 0, 0, 0, width, height, GL_RGBA,
                            GL_UNSIGNED_BYTE, rgba);
        }
        sponsor_loaded[index] = generation;
    }
    return (ImTextureID)(intptr_t)texture;
}

// Minimized, or unmapped by the window manager on another workspace.
static bool window_hidden(GLFWwindow* window) {
    return glfwGetWindowAttrib(window, GLFW_ICONIFIED) == GLFW_TRUE
        || glfwGetWindowAttrib(window, GLFW_VISIBLE) == GLFW_FALSE;
}

#ifdef __linux__
// One running copy per user. A later launch asks the copy that is already
// running to come forward and exits, instead of starting a second engine on
// the same settings, ports and TUN device. The name lives in the abstract
// socket namespace: nothing is left on disk, and the kernel frees it the
// moment the process is gone, however it ended.
static int g_instance_socket = -1;
static std::thread* g_instance_thread = nullptr;
static std::atomic<bool> g_instance_serving{false};
static std::atomic<bool> g_instance_show{false};

// File permissions do not guard an abstract name, so each end checks that the
// other one belongs to the same user.
static bool instance_peer_is_this_user(int fd) {
    ucred peer = {};
    socklen_t size = sizeof(peer);
    return getsockopt(fd, SOL_SOCKET, SO_PEERCRED, &peer, &size) == 0 && peer.uid == getuid();
}

static void instance_limit_waits(int fd) {
    const timeval second = {1, 0};
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &second, sizeof(second));
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &second, sizeof(second));
}

static void instance_serve() {
    for (;;) {
        const int peer = accept4(g_instance_socket, nullptr, nullptr, SOCK_CLOEXEC);
        if (peer < 0) {
            if (!g_instance_serving.load()) return; // instance_stop() shut the socket down.
            // Out of descriptors, for one: try again later instead of in a tight loop.
            if (errno != EINTR && errno != ECONNABORTED)
                std::this_thread::sleep_for(std::chrono::milliseconds(100));
            continue;
        }
        instance_limit_waits(peer);
        char request = 0;
        if (g_instance_serving.load() && instance_peer_is_this_user(peer)
                && recv(peer, &request, 1, 0) == 1 && request == 'S') {
            g_instance_show.store(true);
            ui_request_redraw(); // Ends the event loop's wait.
            send(peer, "K", 1, MSG_NOSIGNAL);
        }
        close(peer);
    }
}

// True when a running copy took the request, so this process has nothing left
// to do. False when this process is the one to run.
static bool instance_hand_over() {
    sockaddr_un name = {};
    name.sun_family = AF_UNIX;
    // sun_path[0] stays 0: that selects the abstract namespace.
    const int length = snprintf(name.sun_path + 1, sizeof(name.sun_path) - 1,
                                "fcae-vpn.ui.%lu", (unsigned long)getuid());
    const socklen_t size = (socklen_t)(offsetof(sockaddr_un, sun_path) + 1 + length);

    // A copy that is closing no longer answers, but keeps the name until it is
    // gone. Wait for that a few seconds, then start regardless.
    const auto give_up = std::chrono::steady_clock::now() + std::chrono::seconds(5);
    do {
        const int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
        if (fd < 0) return false;
        if (bind(fd, (const sockaddr*)&name, size) == 0) {
            if (listen(fd, 8) != 0) { close(fd); return false; }
            g_instance_socket = fd;
            g_instance_serving.store(true);
            // On the heap and not destroyed on an early exit, which must not
            // meet a joinable std::thread in a static destructor.
            try {
                g_instance_thread = new std::thread(instance_serve);
            } catch (...) {
                // Nobody to answer: give the name up, or later launches would
                // wait on it for nothing.
                g_instance_serving.store(false);
                g_instance_socket = -1;
                close(fd);
            }
            return false;
        }
        if (errno != EADDRINUSE) { close(fd); return false; }
        instance_limit_waits(fd);
        char answer = 0;
        const bool reached = connect(fd, (const sockaddr*)&name, size) == 0;
        const bool same_user = reached && instance_peer_is_this_user(fd);
        const bool taken = same_user && send(fd, "S", 1, MSG_NOSIGNAL) == 1
            && recv(fd, &answer, 1, 0) == 1 && answer == 'K';
        close(fd);
        if (taken) return true;
        if (reached && !same_user) return false; // Another user's process holds the name.
        std::this_thread::sleep_for(std::chrono::milliseconds(100));
    } while (std::chrono::steady_clock::now() < give_up);
    return false;
}

// Stop answering. The name stays taken until the process is gone, so a launch
// that arrives while the engine shuts down waits for the exit and starts
// normally, rather than be handed to a window that is about to close.
static void instance_stop() {
    if (!g_instance_thread) return;
    g_instance_serving.store(false);
    shutdown(g_instance_socket, SHUT_RDWR); // Ends the accept() the thread waits in.
    g_instance_thread->join();
    delete g_instance_thread;
    g_instance_thread = nullptr;
}

// Bring the window back to the user: out of the taskbar or from another
// workspace, in front of other windows, with the keyboard focus.
static void present_window(GLFWwindow* window) {
    if (Display* display = glfwGetX11Display()) {
        const Window handle = glfwGetX11Window(window);
        const Window root = DefaultRootWindow(display);
        const auto cardinal = [&](Window owner, const char* name, unsigned long& value) {
            Atom type = None;
            int format = 0;
            unsigned long count = 0, rest = 0;
            unsigned char* data = nullptr;
            if (XGetWindowProperty(display, owner, XInternAtom(display, name, False), 0, 1, False, XA_CARDINAL,
                                   &type, &format, &count, &rest, &data) != Success || !data)
                return false;
            const bool found = type == XA_CARDINAL && format == 32 && count == 1;
            // Xlib hands 32-bit items over as longs, sign-extended.
            if (found) value = *reinterpret_cast<unsigned long*>(data) & 0xFFFFFFFFul;
            XFree(data);
            return found;
        };
        // The requests carry the X server's time, which a window manager
        // compares with the user's last action: without one, Mutter does not
        // fetch a window from another workspace. Appending nothing to a
        // property makes the server report its time (ICCCM 2.1).
        Time now = CurrentTime;
        struct Stamp { Window window; Atom property; } stamp = {handle, XInternAtom(display, "FCAE_TIME", False)};
        XChangeProperty(display, handle, stamp.property, XA_STRING, 8, PropModeAppend,
                        reinterpret_cast<const unsigned char*>(""), 0);
        XSync(display, False);
        XEvent stamped;
        if (XCheckIfEvent(display, &stamped, [](Display*, XEvent* event, XPointer wanted) -> Bool {
                const Stamp* stamp = reinterpret_cast<const Stamp*>(wanted);
                return event->type == PropertyNotify && event->xproperty.window == stamp->window
                    && event->xproperty.atom == stamp->property;
            }, reinterpret_cast<XPointer>(&stamp)))
            now = stamped.xproperty.time;
        const auto ask = [&](const char* request, Window subject, long value) {
            XEvent event = {};
            event.xclient.type = ClientMessage;
            event.xclient.window = subject;
            event.xclient.message_type = XInternAtom(display, request, False);
            event.xclient.format = 32;
            event.xclient.data.l[0] = value;
            event.xclient.data.l[1] = (long)now;
            XSendEvent(display, root, False, SubstructureNotifyMask | SubstructureRedirectMask, &event);
        };
        // What a taskbar sends (EWMH). glfwFocusWindow() below asks in the
        // application's name, and a window manager may only mark the taskbar
        // entry for that while the user works in another window, which is
        // where a second launch comes from. First the workspace: several
        // window managers will not activate a window that is on another one.
        // 0xFFFFFFFF means it is on all of them.
        unsigned long workspace = 0, current = 0;
        if (cardinal(handle, "_NET_WM_DESKTOP", workspace) && workspace != 0xFFFFFFFFul
                && cardinal(root, "_NET_CURRENT_DESKTOP", current) && workspace != current)
            ask("_NET_CURRENT_DESKTOP", root, (long)workspace);
        ask("_NET_ACTIVE_WINDOW", handle, 2); // 2: the request is the user's own.
        // Out of the taskbar, for a window manager that did not do that above.
        // Not glfwRestoreWindow(): that ends the maximised state of a window
        // that is shown, and GLFW 3.4 does not return from it while the window
        // manager keeps the window unmapped, as several do on another workspace.
        XMapWindow(display, handle);
    }
    glfwFocusWindow(window); // For a window manager without EWMH, and for Wayland.
}
#endif

static void glfw_error_callback(int error, const char* description) {
    fprintf(stderr, "GLFW Error %d: %s\n", error, description);
}

int main(int argc, char** argv) {
    (void)argc; (void)argv;

#ifdef __linux__
    // Before anything is created: a second launch must not flash a window.
    if (instance_hand_over()) {
        puts("FCAE VPN is already running; showing its window.");
        return 0;
    }
#endif
    glfwSetErrorCallback(glfw_error_callback);
    if (!glfwInit()) return 1;

    glfwWindowHint(GLFW_CONTEXT_VERSION_MAJOR, 3);
    glfwWindowHint(GLFW_CONTEXT_VERSION_MINOR, 3);
    glfwWindowHint(GLFW_OPENGL_PROFILE, GLFW_OPENGL_CORE_PROFILE);
    glfwWindowHint(GLFW_OPENGL_FORWARD_COMPAT, GLFW_TRUE);
    glfwWindowHint(GLFW_RESIZABLE, GLFW_TRUE);

    // Request dark window decorations (GNOME/KDE Wayland & X11 dark title bar)
#ifdef GLFW_WAYLAND_APP_ID
    glfwWindowHintString(GLFW_WAYLAND_APP_ID, "fcaevpn");
#endif

    // Stable WM class so desktop environments group the window correctly.
#ifdef GLFW_X11_CLASS_NAME
    glfwWindowHintString(GLFW_X11_CLASS_NAME, "fcaevpn");
#endif
#ifdef GLFW_X11_INSTANCE_NAME
    glfwWindowHintString(GLFW_X11_INSTANCE_NAME, "fcaevpn");
#endif

    // The designed size, in pixels: larger than the original 1024x700, which
    // was cramped once the settings pages and the log tail were both on screen.
    //
    // Not scaled by the desktop's content scale: scaling both the window and the
    // ImGui font applied the factor twice, so the window grew and the text
    // inside it grew again and the layout overflowed. Text size is the user's
    // ui_scale_percent instead, which leaves the frame alone.
    constexpr int kWindowWidth  = 1280;
    constexpr int kWindowHeight = 860;
    // The base font size, in pixels, and the size the ui_render.cpp layout is
    // designed against: about 1.7x the 13 px ImGui's embedded default face used
    // to give this UI. See the same constant in the Win32 host for why it is not
    // the full 2x.
    constexpr float kUiBaseFontSize = 22.0f;

    // Never open larger than the monitor can show; a window that starts
    // off-screen cannot be grabbed by the title bar.
    int window_w = kWindowWidth;
    int window_h = kWindowHeight;
    if (GLFWmonitor* primary = glfwGetPrimaryMonitor()) {
        int area_x = 0, area_y = 0, area_w = 0, area_h = 0;
        glfwGetMonitorWorkarea(primary, &area_x, &area_y, &area_w, &area_h);
        if (area_w > 480 && window_w > area_w - 40) window_w = area_w - 40;
        if (area_h > 360 && window_h > area_h - 80) window_h = area_h - 80;
    }

    GLFWwindow* window = glfwCreateWindow(window_w, window_h, "FCAE VPN", nullptr, nullptr);
    if (!window) {
        glfwTerminate();
        return 1;
    }
    glfwSetWindowSizeLimits(window, 480, 360, GLFW_DONT_CARE, GLFW_DONT_CARE);
    glfwSetFramebufferSizeCallback(window, [](GLFWwindow* w, int width, int height) {
#if FCAE_RMLUI_COMPILED
        (void)width; (void)height;
        if (fcae_ui_layer::UsingRmlUi()) sync_rml_geometry(w);
#else
        (void)w; (void)width; (void)height;
#endif
        ui_request_redraw();
    });
    glfwMakeContextCurrent(window);
    glfwSwapInterval(1);

    {
        GLFWimage icons[sizeof(FCAE_ICONS) / sizeof(FCAE_ICONS[0])];
        for (size_t i = 0; i < sizeof(icons) / sizeof(icons[0]); ++i) {
            icons[i].width  = FCAE_ICONS[i].width;
            icons[i].height = FCAE_ICONS[i].height;
            icons[i].pixels = const_cast<unsigned char*>(FCAE_ICONS[i].rgba);
        }
        glfwSetWindowIcon(window, (int)(sizeof(icons) / sizeof(icons[0])), icons);
    }

    // Set dark title bar on X11 via _GTK_THEME_VARIANT hint
    // This tells GNOME/XFCE/Cinnamon etc. to render the window frame in dark mode
    {
        Display* x11_dpy = glfwGetX11Display();
        if (x11_dpy) {
            GLFWwindow* win = glfwGetCurrentContext() ? window : nullptr;
            if (win) {
                Atom atom = XInternAtom(x11_dpy, "_GTK_THEME_VARIANT", False);
                if (atom != None) {
                    const char dark[] = "dark";
                    XChangeProperty(x11_dpy, glfwGetX11Window(window),
                                    atom, XA_STRING, 8, PropModeReplace,
                                    (unsigned char*)dark, (int)sizeof(dark) - 1);
                }
            }
        }
    }

    // Disable maximize (define constant if GLFW < 3.3 doesn't provide it)
#ifndef GLFW_MAXIMIZABLE
#define GLFW_MAXIMIZABLE 0x00020006
#endif
    glfwSetWindowAttrib(window, GLFW_MAXIMIZABLE, GLFW_FALSE);

    IMGUI_CHECKVERSION();
    ImGui::CreateContext();
    // FreeType replaces the default glyph rasteriser when the build found it.
    // Set before the font atlas is first built (the first frame does that), so
    // the loader is in place for the initial bake. Through public API only:
    // nothing defines IMGUI_ENABLE_FREETYPE, which would make the symbol a hard
    // link requirement on machines that do not have the library.
#if defined(FCAE_HAVE_FREETYPE)
    ImGui::GetIO().Fonts->SetFontLoader(ImGuiFreeType::GetFontLoader());
#endif
    // A base font at a readable size. Without this the atlas holds only ImGui's
    // embedded 13 px ProggyClean bitmap face, which is what made the UI read as
    // tiny, and a bitmap face cannot be enlarged without turning into mush.
    // The typeface itself is chosen in ui_font.h.
    {
        ImFontConfig font_cfg;
        font_cfg.SizePixels = kUiBaseFontSize;
        ui_add_fonts(font_cfg);
    }
    ImGuiIO& io = ImGui::GetIO();
    io.IniFilename = nullptr;
    io.ConfigFlags |= ImGuiConfigFlags_NavEnableKeyboard;

    ui_apply_style(kUiBaseFontSize);

    // Registered before the loop parks, so a redraw requested from a worker
    // thread can end the wait in glfwWaitEventsTimeout() immediately instead of
    // arriving as a late repaint after the idle timeout.
    ui_set_window_handle(window);

#if FCAE_RMLUI_COMPILED
    install_rml_input(window);
#endif
    ImGui_ImplGlfw_InitForOpenGL(window, true);
    // Set before the RmlUi layer starts, because a document can copy text on
    // its first frame. The Dear ImGui backend keeps the window to itself, so it
    // is held here for the one call that has to reach the platform's clipboard.
    g_clipboard_window = window;
    ImGui_ImplOpenGL3_Init("#version 330");

    ui_init();

#if FCAE_RMLUI_COMPILED
    fcae_rmlui::SetClipboardWriter([](const char* text) {
        if (g_clipboard_window) glfwSetClipboardString(g_clipboard_window, text ? text : "");
    });
    fcae_rmlui::SetClipboardReader([]() -> const char* {
        return g_clipboard_window ? glfwGetClipboardString(g_clipboard_window) : nullptr;
    });
    bool layer_initialised = false;
#endif

    // Paint only for input or changed UI content; block on events while idle.
    constexpr double min_frame_interval = UiFrame::interaction_interval;
    double last_frame_time = glfwGetTime() - min_frame_interval;
    constexpr double interaction_tail  = 0.7;
    double last_event_time = -1e9;
    bool hidden = false;
    bool sponsor_window_visible = false;

    while (!glfwWindowShouldClose(window) && g_app.running.load()) {
        hidden = window_hidden(window);
        const double t_before = glfwGetTime();
        bool interacting = (t_before - last_event_time) < interaction_tail;

        const double idle = (double)ui_sleep_ms() / 1000.0;
        const double timeout = hidden ? 1.0 : UiFrame::wait_seconds(t_before, last_frame_time,
            min_frame_interval, idle, true);
        if (timeout > 0.0) glfwWaitEventsTimeout(timeout);
        else glfwPollEvents();

        if (glfwWindowShouldClose(window)) break;
#ifdef __linux__
        if (g_instance_show.exchange(false)) present_window(window);
#endif

        const double t = glfwGetTime();
        // An early wake indicates input or a window event.
        if ((timeout > 0.0 && t - t_before < timeout - 0.001) || GImGui->InputEventsQueue.Size != 0)
            last_event_time = t;
        interacting = (t - last_event_time) < interaction_tail;

        hidden = window_hidden(window);
        if (hidden) {
            ui_autosave_tick();
            if (sponsor_window_visible) {
                ui_set_window_visible(false);
                release_cached_visuals();
                sponsor_window_visible = false;
            }
            continue;
        }
        if (!sponsor_window_visible) {
            ui_set_window_visible(true);
            sponsor_window_visible = true;
        }
        ui_set_window_focused(glfwGetWindowAttrib(window, GLFW_FOCUSED) != 0);

        const double now = glfwGetTime();
        if (now - last_frame_time < min_frame_interval) {
            continue;
        }

#if FCAE_RMLUI_COMPILED
        // A selection is applied at a frame boundary, after input dispatch has
        // finished. The shared engine and connection are never restarted.
        if (ui_runtime_finished()) {
            const bool want_rmlui = fcae_ui_layer::FromSettings() == fcae_ui_layer::kRmlUi;
            if (want_rmlui != fcae_ui_layer::UsingRmlUi()) {
                ImGuiIO& io = ImGui::GetIO();
                io.ClearEventsQueue(); io.ClearInputKeys(); io.ClearInputMouse();
                ImGui::ClearActiveID();
                ImGui::ClosePopupsOverWindow(nullptr, false);
                if (want_rmlui) {
                    int width = 0, height = 0;
                    glfwGetFramebufferSize(window, &width, &height);
                    std::error_code ec;
                    const auto executable = std::filesystem::read_symlink("/proc/self/exe", ec);
                    const std::string documents = ec ? "fcae_ui" : (executable.parent_path() / "fcae_ui").string();
                    bool started = fcae_ui_layer::InitialiseRmlUi(documents.c_str(), width, height);
                    if (started) sync_rml_geometry(window);
                    std::string reason = started ? "" : fcae_ui_layer::LastError();
                    if (started && layer_initialised && !fcae_rmlui::ShowPage(0)) {
                        reason = "the settings page could not be loaded";
                        fcae_ui_layer::ShutdownRmlUi();
                        started = false;
                    }
                    if (!started) {
                        const std::string error = "RmlUi could not start: " + reason;
                        g_app.add_log(FCAE_LOG_ERROR, error.c_str());
                        std::fprintf(stderr, "fcae: %s; using Dear ImGui\n", error.c_str());
                        g_app.ui_layer = 0;
                        ui_save_config();
                    }
                } else {
                    fcae_ui_layer::ShutdownRmlUi();
                    ui_show_settings();
                }
                ui_request_redraw();
            }
            layer_initialised = true;
        }
#endif
        if (fcae_ui_layer::UsingRmlUi()) ImGui::GetIO().ClearEventsQueue();
        if (!ui_should_render(interacting)) continue;

        last_frame_time = now;

        if (fcae_ui_layer::UsingRmlUi()) {
            // The RmlUi layer owns the frame: it updates the documents, asks the
            // renderer for geometry and submits it through the same GL context.
            int display_w, display_h;
            glfwGetFramebufferSize(window, &display_w, &display_h);
            sync_rml_geometry(window);
            fcae_rmlui::RendererSetPixelScale(1.0f);
            glViewport(0, 0, display_w, display_h);
            glClearColor(0.05f, 0.05f, 0.08f, 1.0f);
            glClear(GL_COLOR_BUFFER_BIT);
            fcae_ui_layer::RenderRmlUiFrame(1.0 / 60.0, display_w, display_h);
        } else {
            ImGui_ImplOpenGL3_NewFrame();
            ImGui_ImplGlfw_NewFrame();
            ImGui::NewFrame();

            ui_frame();

            ImGui::Render();
            int display_w, display_h;
            glfwGetFramebufferSize(window, &display_w, &display_h);
            glViewport(0, 0, display_w, display_h);
            glClearColor(0.05f, 0.05f, 0.08f, 1.0f);
            glClear(GL_COLOR_BUFFER_BIT);
            ImGui_ImplOpenGL3_RenderDrawData(ImGui::GetDrawData());
        }

        glfwSwapBuffers(window);
    }

#ifdef __linux__
    instance_stop();
#endif
    ui_set_window_handle(nullptr);
    fcae_ui_layer::ShutdownRmlUi();
    ui_shutdown();
    release_cached_visuals();

    ImGui_ImplOpenGL3_Shutdown();
    ImGui_ImplGlfw_Shutdown();
    ImGui::DestroyContext();
    glfwDestroyWindow(window);
    glfwTerminate();
    return 0;
}
