#include "ui_style.h"
// FCAE VPN — macOS front end: AppKit window + Metal (MTKView) + Dear ImGui.
//
// This replaces the GLFW + OpenGL host. The shared UI (ui_render.cpp) does not
// know which renderer it runs on: everything it needs from a host is the ui_*
// hooks below plus `sponsor_texture_update`, which is the only piece of the
// renderer this file owns.
//
// Behaviour the old host had, and where each piece lives now:
//
//   * Paint only when the content changed, on input, or while something
//     animates; otherwise block. GLFW blocked in glfwWaitEventsTimeout();
//     AppKit's equivalent is nextEventMatchingMask:untilDate:inMode:dequeue:,
//     which also keeps the run loop alive for the menu bar and the Dock.
//   * A worker thread can ask for a frame (ui_request_redraw()). GLFW was
//     woken by posting an event; AppKit may only be touched from the main
//     thread, so the wait is bounded instead (kMaxWakeSeconds) and the request
//     flag is picked up on the next trip round the loop. The bound is tighter
//     than the idle interval ui_sleep_ms() would allow, so a redraw from a
//     worker lands sooner than it did under GLFW, never later.
//   * A hidden window (minimised, Cmd+H, another Space, fully covered) stops
//     painting and releases the sponsor media plane. The old host polled once
//     a second; so does this one, from the same occlusion signal.
//   * The window is fixed size, is not zoomable, and closing it ends the
//     process, because the engine runs in it.
//
// Built as Objective-C++ without ARC, like the ImGui backends it links against.

#import <Cocoa/Cocoa.h>
#import <Metal/Metal.h>
#import <MetalKit/MetalKit.h>

#include <atomic>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <thread>

#include "imgui.h"
#include "imgui_internal.h"
#include "ui_frame_pacing.h"
#if defined(FCAE_HAVE_FREETYPE)
#include "imgui_freetype.h"
#endif
#include "imgui_impl_metal.h"
#include "imgui_impl_osx.h"

#include "ui_render.h"
#include "fcae_logo.h"
#include "ui_font.h"
#include "fcae_ui_layer.h"
#if FCAE_RMLUI_COMPILED
#include <RmlUi/Core.h>
#endif

#if FCAE_RMLUI_COMPILED
static std::string rml_clipboard;
static void rml_copy(const char* text) { NSPasteboard* p=[NSPasteboard generalPasteboard];[p clearContents];[p setString:[NSString stringWithUTF8String:text?text:""] forType:NSPasteboardTypeString]; }
static const char* rml_paste() { NSString* value=[[NSPasteboard generalPasteboard] stringForType:NSPasteboardTypeString];rml_clipboard=value ? value.UTF8String : "";return rml_clipboard.c_str(); }
static Rml::Input::KeyIdentifier rml_key(NSEvent* event) {
    using namespace Rml::Input;
    switch(event.keyCode) {
        case 51:return KI_BACK;case 48:return KI_TAB;case 36:case 76:return KI_RETURN;case 53:return KI_ESCAPE;
        case 117:return KI_DELETE;case 123:return KI_LEFT;case 124:return KI_RIGHT;case 125:return KI_DOWN;case 126:return KI_UP;
        case 115:return KI_HOME;case 119:return KI_END;case 116:return KI_PRIOR;case 121:return KI_NEXT;case 49:return KI_SPACE;
    }
    NSString* chars=event.charactersIgnoringModifiers;
    if(chars.length) { unichar ch=[chars characterAtIndex:0];if(ch>='a'&&ch<='z')return static_cast<KeyIdentifier>(KI_A+ch-'a');
        if(ch>='A'&&ch<='Z')return static_cast<KeyIdentifier>(KI_A+ch-'A');
        if(ch>='0'&&ch<='9')return static_cast<KeyIdentifier>(KI_0+ch-'0'); }
    return KI_UNKNOWN;
}
static int rml_modifiers(NSEventModifierFlags f) {
    return ((f & NSEventModifierFlagShift)?Rml::Input::KM_SHIFT:0) |
        ((f & (NSEventModifierFlagControl|NSEventModifierFlagCommand))?Rml::Input::KM_CTRL:0) |
        ((f & NSEventModifierFlagOption)?Rml::Input::KM_ALT:0);
}
// AppKit events arrive in view points. RmlUi's context and input use the
// drawable's physical pixels; convert once, including the flipped y axis.
static Rml::Vector2f rml_mouse_position(NSEvent* event, MTKView* view) {
    NSPoint point = [view convertPoint:event.locationInWindow fromView:nil];
    point = [view convertPointToBacking:point];
    return Rml::Vector2f(float(point.x), float(view.drawableSize.height - point.y));
}

static bool rml_event(NSEvent* event,MTKView* view) {
    auto* c=fcae_rmlui::Context(); if(!c || event.window!=view.window)return false;
    const int mods=rml_modifiers(event.modifierFlags);
    switch(event.type) {
        case NSEventTypeMouseMoved:case NSEventTypeLeftMouseDragged:case NSEventTypeRightMouseDragged:case NSEventTypeOtherMouseDragged: {
            const Rml::Vector2f p=rml_mouse_position(event,view);
            c->ProcessMouseMove(int(p.x),int(p.y),mods);return true; }
        case NSEventTypeLeftMouseDown:case NSEventTypeLeftMouseUp:case NSEventTypeRightMouseDown:case NSEventTypeRightMouseUp:
        case NSEventTypeOtherMouseDown:case NSEventTypeOtherMouseUp: {
            const Rml::Vector2f p=rml_mouse_position(event,view);c->ProcessMouseMove(int(p.x),int(p.y),mods);
            int button=(event.type==NSEventTypeRightMouseDown||event.type==NSEventTypeRightMouseUp)?1:(event.buttonNumber==2?2:0);
            if(event.type==NSEventTypeLeftMouseDown||event.type==NSEventTypeRightMouseDown||event.type==NSEventTypeOtherMouseDown)c->ProcessMouseButtonDown(button,mods);
            else c->ProcessMouseButtonUp(button,mods);return true; }
        case NSEventTypeScrollWheel:c->ProcessMouseWheel(Rml::Vector2f(-event.scrollingDeltaX/10.f,-event.scrollingDeltaY/10.f),mods);return true;
        case NSEventTypeKeyDown:case NSEventTypeKeyUp: {
            // Preserve system shortcuts, especially Cmd+Q and Cmd+H.
            if ((event.modifierFlags & NSEventModifierFlagCommand) && (event.keyCode==12 || event.keyCode==4)) return false;
            auto key=rml_key(event);if(key!=Rml::Input::KI_UNKNOWN) {
                if(event.type==NSEventTypeKeyDown) {
                    c->ProcessKeyDown(key,mods);
                    // RmlUi's multiline widget treats Return as a no-op and
                    // only inserts a line break through Textinput. AppKit
                    // reports Return as the insertNewline: command, which the
                    // empty doCommandBySelector: below ignores, so inject it.
                    if(key==Rml::Input::KI_RETURN)c->ProcessTextInput("\n");
                } else c->ProcessKeyUp(key,mods);
            }
            // Deliver the event to AppKit's text input responder as well. Its
            // committed text is forwarded from ImGui's input queue each frame,
            // preserving keyboard layouts and composed text without doubling it.
            return false; }
        default:return false;
    }
}
#endif

// The designed window size, in AppKit points: larger than the original
// 1024x700, which was cramped once the settings pages and the log tail were both
// on screen. Points, not pixels, so Retina and 1x displays give the same
// physical size without any scaling here -- and nothing else may scale it
// again. The frame is reduced to the visible screen area below if it would not
// fit.
static constexpr int kWindowWidth = 1280;
static constexpr int kWindowHeight = 860;

// The base UI font size, in points, and the size the ui_render.cpp layout is
// designed against: about 1.7x the 13 px ImGui's embedded default face used to
// give this UI. Without a font at this size the atlas holds only that 13 px
// bitmap face, which cannot be enlarged without turning into mush. See the Win32
// host for why it is not the full 2x. The user's ui_scale_percent multiplies on
// top through style.FontScaleMain.
static constexpr float kUiBaseFontSize = 22.0f;
// Match the GLFW host's 60Hz interaction cadence.
static constexpr double kMinFrameInterval = UiFrame::interaction_interval;
// Upper bound on a single run-loop wait: how late a redraw requested by a
// worker thread can land, and how quickly a window that became visible starts
// painting again.
static constexpr double kMaxWakeSeconds = 0.05;
static constexpr double kInteractionTail = 0.7;
// With the window hidden the old host slept a second between polls.
static constexpr double kHiddenWakeSeconds = 1.0;

// ---------------------------------------------------------------------------
// Sponsor / CAPTCHA textures
//
// ui_render.cpp only ever sees an opaque ImTextureID. The Metal renderer
// resolves that ID to a texture with `(__bridge id<MTLTexture>)(void*)tex_id`,
// so the ID is the MTLTexture pointer itself. The shared slot count covers
// sponsor media, CAPTCHA, backdrop and icon textures, as on GL and D3D11.
// Called from the UI thread only.
// ---------------------------------------------------------------------------

struct MetalTextureSlot {
    id<MTLTexture> texture;
    uint64_t loaded;
    int width;
    int height;
};

static MetalTextureSlot g_slots[kUiTextureSlotCount];
static id<MTLDevice> g_device = nil;
static id<MTLTexture> g_logo_texture = nil;

ImTextureID ui_logo_texture() {
    if (!g_logo_texture && g_device) {
        MTLTextureDescriptor* descriptor = [MTLTextureDescriptor
            texture2DDescriptorWithPixelFormat:MTLPixelFormatRGBA8Unorm
            width:fcae_logo::kSize height:fcae_logo::kSize mipmapped:NO];
        descriptor.storageMode = MTLStorageModeManaged;
        descriptor.usage = MTLTextureUsageShaderRead;
        g_logo_texture = [g_device newTextureWithDescriptor:descriptor];
        [g_logo_texture replaceRegion:MTLRegionMake2D(0, 0, fcae_logo::kSize, fcae_logo::kSize)
                           mipmapLevel:0 withBytes:fcae_logo::kRgba bytesPerRow:fcae_logo::kSize * 4];
    }
    return (ImTextureID)(intptr_t)(__bridge void*)g_logo_texture;
}

// Dropped wherever the other UI textures are: a handle kept across a device
// that was destroyed names nothing, and the next texture the driver creates
// can land on the same handle.
void ui_logo_texture_release() {
    [g_logo_texture release];
    g_logo_texture = nil;
}

// A mouse drags sliders by itself; there is no touch adapter to tell.
void ui_touch_horizontal_drag_item() {}

// "+ Add image..." in the Background setting: the system's open panel, for one
// image. It is opened from the main queue, not from inside the frame that asked
// for it, and answers once the user has chosen.
void mac_pick_background_image() {
    dispatch_async(dispatch_get_main_queue(), ^{
        NSOpenPanel* panel = [NSOpenPanel openPanel];
        panel.canChooseFiles = YES;
        panel.canChooseDirectories = NO;
        panel.allowsMultipleSelection = NO;
        panel.message = @"Choose a background image";
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wdeprecated-declarations"
        // Content types replace this from macOS 11 on; the extensions work on both.
        panel.allowedFileTypes = @[@"png", @"jpg", @"jpeg", @"webp", @"gif", @"bmp"];
#pragma clang diagnostic pop
        [panel beginWithCompletionHandler:^(NSModalResponse result) {
            if (result != NSModalResponseOK) return;
            NSURL* url = panel.URL;
            const char* path = url ? url.fileSystemRepresentation : nullptr;
            if (path && path[0]) ui_background_image_picked(path);
        }];
    });
}

#include <unordered_map>
static std::unordered_map<std::string,id<MTLTexture>> app_icon_textures;
static void release_app_icons(){for(auto& entry:app_icon_textures)[entry.second release];app_icon_textures.clear();}
ImTextureID app_routing_icon(const std::string& executable){
    if(g_device==nil)return ImTextureID{};
    auto found=app_icon_textures.find(executable);if(found!=app_icon_textures.end())return (ImTextureID)(intptr_t)(__bridge void*)found->second;
    if(app_icon_textures.size()>=512)return ImTextureID{};
    id<MTLTexture> texture=nil;
    @autoreleasepool {
        NSString* path=[NSString stringWithUTF8String:executable.c_str()];
        if(path){
            NSRange bundle=[path rangeOfString:@".app/" options:NSBackwardsSearch];if(bundle.location!=NSNotFound)path=[path substringToIndex:bundle.location+4];
            NSImage* icon=[[NSWorkspace sharedWorkspace] iconForFile:path];
            NSBitmapImageRep* bitmap=[[NSBitmapImageRep alloc] initWithBitmapDataPlanes:nullptr pixelsWide:48 pixelsHigh:48 bitsPerSample:8 samplesPerPixel:4 hasAlpha:YES isPlanar:NO colorSpaceName:NSDeviceRGBColorSpace bytesPerRow:48*4 bitsPerPixel:32];
            if(icon&&bitmap){
                [NSGraphicsContext saveGraphicsState];[NSGraphicsContext setCurrentContext:[NSGraphicsContext graphicsContextWithBitmapImageRep:bitmap]];
                [icon drawInRect:NSMakeRect(0,0,48,48) fromRect:NSZeroRect operation:NSCompositingOperationCopy fraction:1.0];[NSGraphicsContext restoreGraphicsState];
                MTLTextureDescriptor* descriptor=[MTLTextureDescriptor texture2DDescriptorWithPixelFormat:MTLPixelFormatRGBA8Unorm width:48 height:48 mipmapped:NO];
                texture=[g_device newTextureWithDescriptor:descriptor];[texture replaceRegion:MTLRegionMake2D(0,0,48,48) mipmapLevel:0 withBytes:bitmap.bitmapData bytesPerRow:48*4];
            }
            [bitmap release];
        }
    }
    app_icon_textures.emplace(executable,texture);return (ImTextureID)(intptr_t)(__bridge void*)texture;
}

ImTextureID sponsor_texture_update(const uint8_t* rgba, int width, int height, uint64_t generation, int slot) {
    const int index = (slot >= 0 && slot < kUiTextureSlotCount) ? slot : 0;
    MetalTextureSlot& entry = g_slots[index];
    if (!rgba || width <= 0 || height <= 0 || g_device == nil) return (ImTextureID)0;
    if (entry.texture != nil && entry.loaded == generation) {
        return (ImTextureID)(intptr_t)(__bridge void*)entry.texture;
    }
    // A size change means a new texture; a generation change at the same size
    // is a straight upload, the way the other two hosts do it.
    if (entry.texture == nil || entry.width != width || entry.height != height) {
        MTLTextureDescriptor* descriptor = [MTLTextureDescriptor
            texture2DDescriptorWithPixelFormat:MTLPixelFormatRGBA8Unorm
                                         width:(NSUInteger)width
                                        height:(NSUInteger)height
                                     mipmapped:NO];
        descriptor.usage = MTLTextureUsageShaderRead;
        // Managed works on both Intel and Apple silicon and is what a texture
        // written by the CPU and sampled by the GPU wants on macOS.
        descriptor.storageMode = MTLStorageModeManaged;
        [entry.texture release];
        entry.texture = [g_device newTextureWithDescriptor:descriptor];
        if (entry.texture == nil) return (ImTextureID)0;
        entry.width = width;
        entry.height = height;
        entry.loaded = 0;
    }
    [entry.texture replaceRegion:MTLRegionMake2D(0, 0, (NSUInteger)width, (NSUInteger)height)
                     mipmapLevel:0
                       withBytes:rgba
                     bytesPerRow:(NSUInteger)width * 4];
    entry.loaded = generation;
    return (ImTextureID)(intptr_t)(__bridge void*)entry.texture;
}

static void release_sponsor_textures(void) {
    ui_logo_texture_release();
    release_app_icons();
    for (int i = 0; i < kUiTextureSlotCount; ++i) {
        [g_slots[i].texture release];
        g_slots[i].texture = nil;
        g_slots[i].loaded = 0;
        g_slots[i].width = 0;
        g_slots[i].height = 0;
    }
}

// ---------------------------------------------------------------------------
// Application
// ---------------------------------------------------------------------------

@interface FcaeApplicationDelegate : NSObject <NSApplicationDelegate, NSWindowDelegate, MTKViewDelegate>
@property(nonatomic, assign) NSWindow* window;
@property(nonatomic, assign) MTKView* view;
@property(nonatomic, assign) id<MTLDevice> device;
@property(nonatomic, assign) id<MTLCommandQueue> commandQueue;
// When the last real input arrived and when the last frame was painted, both
// on the same monotonic clock the interaction tail is measured against.
@property(nonatomic, assign) double lastEventTime;
@property(nonatomic, assign) double lastFrameTime;
@property(nonatomic, assign) BOOL sponsorWindowVisible;
@property(nonatomic, assign) BOOL running;
@end

static id g_eventMonitor = nil;

@implementation FcaeApplicationDelegate

- (instancetype)init {
    if ((self = [super init])) {
        _device = MTLCreateSystemDefaultDevice();
        if (_device == nil) {
            fprintf(stderr, "Metal is not supported on this machine\n");
            return nil;
        }
        _commandQueue = [_device newCommandQueue];
        _running = YES;
        _lastEventTime = -1e9;
        _lastFrameTime = -1e9;
    }
    return self;
}

- (double)now {
    using clock = std::chrono::steady_clock;
    static const clock::time_point start = clock::now();
    return std::chrono::duration<double>(clock::now() - start).count();
}

// A local monitor sees every event the application dispatches, including the
// mouse moves and scrolls that only reach a view through the event stream. It
// is the AppKit counterpart of the GLFW host's last_event_time bookkeeping: any
// input restarts the interaction tail that keeps the UI animating.
- (void)installEventMonitor {
    if (g_eventMonitor != nil) return;
    __block FcaeApplicationDelegate* delegate = self;
    NSEventMask mask = NSEventMaskMouseMoved | NSEventMaskScrollWheel
                     | NSEventMaskLeftMouseDown | NSEventMaskLeftMouseUp | NSEventMaskLeftMouseDragged
                     | NSEventMaskRightMouseDown | NSEventMaskRightMouseUp | NSEventMaskRightMouseDragged
                     | NSEventMaskOtherMouseDown | NSEventMaskOtherMouseUp | NSEventMaskOtherMouseDragged
                     | NSEventMaskKeyDown | NSEventMaskKeyUp | NSEventMaskFlagsChanged;
    g_eventMonitor = [[NSEvent addLocalMonitorForEventsMatchingMask:mask
                                                           handler:^NSEvent*(NSEvent* event) {
        delegate.lastEventTime = [delegate now];
#if FCAE_RMLUI_COMPILED
        if (fcae_ui_layer::UsingRmlUi() && rml_event(event,delegate.view)) { ui_request_redraw(); return nil; }
#endif
        return event;
    }] retain];
}

- (void)dealloc {
    if (g_eventMonitor != nil) {
        [NSEvent removeMonitor:g_eventMonitor];
        [g_eventMonitor release];
        g_eventMonitor = nil;
    }
    [super dealloc];
}

// Minimised, hidden with the app (Cmd+H), on another Space or fully covered:
// NSWindow reports all of them through its occlusion state, the same signal the
// GLFW host read from the Cocoa window.
- (BOOL)windowHidden {
    if (self.window == nil) return YES;
    if (self.window.miniaturized) return YES;
    if (!self.window.isVisible) return YES;
    return (self.window.occlusionState & NSWindowOcclusionStateVisible) == 0;
}

- (void)applicationDidFinishLaunching:(NSNotification*)notification {
    (void)notification;

    NSRect frame = NSMakeRect(0, 0, kWindowWidth, kWindowHeight);
    // Keep the window inside the usable screen area: on a 1440x900 MacBook the
    // designed height would otherwise not fit once the menu bar and Dock are
    // accounted for.
    {
        NSRect usable = NSScreen.mainScreen.visibleFrame;
        if (usable.size.width  > 480.0 && frame.size.width  > usable.size.width  - 40.0)
            frame.size.width  = usable.size.width  - 40.0;
        if (usable.size.height > 360.0 && frame.size.height > usable.size.height - 60.0)
            frame.size.height = usable.size.height - 60.0;
    }
    // `styleMask`, not `style`: the ImGui style block further down this same
    // function declares `style` too, and a window mask and an ImGuiStyle&
    // cannot share a scope.
    NSWindowStyleMask styleMask = NSWindowStyleMaskTitled | NSWindowStyleMaskClosable
                                | NSWindowStyleMaskMiniaturizable | NSWindowStyleMaskResizable;
    self.window = [[NSWindow alloc] initWithContentRect:frame
                                             styleMask:styleMask
                                               backing:NSBackingStoreBuffered
                                                 defer:NO];
    self.window.title = @"FCAE VPN";
    self.window.contentMinSize = NSMakeSize(480.0, 360.0);
    self.window.delegate = self;
    [self.window center];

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
    // The typeface itself is chosen in ui_font.h. Points, so a Retina display
    // draws it at 2x pixels.
    {
        ImFontConfig font_cfg;
        font_cfg.SizePixels = kUiBaseFontSize;
        ui_add_fonts(font_cfg);
    }
    ImGuiIO& io = ImGui::GetIO();
    io.IniFilename = nullptr;
    io.ConfigFlags |= ImGuiConfigFlags_NavEnableKeyboard;

    // One style block, shared by every desktop front end.
    ui_apply_style(kUiBaseFontSize);

    g_device = self.device;
    self.view = [[MTKView alloc] initWithFrame:frame device:self.device];
    self.view.delegate = self;
    self.view.colorPixelFormat = MTLPixelFormatBGRA8Unorm;
    // The frame loop below drives every draw; MTKView must not draw on its own
    // schedule, and must not draw behind the content gate's back.
    self.view.paused = YES;
    self.view.enableSetNeedsDisplay = NO;
    self.view.autoResizeDrawable = YES;

    self.window.contentView = self.view;
    [self.window makeKeyAndOrderFront:nil];
    if ([NSApp respondsToSelector:@selector(activate)]) {
        [NSApp activate];                       // macOS 14+
    } else {
        [NSApp activateIgnoringOtherApps:YES];
    }

    // Renderer then platform: the OSX backend installs its text-input client
    // and event translation on this view, and both want the context to exist.
    // The KeyEventResponder it adds makes itself first responder on its own.
    ImGui_ImplMetal_Init(self.device);
    ImGui_ImplOSX_Init(self.view);

    ui_init();
    [self installEventMonitor];

    [self runFrameLoop];
}

// The window cannot be closed without the process: the engine lives in it, and
// ui_shutdown() has to release the sponsor media plane on the way out.
- (BOOL)applicationShouldTerminateAfterLastWindowClosed:(NSApplication*)sender {
    (void)sender;
    return YES;
}

- (void)windowWillClose:(NSNotification*)notification {
    (void)notification;
    self.running = NO;
    g_app.running.store(false);
}

- (void)applicationWillTerminate:(NSNotification*)notification {
    (void)notification;
    self.running = NO;
    g_app.running.store(false);
}

// ---------------------------------------------------------------------------
// Frame loop
// ---------------------------------------------------------------------------

// Paints one frame and reports whether one was painted.
//
// Everything that touches the drawable is checked before ImGui is asked for a
// frame: the Metal renderer dereferences the render pass descriptor's colour
// attachment in NewFrame, so a nil descriptor (no drawable yet, window
// occluded, display asleep) has to end the attempt before that call, not after
// it.
- (BOOL)paintFrame {
    id<CAMetalDrawable> drawable = self.view.currentDrawable;
    MTLRenderPassDescriptor* pass = self.view.currentRenderPassDescriptor;
    id<MTLCommandBuffer> commandBuffer = [self.commandQueue commandBuffer];
    if (drawable == nil || pass == nil || commandBuffer == nil) return NO;

#if FCAE_RMLUI_COMPILED
    const int rml_physical_w=std::max(1,(int)self.view.drawableSize.width);
    const int rml_physical_h=std::max(1,(int)self.view.drawableSize.height);
    const float rml_dp_ratio=(float)(self.view.drawableSize.width/std::max(1.0, self.view.bounds.size.width));
    if(ui_runtime_ready()) {
        const bool want=fcae_ui_layer::FromSettings()==fcae_ui_layer::kRmlUi;
        if(want!=fcae_ui_layer::UsingRmlUi()) {
            if(want) {
                fcae_rmlui::RendererSetMetalDevice((__bridge void*)self.device);
                fcae_rmlui::SetClipboardWriter(rml_copy);fcae_rmlui::SetClipboardReader(rml_paste);
                NSString* directory=[[[NSBundle mainBundle] executablePath].stringByDeletingLastPathComponent stringByAppendingPathComponent:@"fcae_ui"];
                if(!fcae_ui_layer::InitialiseRmlUi(directory.UTF8String,rml_physical_w,rml_physical_h)) {
                    g_app.add_log(FCAE_LOG_ERROR,fcae_ui_layer::LastError());g_app.ui_layer=0;ui_save_config();
                }
            } else fcae_ui_layer::ShutdownRmlUi();
        }
    }
#endif
    pass.colorAttachments[0].clearColor = MTLClearColorMake(0.05, 0.05, 0.08, 1.0);
    id<MTLRenderCommandEncoder> encoder = [commandBuffer renderCommandEncoderWithDescriptor:pass];
#if FCAE_RMLUI_COMPILED
    if(fcae_ui_layer::UsingRmlUi()) {
        for (const ImGuiInputEvent& input : GImGui->InputEventsQueue)
            if (input.Type==ImGuiInputEventType_Text &&
                (input.Text.Char>=32 || input.Text.Char=='\n' || input.Text.Char=='\r'))
                fcae_rmlui::Context()->ProcessTextInput(static_cast<Rml::Character>(input.Text.Char));
        ImGui::GetIO().ClearEventsQueue();
        fcae_rmlui::Context()->SetDensityIndependentPixelRatio(rml_dp_ratio);
        fcae_rmlui::Context()->SetDimensions({rml_physical_w,rml_physical_h});
        // Geometry is already in drawable pixels; do not multiply it by the
        // display scale a second time in the Metal renderer.
        fcae_rmlui::RendererSetPixelScale(1.0f);
        fcae_rmlui::RendererSetMetalEncoder((__bridge void*)encoder,rml_physical_w,rml_physical_h);
        fcae_ui_layer::RenderRmlUiFrame(1.0/60.0,rml_physical_w,rml_physical_h);
    } else
#endif
    {
        ImGui_ImplMetal_NewFrame(pass);ImGui_ImplOSX_NewFrame(self.view);ImGui::NewFrame();ui_frame();ImGui::Render();
        ImGui_ImplMetal_RenderDrawData(ImGui::GetDrawData(), commandBuffer, encoder);
    }
    [encoder endEncoding];
    [commandBuffer presentDrawable:drawable];
    [commandBuffer commit];
    return YES;
}

- (void)runFrameLoop {
    while (self.running && g_app.running.load()) {
        @autoreleasepool {
            const BOOL hidden = [self windowHidden];

            // Block until something happens, never longer than the host needs
            // to notice a worker-side redraw request.
            const double before = [self now];
            const double cadence = (double)ui_sleep_ms() / 1000.0;
            const double wait = hidden ? kHiddenWakeSeconds : UiFrame::wait_seconds(before,
                self.lastFrameTime, kMinFrameInterval,
                std::min(kMaxWakeSeconds, cadence), true);
            NSDate* until = [NSDate dateWithTimeIntervalSinceNow:wait];
            NSEvent* event = [NSApp nextEventMatchingMask:NSEventMaskAny
                                                untilDate:until
                                                   inMode:NSDefaultRunLoopMode
                                                  dequeue:YES];
            if (event != nil) [NSApp sendEvent:event];
            // Then drain whatever is already queued, so a burst of input is one
            // trip round the loop rather than one trip per event.
            while ((event = [NSApp nextEventMatchingMask:NSEventMaskAny
                                                untilDate:[NSDate distantPast]
                                                   inMode:NSDefaultRunLoopMode
                                                  dequeue:YES]) != nil) {
                [NSApp sendEvent:event];
            }

            if (hidden) {
                // Keep the settings file warm and release the sponsor plane
                // while nothing can be seen.
                ui_autosave_tick();
                if (self.sponsorWindowVisible) {
                    ui_set_window_visible(false);
                    release_sponsor_textures();
                    self.sponsorWindowVisible = NO;
                }
                // A closed window ends the app even though it is still "hidden".
                if (!self.running || !g_app.running.load()) break;
                continue;
            }
            if (!self.sponsorWindowVisible) {
                ui_set_window_visible(true);
                self.sponsorWindowVisible = YES;
            }
            ui_set_window_focused(self.window.isKeyWindow);

            const double now = [self now];
            if (now - self.lastFrameTime < kMinFrameInterval) continue;
            const BOOL interacting = (now - self.lastEventTime) < kInteractionTail;
            if (!ui_should_render(interacting)) continue;
            // Only a painted frame counts as one; a frame the drawable was not
            // ready for must be retried on the next trip round the loop.
            if ([self paintFrame]) self.lastFrameTime = now;
        }
    }

#if FCAE_RMLUI_COMPILED
    fcae_ui_layer::ShutdownRmlUi();
#endif
    ui_shutdown();
    ImGui_ImplOSX_Shutdown();
    ImGui_ImplMetal_Shutdown();
    ImGui::DestroyContext();
    release_sponsor_textures();

    // No ARC here, so the objects this delegate owns are released by hand.
    // Releasing the window takes the view, its layer and the drawable with it;
    // the loop above has already stopped touching any of them.
    self.window.contentView = nil;
    [self.view release];
    self.view = nil;
    [self.window release];
    self.window = nil;
    [self.commandQueue release];
    self.commandQueue = nil;
    [self.device release];
    self.device = nil;
    g_device = nil;
}

// MTKViewDelegate: the loop above drives every frame, so nothing is drawn here.
- (void)mtkView:(MTKView*)view drawableSizeWillChange:(CGSize)size {
    (void)view;
    (void)size;
    ui_request_redraw();
}

- (void)drawInMTKView:(MTKView*)view {
    (void)view;
}

@end

// A menu bar with the one item that matters: without it a command-line-launched
// GUI app has no way to quit from the keyboard.
static void install_main_menu(void) {
    NSMenu* bar = [[NSMenu alloc] init];
    NSMenuItem* app_item = [[NSMenuItem alloc] init];
    [bar addItem:app_item];
    NSMenu* app_menu = [[NSMenu alloc] init];
    NSString* name = [[NSProcessInfo processInfo] processName];
    [app_menu addItemWithTitle:[@"About " stringByAppendingString:name]
                        action:@selector(orderFrontStandardAboutPanel:)
                 keyEquivalent:@""];
    [app_menu addItem:[NSMenuItem separatorItem]];
    [app_menu addItemWithTitle:[@"Hide " stringByAppendingString:name]
                        action:@selector(hide:)
                 keyEquivalent:@"h"];
    [app_menu addItem:[NSMenuItem separatorItem]];
    [app_menu addItemWithTitle:[@"Quit " stringByAppendingString:name]
                        action:@selector(terminate:)
                 keyEquivalent:@"q"];
    app_item.submenu = app_menu;
    NSApp.mainMenu = bar;
}

extern "C" void fcae_macos_ne_host_initialize(void);
int main(int argc, char** argv) {
    (void)argc;
    (void)argv;

    @autoreleasepool {
        fcae_macos_ne_host_initialize();
        [NSApplication sharedApplication];
        [NSApp setActivationPolicy:NSApplicationActivationPolicyRegular];
        install_main_menu();

        FcaeApplicationDelegate* delegate = [[FcaeApplicationDelegate alloc] init];
        if (delegate == nil) return 1;
        NSApp.delegate = delegate;
        [NSApp run];
    }
    return 0;
}
