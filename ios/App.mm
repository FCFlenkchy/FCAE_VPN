#import <UIKit/UIKit.h>
#import <MetalKit/MetalKit.h>
#import <PhotosUI/PhotosUI.h>
#import <UniformTypeIdentifiers/UniformTypeIdentifiers.h>
#import "Platform.h"
#include "ui_render.h"
#include "fcae_logo.h"
#include "ui_style.h"
#include "ui_font.h"
#include "ui_text_input.h"
#include "android_imgui_input.h"
#include "imgui_impl_metal.h"
#include "fcae_ui_layer.h"
#if FCAE_RMLUI_COMPILED
#include <RmlUi/Core.h>

// UITouch points are in view points; RmlUi uses drawable pixels on both the
// input and layout sides of the context.
static Rml::Vector2f ios_rml_position(MTKView* view, UITouch* touch) {
    const CGPoint point=[touch locationInView:view];
    const CGFloat sx=view.bounds.size.width>0 ? view.drawableSize.width/view.bounds.size.width : 1;
    const CGFloat sy=view.bounds.size.height>0 ? view.drawableSize.height/view.bounds.size.height : 1;
    return Rml::Vector2f(float(point.x*sx),float(point.y*sy));
}
#endif

void ios_vpn_poll();
static id<MTLDevice> metal;
static AndroidImGuiInput* text_input = nullptr;
struct Texture { id<MTLTexture> image; uint64_t generation=0; int width=0,height=0; };
static Texture textures[kUiTextureSlotCount];
static id<MTLTexture> g_logo_texture = nil;
ImTextureID ui_logo_texture() {
    // This frontend is Metal, not OpenGL. Upload the shared mark through the
    // same device as the other UI textures.
    if (!g_logo_texture && metal) {
        MTLTextureDescriptor* descriptor = [MTLTextureDescriptor
            texture2DDescriptorWithPixelFormat:MTLPixelFormatRGBA8Unorm
            width:fcae_logo::kSize height:fcae_logo::kSize mipmapped:NO];
        descriptor.storageMode = MTLStorageModeShared;
        descriptor.usage = MTLTextureUsageShaderRead;
        g_logo_texture = [metal newTextureWithDescriptor:descriptor];
        [g_logo_texture replaceRegion:MTLRegionMake2D(0, 0, fcae_logo::kSize, fcae_logo::kSize)
                   mipmapLevel:0 withBytes:fcae_logo::kRgba bytesPerRow:fcae_logo::kSize * 4];
    }
    return (ImTextureID)(intptr_t)(__bridge void*)g_logo_texture;
}
// Dropped wherever the other UI textures are, so the mark is never a handle
// that outlives the device it was made on.
void ui_logo_texture_release() { g_logo_texture = nil; }
// A finger that slides sideways on a slider is dragging the slider, not the
// page: the touch adapter has to be told, or it only ever scrolls.
void ui_touch_horizontal_drag_item() { if (text_input) text_input->horizontal_drag_item(); }

ImTextureID sponsor_texture_update(const uint8_t* rgba,int width,int height,uint64_t generation,int slot) {
    if (!rgba || width<=0 || height<=0 || slot<0 || slot>=kUiTextureSlotCount) return 0;
    auto& texture=textures[slot];
    if (!texture.image || width!=texture.width || height!=texture.height) {
        auto* descriptor=[MTLTextureDescriptor texture2DDescriptorWithPixelFormat:MTLPixelFormatRGBA8Unorm width:width height:height mipmapped:NO];
        descriptor.storageMode=MTLStorageModeShared;descriptor.usage=MTLTextureUsageShaderRead;
        texture.image=[metal newTextureWithDescriptor:descriptor];
        texture.width=width;texture.height=height;texture.generation=0;
    }
    if (texture.image && generation!=texture.generation) {
        [texture.image replaceRegion:MTLRegionMake2D(0,0,width,height) mipmapLevel:0 withBytes:rgba bytesPerRow:width*4];
        texture.generation=generation;
    }
    return (ImTextureID)(intptr_t)(__bridge void*)texture.image;
}
@interface FCAEMetalView : MTKView <UIKeyInput,MTKViewDelegate>
@end
@implementation FCAEMetalView {
    id<MTLCommandQueue> _commands;
    AndroidImGuiInput _input;
    UITouch* _pointer;
    CFTimeInterval _lastFrame;
    CFTimeInterval _lastTick;
    int _settleFrames;
#if FCAE_RMLUI_COMPILED
    bool _rmlTouch;
    Rml::Vector2f _rmlPosition;
#endif
}
- (instancetype)initWithFrame:(CGRect)frame device:(id<MTLDevice>)device {
    if ((self=[super initWithFrame:frame device:device])) {
        _commands=[device newCommandQueue];self.delegate=self;
        self.preferredFramesPerSecond=60;self.multipleTouchEnabled=YES;
        IMGUI_CHECKVERSION();ImGui::CreateContext();
        auto& io=ImGui::GetIO();io.IniFilename=nullptr;io.BackendPlatformName="fcae_uikit";
        io.Fonts->SetFontLoader(ImGuiFreeType::GetFontLoader());
        ImFontConfig font;font.SizePixels=16;font.RasterizerDensity=UIScreen.mainScreen.scale;
        ui_add_fonts(font);ui_apply_style(16);
        ImGui::GetStyle().TouchExtraPadding={3,3};
        auto& platform=ImGui::GetPlatformIO();
        platform.Platform_GetClipboardTextFn=[](ImGuiContext*)->const char* {
            static std::string clipboard;clipboard=UIPasteboard.generalPasteboard.string.UTF8String ?: "";return clipboard.c_str();
        };
        platform.Platform_SetClipboardTextFn=[](ImGuiContext*,const char* text) {
            UIPasteboard.generalPasteboard.string=[NSString stringWithUTF8String:text ?: ""];
        };
        ImGui_ImplMetal_Init(device);
        _input.set_touch_slop(8);
        text_input = &_input;
        UiText::reset();
        UiText::touch_hold = [](ImGuiID id, const ImRect& rect) { return text_input && text_input->text_hold(id, rect); };
        UiText::touch_menu = [](ImGuiID id) { return text_input && text_input->text_menu(id); };
        UiText::refresh_clipboard = nullptr;
        ui_init();
    }
    return self;
}
- (void)dealloc {
#if FCAE_RMLUI_COMPILED
    fcae_ui_layer::ShutdownRmlUi();
#endif
    if (text_input == &_input) {
        text_input = nullptr;
        UiText::reset();
        UiText::touch_hold = nullptr;UiText::touch_menu = nullptr;
    }
}
- (BOOL)canBecomeFirstResponder {return YES;}
- (BOOL)hasText {return YES;}
- (UIKeyboardType)keyboardType {return UIKeyboardTypeDefault;}
- (UITextAutocorrectionType)autocorrectionType {return UITextAutocorrectionTypeNo;}
- (UITextAutocapitalizationType)autocapitalizationType {return UITextAutocapitalizationTypeNone;}
// Keep a single 60 FPS target, including idle, typing and animation.
- (void)inputChanged {
    ui_request_redraw();
}
- (void)insertText:(NSString*)text {
#if FCAE_RMLUI_COMPILED
    if (fcae_ui_layer::UsingRmlUi()) {
        if ([text isEqualToString:@"\n"] || [text isEqualToString:@"\r"]) {
            fcae_rmlui::Context()->ProcessKeyDown(Rml::Input::KI_RETURN,0);
            fcae_rmlui::Context()->ProcessTextInput("\n");
            fcae_rmlui::Context()->ProcessKeyUp(Rml::Input::KI_RETURN,0);
        }
        else fcae_rmlui::Context()->ProcessTextInput(text.UTF8String ?: "");
        [self inputChanged];return;
    }
#endif
    auto& io=ImGui::GetIO();
    if ([text isEqualToString:@"\n"]) {io.AddKeyEvent(ImGuiKey_Enter,true);io.AddKeyEvent(ImGuiKey_Enter,false);}
    else io.AddInputCharactersUTF8(text.UTF8String);
    [self inputChanged];
}
- (void)deleteBackward {
#if FCAE_RMLUI_COMPILED
    if (fcae_ui_layer::UsingRmlUi()) {fcae_rmlui::Context()->ProcessKeyDown(Rml::Input::KI_BACK,0);fcae_rmlui::Context()->ProcessKeyUp(Rml::Input::KI_BACK,0);[self inputChanged];return;}
#endif
    auto& io=ImGui::GetIO();io.AddKeyEvent(ImGuiKey_Backspace,true);io.AddKeyEvent(ImGuiKey_Backspace,false);[self inputChanged];
}
- (void)touchesBegan:(NSSet<UITouch*>*)touches withEvent:(UIEvent*)event {
#if FCAE_RMLUI_COMPILED
    if(fcae_ui_layer::UsingRmlUi()) {
        if(_rmlTouch || event.allTouches.count!=1) {if(_rmlTouch)fcae_rmlui::Context()->ProcessTouchCancel(Rml::TouchList{{0,_rmlPosition}});_rmlTouch=false;_pointer=nil;[self inputChanged];return;}
        _pointer=touches.anyObject;_rmlPosition=ios_rml_position(self,_pointer);_rmlTouch=true;
        fcae_rmlui::Context()->ProcessTouchStart(Rml::TouchList{{0,_rmlPosition}},0);[self inputChanged];return;
    }
#endif
    if (_pointer || event.allTouches.count!=1) {_input.reset();_pointer=nil;return;}
    _pointer=touches.anyObject;CGPoint p=[_pointer locationInView:self];
    _input.pointer(p.x,p.y,AndroidImGuiInput::Down,_pointer.timestamp,true);[self inputChanged];
}
- (void)touchesMoved:(NSSet<UITouch*>*)touches withEvent:(UIEvent*)event {
#if FCAE_RMLUI_COMPILED
    if(fcae_ui_layer::UsingRmlUi()) {if(_rmlTouch && _pointer && [touches containsObject:_pointer]) {_rmlPosition=ios_rml_position(self,_pointer);fcae_rmlui::Context()->ProcessTouchMove(Rml::TouchList{{0,_rmlPosition}},0);[self inputChanged];}return;}
#endif
    if (!_pointer || ![touches containsObject:_pointer]) return;
    CGPoint p=[_pointer locationInView:self];_input.pointer(p.x,p.y,AndroidImGuiInput::Move,_pointer.timestamp,true);[self inputChanged];
}
- (void)touchesEnded:(NSSet<UITouch*>*)touches withEvent:(UIEvent*)event {
#if FCAE_RMLUI_COMPILED
    if(fcae_ui_layer::UsingRmlUi()) {if(_rmlTouch && _pointer && [touches containsObject:_pointer]) {_rmlPosition=ios_rml_position(self,_pointer);fcae_rmlui::Context()->ProcessTouchEnd(Rml::TouchList{{0,_rmlPosition}},0);_rmlTouch=false;_pointer=nil;[self inputChanged];}return;}
#endif
    if (!_pointer || ![touches containsObject:_pointer]) return;
    CGPoint p=[_pointer locationInView:self];_input.pointer(p.x,p.y,AndroidImGuiInput::Up,_pointer.timestamp,true);_pointer=nil;[self inputChanged];
}
- (void)touchesCancelled:(NSSet<UITouch*>*)touches withEvent:(UIEvent*)event {
#if FCAE_RMLUI_COMPILED
    if(fcae_ui_layer::UsingRmlUi()) {if(_rmlTouch)fcae_rmlui::Context()->ProcessTouchCancel(Rml::TouchList{{0,_rmlPosition}});_rmlTouch=false;_pointer=nil;[self inputChanged];return;}
#endif
    _input.reset();_pointer=nil;[self inputChanged];}
// The system (or the user's Hide Keyboard key on a tablet) took the keyboard
// away while an RmlUi field was still focused. Let the field go too: otherwise
// the next frame sees WantsTextInput() and immediately becomes first responder
// again, so the keyboard would never stay hidden.
- (void)keyboardWillHide {
#if FCAE_RMLUI_COMPILED
    if (self.paused || !fcae_ui_layer::UsingRmlUi() || !fcae_rmlui::WantsTextInput()) return;
    if (auto* context = fcae_rmlui::Context())
        if (auto* focus = context->GetFocusElement()) focus->Blur();
    [self inputChanged];
#endif
}
- (void)mtkView:(MTKView*)view drawableSizeWillChange:(CGSize)size {[self inputChanged];}
- (void)drawInMTKView:(MTKView*)view {
    auto& io=ImGui::GetIO();
    const double now=CACurrentMediaTime();
    const float tick=_lastTick?std::clamp((float)(now-_lastTick),.001f,.25f):1.f/60;
    _lastTick=now;
    // Skipped delegate callbacks are not ImGui frames. Keep animation/caret
    // time based on the last frame actually submitted, not the last idle poll.
    io.DeltaTime=_lastFrame?std::clamp((float)(now-_lastFrame),.001f,.25f):1.f/60;
    io.DisplaySize={(float)view.bounds.size.width,(float)view.bounds.size.height};
    io.DisplayFramebufferScale={(float)(view.drawableSize.width/std::max(1.f,io.DisplaySize.x)),(float)(view.drawableSize.height/std::max(1.f,io.DisplaySize.y))};
    _input.new_frame(tick);
    const bool interacting=_input.active() || io.MouseDown[0] || GImGui->InputEventsQueue.Size;
    const bool keyboard=
#if FCAE_RMLUI_COMPILED
        fcae_ui_layer::UsingRmlUi() ? fcae_rmlui::WantsTextInput() :
#endif
        (io.WantTextInput || UiText::wants_keyboard());
    const bool redraw=ui_should_render(interacting || keyboard);
    if (!redraw && _settleFrames==0) return;
    MTLRenderPassDescriptor* pass=view.currentRenderPassDescriptor;
    id<CAMetalDrawable> drawable=view.currentDrawable;if (!pass || !drawable) return;
    _lastFrame=now;
    if (redraw) _settleFrames=2; else --_settleFrames;
#if FCAE_RMLUI_COMPILED
    if(ui_runtime_ready()) {
        const bool want=fcae_ui_layer::FromSettings()==fcae_ui_layer::kRmlUi;
        if(want!=fcae_ui_layer::UsingRmlUi()) {
            if(want) {
                _input.reset();io.ClearEventsQueue();fcae_rmlui::RendererSetMetalDevice((__bridge void*)metal);
                fcae_rmlui::SetClipboardWriter([](const char* text){UIPasteboard.generalPasteboard.string=[NSString stringWithUTF8String:text?text:""];});
                fcae_rmlui::SetClipboardReader([]()->const char* {static std::string value;value=UIPasteboard.generalPasteboard.string.UTF8String ?: "";return value.c_str();});
                NSString* folder=[NSBundle.mainBundle.resourcePath stringByAppendingPathComponent:@"fcae_ui"];
                if(!fcae_ui_layer::InitialiseRmlUi(folder.UTF8String,(int)view.drawableSize.width,(int)view.drawableSize.height)) {g_app.add_log(FCAE_LOG_ERROR,fcae_ui_layer::LastError());g_app.ui_layer=0;ui_save_config();}
            } else {if(_rmlTouch)fcae_rmlui::Context()->ProcessTouchCancel(Rml::TouchList{{0,_rmlPosition}});_rmlTouch=false;_pointer=nil;fcae_ui_layer::ShutdownRmlUi();}
        }
    }
#endif
    id<MTLCommandBuffer> command=[_commands commandBuffer];
    id<MTLRenderCommandEncoder> encoder=[command renderCommandEncoderWithDescriptor:pass];
#if FCAE_RMLUI_COMPILED
    if(fcae_ui_layer::UsingRmlUi()) {
        io.ClearEventsQueue();const int w=std::max(1,(int)view.drawableSize.width),h=std::max(1,(int)view.drawableSize.height);
        fcae_rmlui::Context()->SetDensityIndependentPixelRatio(io.DisplayFramebufferScale.x);
        fcae_rmlui::Context()->SetDimensions({w,h});fcae_rmlui::RendererSetPixelScale(1.0f);
        fcae_rmlui::RendererSetMetalEncoder((__bridge void*)encoder,w,h);
        fcae_ui_layer::RenderRmlUiFrame(io.DeltaTime,w,h);
    } else
#endif
    { ImGui_ImplMetal_NewFrame(pass);ImGui::NewFrame();ui_frame();ImGui::Render();ImGui_ImplMetal_RenderDrawData(ImGui::GetDrawData(),command,encoder); }
    [encoder endEncoding];[command presentDrawable:drawable];[command commit];
    const bool keepKeyboard =
#if FCAE_RMLUI_COMPILED
        fcae_ui_layer::UsingRmlUi() ? fcae_rmlui::WantsTextInput() :
#endif
        (io.WantTextInput || UiText::wants_keyboard() || _input.keep_keyboard_open());
    if (keepKeyboard && !self.isFirstResponder) [self becomeFirstResponder];
    if (!keepKeyboard && self.isFirstResponder) [self resignFirstResponder];
}
- (void)setPaused:(BOOL)paused {
    [super setPaused:paused];
    if (!ImGui::GetCurrentContext()) return;
    ui_set_window_visible(!paused);ui_set_window_focused(!paused);ImGui::GetIO().AddFocusEvent(!paused);
#if FCAE_RMLUI_COMPILED
    if (_rmlTouch && fcae_ui_layer::UsingRmlUi()) fcae_rmlui::Context()->ProcessTouchCancel(Rml::TouchList{{0,_rmlPosition}});
    _rmlTouch=false;
#endif
    _input.reset();_pointer=nil;_lastFrame=_lastTick=0;_settleFrames=paused?0:2;
    if (paused) {UiText::reset();ios_flush_settings();for (auto& texture:textures)texture={};ui_logo_texture_release();[self resignFirstResponder];}
}
@end
@interface FCAEController : UIViewController
@end
@implementation FCAEController {
    FCAEMetalView* _surface;
    CGRect _keyboard;
}
- (void)viewDidLoad {
    [super viewDidLoad];self.view.backgroundColor=UIColor.blackColor;
    metal=MTLCreateSystemDefaultDevice();
    if (!metal) return;
    _surface=[[FCAEMetalView alloc] initWithFrame:self.view.bounds device:metal];[self.view addSubview:_surface];
    [NSNotificationCenter.defaultCenter addObserver:self selector:@selector(keyboard:) name:UIKeyboardWillChangeFrameNotification object:nil];
    [NSNotificationCenter.defaultCenter addObserver:self selector:@selector(keyboard:) name:UIKeyboardWillHideNotification object:nil];
}
- (void)keyboard:(NSNotification*)notification {
    const BOOL hiding=[notification.name isEqualToString:UIKeyboardWillHideNotification];
    _keyboard=hiding?CGRectZero:[notification.userInfo[UIKeyboardFrameEndUserInfoKey] CGRectValue];
    if (hiding) [_surface keyboardWillHide];
    [self.view setNeedsLayout];
}
- (void)viewDidLayoutSubviews {
    [super viewDidLayoutSubviews];
    CGRect frame=UIEdgeInsetsInsetRect(self.view.bounds,self.view.safeAreaInsets);
    if (!CGRectIsEmpty(_keyboard)) {
        CGRect keyboard=[self.view convertRect:_keyboard fromView:nil];
        if (CGRectIntersectsRect(frame,keyboard)) frame.size.height=MAX(1,MIN(CGRectGetMaxY(frame),CGRectGetMinY(keyboard))-frame.origin.y);
    }
    _surface.frame=frame;ui_request_redraw();
}
- (void)dealloc {[NSNotificationCenter.defaultCenter removeObserver:self];}
@end
// "+ Add from Photos..." and "+ Add from Files..." in the Background setting.
// Photos and Files are two system pickers on iOS and neither shows what the
// other holds, so the setting offers both. What a picker hands over is only
// promised until its callback returns, and the UI reads the file on its next
// frame: the picture is copied into the temporary folder first.
@interface FCAEBackgroundPicker : NSObject <PHPickerViewControllerDelegate,UIDocumentPickerDelegate>
@end
@implementation FCAEBackgroundPicker
- (void)deliver:(NSURL*)source {
    NSFileManager* files=NSFileManager.defaultManager;
    NSString* folder=[NSTemporaryDirectory() stringByAppendingPathComponent:@"background"];
    [files removeItemAtPath:folder error:nil];
    [files createDirectoryAtPath:folder withIntermediateDirectories:YES attributes:nil error:nil];
    NSString* name=source.lastPathComponent.length?source.lastPathComponent:@"image";
    NSString* target=[folder stringByAppendingPathComponent:name];
    const BOOL scoped=[source startAccessingSecurityScopedResource];
    if (source.path && ![@[@"png",@"jpg",@"jpeg",@"webp",@"gif",@"bmp"] containsObject:name.pathExtension.lowercaseString]) {
        // HEIC is what the camera saves, and the app's decoder does not read
        // it. The system does: the picture is written out as a JPEG.
        UIImage* image=[UIImage imageWithContentsOfFile:source.path];
        target=[[folder stringByAppendingPathComponent:name.stringByDeletingPathExtension] stringByAppendingPathExtension:@"jpg"];
        if (image) [UIImageJPEGRepresentation(image,0.92) writeToFile:target atomically:YES];
    } else if (source.path) {
        [files copyItemAtPath:source.path toPath:target error:nil];
    }
    if (scoped) [source stopAccessingSecurityScopedResource];
    // A picture that could not be copied is reported by the setting itself:
    // it finds no file at this path.
    ui_background_image_picked(target.fileSystemRepresentation);
}
- (void)picker:(PHPickerViewController*)picker didFinishPicking:(NSArray<PHPickerResult*>*)results {
    [picker dismissViewControllerAnimated:YES completion:nil];
    NSItemProvider* provider=results.firstObject.itemProvider;
    if (!provider) return;
    [provider loadFileRepresentationForTypeIdentifier:UTTypeImage.identifier completionHandler:^(NSURL* url,NSError* error) {
        [self deliver:url];
    }];
}
- (void)documentPicker:(UIDocumentPickerViewController*)controller didPickDocumentsAtURLs:(NSArray<NSURL*>*)urls {
    if (urls.firstObject) [self deliver:urls.firstObject];
}
@end
static FCAEBackgroundPicker* background_picker;
void ios_pick_background_image(bool from_files) {
    // From the main queue, and not from inside the frame that asked for it.
    dispatch_async(dispatch_get_main_queue(),^{
        UIViewController* host=UIApplication.sharedApplication.delegate.window.rootViewController;
        if (!host || host.presentedViewController) return;
        if (!background_picker) background_picker=[FCAEBackgroundPicker new];
        if (from_files) {
            UIDocumentPickerViewController* picker=[[UIDocumentPickerViewController alloc] initForOpeningContentTypes:@[UTTypeImage] asCopy:YES];
            picker.delegate=background_picker;
            [host presentViewController:picker animated:YES completion:nil];
        } else {
            PHPickerConfiguration* configuration=[[PHPickerConfiguration alloc] init];
            configuration.filter=PHPickerFilter.imagesFilter;
            PHPickerViewController* picker=[[PHPickerViewController alloc] initWithConfiguration:configuration];
            picker.delegate=background_picker;
            [host presentViewController:picker animated:YES completion:nil];
        }
    });
}
@interface FCAEApp : UIResponder <UIApplicationDelegate>
@property(nonatomic,strong) UIWindow* window;
@end
@implementation FCAEApp
- (BOOL)application:(UIApplication*)application didFinishLaunchingWithOptions:(NSDictionary*)options {
    // App Group access is optional after re-signing. The regular sandbox
    // stores UI settings; the VPN profile transfers a bounded session snapshot.
    self.window=[[UIWindow alloc] initWithFrame:UIScreen.mainScreen.bounds];
    self.window.rootViewController=[FCAEController new];[self.window makeKeyAndVisible];
    [NSTimer scheduledTimerWithTimeInterval:1 repeats:YES block:^(NSTimer*){ios_vpn_poll();}];
    return YES;
}
- (void)applicationWillResignActive:(UIApplication*)application {
    UIView* surface=self.window.rootViewController.view.subviews.firstObject;
    if ([surface isKindOfClass:MTKView.class]) ((MTKView*)surface).paused=YES;
}
- (void)applicationDidBecomeActive:(UIApplication*)application {
    UIView* surface=self.window.rootViewController.view.subviews.firstObject;
    if ([surface isKindOfClass:MTKView.class]) ((MTKView*)surface).paused=NO;
}
@end
int main(int argc,char** argv) {@autoreleasepool{return UIApplicationMain(argc,argv,nil,NSStringFromClass(FCAEApp.class));}}
