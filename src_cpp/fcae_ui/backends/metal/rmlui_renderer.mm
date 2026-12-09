// Metal renderer for the RmlUi documents, shared by macOS and iOS.
// Geometry and texture handles remain owned by RmlUi; the platform owns the
// device and current encoder and supplies both before a frame starts.
#include "fcae_ui/rml/fcae_rmlui_host.h"
#include "fcae_ui/backends/rmlui_assets.h"
#if defined(FCAE_RMLUI_METAL)
#import <Metal/Metal.h>
#import <TargetConditionals.h>
#include <RmlUi/Core.h>
#include "fcae.h"
#include "ui_render.h"
#include "fcae_logo.h"
#include "fcae_ui/rml/fcae_icons.h"
#include "mountain_png.h"
#include <algorithm>
#include <cstddef>
#include <memory>
#include <vector>
#if __has_feature(objc_arc)
#define FCAE_RELEASE(object) do { (object) = nil; } while (0)
#else
#define FCAE_RELEASE(object) do { [(object) release]; (object) = nil; } while (0)
#endif
namespace {
id<MTLDevice> device=nil;
id<MTLRenderCommandEncoder> encoder=nil;
int physical_width=0, physical_height=0;
float pixel_scale=1.f;
struct Geometry {
    id<MTLBuffer> vertices=nil, indices=nil;
    NSUInteger count=0;
    ~Geometry() { FCAE_RELEASE(vertices); FCAE_RELEASE(indices); }
};
struct Texture { id<MTLTexture> image=nil; int w=0,h=0; uint64_t generation=0; unsigned opacity=0; ~Texture(){FCAE_RELEASE(image);} };
struct Uniforms { float matrix[16]; float translation[2]; float padding[2]; };
static const char* shader=R"MSL(
#include <metal_stdlib>
using namespace metal;
struct In { float2 position [[attribute(0)]]; float2 uv [[attribute(1)]]; float4 colour [[attribute(2)]]; };
struct Out { float4 position [[position]]; float2 uv; float4 colour; };
struct Uniforms { float4x4 matrix; float2 translation; };
vertex Out vertex_main(In in [[stage_in]], constant Uniforms& u [[buffer(1)]]) {
    Out out; out.position=u.matrix * float4(in.position+u.translation,0,1); out.uv=in.uv; out.colour=in.colour; return out;
}
fragment float4 fragment_main(Out in [[stage_in]], texture2d<float> tex [[texture(0)]], sampler smp [[sampler(0)]]) {
    return in.colour*tex.sample(smp,in.uv);
}
)MSL";
class RendererMetal : public Rml::RenderInterface {
    id<MTLRenderPipelineState> pipeline=nil;
    id<MTLSamplerState> sampler=nil;
    id<MTLTexture> white=nil;
    Rml::Matrix4f projection=Rml::Matrix4f::Identity(), transform=Rml::Matrix4f::Identity();
    bool scissor_enabled=false, clip_empty=false;
    Rml::Rectanglei scissor;
public:
    Texture sponsor[2];
    ~RendererMetal() override { FCAE_RELEASE(white); FCAE_RELEASE(sampler); FCAE_RELEASE(pipeline); }
    bool Initialise() {
        if(!device) return false;
        NSError* error=nil;
        id<MTLLibrary> library=[device newLibraryWithSource:[NSString stringWithUTF8String:shader] options:nil error:&error];
        if(!library) { NSLog(@"RmlUi Metal shader: %@",error); return false; }
        id<MTLFunction> vs=[library newFunctionWithName:@"vertex_main"], fs=[library newFunctionWithName:@"fragment_main"];
        MTLRenderPipelineDescriptor* desc=[[MTLRenderPipelineDescriptor alloc] init];
        desc.vertexFunction=vs; desc.fragmentFunction=fs; desc.colorAttachments[0].pixelFormat=MTLPixelFormatBGRA8Unorm;
        auto* attachment=desc.colorAttachments[0]; attachment.blendingEnabled=YES;
        attachment.sourceRGBBlendFactor=MTLBlendFactorOne; attachment.destinationRGBBlendFactor=MTLBlendFactorOneMinusSourceAlpha;
        attachment.sourceAlphaBlendFactor=MTLBlendFactorOne; attachment.destinationAlphaBlendFactor=MTLBlendFactorOneMinusSourceAlpha;
        MTLVertexDescriptor* vertex=[MTLVertexDescriptor vertexDescriptor];
        vertex.attributes[0].format=MTLVertexFormatFloat2;vertex.attributes[0].offset=offsetof(Rml::Vertex,position);vertex.attributes[0].bufferIndex=0;
        vertex.attributes[1].format=MTLVertexFormatFloat2;vertex.attributes[1].offset=offsetof(Rml::Vertex,tex_coord);vertex.attributes[1].bufferIndex=0;
        vertex.attributes[2].format=MTLVertexFormatUChar4Normalized;vertex.attributes[2].offset=offsetof(Rml::Vertex,colour);vertex.attributes[2].bufferIndex=0;
        vertex.layouts[0].stride=sizeof(Rml::Vertex);desc.vertexDescriptor=vertex;
        pipeline=[device newRenderPipelineStateWithDescriptor:desc error:&error];
        FCAE_RELEASE(desc); FCAE_RELEASE(vs); FCAE_RELEASE(fs); FCAE_RELEASE(library);
        if(!pipeline) { NSLog(@"RmlUi Metal pipeline: %@",error);return false; }
        MTLSamplerDescriptor* samplerDesc=[[MTLSamplerDescriptor alloc] init];
        samplerDesc.minFilter=MTLSamplerMinMagFilterLinear;samplerDesc.magFilter=MTLSamplerMinMagFilterLinear;
        samplerDesc.sAddressMode=MTLSamplerAddressModeClampToEdge;samplerDesc.tAddressMode=MTLSamplerAddressModeClampToEdge;
        sampler=[device newSamplerStateWithDescriptor:samplerDesc]; FCAE_RELEASE(samplerDesc);
        const unsigned char opaque[4]={255,255,255,255}; white=MakeTexture(opaque,1,1);
        return sampler && white;
    }
    id<MTLTexture> MakeTexture(const uint8_t* bytes,int w,int h) {
        if(!bytes || w<=0 || h<=0 || w>16384 || h>16384) return nil;
        MTLTextureDescriptor* desc=[MTLTextureDescriptor texture2DDescriptorWithPixelFormat:MTLPixelFormatRGBA8Unorm width:w height:h mipmapped:NO];
#if TARGET_OS_OSX
        desc.storageMode=MTLStorageModeManaged;
#else
        desc.storageMode=MTLStorageModeShared;
#endif
        desc.usage=MTLTextureUsageShaderRead;
        id<MTLTexture> tex=[device newTextureWithDescriptor:desc];
        if(tex) [tex replaceRegion:MTLRegionMake2D(0,0,w,h) mipmapLevel:0 withBytes:bytes bytesPerRow:size_t(w)*4];
        return tex;
    }
    void Begin(int w,int h) {
        projection=Rml::Matrix4f::ProjectOrtho(0.f,float(w),float(h),0.f,-10000.f,10000.f);
        transform=Rml::Matrix4f::Identity();scissor_enabled=false;clip_empty=false;
        if(encoder) { [encoder setRenderPipelineState:pipeline]; [encoder setFragmentSamplerState:sampler atIndex:0];
            [encoder setScissorRect:MTLScissorRect{0,0,NSUInteger(std::max(1,physical_width)),NSUInteger(std::max(1,physical_height))}]; }
    }
    Rml::CompiledGeometryHandle CompileGeometry(Rml::Span<const Rml::Vertex> vertices,Rml::Span<const int> indices) override {
        if(vertices.empty() || indices.empty()) return 0;
        auto g=std::make_unique<Geometry>();
        g->vertices=[device newBufferWithBytes:vertices.data() length:vertices.size()*sizeof(Rml::Vertex) options:MTLResourceStorageModeShared];
        g->indices=[device newBufferWithBytes:indices.data() length:indices.size()*sizeof(int) options:MTLResourceStorageModeShared];
        if(!g->vertices || !g->indices) return 0;
        g->count=indices.size();return reinterpret_cast<Rml::CompiledGeometryHandle>(g.release());
    }
    void ReleaseGeometry(Rml::CompiledGeometryHandle h) override { delete reinterpret_cast<Geometry*>(h); }
    void RenderGeometry(Rml::CompiledGeometryHandle h,Rml::Vector2f translation,Rml::TextureHandle texture) override {
        auto* g=reinterpret_cast<Geometry*>(h); if(!g || !encoder || clip_empty) return;
        auto* tex=reinterpret_cast<Texture*>(texture);id<MTLTexture> image=tex && tex->image ? tex->image : white;
        Uniforms u{}; const auto matrix=projection*transform;std::copy(matrix.data(),matrix.data()+16,u.matrix);
        u.translation[0]=translation.x;u.translation[1]=translation.y;
        [encoder setVertexBuffer:g->vertices offset:0 atIndex:0];[encoder setVertexBytes:&u length:sizeof(u) atIndex:1];
        [encoder setFragmentTexture:image atIndex:0];
        [encoder drawIndexedPrimitives:MTLPrimitiveTypeTriangle indexCount:g->count indexType:MTLIndexTypeUInt32 indexBuffer:g->indices indexBufferOffset:0];
    }
    Rml::TextureHandle GenerateTexture(Rml::Span<const Rml::byte> bytes,Rml::Vector2i dim) override {
        if(bytes.empty()) return 0;
        auto t=std::make_unique<Texture>(); t->image=MakeTexture(bytes.data(),dim.x,dim.y); if(!t->image) return 0;
        t->w=dim.x;t->h=dim.y;return reinterpret_cast<Rml::TextureHandle>(t.release());
    }
    void ReleaseTexture(Rml::TextureHandle h) override {
        for(auto& s:sponsor) if(h==reinterpret_cast<Rml::TextureHandle>(&s)) return;
        delete reinterpret_cast<Texture*>(h);
    }
    void SponsorFrame(int i,const uint8_t* rgba,int w,int h,uint64_t generation,unsigned opacity) {
        if(i<0||i>1||!rgba||w<=0||h<=0||w>16384||h>16384) return;
        auto& s=sponsor[i]; if(s.image && s.w==w && s.h==h && s.generation==generation && s.opacity==opacity) return;
        std::vector<Rml::byte> bytes(rgba,rgba+size_t(w)*h*4);
        for(size_t j=0;j<bytes.size();j+=4) { unsigned a=(unsigned(bytes[j+3])*std::min(opacity,100u)+50)/100;
            for(int c=0;c<3;++c) bytes[j+c]=Rml::byte((bytes[j+c]*a+127)/255);bytes[j+3]=Rml::byte(a); }
        id<MTLTexture> fresh=MakeTexture(bytes.data(),w,h);if(!fresh)return;FCAE_RELEASE(s.image);s.image=fresh;
        s.w=w;s.h=h;s.generation=generation;s.opacity=opacity;
    }
    Rml::TextureHandle LoadTexture(Rml::Vector2i& dims,const Rml::String& source) override {
        if(source.find("fcae://sponsor/")!=Rml::String::npos) { auto& s=sponsor[source.find("background")!=Rml::String::npos?1:0];
            dims={std::max(1,s.w),std::max(1,s.h)};return reinterpret_cast<Rml::TextureHandle>(&s); }
        fcae_rml_assets::Image image;
        if (!fcae_rml_assets::load(source, image)) { return 0; }
        dims={image.width,image.height};
        return GenerateTexture({image.pixels.data(),image.pixels.size()},dims);
    }
    void EnableScissorRegion(bool enable) override { scissor_enabled=enable;if(!enable) clip_empty=false;if(!enable && encoder) [encoder setScissorRect:MTLScissorRect{0,0,NSUInteger(std::max(1,physical_width)),NSUInteger(std::max(1,physical_height))}]; }
    void SetScissorRegion(Rml::Rectanglei r) override {
        scissor=r;if(!encoder || !scissor_enabled)return;
        const int l=std::clamp(int(r.Left()*pixel_scale),0,physical_width),t=std::clamp(int(r.Top()*pixel_scale),0,physical_height);
        const int right=std::clamp(int(r.Right()*pixel_scale),l,physical_width),bottom=std::clamp(int(r.Bottom()*pixel_scale),t,physical_height);
        clip_empty=right<=l || bottom<=t;
        if(!clip_empty) [encoder setScissorRect:MTLScissorRect{NSUInteger(l),NSUInteger(t),NSUInteger(right-l),NSUInteger(bottom-t)}];
    }
    void SetTransform(const Rml::Matrix4f* m) override { transform=m?*m:Rml::Matrix4f::Identity(); }
};
std::unique_ptr<RendererMetal> renderer;
}
namespace fcae_rmlui {
void RendererSetMetalDevice(void* d) { device=(__bridge id<MTLDevice>)d; }
void RendererSetMetalEncoder(void* e,int w,int h) { encoder=(__bridge id<MTLRenderCommandEncoder>)e;physical_width=w;physical_height=h; }
Rml::RenderInterface* Renderer() { return renderer.get(); }
bool RendererInitialise(int,int) { renderer=std::make_unique<RendererMetal>(); if(!renderer->Initialise()){renderer.reset();return false;}return true; }
void RendererShutdown() { renderer.reset(); encoder=nil; }
void RendererBeginFrame(int w,int h) { if(renderer)renderer->Begin(w,h); }
void RendererEndFrame() { encoder=nil; }
void RendererSetPixelScale(float scale) { pixel_scale=scale>0?scale:1; }
void RendererSponsorFrame(int slot,const uint8_t* pixels,int w,int h,uint64_t generation,uint8_t opacity) { if(renderer)renderer->SponsorFrame(slot,pixels,w,h,generation,opacity); }
}
#endif
