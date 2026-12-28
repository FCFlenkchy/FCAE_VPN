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
#include <cstdint>
#include <cmath>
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
// Separable Gaussian for box-shadow blur: one pass per direction, writes
// limited to the encoder's scissor, reads unrestricted so the edge still
// blends with pixels just outside it.
static const char* shader_blur = R"MSL(
#include <metal_stdlib>
using namespace metal;
struct In { float2 position [[attribute(0)]]; float2 uv [[attribute(1)]]; float4 colour [[attribute(2)]]; };
struct Out { float4 position [[position]]; float2 uv; float4 colour; };
struct Uniforms { float4x4 matrix; float2 translation; };
struct Blur { float2 step_size; float sigma; int radius; };
vertex Out vertex_main(In in [[stage_in]], constant Uniforms& u [[buffer(1)]]) {
    Out out; out.position=u.matrix * float4(in.position+u.translation,0,1); out.uv=in.uv; out.colour=in.colour; return out;
}
fragment float4 fragment_blur(Out in [[stage_in]], texture2d<float> tex [[texture(0)]], sampler smp [[sampler(0)]], constant Blur& b [[buffer(0)]]) {
    float4 sum=float4(0.0); float total=0.0;
    for(int i=-b.radius;i<=b.radius;++i){
        float wgt=exp(-float(i*i)/(2.0*b.sigma*b.sigma));
        sum+=tex.sample(smp, in.uv+b.step_size*float(i))*wgt; total+=wgt;
    }
    return sum/total;
}
)MSL";
struct BlurUniforms { float step_x, step_y, sigma; int radius; };
// One compiled box-shadow blur: the sigma RmlUi derived from the radius.
struct FilterData { float sigma=1.0f; };
class RendererMetal : public Rml::RenderInterface {
    id<MTLRenderPipelineState> pipeline=nil, pipeline_layer=nil;
    id<MTLSamplerState> sampler=nil;
    id<MTLTexture> white=nil;
    Rml::Matrix4f projection=Rml::Matrix4f::Identity(), transform=Rml::Matrix4f::Identity();
    bool scissor_enabled=false, clip_empty=false;
    Rml::Rectanglei scissor;

    // Layer stack: window-sized colour targets in their own render passes on
    // a private queue, one shared stencil texture for the clip masks, and two
    // postprocess targets the blur ping-pongs between. The host's encoder is
    // only touched again for the final blit into the drawable.
    struct Layer { id<MTLTexture> color=nil; id<MTLCommandBuffer> cb=nil; id<MTLRenderCommandEncoder> enc=nil; bool open=false; };
    std::vector<Layer> layers;
    std::vector<id<MTLTexture>> posts;
    size_t layers_size=0;
    id<MTLCommandQueue> queue=nil;
    id<MTLTexture> stencil_tex=nil;
    id<MTLBuffer> quad=nil;
    int quad_w=0, quad_h=0;
    int layer_pw=0, layer_ph=0;
    id<MTLRenderCommandEncoder> host_enc=nil;
    id<MTLRenderPipelineState> pipeline_opaque=nil, pipeline_blur=nil, pipeline_mask=nil;
    id<MTLDepthStencilState> dss_bypass=nil, dss_mask_write=nil, dss_mask_incr=nil, dss_mask_test=nil;
    id<MTLRenderPipelineState> active_pipeline=nil;
    bool clip_mask_enabled=false;
    unsigned stencil_ref=0; // last restored stencil reference, as GL tracked it
public:
    Texture sponsor[2];
    ~RendererMetal() override {
        DestroyLayers();
        FCAE_RELEASE(quad); FCAE_RELEASE(stencil_tex); FCAE_RELEASE(queue);
        FCAE_RELEASE(pipeline_opaque); FCAE_RELEASE(pipeline_blur); FCAE_RELEASE(pipeline_mask);
        FCAE_RELEASE(dss_bypass); FCAE_RELEASE(dss_mask_write); FCAE_RELEASE(dss_mask_incr); FCAE_RELEASE(dss_mask_test);
        FCAE_RELEASE(white); FCAE_RELEASE(sampler); FCAE_RELEASE(pipeline_layer); FCAE_RELEASE(pipeline);
    }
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
        if(!pipeline) { NSLog(@"RmlUi Metal pipeline: %@",error);FCAE_RELEASE(desc);FCAE_RELEASE(vs);FCAE_RELEASE(fs);FCAE_RELEASE(library);return false; }
        // Layer passes attach the same combined depth/stencil texture to both
        // attachment descriptors. Their pipelines must declare that format;
        // the host and postprocess passes remain color-only.
        desc.depthAttachmentPixelFormat=MTLPixelFormatDepth32Float_Stencil8;
        desc.stencilAttachmentPixelFormat=MTLPixelFormatDepth32Float_Stencil8;
        pipeline_layer=[device newRenderPipelineStateWithDescriptor:desc error:&error];
        FCAE_RELEASE(desc);
        if(!pipeline_layer) { NSLog(@"RmlUi Metal layer pipeline: %@",error);FCAE_RELEASE(vs);FCAE_RELEASE(fs);FCAE_RELEASE(library);return false; }
        MTLSamplerDescriptor* samplerDesc=[[MTLSamplerDescriptor alloc] init];
        samplerDesc.minFilter=MTLSamplerMinMagFilterLinear;samplerDesc.magFilter=MTLSamplerMinMagFilterLinear;
        // Artwork carries a generated mip chain (LoadTexture); the font atlas
        // has a single level, where the sampler clamps LOD to 0.
        samplerDesc.mipFilter=MTLSamplerMipFilterLinear;
        samplerDesc.sAddressMode=MTLSamplerAddressModeClampToEdge;samplerDesc.tAddressMode=MTLSamplerAddressModeClampToEdge;
        sampler=[device newSamplerStateWithDescriptor:samplerDesc]; FCAE_RELEASE(samplerDesc);
        const unsigned char opaque[4]={255,255,255,255}; white=MakeTexture(opaque,1,1);

        // Companion passes: an opaque composite (blend mode Replace), the blur
        // fragment, and a colour-mask-off variant for writing clip masks.
        id<MTLLibrary> blur_lib=[device newLibraryWithSource:[NSString stringWithUTF8String:shader_blur] options:nil error:&error];
        if(!blur_lib) { NSLog(@"RmlUi Metal blur shader: %@",error); return false; }
        id<MTLFunction> blur_fs=[blur_lib newFunctionWithName:@"fragment_blur"];
        auto make_pipe=[&](id<MTLFunction> ff,bool blend,MTLColorWriteMask wmask,bool layer_pass)->id<MTLRenderPipelineState>{
            MTLRenderPipelineDescriptor* d=[[MTLRenderPipelineDescriptor alloc] init];
            d.vertexFunction=vs; d.fragmentFunction=ff;
            d.colorAttachments[0].pixelFormat=MTLPixelFormatBGRA8Unorm;
            d.colorAttachments[0].blendingEnabled=blend?YES:NO;
            if(blend){
                d.colorAttachments[0].sourceRGBBlendFactor=MTLBlendFactorOne;
                d.colorAttachments[0].destinationRGBBlendFactor=MTLBlendFactorOneMinusSourceAlpha;
                d.colorAttachments[0].sourceAlphaBlendFactor=MTLBlendFactorOne;
                d.colorAttachments[0].destinationAlphaBlendFactor=MTLBlendFactorOneMinusSourceAlpha;
            }
            d.colorAttachments[0].writeMask=wmask;
            if(layer_pass) {
                d.depthAttachmentPixelFormat=MTLPixelFormatDepth32Float_Stencil8;
                d.stencilAttachmentPixelFormat=MTLPixelFormatDepth32Float_Stencil8;
            }
            MTLVertexDescriptor* v=[MTLVertexDescriptor vertexDescriptor];
            v.attributes[0].format=MTLVertexFormatFloat2;v.attributes[0].offset=offsetof(Rml::Vertex,position);v.attributes[0].bufferIndex=0;
            v.attributes[1].format=MTLVertexFormatFloat2;v.attributes[1].offset=offsetof(Rml::Vertex,tex_coord);v.attributes[1].bufferIndex=0;
            v.attributes[2].format=MTLVertexFormatUChar4Normalized;v.attributes[2].offset=offsetof(Rml::Vertex,colour);v.attributes[2].bufferIndex=0;
            v.layouts[0].stride=sizeof(Rml::Vertex);d.vertexDescriptor=v;
            NSError* e=nil; id<MTLRenderPipelineState> p=[device newRenderPipelineStateWithDescriptor:d error:&e];
            if(!p) NSLog(@"RmlUi Metal pipeline: %@",e);
            FCAE_RELEASE(d); return p;
        };
        pipeline_opaque=make_pipe([library newFunctionWithName:@"fragment_main"],false,MTLColorWriteMaskAll,true);
        pipeline_mask=make_pipe([library newFunctionWithName:@"fragment_main"],false,MTLColorWriteMaskNone,true);
        pipeline_blur=make_pipe(blur_fs,true,MTLColorWriteMaskAll,false);
        FCAE_RELEASE(blur_lib);
        if(!pipeline_opaque || !pipeline_mask || !pipeline_blur) return false;

        auto make_dss=[](MTLCompareFunction cmp,MTLStencilOperation pass_op,uint32_t wmask)->id<MTLDepthStencilState>{
            MTLDepthStencilDescriptor* d=[[MTLDepthStencilDescriptor alloc] init];
            d.depthCompareFunction=MTLCompareFunctionAlways;
            MTLStencilDescriptor* st=[[MTLStencilDescriptor alloc] init];
            st.stencilCompareFunction=cmp;
            st.stencilFailureOperation=MTLStencilOperationKeep;
            st.depthFailureOperation=MTLStencilOperationKeep;
            st.depthStencilPassOperation=pass_op;
            st.readMask=0xFF; st.writeMask=wmask;
            d.frontFaceStencil=st; d.backFaceStencil=st;
            id<MTLDepthStencilState> s=[device newDepthStencilStateWithDescriptor:d];
            FCAE_RELEASE(d); FCAE_RELEASE(st); return s;
        };
        MTLDepthStencilDescriptor* bypass=[[MTLDepthStencilDescriptor alloc] init];
        bypass.depthCompareFunction=MTLCompareFunctionAlways; // nil stencil = test off
        dss_bypass=[device newDepthStencilStateWithDescriptor:bypass]; FCAE_RELEASE(bypass);
        dss_mask_write=make_dss(MTLCompareFunctionAlways,MTLStencilOperationReplace,0xFF);
        dss_mask_incr=make_dss(MTLCompareFunctionAlways,MTLStencilOperationIncrementClamp,0xFF);
        dss_mask_test=make_dss(MTLCompareFunctionEqual,MTLStencilOperationKeep,0x0);
        queue=[device newCommandQueue];
        FCAE_RELEASE(vs); FCAE_RELEASE(fs); FCAE_RELEASE(library); FCAE_RELEASE(blur_fs);
        if(!dss_bypass||!dss_mask_write||!dss_mask_incr||!dss_mask_test||!queue) return false;
        return sampler && white;
    }
    id<MTLTexture> MakeTexture(const uint8_t* bytes,int w,int h,bool mipmapped=false) {
        if(!bytes || w<=0 || h<=0 || w>16384 || h>16384) return nil;
        // Mip generation needs a command queue; the shared 1x1 white texture
        // is built before the queue exists and never needs a chain.
        if(mipmapped && !queue) mipmapped=false;
        MTLTextureDescriptor* desc=[MTLTextureDescriptor texture2DDescriptorWithPixelFormat:MTLPixelFormatRGBA8Unorm width:w height:h mipmapped:mipmapped?YES:NO];
#if TARGET_OS_OSX
        desc.storageMode=MTLStorageModeManaged;
#else
        desc.storageMode=MTLStorageModeShared;
#endif
        desc.usage=MTLTextureUsageShaderRead;
        id<MTLTexture> tex=[device newTextureWithDescriptor:desc];
        if(tex) {
            [tex replaceRegion:MTLRegionMake2D(0,0,w,h) mipmapLevel:0 withBytes:bytes bytesPerRow:size_t(w)*4];
            if(mipmapped) {
                id<MTLCommandBuffer> cb=[queue commandBuffer];
                id<MTLBlitCommandEncoder> blit=[cb blitCommandEncoder];
                if(blit) {
                    [blit generateMipmapsForTexture:tex];
                    [blit endEncoding];
                    [cb commit];
                    [cb waitUntilCompleted];
                } else {
                    [cb commit];
                }
            }
        }
        return tex;
    }
    // The base layer lives in a render pass of its own; the host's encoder is
    // kept aside and only used again in End() for the blit into the drawable.
    void Begin(int w,int h) {
        host_enc=encoder;
        const int pw=std::max(1,physical_width), ph=std::max(1,physical_height);
        if(pw!=layer_pw||ph!=layer_ph){ DestroyLayers(); layer_pw=pw; layer_ph=ph; }
        if(!EnsureLayers()){ layers_size=0; }
        else {
            layers_size=1;
            OpenLayer(layers[0],MTLLoadActionClear,MTLLoadActionClear,0.f);
        }
        if(quad_w!=w||quad_h!=h||!quad) BuildQuad(w,h);
        projection=Rml::Matrix4f::ProjectOrtho(0.f,float(w),float(h),0.f,-10000.f,10000.f);
        transform=Rml::Matrix4f::Identity();scissor_enabled=false;clip_empty=false;
        clip_mask_enabled=false;
        auto* frame_pipeline=layers_size>0 ? pipeline_layer : pipeline;
        if(encoder) { [encoder setRenderPipelineState:frame_pipeline]; active_pipeline=frame_pipeline; [encoder setFragmentSamplerState:sampler atIndex:0];
            [encoder setScissorRect:MTLScissorRect{0,0,NSUInteger(pw),NSUInteger(ph)}]; }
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
    void DrawGeometry(Rml::CompiledGeometryHandle h,Rml::Vector2f translation,Rml::TextureHandle texture) {
        auto* g=reinterpret_cast<Geometry*>(h); if(!g || !encoder) return;
        auto* tex=reinterpret_cast<Texture*>(texture);id<MTLTexture> image=tex && tex->image ? tex->image : white;
        Uniforms u{}; const auto matrix=projection*transform;std::copy(matrix.data(),matrix.data()+16,u.matrix);
        u.translation[0]=translation.x;u.translation[1]=translation.y;
        [encoder setVertexBuffer:g->vertices offset:0 atIndex:0];[encoder setVertexBytes:&u length:sizeof(u) atIndex:1];
        [encoder setFragmentTexture:image atIndex:0];
        [encoder drawIndexedPrimitives:MTLPrimitiveTypeTriangle indexCount:g->count indexType:MTLIndexTypeUInt32 indexBuffer:g->indices indexBufferOffset:0];
    }
    void RenderGeometry(Rml::CompiledGeometryHandle h,Rml::Vector2f translation,Rml::TextureHandle texture) override {
        auto* g=reinterpret_cast<Geometry*>(h); if(!g || !encoder || clip_empty) return;
        auto* frame_pipeline=layers_size>0 ? pipeline_layer : pipeline;
        if(active_pipeline!=frame_pipeline){ [encoder setRenderPipelineState:frame_pipeline]; active_pipeline=frame_pipeline; }
        DrawGeometry(h,translation,texture);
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
        // Artwork/images get a mip chain + trilinear sampling so they stay
        // smooth at reduced sizes; font atlases keep single-level textures.
        auto t=std::make_unique<Texture>(); t->image=MakeTexture(image.pixels.data(),image.width,image.height,true); if(!t->image) return 0;
        t->w=image.width;t->h=image.height;return reinterpret_cast<Rml::TextureHandle>(t.release());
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

    // -- Clip masks ---------------------------------------------------------
    // The mask geometry is drawn with the colour channels off into the shared
    // stencil; later draws test against it. A Set clears the stencil first,
    // which on Metal means ending the pass (a load action is fixed when the
    // encoder is created) and starting the next one with the clear.
    void EnableClipMask(bool enable) override {
        clip_mask_enabled=enable;
        if(!encoder) return;
        if(enable){ [encoder setDepthStencilState:dss_mask_test]; [encoder setStencilReferenceValue:stencil_ref]; }
        else [encoder setDepthStencilState:dss_bypass];
    }
    void RenderToClipMask(Rml::ClipMaskOperation op,Rml::CompiledGeometryHandle g,Rml::Vector2f tr) override {
        using Rml::ClipMaskOperation;
        id<MTLDepthStencilState> write_state=dss_mask_write;
        unsigned write_value=1, test_value=1;
        switch(op){
        case ClipMaskOperation::Set:
            ReopenCurrent(MTLLoadActionClear,0);
            break;
        case ClipMaskOperation::SetInverse:
            ReopenCurrent(MTLLoadActionClear,1);
            write_value=0;
            break;
        case ClipMaskOperation::Intersect:
            write_state=dss_mask_incr;
            test_value=stencil_ref+1;
            break;
        }
        if(!clip_empty){
            [encoder setRenderPipelineState:pipeline_mask]; active_pipeline=pipeline_mask;
            [encoder setDepthStencilState:write_state];
            [encoder setStencilReferenceValue:write_value];
            DrawGeometry(g,tr,{});
        }
        stencil_ref=test_value;
        if(clip_mask_enabled){ [encoder setDepthStencilState:dss_mask_test]; [encoder setStencilReferenceValue:stencil_ref]; }
        else [encoder setDepthStencilState:dss_bypass];
    }

    // -- Layers -------------------------------------------------------------
    Rml::LayerHandle PushLayer() override {
        if(!EnsureLayers()) return 0;
        const size_t idx=layers_size;
        if(idx>=layers.size()){
            Layer fresh; fresh.color=MakeColorTexture(layer_pw,layer_ph);
            if(!fresh.color) return 0;
            layers.push_back(fresh);
        }
        layers_size+=1;
        OpenLayer(layers[idx],MTLLoadActionClear,MTLLoadActionLoad,0);
        return (Rml::LayerHandle)idx;
    }
    void PopLayer() override {
        if(layers_size<=1) return;
        CloseLayer(layers[layers_size-1]);
        layers_size-=1;
        Layer& back=layers[layers_size-1];
        if(!back.open) OpenLayer(back,MTLLoadActionLoad,MTLLoadActionLoad,0);
        encoder=back.enc;
    }
    void CompositeLayers(Rml::LayerHandle src_h,Rml::LayerHandle dst_h,Rml::BlendMode blend,
                         Rml::Span<const Rml::CompiledFilterHandle> filters) override {
        if(!EnsureLayers()||src_h>=layers_size||dst_h>=layers_size) return;
        Layer& src=layers[src_h]; Layer& dst=layers[dst_h];
        CloseLayer(src); // committed now; the queue runs it before any pass enqueued later
        id<MTLTexture> source=src.color;
        if(src_h==dst_h){
            // Drawing a layer onto itself would sample the texture being
            // rendered into; go through a postprocess target first.
            CopyPass(src.color,posts[0]);
            source=posts[0];
        }
        for(const Rml::CompiledFilterHandle fh:filters){
            const auto* f=reinterpret_cast<const FilterData*>(fh);
            if(!f) continue;
            source=BlurPass(source,f->sigma);
        }
        if(!dst.open) OpenLayer(dst,MTLLoadActionLoad,MTLLoadActionLoad,0);
        MTLScissorRect sr=CurrentScissor();
        if(sr.width==0||sr.height==0){ encoder=dst.enc; return; }
        [dst.enc setRenderPipelineState:(blend==Rml::BlendMode::Replace?pipeline_opaque:pipeline_layer)];
        active_pipeline=(blend==Rml::BlendMode::Replace?pipeline_opaque:pipeline_layer);
        [dst.enc setScissorRect:sr];
        DrawQuad(dst.enc,source);
        // Element draws continue on the destination with the ordinary pipeline;
        // the stencil and scissor states are untouched.
        [dst.enc setRenderPipelineState:pipeline_layer]; active_pipeline=pipeline_layer;
        encoder=dst.enc;
    }
    Rml::TextureHandle SaveLayerAsTexture() override {
        if(!EnsureLayers()||layers_size==0) return 0;
        MTLScissorRect sr=CurrentScissor();
        if(sr.width==0||sr.height==0) return 0;
        Layer& top=layers[layers_size-1];
        CloseLayer(top);
        MTLTextureDescriptor* d=[MTLTextureDescriptor texture2DDescriptorWithPixelFormat:MTLPixelFormatBGRA8Unorm
            width:sr.width height:sr.height mipmapped:NO];
#if TARGET_OS_OSX
        d.storageMode=MTLStorageModeManaged;
#else
        d.storageMode=MTLStorageModeShared;
#endif
        d.usage=MTLTextureUsageShaderRead;
        id<MTLTexture> copy=[device newTextureWithDescriptor:d];
        if(!copy){ OpenLayer(top,MTLLoadActionLoad,MTLLoadActionLoad,0); return 0; }
        // Metal's origin is the top-left, which is also RmlUi's, so the copy
        // needs no flip: scissor region straight into the corner.
        id<MTLCommandBuffer> cb=[queue commandBuffer];
        id<MTLBlitCommandEncoder> blit=[cb blitCommandEncoder];
        [blit copyFromTexture:top.color sourceSlice:0 sourceLevel:0
            sourceOrigin:MTLOriginMake(sr.x,sr.y,0) sourceSize:MTLSizeMake(sr.width,sr.height,1)
            toTexture:copy destinationSlice:0 destinationLevel:0 destinationOrigin:MTLOriginMake(0,0,0)];
        [blit endEncoding]; [cb commit];
        OpenLayer(top,MTLLoadActionLoad,MTLLoadActionLoad,0); // layer content carries on
        auto* t=new Texture(); t->image=copy; t->w=int(sr.width); t->h=int(sr.height);
        return reinterpret_cast<Rml::TextureHandle>(t);
    }

    // -- Filters ------------------------------------------------------------
    Rml::CompiledFilterHandle CompileFilter(const Rml::String& name,const Rml::Dictionary& parameters) override {
        if(name=="blur"){
            auto* f=new FilterData();
            f->sigma=Rml::Get(parameters,"sigma",1.0f);
            return (Rml::CompiledFilterHandle)f;
        }
        Rml::Log::Message(Rml::Log::LT_WARNING,"fcae_rmlui: unsupported filter '%s'.",name.c_str());
        return 0;
    }
    void ReleaseFilter(Rml::CompiledFilterHandle h) override { delete reinterpret_cast<FilterData*>(h); }

    // -- Layer plumbing -----------------------------------------------------
    bool EnsureLayers(){
        if(layer_pw<=0||layer_ph<=0) return false;
        if(layers.empty()){
            MTLTextureDescriptor* d=[MTLTextureDescriptor texture2DDescriptorWithPixelFormat:MTLPixelFormatDepth32Float_Stencil8
                width:layer_pw height:layer_ph mipmapped:NO];
            d.storageMode=MTLStorageModePrivate;
            d.usage=MTLTextureUsageRenderTarget;
            stencil_tex=[device newTextureWithDescriptor:d];
            if(!stencil_tex) return false;
            Layer base; base.color=MakeColorTexture(layer_pw,layer_ph);
            if(!base.color){ FCAE_RELEASE(stencil_tex); return false; }
            for(int i=0;i<2;++i){
                id<MTLTexture> t=MakeColorTexture(layer_pw,layer_ph);
                if(!t){ // all or nothing: a half-built stack must not look initialized
                    FCAE_RELEASE(base.color); FCAE_RELEASE(stencil_tex);
                    for(auto& q:posts) FCAE_RELEASE(q);
                    posts.clear();
                    return false;
                }
                posts.push_back(t);
            }
            layers.push_back(base);
        }
        return true;
    }
    void DestroyLayers(){
        for(auto& L:layers){
            if(L.open && L.enc){ [L.enc endEncoding]; if(L.cb) [L.cb commit]; L.open=false; L.enc=nil; }
            FCAE_RELEASE(L.color); L.cb=nil;
        }
        layers.clear();
        for(auto& t:posts) FCAE_RELEASE(t);
        posts.clear();
        FCAE_RELEASE(stencil_tex);
        layers_size=0;
    }
    id<MTLTexture> MakeColorTexture(int w,int h){
        MTLTextureDescriptor* d=[MTLTextureDescriptor texture2DDescriptorWithPixelFormat:MTLPixelFormatBGRA8Unorm
            width:w height:h mipmapped:NO];
        d.storageMode=MTLStorageModePrivate; // written and sampled by the GPU only
        d.usage=MTLTextureUsageRenderTarget|MTLTextureUsageShaderRead;
        return [device newTextureWithDescriptor:d];
    }
    void BuildQuad(int w,int h){
        FCAE_RELEASE(quad); quad_w=w; quad_h=h;
        if(w<=0||h<=0) return;
        const Rml::Vertex v[4]={
            {{0.f,0.f},{255,255,255,255},{0.f,0.f}},
            {{float(w),0.f},{255,255,255,255},{1.f,0.f}},
            {{0.f,float(h)},{255,255,255,255},{0.f,1.f}},
            {{float(w),float(h)},{255,255,255,255},{1.f,1.f}},
        };
        quad=[device newBufferWithBytes:v length:sizeof(v) options:MTLResourceStorageModeShared];
    }
    MTLScissorRect FullScissor(){ return MTLScissorRect{0,0,NSUInteger(std::max(1,layer_pw)),NSUInteger(std::max(1,layer_ph))}; }
    MTLScissorRect CurrentScissor(){
        if(!scissor_enabled) return FullScissor();
        const int l=std::clamp(int(scissor.Left()*pixel_scale),0,layer_pw);
        const int t=std::clamp(int(scissor.Top()*pixel_scale),0,layer_ph);
        const int r=std::clamp(int(scissor.Right()*pixel_scale),l,layer_pw);
        const int b=std::clamp(int(scissor.Bottom()*pixel_scale),t,layer_ph);
        if(r<=l||b<=t) return MTLScissorRect{0,0,0,0};
        return MTLScissorRect{NSUInteger(l),NSUInteger(t),NSUInteger(r-l),NSUInteger(b-t)};
    }
    void OpenLayer(Layer& L,MTLLoadAction color_action,MTLLoadAction stencil_action,unsigned stencil_clear){
        if(L.open) CloseLayer(L);
        L.cb=[queue commandBuffer];
        MTLRenderPassDescriptor* rp=[MTLRenderPassDescriptor renderPassDescriptor];
        rp.colorAttachments[0].texture=L.color;
        rp.colorAttachments[0].loadAction=color_action;
        rp.colorAttachments[0].storeAction=MTLStoreActionStore;
        if(color_action==MTLLoadActionClear) rp.colorAttachments[0].clearColor=MTLClearColorMake(0,0,0,0);
        // A combined depth/stencil texture is attached to both descriptors.
        // Each aspect keeps its own load/store action; depth is discarded.
        rp.depthAttachment.texture=stencil_tex;
        rp.depthAttachment.loadAction=MTLLoadActionDontCare;
        rp.depthAttachment.storeAction=MTLStoreActionDontCare;
        rp.stencilAttachment.texture=stencil_tex;
        rp.stencilAttachment.loadAction=stencil_action;
        rp.stencilAttachment.storeAction=MTLStoreActionStore;
        if(stencil_action==MTLLoadActionClear) rp.stencilAttachment.clearStencil=stencil_clear;
        L.enc=[L.cb renderCommandEncoderWithDescriptor:rp];
        L.open=true; encoder=L.enc;
        active_pipeline=nil;
        [encoder setRenderPipelineState:pipeline_layer]; active_pipeline=pipeline_layer;
        [encoder setFragmentSamplerState:sampler atIndex:0];
        MTLScissorRect sr=CurrentScissor();
        [encoder setScissorRect:(sr.width&&sr.height)?sr:MTLScissorRect{0,0,1,1}];
        if(clip_mask_enabled){ [encoder setDepthStencilState:dss_mask_test]; [encoder setStencilReferenceValue:stencil_ref]; }
        else [encoder setDepthStencilState:dss_bypass];
    }
    void CloseLayer(Layer& L){
        if(!L.open) return;
        [L.enc endEncoding];
        if(L.cb) [L.cb commit];
        L.enc=nil; L.open=false;
    }
    // A Set clears the stencil, so the current pass has to end and a new one
    // begins with that clear as its load action.
    void ReopenCurrent(MTLLoadAction stencil_action,unsigned clear_value){
        if(!encoder || layers_size==0) return;
        Layer& L=layers[layers_size-1];
        if(L.enc!=encoder) return; // only the pass that owns the current layer
        CloseLayer(L);
        OpenLayer(L,MTLLoadActionLoad,stencil_action,clear_value);
    }
    void DrawQuad(id<MTLRenderCommandEncoder> enc,id<MTLTexture> source){
        Uniforms u{}; const auto matrix=projection;std::copy(matrix.data(),matrix.data()+16,u.matrix);
        u.translation[0]=0;u.translation[1]=0;
        [enc setVertexBuffer:quad offset:0 atIndex:0];
        [enc setVertexBytes:&u length:sizeof(u) atIndex:1];
        [enc setFragmentTexture:source atIndex:0];
        [enc setFragmentSamplerState:sampler atIndex:0];
        [enc drawPrimitives:MTLPrimitiveTypeTriangleStrip vertexStart:0 vertexCount:4];
    }
    // Two separable passes over the postprocess pair: horizontal from the
    // source into one target, vertical into the other. Writes are scissored to
    // the region RmlUi asked for; reads are not, so the edge blends.
    id<MTLTexture> BlurPass(id<MTLTexture> source,float sigma){
        int radius=int(std::ceil(3.0f*sigma));
        if(radius>64) radius=64;
        if(radius<1) radius=1;
        id<MTLTexture> a=(source==posts[0])?posts[1]:posts[0];
        id<MTLTexture> b=(a==posts[0])?posts[1]:posts[0];
        BlurDraw(source,a,1.f/float(layer_pw),0.f,sigma,radius);
        BlurDraw(a,b,0.f,1.f/float(layer_ph),sigma,radius);
        return b;
    }
    void CopyPass(id<MTLTexture> source,id<MTLTexture> dest){
        id<MTLCommandBuffer> cb=[queue commandBuffer];
        MTLRenderPassDescriptor* rp=[MTLRenderPassDescriptor renderPassDescriptor];
        rp.colorAttachments[0].texture=dest;
        rp.colorAttachments[0].loadAction=MTLLoadActionClear;
        rp.colorAttachments[0].storeAction=MTLStoreActionStore;
        rp.colorAttachments[0].clearColor=MTLClearColorMake(0,0,0,0);
        id<MTLRenderCommandEncoder> enc=[cb renderCommandEncoderWithDescriptor:rp];
        [enc setRenderPipelineState:pipeline]; active_pipeline=pipeline;
        MTLScissorRect sr=CurrentScissor();
        [enc setScissorRect:(sr.width&&sr.height)?sr:FullScissor()];
        DrawQuad(enc,source);
        [enc endEncoding];
        [cb commit];
    }
    void BlurDraw(id<MTLTexture> source,id<MTLTexture> dest,float sx,float sy,float sigma,int radius){
        id<MTLCommandBuffer> cb=[queue commandBuffer];
        MTLRenderPassDescriptor* rp=[MTLRenderPassDescriptor renderPassDescriptor];
        rp.colorAttachments[0].texture=dest;
        rp.colorAttachments[0].loadAction=MTLLoadActionClear;
        rp.colorAttachments[0].storeAction=MTLStoreActionStore;
        rp.colorAttachments[0].clearColor=MTLClearColorMake(0,0,0,0);
        id<MTLRenderCommandEncoder> enc=[cb renderCommandEncoderWithDescriptor:rp];
        BlurUniforms b{sx,sy,sigma,radius};
        [enc setRenderPipelineState:pipeline_blur]; active_pipeline=pipeline_blur;
        [enc setVertexBuffer:quad offset:0 atIndex:0];
        Uniforms u{}; const auto matrix=projection;std::copy(matrix.data(),matrix.data()+16,u.matrix);
        u.translation[0]=0;u.translation[1]=0;
        [enc setVertexBytes:&u length:sizeof(u) atIndex:1];
        [enc setFragmentTexture:source atIndex:0];
        [enc setFragmentSamplerState:sampler atIndex:0];
        [enc setFragmentBytes:&b length:sizeof(b) atIndex:0];
        MTLScissorRect sr=CurrentScissor();
        [enc setScissorRect:(sr.width&&sr.height)?sr:FullScissor()];
        [enc drawPrimitives:MTLPrimitiveTypeTriangleStrip vertexStart:0 vertexCount:4];
        [enc endEncoding];
        [cb commit];
    }
    // The frame's last step: the base layer goes onto the drawable in the
    // host's own pass, which has been waiting open since Begin.
    void End(){
        for(auto& L:layers) CloseLayer(L);
        // The layer passes run on this renderer's private queue; the host's
        // command buffer lives on a different one (main_macos_metal.mm,
        // ios/App.mm), and Metal only orders command buffers inside a queue.
        // Without this barrier the host can sample layers[0].color before the
        // layer passes finish, and the next frame's clear can race the
        // previous frame's blit. A shared-event barrier would keep it async,
        // but the render encoder cannot encode one, so the wait stays -- it is
        // gated on a layer having been committed at all.
        if(layers_size>0 && layers[0].cb) [layers[0].cb waitUntilCompleted];
        if(host_enc && layers_size>0 && layers[0].color){
            [host_enc setRenderPipelineState:pipeline]; active_pipeline=pipeline;
            [host_enc setScissorRect:FullScissor()];
            DrawQuad(host_enc,layers[0].color);
        }
        encoder=nil; host_enc=nil; layers_size=0;
    }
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
void RendererEndFrame() { if(renderer) renderer->End(); encoder=nil; }
void RendererSetPixelScale(float scale) { pixel_scale=scale>0?scale:1; }
void RendererSponsorFrame(int slot,const uint8_t* pixels,int w,int h,uint64_t generation,uint8_t opacity) { if(renderer)renderer->SponsorFrame(slot,pixels,w,h,generation,opacity); }
}
#endif
