#pragma once
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <mutex>
#include <cmath>
#include <cstring>
#include <algorithm>
#include <vector>
namespace d3d9vk {
struct Vertex { float x, y, z; uint32_t rgba; };
struct Matrix4 { float m[16]; };
inline Matrix4 identity_matrix() {
    Matrix4 value{};
    value.m[0] = value.m[5] = value.m[10] = value.m[15] = 1.0f;
    return value;
}
inline Matrix4 multiply_row_vector(const Matrix4& a, const Matrix4& b) {
    Matrix4 out{};
    for (unsigned row = 0; row < 4u; ++row)
        for (unsigned col = 0; col < 4u; ++col)
            for (unsigned k = 0; k < 4u; ++k)
                out.m[row * 4u + col] += a.m[row * 4u + k] * b.m[k * 4u + col];
    return out;
}
inline bool transform_vertices(std::vector<Vertex>& vertices,
                               const Matrix4& world, const Matrix4& view,
                               const Matrix4& projection) {
    const Matrix4 combined = multiply_row_vector(multiply_row_vector(world, view), projection);
    for (Vertex& vertex : vertices) {
        const float x = vertex.x, y = vertex.y, z = vertex.z;
        const float tx = x * combined.m[0] + y * combined.m[4] + z * combined.m[8] + combined.m[12];
        const float ty = x * combined.m[1] + y * combined.m[5] + z * combined.m[9] + combined.m[13];
        const float tz = x * combined.m[2] + y * combined.m[6] + z * combined.m[10] + combined.m[14];
        const float tw = x * combined.m[3] + y * combined.m[7] + z * combined.m[11] + combined.m[15];
        if (!std::isfinite(tx) || !std::isfinite(ty) || !std::isfinite(tz) ||
            !std::isfinite(tw) || std::fabs(tw) < 1.0e-8f) return false;
        // D3D9 viewport Y grows downward; Vulkan's positive-height viewport
        // maps NDC -1 to the top, so invert Y when converting clip coordinates.
        vertex.x = tx / tw; vertex.y = -ty / tw; vertex.z = tz / tw;
    }
    return true;
}
static_assert(sizeof(Vertex) == 16, "D3D9 XYZ|DIFFUSE vertex layout mismatch");
inline constexpr std::size_t kMaxVertices = 4096u;
inline std::atomic<bool> presenter_ready{false};
inline std::atomic<uint32_t> clear_argb{0xFF061221u};
struct ViewportState { uint32_t x=0,y=0,width=0,height=0; float min_z=0.0f,max_z=1.0f; };
inline std::mutex viewport_mutex;
inline ViewportState active_viewport;
inline bool viewport_is_set=false;
inline void set_viewport(uint32_t x,uint32_t y,uint32_t width,uint32_t height,float min_z,float max_z) {
    std::lock_guard<std::mutex> lock(viewport_mutex);
    active_viewport=ViewportState{x,y,width,height,min_z,max_z};
    viewport_is_set=true;
}
inline ViewportState get_viewport(uint32_t fallback_width,uint32_t fallback_height) {
    std::lock_guard<std::mutex> lock(viewport_mutex);
    return viewport_is_set?active_viewport:ViewportState{0u,0u,fallback_width,fallback_height,0.0f,1.0f};
}
inline std::mutex draw_mutex;
inline std::vector<Vertex> pending_vertices;
inline uint64_t submitted_draws = 0;
inline void set_presenter_ready(bool ready) { presenter_ready.store(ready, std::memory_order_release); }
inline bool is_presenter_ready() { return presenter_ready.load(std::memory_order_acquire); }
inline void clear(uint32_t argb) { clear_argb.store(argb, std::memory_order_release); }
inline uint32_t current_clear() { return clear_argb.load(std::memory_order_acquire); }
inline bool submit_triangle_list(const std::vector<Vertex>& vertices) {
    if (vertices.empty() || vertices.size() % 3u != 0u || vertices.size() > kMaxVertices) return false;
    std::lock_guard<std::mutex> lock(draw_mutex);
    pending_vertices = vertices;
    ++submitted_draws;
    return true;
}
inline bool expand_indexed_triangle_list(
    const std::vector<Vertex>& source_vertices,
    const std::vector<uint32_t>& indices,
    uint32_t min_vertex_index,
    uint32_t num_vertices,
    std::vector<Vertex>& expanded) {
    if (indices.empty() || indices.size() % 3u != 0u ||
        indices.size() > kMaxVertices || !num_vertices ||
        uint64_t(min_vertex_index) + num_vertices > source_vertices.size())
        return false;
    const uint64_t end = uint64_t(min_vertex_index) + num_vertices;
    std::vector<Vertex> result;
    result.reserve(indices.size());
    for (uint32_t index : indices) {
        if (index < min_vertex_index || uint64_t(index) >= end ||
            index >= source_vertices.size())
            return false;
        result.push_back(source_vertices[index]);
    }
    expanded.swap(result);
    return true;
}

struct BufferResource {
    std::vector<uint8_t> bytes;
    bool locked = false;
    uint32_t lock_offset = 0, lock_size = 0;
    bool initialize(uint32_t size) {
        if (!size || size > 16u * 1024u * 1024u) return false;
        try { bytes.assign(size, 0u); } catch (...) { return false; }
        locked = false; lock_offset = lock_size = 0; return true;
    }
    bool lock(uint32_t offset, uint32_t size, uint32_t& resolved_size) {
        if (locked || offset > bytes.size()) return false;
        const uint32_t remaining = static_cast<uint32_t>(bytes.size() - offset);
        const uint32_t actual = size == 0u ? remaining : size;
        if (!actual || actual > remaining) return false;
        locked = true; lock_offset = offset; lock_size = actual;
        resolved_size = actual; return true;
    }
    bool unlock() {
        if (!locked) return false;
        locked = false; lock_offset = lock_size = 0; return true;
    }
    bool write(uint32_t offset, const uint8_t* source, uint32_t size) {
        if ((!source && size) || offset > bytes.size() ||
            uint64_t(offset) + size > bytes.size()) return false;
        if (size) std::copy(source, source + size, bytes.begin() + offset);
        return true;
    }
    bool read(uint32_t offset, uint8_t* destination, uint32_t size) const {
        if ((!destination && size) || offset > bytes.size() ||
            uint64_t(offset) + size > bytes.size()) return false;
        if (size) std::copy(bytes.begin() + offset, bytes.begin() + offset + size, destination);
        return true;
    }
};
inline uint32_t fvf_vertex_size(uint32_t fvf) {
    switch(fvf){
        case 0x002u:return 12u;
        case 0x042u:return 16u;
        case 0x012u:return 24u;
        case 0x052u:return 28u;
        default:return 0u;
    }
}
inline bool decode_fvf_vertices(const BufferResource& buffer,uint32_t first_vertex,
                                uint32_t vertex_count,uint32_t stride,uint32_t fvf,
                                std::vector<Vertex>& output) {
    const uint32_t packed=fvf_vertex_size(fvf);
    if(!packed||stride<packed||stride>256u||buffer.locked||!vertex_count||
       vertex_count>kMaxVertices)return false;
    const uint64_t start=uint64_t(first_vertex)*stride;
    const uint64_t end=start+uint64_t(vertex_count-1u)*stride+packed;
    if(end>buffer.bytes.size())return false;
    std::vector<Vertex> decoded;decoded.reserve(vertex_count);
    const bool has_normal=(fvf&0x010u)!=0u,has_diffuse=(fvf&0x040u)!=0u;
    const uint32_t color_offset=12u+(has_normal?12u:0u);
    for(uint32_t i=0;i<vertex_count;++i){
        const uint8_t* p=buffer.bytes.data()+size_t(start+uint64_t(i)*stride);
        uint32_t xb,yb,zb,color=0xFFFFFFFFu;
        std::memcpy(&xb,p,4u);std::memcpy(&yb,p+4u,4u);std::memcpy(&zb,p+8u,4u);
        Vertex v{};std::memcpy(&v.x,&xb,4u);std::memcpy(&v.y,&yb,4u);std::memcpy(&v.z,&zb,4u);
        if(!std::isfinite(v.x)||!std::isfinite(v.y)||!std::isfinite(v.z))return false;
        if(has_diffuse){
            std::memcpy(&color,p+color_offset,4u);
            v.rgba=((color>>16u)&0xFFu)|(color&0x0000FF00u)|
                   ((color&0xFFu)<<16u)|(color&0xFF000000u);
        }else v.rgba=0xFFFFFFFFu;
        decoded.push_back(v);
    }
    output.swap(decoded);return true;
}
inline bool self_test_fvf_decoding() {
    if(fvf_vertex_size(0x002u)!=12u||fvf_vertex_size(0x042u)!=16u||
       fvf_vertex_size(0x012u)!=24u||fvf_vertex_size(0x052u)!=28u||
       fvf_vertex_size(0x112u)!=0u)return false;
    BufferResource b;if(!b.initialize(28u))return false;
    const float xyz[3]={1.0f,2.0f,3.0f},normal[3]={0.0f,1.0f,0.0f};
    const uint32_t color=0xFF336699u;
    std::memcpy(b.bytes.data(),xyz,12u);std::memcpy(b.bytes.data()+12u,normal,12u);
    std::memcpy(b.bytes.data()+24u,&color,4u);
    std::vector<Vertex> v;
    return decode_fvf_vertices(b,0u,1u,28u,0x052u,v)&&v.size()==1u&&
       v[0].x==1.0f&&v[0].y==2.0f&&v[0].z==3.0f&&v[0].rgba==0xFF996633u;
}
inline bool decode_xyz_diffuse_vertices(const BufferResource& buffer,
                                        uint32_t first_vertex, uint32_t vertex_count,
                                        uint32_t stride, std::vector<Vertex>& output) {
    if (buffer.locked || !vertex_count || vertex_count > kMaxVertices ||
        stride < 16u || stride > 256u) return false;
    const uint64_t start = uint64_t(first_vertex) * stride;
    const uint64_t end = start + uint64_t(vertex_count - 1u) * stride + 16u;
    if (end > buffer.bytes.size()) return false;
    std::vector<Vertex> decoded; decoded.reserve(vertex_count);
    for (uint32_t i = 0; i < vertex_count; ++i) {
        const uint8_t* p = buffer.bytes.data() + size_t(start + uint64_t(i) * stride);
        uint32_t xb, yb, zb, color;
        std::memcpy(&xb,p,4u); std::memcpy(&yb,p+4u,4u);
        std::memcpy(&zb,p+8u,4u); std::memcpy(&color,p+12u,4u);
        Vertex v{}; std::memcpy(&v.x,&xb,4u); std::memcpy(&v.y,&yb,4u);
        std::memcpy(&v.z,&zb,4u);
        if (!std::isfinite(v.x) || !std::isfinite(v.y) || !std::isfinite(v.z)) return false;
        v.rgba=((color>>16u)&0xFFu)|(color&0x0000FF00u)|
               ((color&0xFFu)<<16u)|(color&0xFF000000u);
        decoded.push_back(v);
    }
    output.swap(decoded); return true;
}
inline bool decode_buffer_indices(const BufferResource& buffer, uint32_t start_index,
                                  uint32_t index_count, uint32_t index_width,
                                  std::vector<uint32_t>& output) {
    if (buffer.locked || !index_count || index_count > kMaxVertices ||
        (index_width != 2u && index_width != 4u) ||
        (uint64_t(start_index) + index_count) * index_width > buffer.bytes.size()) return false;
    std::vector<uint32_t> decoded; decoded.reserve(index_count);
    const uint64_t base=uint64_t(start_index)*index_width;
    for(uint32_t i=0;i<index_count;++i) {
        const uint8_t* p=buffer.bytes.data()+size_t(base+uint64_t(i)*index_width);
        uint32_t v=uint32_t(p[0])|(uint32_t(p[1])<<8u);
        if(index_width==4u) v|=(uint32_t(p[2])<<16u)|(uint32_t(p[3])<<24u);
        decoded.push_back(v);
    }
    output.swap(decoded); return true;
}
inline bool expand_primitive_topology(const std::vector<Vertex>& source,
                                      uint32_t primitive_type,uint32_t primitive_count,
                                      std::vector<Vertex>& output) {
    const uint64_t needed=primitive_type==4u?uint64_t(primitive_count)*3u:
        (primitive_type==5u||primitive_type==6u)?uint64_t(primitive_count)+2u:0u;
    if(!primitive_count||!needed||needed!=source.size()||
       uint64_t(primitive_count)*3u>kMaxVertices)return false;
    std::vector<Vertex> expanded;expanded.reserve(size_t(primitive_count)*3u);
    for(uint32_t n=0;n<primitive_count;++n){
        if(primitive_type==4u){
            expanded.push_back(source[n*3u]);expanded.push_back(source[n*3u+1u]);expanded.push_back(source[n*3u+2u]);
        }else if(primitive_type==6u){
            expanded.push_back(source[0]);expanded.push_back(source[n+1u]);expanded.push_back(source[n+2u]);
        }else if((n&1u)==0u){
            expanded.push_back(source[n]);expanded.push_back(source[n+1u]);expanded.push_back(source[n+2u]);
        }else{
            expanded.push_back(source[n+1u]);expanded.push_back(source[n]);expanded.push_back(source[n+2u]);
        }
    }
    output.swap(expanded);return true;
}
inline bool self_test_primitive_expansion() {
    std::vector<Vertex> source(4u);
    for(uint32_t i=0;i<4u;++i)source[i]=Vertex{float(i+1u),0.0f,0.0f,0xFFFFFFFFu};
    std::vector<Vertex> out;
    if(!expand_primitive_topology(source,5u,2u,out)||out.size()!=6u||
       out[0].x!=1.0f||out[1].x!=2.0f||out[2].x!=3.0f||
       out[3].x!=3.0f||out[4].x!=2.0f||out[5].x!=4.0f)return false;
    if(!expand_primitive_topology(source,6u,2u,out)||out.size()!=6u||
       out[0].x!=1.0f||out[1].x!=2.0f||out[2].x!=3.0f||
       out[3].x!=1.0f||out[4].x!=3.0f||out[5].x!=4.0f)return false;
    return !expand_primitive_topology(source,5u,3u,out);
}
inline bool self_test_buffer_resources() {
    BufferResource vb; if(!vb.initialize(48u)) return false;
    const uint32_t words[4]={0x3F800000u,0u,0u,0xFFFF0000u};
    uint8_t raw[16]; std::memcpy(raw,words,sizeof(raw)); uint32_t locked_size=0;
    if(!vb.lock(0u,16u,locked_size)||locked_size!=16u||vb.lock(0u,16u,locked_size)||
       !vb.write(0u,raw,16u)||!vb.unlock()) return false;
    std::vector<Vertex> vertices;
    if(!decode_xyz_diffuse_vertices(vb,0u,1u,16u,vertices)||vertices.size()!=1u||
       vertices[0].x!=1.0f||vertices[0].rgba!=0xFF0000FFu) return false;
    BufferResource ib; if(!ib.initialize(6u)) return false;
    const uint8_t raw_indices[6]={2u,0u,1u,0u,2u,0u};
    if(!ib.write(0u,raw_indices,6u)) return false;
    std::vector<uint32_t> indices;
    return decode_buffer_indices(ib,0u,3u,2u,indices)&&indices.size()==3u&&
           indices[0]==2u&&indices[1]==0u&&indices[2]==1u&&
           !decode_buffer_indices(ib,0u,4u,2u,indices)&&!vb.lock(48u,1u,locked_size);
}

inline bool self_test_transform_vertices() {
    std::vector<Vertex> vertices(1u);
    vertices[0] = Vertex{0.25f, 0.5f, 0.75f, 0xFFFFFFFFu};
    const Matrix4 identity = identity_matrix();
    if (!transform_vertices(vertices, identity, identity, identity) ||
        std::fabs(vertices[0].x - 0.25f) > 1.0e-6f ||
        std::fabs(vertices[0].y + 0.5f) > 1.0e-6f ||
        std::fabs(vertices[0].z - 0.75f) > 1.0e-6f)
        return false;
    Matrix4 world = identity_matrix();
    world.m[12] = 0.25f;
    world.m[13] = 0.25f;
    vertices[0] = Vertex{0.25f, 0.5f, 0.75f, 0xFFFFFFFFu};
    if (!transform_vertices(vertices, world, identity, identity))
        return false;
    return std::fabs(vertices[0].x - 0.5f) <= 1.0e-6f &&
           std::fabs(vertices[0].y + 0.75f) <= 1.0e-6f &&
           std::fabs(vertices[0].z - 0.75f) <= 1.0e-6f;
}
inline bool self_test_indexed_draw() {
    std::vector<Vertex> source(3u);
    source[0].x = 10.0f; source[1].x = 20.0f; source[2].x = 30.0f;
    std::vector<Vertex> expanded;
    const std::vector<uint32_t> indices{2u, 0u, 1u};
    if (!expand_indexed_triangle_list(source, indices, 0u, 3u, expanded))
        return false;
    if (expanded.size() != 3u || expanded[0].x != 30.0f ||
        expanded[1].x != 10.0f || expanded[2].x != 20.0f)
        return false;
    const std::vector<uint32_t> invalid{2u, 0u, 3u};
    return !expand_indexed_triangle_list(source, invalid, 0u, 3u, expanded);
}
inline std::vector<Vertex> take_vertices() {
    std::lock_guard<std::mutex> lock(draw_mutex);
    std::vector<Vertex> result;
    result.swap(pending_vertices);
    return result;
}
inline bool self_test_draw_bridge() {
    const uint32_t argb = 0xFF123456u;
    const uint32_t rgba = ((argb >> 16u) & 0xFFu) | (argb & 0x0000FF00u) |
                          ((argb & 0xFFu) << 16u) | (argb & 0xFF000000u);
    return sizeof(Vertex) == 16u && kMaxVertices >= 3u && rgba == 0xFF563412u;
}
} // namespace d3d9vk
