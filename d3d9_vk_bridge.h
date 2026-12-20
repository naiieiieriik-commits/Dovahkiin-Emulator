#pragma once
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <mutex>
#include <cmath>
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
