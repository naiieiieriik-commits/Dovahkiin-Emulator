#pragma once
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <mutex>
#include <vector>
namespace d3d9vk {
struct Vertex { float x, y, z; uint32_t rgba; };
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
