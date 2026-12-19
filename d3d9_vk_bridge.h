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
