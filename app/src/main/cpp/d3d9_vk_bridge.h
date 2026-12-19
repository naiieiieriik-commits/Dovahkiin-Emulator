#pragma once
#include <atomic>
#include <cstdint>

// Shared, deliberately small D3D9-to-Vulkan command bridge.
// D3D9 guest calls publish state; the Android Vulkan presenter consumes it
// on its render thread. This is not a complete Direct3D implementation.
namespace d3d9vk {
inline std::atomic<bool> presenter_ready{false};
inline std::atomic<uint32_t> clear_argb{0xFF061221u};
inline void set_presenter_ready(bool ready) {
    presenter_ready.store(ready, std::memory_order_release);
}
inline bool is_presenter_ready() {
    return presenter_ready.load(std::memory_order_acquire);
}
inline void clear(uint32_t argb) {
    clear_argb.store(argb, std::memory_order_release);
}
inline uint32_t current_clear() {
    return clear_argb.load(std::memory_order_acquire);
}
}
