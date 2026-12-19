#pragma once
#include <cstdint>
#include <cstddef>

namespace d3d9abi {

// Guest COM pointers are 32-bit virtual addresses. Never store a native ARM64
// pointer in this structure or expose one through a guest vtable.
struct GuestComObject {
    uint32_t vtable_address;
    uint32_t reference_count;
};
static_assert(sizeof(GuestComObject) == 8, "Guest COM object must match x86 layout");
static_assert(offsetof(GuestComObject, vtable_address) == 0, "IUnknown vptr must be first");
static_assert(offsetof(GuestComObject, reference_count) == 4, "guest refcount layout changed");

enum class IUnknownSlot : uint32_t {
    QueryInterface = 0,
    AddRef = 1,
    Release = 2,
    Count = 3
};

// IDirect3D9 inherits IUnknown. Slot numbers below follow the published
// Direct3D 9 interface order and are part of the x86 COM ABI.
enum class IDirect3D9Slot : uint32_t {
    QueryInterface = 0,
    AddRef = 1,
    Release = 2,
    RegisterSoftwareDevice = 3,
    GetAdapterCount = 4,
    GetAdapterIdentifier = 5,
    GetAdapterModeCount = 6,
    EnumAdapterModes = 7,
    GetAdapterDisplayMode = 8,
    CheckDeviceType = 9,
    CheckDeviceFormat = 10,
    CheckDeviceMultiSampleType = 11,
    CheckDepthStencilMatch = 12,
    CheckDeviceFormatConversion = 13,
    GetDeviceCaps = 14,
    GetAdapterMonitor = 15,
    CreateDevice = 16,
    Count = 17
};

constexpr uint32_t slot_index(IDirect3D9Slot slot) {
    return static_cast<uint32_t>(slot);
}

constexpr uint32_t vtable_entry_address(uint32_t vtable_guest_address,
                                        IDirect3D9Slot slot) {
    return vtable_guest_address + slot_index(slot) * 4u;
}

inline bool self_test() {
    return static_cast<uint32_t>(IUnknownSlot::Count) == 3u &&
           slot_index(IDirect3D9Slot::QueryInterface) == 0u &&
           slot_index(IDirect3D9Slot::AddRef) == 1u &&
           slot_index(IDirect3D9Slot::Release) == 2u &&
           slot_index(IDirect3D9Slot::GetAdapterCount) == 4u &&
           slot_index(IDirect3D9Slot::GetDeviceCaps) == 14u &&
           slot_index(IDirect3D9Slot::CreateDevice) == 16u &&
           static_cast<uint32_t>(IDirect3D9Slot::Count) == 17u &&
           vtable_entry_address(0x1000u, IDirect3D9Slot::CreateDevice) == 0x1040u;
}

} // namespace d3d9abi
