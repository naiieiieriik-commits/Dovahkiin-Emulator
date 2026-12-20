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

// D3DPRESENT_PARAMETERS as passed by a 32-bit Windows guest.
// HWND is a 32-bit guest handle, not a host pointer.
struct PresentParameters32 {
    uint32_t back_buffer_width;
    uint32_t back_buffer_height;
    uint32_t back_buffer_format;
    uint32_t back_buffer_count;
    uint32_t multi_sample_type;
    uint32_t multi_sample_quality;
    uint32_t swap_effect;
    uint32_t device_window;
    int32_t windowed;
    int32_t enable_auto_depth_stencil;
    uint32_t auto_depth_stencil_format;
    uint32_t flags;
    uint32_t full_screen_refresh_rate;
    uint32_t presentation_interval;
};
static_assert(sizeof(PresentParameters32) == 56, "D3DPRESENT_PARAMETERS x86 size mismatch");
static_assert(offsetof(PresentParameters32, device_window) == 28, "D3DPRESENT_PARAMETERS HWND offset mismatch");
static_assert(offsetof(PresentParameters32, windowed) == 32, "D3DPRESENT_PARAMETERS Windowed offset mismatch");
static_assert(offsetof(PresentParameters32, presentation_interval) == 52, "D3DPRESENT_PARAMETERS interval offset mismatch");

struct Viewport9_32 {
    uint32_t x, y, width, height;
    float min_z, max_z;
};
static_assert(sizeof(Viewport9_32) == 24, "D3DVIEWPORT9 x86 size mismatch");

struct Rect32 {
    int32_t left, top, right, bottom;
};
static_assert(sizeof(Rect32) == 16, "RECT x86 size mismatch");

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

// IDirect3DDevice9 vtable order (IUnknown + Direct3D 9 methods).
// Keep this list aligned with the Windows SDK interface declaration.
enum class IDirect3DDevice9Slot : uint32_t {
    QueryInterface=0, AddRef=1, Release=2,
    TestCooperativeLevel=3, GetAvailableTextureMem=4, EvictManagedResources=5,
    GetDirect3D=6, GetDeviceCaps=7, GetDisplayMode=8, GetCreationParameters=9,
    SetCursorProperties=10, SetCursorPosition=11, ShowCursor=12,
    CreateAdditionalSwapChain=13, GetSwapChain=14, GetNumberOfSwapChains=15,
    Reset=16, Present=17, GetBackBuffer=18, GetRasterStatus=19,
    SetDialogBoxMode=20, SetGammaRamp=21, GetGammaRamp=22,
    CreateTexture=23, CreateVolumeTexture=24, CreateCubeTexture=25,
    CreateVertexBuffer=26, CreateIndexBuffer=27, CreateRenderTarget=28,
    CreateDepthStencilSurface=29, UpdateSurface=30, UpdateTexture=31,
    GetRenderTargetData=32, GetFrontBufferData=33, StretchRect=34,
    ColorFill=35, CreateOffscreenPlainSurface=36, SetRenderTarget=37,
    GetRenderTarget=38, SetDepthStencilSurface=39, GetDepthStencilSurface=40,
    BeginScene=41, EndScene=42, Clear=43, SetTransform=44, GetTransform=45,
    MultiplyTransform=46, SetViewport=47, GetViewport=48, SetMaterial=49,
    GetMaterial=50, SetLight=51, GetLight=52, LightEnable=53, GetLightEnable=54,
    SetClipPlane=55, GetClipPlane=56, SetRenderState=57, GetRenderState=58,
    CreateStateBlock=59, BeginStateBlock=60, EndStateBlock=61,
    SetClipStatus=62, GetClipStatus=63, GetTexture=64, SetTexture=65,
    GetTextureStageState=66, SetTextureStageState=67, GetSamplerState=68,
    SetSamplerState=69, ValidateDevice=70, SetPaletteEntries=71,
    GetPaletteEntries=72, SetCurrentTexturePalette=73, GetCurrentTexturePalette=74,
    SetScissorRect=75, GetScissorRect=76, SetSoftwareVertexProcessing=77,
    GetSoftwareVertexProcessing=78, SetNPatchMode=79, GetNPatchMode=80,
    DrawPrimitive=81, DrawIndexedPrimitive=82, DrawPrimitiveUP=83,
    DrawIndexedPrimitiveUP=84, ProcessVertices=85, CreateVertexDeclaration=86,
    SetVertexDeclaration=87, GetVertexDeclaration=88, SetFVF=89, GetFVF=90,
    CreateVertexShader=91, SetVertexShader=92, GetVertexShader=93,
    SetVertexShaderConstantF=94, GetVertexShaderConstantF=95,
    SetVertexShaderConstantI=96, GetVertexShaderConstantI=97,
    SetVertexShaderConstantB=98, GetVertexShaderConstantB=99,
    SetStreamSource=100, GetStreamSource=101, SetStreamSourceFreq=102,
    GetStreamSourceFreq=103, SetIndices=104, GetIndices=105,
    CreatePixelShader=106, SetPixelShader=107, GetPixelShader=108,
    SetPixelShaderConstantF=109, GetPixelShaderConstantF=110,
    SetPixelShaderConstantI=111, GetPixelShaderConstantI=112,
    SetPixelShaderConstantB=113, GetPixelShaderConstantB=114,
    DrawRectPatch=115, DrawTriPatch=116, DeletePatch=117, CreateQuery=118,
    Count=119
};

constexpr uint32_t slot_index(IDirect3DDevice9Slot slot) {
    return static_cast<uint32_t>(slot);
}

constexpr uint32_t kGuestComMethodStride = 16u;

// Guest vtables contain 32-bit guest code addresses, not host function pointers.
// The dispatcher will map each address to a method implementation.
struct IDirect3D9VTable32 {
    uint32_t methods[static_cast<uint32_t>(IDirect3D9Slot::Count)];
};
struct IDirect3DDevice9VTable32 {
    uint32_t methods[static_cast<uint32_t>(IDirect3DDevice9Slot::Count)];
};
static_assert(sizeof(IDirect3D9VTable32) == 17u * 4u,
              "IDirect3D9 guest vtable size mismatch");
static_assert(sizeof(IDirect3DDevice9VTable32) == 119u * 4u,
              "IDirect3DDevice9 guest vtable size mismatch");

constexpr uint32_t guest_method_address(uint32_t first_method_address,
                                        uint32_t slot,
                                        uint32_t stride = kGuestComMethodStride) {
    return first_method_address + slot * stride;
}

inline bool initialize_guest_vtable(uint32_t* entries, uint32_t count,
                                    uint32_t first_method_address,
                                    uint32_t stride = kGuestComMethodStride) {
    if (!entries || !count || !first_method_address || !stride ||
        uint64_t(first_method_address) +
            uint64_t(count - 1u) * stride > UINT32_MAX) {
        return false;
    }
    for (uint32_t i = 0; i < count; ++i) {
        entries[i] = guest_method_address(first_method_address, i, stride);
    }
    return true;
}

// A thunk address is executable guest code space. This descriptor lets the
// interpreter resolve that address without ever calling a native host pointer.
enum class GuestComInterface : uint16_t {
    Direct3D9 = 1,
    Direct3DDevice9 = 2,
    Direct3DVertexBuffer9 = 3,
    Direct3DIndexBuffer9 = 4
};
struct GuestComMethodBinding {
    uint32_t entry_address;
    uint32_t object_address;
    GuestComInterface interface_id;
    uint16_t slot;
};
static_assert(sizeof(GuestComMethodBinding) == 12,
              "Guest COM method binding layout changed");

inline bool resolve_guest_com_method(const GuestComMethodBinding* bindings,
                                     uint32_t count, uint32_t entry_address,
                                     GuestComMethodBinding* resolved) {
    if (!bindings || !resolved || !entry_address) return false;
    for (uint32_t i = 0; i < count; ++i) {
        if (bindings[i].entry_address != entry_address) continue;
        if (!bindings[i].object_address) return false;
        const uint32_t limit =
            bindings[i].interface_id == GuestComInterface::Direct3D9 ? 17u :
            bindings[i].interface_id == GuestComInterface::Direct3DDevice9 ? 119u :
            bindings[i].interface_id == GuestComInterface::Direct3DVertexBuffer9 ? 14u :
            bindings[i].interface_id == GuestComInterface::Direct3DIndexBuffer9 ? 14u : 0u;
        if (!limit || bindings[i].slot >= limit) return false;
        *resolved = bindings[i];
        return true;
    }
    return false;
}

constexpr uint32_t slot_index(IDirect3D9Slot slot) {
    return static_cast<uint32_t>(slot);
}

constexpr uint32_t vtable_entry_address(uint32_t vtable_guest_address,
                                        IDirect3D9Slot slot) {
    return vtable_guest_address + slot_index(slot) * 4u;
}

inline bool self_test() {
    uint32_t d3d9_entries[static_cast<uint32_t>(IDirect3D9Slot::Count)]{};
    uint32_t device_entries[static_cast<uint32_t>(IDirect3DDevice9Slot::Count)]{};
    const bool d3d9_table_ok =
        initialize_guest_vtable(d3d9_entries, 17u, 0x20000000u) &&
        d3d9_entries[0] == 0x20000000u &&
        d3d9_entries[16] == guest_method_address(0x20000000u, 16u);
    const bool device_table_ok =
        initialize_guest_vtable(device_entries, 119u, 0x21000000u) &&
        device_entries[0] == 0x21000000u &&
        device_entries[118] == guest_method_address(0x21000000u, 118u);
    GuestComMethodBinding bindings[2] = {
        {0x22000000u, 0x30000000u, GuestComInterface::Direct3D9, 16u},
        {0x22000010u, 0x30001000u, GuestComInterface::Direct3DDevice9, 17u}
    };
    GuestComMethodBinding resolved{};
    const bool resolves_create_device =
        resolve_guest_com_method(bindings, 2u, 0x22000000u, &resolved) &&
        resolved.object_address == 0x30000000u && resolved.slot == 16u &&
        resolved.interface_id == GuestComInterface::Direct3D9;
    const bool resolves_present =
        resolve_guest_com_method(bindings, 2u, 0x22000010u, &resolved) &&
        resolved.object_address == 0x30001000u && resolved.slot == 17u &&
        resolved.interface_id == GuestComInterface::Direct3DDevice9;
    const bool rejects_unknown_method =
        !resolve_guest_com_method(bindings, 2u, 0x22000020u, &resolved);
    const bool rejects_invalid_slot = []() {
        GuestComMethodBinding invalid{0x22000030u, 0x30002000u,
                                       GuestComInterface::Direct3D9, 17u};
        GuestComMethodBinding output{};
        return !resolve_guest_com_method(&invalid, 1u, 0x22000030u, &output);
    }();
    const bool rejects_overflow =
        !initialize_guest_vtable(d3d9_entries, 17u, 0xFFFFFFF0u);
    return d3d9_table_ok && device_table_ok && resolves_create_device &&
           resolves_present && rejects_unknown_method && rejects_invalid_slot &&
           rejects_overflow &&
           sizeof(PresentParameters32) == 56u &&
           offsetof(PresentParameters32, device_window) == 28u &&
           offsetof(PresentParameters32, presentation_interval) == 52u &&
           sizeof(Viewport9_32) == 24u && sizeof(Rect32) == 16u &&
           static_cast<uint32_t>(IUnknownSlot::Count) == 3u &&
           slot_index(IDirect3D9Slot::QueryInterface) == 0u &&
           slot_index(IDirect3D9Slot::AddRef) == 1u &&
           slot_index(IDirect3D9Slot::Release) == 2u &&
           slot_index(IDirect3D9Slot::GetAdapterCount) == 4u &&
           slot_index(IDirect3D9Slot::GetDeviceCaps) == 14u &&
           slot_index(IDirect3D9Slot::CreateDevice) == 16u &&
           static_cast<uint32_t>(IDirect3D9Slot::Count) == 17u &&
           slot_index(IDirect3DDevice9Slot::TestCooperativeLevel) == 3u &&
           slot_index(IDirect3DDevice9Slot::Present) == 17u &&
           slot_index(IDirect3DDevice9Slot::BeginScene) == 41u &&
           slot_index(IDirect3DDevice9Slot::DrawPrimitive) == 81u &&
           slot_index(IDirect3DDevice9Slot::CreateQuery) == 118u &&
           static_cast<uint32_t>(IDirect3DDevice9Slot::Count) == 119u &&
           sizeof(IDirect3D9VTable32) == 68u &&
           sizeof(IDirect3DDevice9VTable32) == 476u &&
           guest_method_address(0x2000u, 3u) == 0x2030u &&
           vtable_entry_address(0x1000u, IDirect3D9Slot::CreateDevice) == 0x1040u;
}

} // namespace d3d9abi
