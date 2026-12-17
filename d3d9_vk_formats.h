#pragma once
#include <cstdint>
#include <vulkan/vulkan.h>

namespace d3d9vk {
// D3DFORMAT numeric values from the Direct3D 9 ABI. This table translates pixel
// storage formats only; it does not claim that IDirect3DDevice9/COM is implemented.
struct FormatInfo {
    uint32_t d3d_format;
    VkFormat vk_format;
    uint8_t bytes_per_block;
    bool compressed;
    bool depth;
};
static constexpr FormatInfo FORMATS[] = {
    {21u,VK_FORMAT_B8G8R8A8_UNORM,4,false,false},       // D3DFMT_A8R8G8B8
    {22u,VK_FORMAT_B8G8R8A8_UNORM,4,false,false},       // D3DFMT_X8R8G8B8 (alpha ignored)
    {23u,VK_FORMAT_B5G6R5_UNORM_PACK16,2,false,false},  // D3DFMT_R5G6B5
    {25u,VK_FORMAT_B5G5R5A1_UNORM_PACK16,2,false,false},// D3DFMT_A1R5G5B5
    {28u,VK_FORMAT_R8_UNORM,1,false,false},             // D3DFMT_A8
    {71u,VK_FORMAT_D32_SFLOAT,4,false,true},            // D3DFMT_D32
    {75u,VK_FORMAT_D24_UNORM_S8_UINT,4,false,true},     // D3DFMT_D24S8
    {80u,VK_FORMAT_D16_UNORM,2,false,true},             // D3DFMT_D16
    {0x31545844u,VK_FORMAT_BC1_RGBA_UNORM_BLOCK,8,true,false}, // DXT1 FOURCC
    {0x33545844u,VK_FORMAT_BC2_UNORM_BLOCK,16,true,false},     // DXT3 FOURCC
    {0x35545844u,VK_FORMAT_BC3_UNORM_BLOCK,16,true,false}      // DXT5 FOURCC
};
inline const FormatInfo* translate(uint32_t format) {
    for (const auto& item:FORMATS) if(item.d3d_format==format) return &item;
    return nullptr;
}
inline bool self_test() {
    const auto* rgba=translate(21u);
    const auto* d16=translate(80u);
    const auto* dxt1=translate(0x31545844u);
    return rgba && rgba->vk_format==VK_FORMAT_B8G8R8A8_UNORM &&
           d16 && d16->depth && d16->bytes_per_block==2 &&
           dxt1 && dxt1->compressed && dxt1->bytes_per_block==8 &&
           translate(0xFFFFFFFFu)==nullptr;
}
} // namespace d3d9vk
