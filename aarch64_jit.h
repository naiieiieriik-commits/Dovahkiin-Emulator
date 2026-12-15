#pragma once
#include "aarch64_backend.h"
#include <cstdint>
#include <cstring>
#include <sys/mman.h>
#include <unistd.h>

namespace arm64 {
inline bool execute_block_u32(const Block& block,uint32_t& result) {
#if defined(__aarch64__)
    if(block.words.empty()) return false;
    const long page_size=sysconf(_SC_PAGESIZE);
    if(page_size<=0) return false;
    const size_t bytes=block.words.size()*sizeof(uint32_t);
    if(bytes>static_cast<size_t>(page_size)) return false;
    void* memory=mmap(nullptr,static_cast<size_t>(page_size),PROT_READ|PROT_WRITE,
                      MAP_PRIVATE|MAP_ANONYMOUS,-1,0);
    if(memory==MAP_FAILED) return false;
    std::memcpy(memory,block.words.data(),bytes);
    __builtin___clear_cache(static_cast<char*>(memory),static_cast<char*>(memory)+bytes);
    if(mprotect(memory,static_cast<size_t>(page_size),PROT_READ|PROT_EXEC)!=0) {
        munmap(memory,static_cast<size_t>(page_size));
        return false;
    }
    using Entry=uint32_t (*)();
    Entry entry=reinterpret_cast<Entry>(memory);
    result=entry();
    munmap(memory,static_cast<size_t>(page_size));
    return true;
#else
    (void)block;
    (void)result;
    return false;
#endif
}

inline bool jit_self_test() {
#if defined(__aarch64__)
    try {
        const std::vector<uint8_t> sample={0xB8,42,0,0,0,0x05,8,0,0,0,0xF4};
        const Block block=translate_subset(sample);
        const std::vector<uint8_t> eq={0xB8,0,0,0,0,0x3D,0,0,0,0,0x74,5,0xB8,1,0,0,0,0xF4};
        const std::vector<uint8_t> ne={0xB8,0,0,0,0,0x3D,1,0,0,0,0x75,5,0xB8,1,0,0,0,0xF4};
        const std::vector<uint8_t> near_eq={0xB8,0,0,0,0,0x3D,0,0,0,0,0x0F,0x84,5,0,0,0,0xB8,1,0,0,0,0xF4};
        const std::vector<uint8_t> near_ne={0xB8,0,0,0,0,0x3D,1,0,0,0,0x0F,0x85,5,0,0,0,0xB8,1,0,0,0,0xF4};
        const Block eq_block=translate_subset(eq),ne_block=translate_subset(ne);
        const Block near_eq_block=translate_subset(near_eq),near_ne_block=translate_subset(near_ne);
        // INC/DEC deben actualizar Z para JZ/JNZ; se valida ejecutando el bloque real.
        const std::vector<uint8_t> inc_dec_branch={
            0xB8,0,0,0,0, 0x40, 0x48, 0x74,5, 0xB8,1,0,0,0, 0xF4
        };
        // AND / OR / XOR se ejecutan en ARM64, no solo se comparan sus opcodes.
        const std::vector<uint8_t> logical={
            0xB8,0xF0,0,0,0, 0xBB,0x0F,0,0,0,
            0x09,0xD8, 0x31,0xD8, 0x21,0xD8, 0xF4
        };
        const Block inc_dec_block=translate_subset(inc_dec_branch);
        const Block logical_block=translate_subset(logical);
        uint32_t result=0,eq_result=99,ne_result=99,near_eq_result=99,near_ne_result=99;
        uint32_t inc_dec_result=99,logical_result=99;
        return execute_block_u32(block,result) && result==50 &&
            execute_block_u32(eq_block,eq_result) && eq_result==0 &&
            execute_block_u32(ne_block,ne_result) && ne_result==0 &&
            execute_block_u32(near_eq_block,near_eq_result) && near_eq_result==0 &&
            execute_block_u32(near_ne_block,near_ne_result) && near_ne_result==0 &&
            execute_block_u32(inc_dec_block,inc_dec_result) && inc_dec_result==0 &&
            execute_block_u32(logical_block,logical_result) && logical_result==0;
    } catch(...) {
        return false;
    }
#else
    // No declarar éxito: en esta ABI el bloque nativo no se ejecutó.
    return false;
#endif
}
}
