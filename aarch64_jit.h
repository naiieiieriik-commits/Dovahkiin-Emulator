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
        uint32_t result=0;
        return execute_block_u32(block,result) && result==50;
    } catch(...) {
        return false;
    }
#else
    return true;
#endif
}
}
