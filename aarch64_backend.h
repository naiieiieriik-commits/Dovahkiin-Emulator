#pragma once
#include <cstdint>
#include <vector>
#include <stdexcept>

namespace arm64 {
struct Block {
    std::vector<uint32_t> words;
    uint32_t guest_bytes=0;
};
inline uint32_t movz_w(uint8_t rd,uint16_t imm,uint8_t shift=0) {
    if(rd>30 || (shift!=0 && shift!=16)) throw std::runtime_error("MOVZ W inválido");
    return 0x52800000u | (uint32_t(shift/16)<<21) | (uint32_t(imm)<<5) | rd;
}
inline uint32_t movk_w(uint8_t rd,uint16_t imm,uint8_t shift=0) {
    if(rd>30 || (shift!=0 && shift!=16)) throw std::runtime_error("MOVK W inválido");
    return 0x72800000u | (uint32_t(shift/16)<<21) | (uint32_t(imm)<<5) | rd;
}
inline uint32_t add_imm_w(uint8_t rd,uint8_t rn,uint16_t imm) {
    if(rd>30 || rn>30 || imm>4095) throw std::runtime_error("ADD inmediato AArch64 inválido");
    return 0x11000000u | (uint32_t(imm)<<10) | (uint32_t(rn)<<5) | rd;
}
inline uint32_t sub_imm_w(uint8_t rd,uint8_t rn,uint16_t imm) {
    if(rd>30 || rn>30 || imm>4095) throw std::runtime_error("SUB inmediato AArch64 inválido");
    return 0x51000000u | (uint32_t(imm)<<10) | (uint32_t(rn)<<5) | rd;
}
inline uint32_t eor_w(uint8_t rd,uint8_t rn,uint8_t rm) {
    if(rd>30 || rn>30 || rm>30) throw std::runtime_error("EOR AArch64 inválido");
    return 0x4A000000u | (uint32_t(rm)<<16) | (uint32_t(rn)<<5) | rd;
}
inline void load_imm32(Block& out,uint8_t rd,uint32_t value) {
    out.words.push_back(movz_w(rd,uint16_t(value)));
    if(value>>16) out.words.push_back(movk_w(rd,uint16_t(value>>16),16));
}
inline Block translate_subset(const std::vector<uint8_t>& x86) {
    Block out;
    size_t ip=0;
    bool ended=false;
    while(ip<x86.size() && !ended) {
        uint8_t op=x86[ip++];
        if(op>=0xB8 && op<=0xBF) {
            if(x86.size()-ip<4) throw std::runtime_error("MOV x86 truncado");
            uint32_t value=uint32_t(x86[ip])|(uint32_t(x86[ip+1])<<8)|(uint32_t(x86[ip+2])<<16)|(uint32_t(x86[ip+3])<<24);
            ip+=4;load_imm32(out,uint8_t(op-0xB8),value);
        } else if(op==0x05 || op==0x2D) {
            if(x86.size()-ip<4) throw std::runtime_error("Aritmética x86 truncada");
            uint32_t value=uint32_t(x86[ip])|(uint32_t(x86[ip+1])<<8)|(uint32_t(x86[ip+2])<<16)|(uint32_t(x86[ip+3])<<24);
            ip+=4;
            if(value>4095) throw std::runtime_error("Inmediato fuera del subconjunto AArch64");
            out.words.push_back(op==0x05?add_imm_w(0,0,uint16_t(value)):sub_imm_w(0,0,uint16_t(value)));
        } else if(op==0x31) {
            if(ip>=x86.size()) throw std::runtime_error("XOR x86 truncado");
            uint8_t modrm=x86[ip++];
            if(modrm!=0xC0) throw std::runtime_error("XOR fuera del subconjunto AArch64");
            out.words.push_back(eor_w(0,0,0));
        } else if(op==0x90) {
            out.words.push_back(0xD503201Fu);
        } else if(op==0xF4) {
            out.words.push_back(0xD65F03C0u);
            ended=true;
        } else {
            throw std::runtime_error("Opcode x86 fuera del traductor AArch64 inicial");
        }
    }
    if(!ended) throw std::runtime_error("Bloque x86 sin HLT");
    out.guest_bytes=uint32_t(ip);
    return out;
}
inline bool self_test() {
    const std::vector<uint8_t> sample={0xB8,0x2A,0,0,0,0x05,8,0,0,0,0x90,0xF4};
    Block b=translate_subset(sample);
    return b.guest_bytes==sample.size() && b.words.size()==4 &&
        b.words[0]==movz_w(0,42) && b.words[1]==add_imm_w(0,0,8) &&
        b.words[2]==0xD503201Fu && b.words[3]==0xD65F03C0u;
}
}
