#pragma once
#include <cstdint>
#include <vector>
#include <stdexcept>
#include <utility>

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
inline uint32_t add_reg_w(uint8_t rd,uint8_t rn,uint8_t rm) {
    if(rd>30 || rn>30 || rm>30) throw std::runtime_error("ADD registro AArch64 inválido");
    return 0x0B000000u | (uint32_t(rm)<<16) | (uint32_t(rn)<<5) | rd;
}
inline uint32_t sub_reg_w(uint8_t rd,uint8_t rn,uint8_t rm) {
    if(rd>30 || rn>30 || rm>30) throw std::runtime_error("SUB registro AArch64 inválido");
    return 0x4B000000u | (uint32_t(rm)<<16) | (uint32_t(rn)<<5) | rd;
}
inline uint32_t cmp_reg_w(uint8_t rn,uint8_t rm) {
    if(rn>30 || rm>30) throw std::runtime_error("CMP registro AArch64 inválido");
    return 0x6B00001Fu | (uint32_t(rm)<<16) | (uint32_t(rn)<<5);
}
inline uint32_t ands_reg_w(uint8_t rn,uint8_t rm) {
    if(rn>30 || rm>30) throw std::runtime_error("TEST AArch64 inválido");
    return 0x6A00001Fu | (uint32_t(rm)<<16) | (uint32_t(rn)<<5);
}
inline uint32_t ands_reg_w(uint8_t rn,uint8_t rm) {
    if(rn>30 || rm>30) throw std::runtime_error("TEST AArch64 inválido");
    return 0x6A00001Fu | (uint32_t(rm)<<16) | (uint32_t(rn)<<5);
}
inline uint32_t eor_w(uint8_t rd,uint8_t rn,uint8_t rm) {
    if(rd>30 || rn>30 || rm>30) throw std::runtime_error("EOR AArch64 inválido");
    return 0x4A000000u | (uint32_t(rm)<<16) | (uint32_t(rn)<<5) | rd;
}
inline uint32_t and_reg_w(uint8_t rd,uint8_t rn,uint8_t rm) {
    if(rd>30 || rn>30 || rm>30) throw std::runtime_error("AND registro AArch64 inválido");
    return 0x0A000000u | (uint32_t(rm)<<16) | (uint32_t(rn)<<5) | rd;
}
inline uint32_t orr_reg_w(uint8_t rd,uint8_t rn,uint8_t rm) {
    if(rd>30 || rn>30 || rm>30) throw std::runtime_error("ORR registro AArch64 inválido");
    return 0x2A000000u | (uint32_t(rm)<<16) | (uint32_t(rn)<<5) | rd;
}
inline uint32_t mov_reg_w(uint8_t rd,uint8_t rm) {
    if(rd>30 || rm>30) throw std::runtime_error("MOV registro AArch64 inválido");
    return 0x2A0003E0u | (uint32_t(rm)<<16) | rd;
}
inline uint32_t add_imm12_w(uint8_t rd,uint8_t rn,uint16_t imm) {
    if(rd>30 || rn>30 || imm>4095) throw std::runtime_error("ADD inmediato AArch64 inválido");
    return 0x11000000u | (uint32_t(imm)<<10) | (uint32_t(rn)<<5) | rd;
}
inline uint32_t sub_imm12_w(uint8_t rd,uint8_t rn,uint16_t imm) {
    if(rd>30 || rn>30 || imm>4095) throw std::runtime_error("SUB inmediato AArch64 inválido");
    return 0x51000000u | (uint32_t(imm)<<10) | (uint32_t(rn)<<5) | rd;
}
inline void load_imm32(Block& out,uint8_t rd,uint32_t value) {
    out.words.push_back(movz_w(rd,uint16_t(value)));
    if(value>>16) out.words.push_back(movk_w(rd,uint16_t(value>>16),16));
}
inline Block translate_subset(const std::vector<uint8_t>& x86) {
    Block out;
    struct Branch { size_t word_index; uint32_t target_guest; uint8_t condition; };
    std::vector<Branch> branches;
    std::vector<std::pair<uint32_t,size_t>> instruction_map;
    size_t ip=0;
    bool ended=false;
    auto read32=[&]() -> uint32_t {
        if(x86.size()-ip<4) throw std::runtime_error("Inmediato x86 truncado");
        uint32_t value=uint32_t(x86[ip])|(uint32_t(x86[ip+1])<<8)|
            (uint32_t(x86[ip+2])<<16)|(uint32_t(x86[ip+3])<<24);
        ip+=4;
        return value;
    };
    auto add_branch=[&](int64_t displacement,uint8_t condition) {
        const int64_t target=int64_t(ip)+displacement;
        if(target<0 || target>UINT32_MAX) throw std::runtime_error("Destino de salto x86 fuera de rango");
        branches.push_back({out.words.size(),uint32_t(target),condition});
        out.words.push_back(0x54000000u|condition);
    };
    while(ip<x86.size() && !ended) {
        const uint32_t guest_start=uint32_t(ip);
        instruction_map.push_back({guest_start,out.words.size()});
        uint8_t op=x86[ip++];
        if(op>=0xB8 && op<=0xBF) {
            load_imm32(out,uint8_t(op-0xB8),read32());
        } else if(op==0x05 || op==0x2D) {
            const uint32_t value=read32();
            load_imm32(out,16,value);
            out.words.push_back(op==0x05?add_reg_w(0,0,16):sub_reg_w(0,0,16));
        } else if(op==0x3D) {
            load_imm32(out,16,read32());
            out.words.push_back(cmp_reg_w(0,16));
        } else if(op==0xC7) {
            if(ip>=x86.size()) throw std::runtime_error("MOV inmediato ModRM truncado");
            const uint8_t modrm=x86[ip++];
            if((modrm&0xF8)!=0xC0) throw std::runtime_error("MOV C7 fuera del subconjunto AArch64");
            load_imm32(out,uint8_t(modrm&7),read32());
        } else if(op==0x81 || op==0x83) {
            if(ip>=x86.size()) throw std::runtime_error("CMP inmediato ModRM truncado");
            const uint8_t modrm=x86[ip++];
            if((modrm&0xF8)!=0xF8) throw std::runtime_error("Grupo inmediato fuera del subconjunto AArch64");
            uint32_t immediate=0;
            if(op==0x81) immediate=read32();
            else {
                if(ip>=x86.size()) throw std::runtime_error("CMP imm8 truncado");
                const uint8_t raw=x86[ip++];
                immediate=uint32_t(int32_t(raw<128?raw:int(raw)-256));
            }
            load_imm32(out,16,immediate);
            out.words.push_back(cmp_reg_w(uint8_t(modrm&7),16));
        } else if(op==0x85) {
            if(ip>=x86.size()) throw std::runtime_error("TEST ModRM truncado");
            const uint8_t modrm=x86[ip++];
            if((modrm&0xC0)!=0xC0) throw std::runtime_error("TEST de memoria fuera del subconjunto AArch64");
            const uint8_t rm=uint8_t(modrm&7),reg=uint8_t((modrm>>3)&7);
            out.words.push_back(ands_reg_w(rm,reg));
        } else if(op==0xC7) {
            if(ip>=x86.size()) throw std::runtime_error("MOV inmediato ModRM truncado");
            const uint8_t modrm=x86[ip++];
            if((modrm&0xF8)!=0xC0) throw std::runtime_error("MOV C7 fuera del subconjunto AArch64");
            load_imm32(out,uint8_t(modrm&7),read32());
        } else if(op==0x81 || op==0x83) {
            if(ip>=x86.size()) throw std::runtime_error("CMP inmediato ModRM truncado");
            const uint8_t modrm=x86[ip++];
            if((modrm&0xF8)!=0xF8) throw std::runtime_error("Grupo inmediato fuera del subconjunto AArch64");
            uint32_t immediate=0;
            if(op==0x81) immediate=read32();
            else {
                if(ip>=x86.size()) throw std::runtime_error("CMP imm8 truncado");
                const uint8_t raw=x86[ip++];
                immediate=uint32_t(int32_t(raw<128?raw:int(raw)-256));
            }
            load_imm32(out,16,immediate);
            out.words.push_back(cmp_reg_w(uint8_t(modrm&7),16));
        } else if(op==0x85) {
            if(ip>=x86.size()) throw std::runtime_error("TEST ModRM truncado");
            const uint8_t modrm=x86[ip++];
            if((modrm&0xC0)!=0xC0) throw std::runtime_error("TEST de memoria fuera del subconjunto AArch64");
            const uint8_t rm=uint8_t(modrm&7),reg=uint8_t((modrm>>3)&7);
            out.words.push_back(ands_reg_w(rm,reg));
        } else if(op==0x89 || op==0x8B || op==0x01 || op==0x03 ||
                  op==0x29 || op==0x2B || op==0x21 || op==0x23 ||
                  op==0x09 || op==0x0B || op==0x31 || op==0x33 ||
                  op==0x39 || op==0x3B) {
            if(ip>=x86.size()) throw std::runtime_error("Instrucción x86 ModRM truncada");
            const uint8_t modrm=x86[ip++];
            if((modrm&0xC0)!=0xC0) throw std::runtime_error("Operación x86 de memoria fuera del subconjunto AArch64");
            const uint8_t rm=uint8_t(modrm&7),reg=uint8_t((modrm>>3)&7);
            const bool reverse=(op==0x8B||op==0x03||op==0x2B||op==0x23||op==0x0B||op==0x33||op==0x3B);
            const uint8_t dst=reverse?reg:rm,src=reverse?rm:reg;
            switch(op) {
                case 0x89: case 0x8B: out.words.push_back(mov_reg_w(dst,src)); break;
                case 0x01: case 0x03: out.words.push_back(add_reg_w(dst,dst,src)); break;
                case 0x29: case 0x2B: out.words.push_back(sub_reg_w(dst,dst,src)); break;
                case 0x21: case 0x23: out.words.push_back(and_reg_w(dst,dst,src)); break;
                case 0x09: case 0x0B: out.words.push_back(orr_reg_w(dst,dst,src)); break;
                case 0x39: case 0x3B: out.words.push_back(cmp_reg_w(dst,src)); break;
                default: out.words.push_back(eor_w(dst,dst,src)); break;
            }
        } else if(op>=0x40 && op<=0x4F) {
            const uint8_t reg=uint8_t(op&7);
            out.words.push_back(op<0x48?add_imm12_w(reg,reg,1):sub_imm12_w(reg,reg,1));
        } else if(op==0x74 || op==0x75) {
            if(ip>=x86.size()) throw std::runtime_error("Salto corto x86 truncado");
            const uint8_t raw=x86[ip++];
            const int32_t displacement=raw<128?int32_t(raw):int32_t(raw)-256;
            add_branch(displacement,op==0x74?0:1);
        } else if(op==0x0F) {
            if(ip>=x86.size()) throw std::runtime_error("Opcode extendido x86 truncado");
            const uint8_t second=x86[ip++];
            if(second!=0x84 && second!=0x85) throw std::runtime_error("Opcode 0F fuera del traductor AArch64");
            const uint32_t raw=read32();
            const int64_t displacement=(raw&0x80000000u)?int64_t(raw)-0x100000000LL:int64_t(raw);
            add_branch(displacement,second==0x84?0:1);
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
    for(const Branch& branch:branches) {
        size_t target_word=out.words.size();
        bool found=false;
        for(const auto& entry:instruction_map) {
            if(entry.first==branch.target_guest) { target_word=entry.second;found=true;break; }
        }
        if(!found) throw std::runtime_error("Salto x86 no apunta al inicio de una instrucción del bloque");
        const int64_t delta=int64_t(target_word)-int64_t(branch.word_index);
        if(delta<-(1<<18)||delta>=(1<<18)) throw std::runtime_error("Salto fuera del rango B.cond AArch64");
        out.words[branch.word_index]=0x54000000u|
            ((uint32_t(delta)&0x7FFFFu)<<5)|branch.condition;
    }
    out.guest_bytes=uint32_t(ip);
    return out;
}
inline bool self_test() {
    const std::vector<uint8_t> sample={0xB8,0x2A,0,0,0,0x05,8,0,0,0,0x90,0xF4};
    Block b=translate_subset(sample);
    return b.guest_bytes==sample.size() && b.words.size()==5 &&
        b.words[0]==movz_w(0,42) && b.words[1]==movz_w(16,8) &&
        b.words[2]==add_reg_w(0,0,16) &&
        b.words[3]==0xD503201Fu && b.words[4]==0xD65F03C0u;
}
inline bool extended_test() {
    const std::vector<uint8_t> sample={0xB9,0x78,0x56,0x34,0x12,0x2D,0x00,0x00,0x01,0x00,0x31,0xD8,0xF4};
    Block b=translate_subset(sample);
    if(b.guest_bytes!=sample.size() || b.words.size()!=7) return false;
    if(b.words[0]!=movz_w(1,0x5678) || b.words[1]!=movk_w(1,0x1234,16)) return false;
    if(b.words[2]!=movz_w(16,0) || b.words[3]!=movk_w(16,1,16)) return false;
    if(b.words[4]!=sub_reg_w(0,0,16) || b.words[5]!=eor_w(0,0,3)) return false;
    return b.words[6]==0xD65F03C0u;
}
inline bool register_ops_test() {
    const std::vector<uint8_t> sample={
        0x89,0xD8,       // MOV EAX, EBX
        0x01,0xC8,       // ADD EAX, ECX
        0x29,0xD8,       // SUB EAX, EBX
        0x21,0xC8,       // AND EAX, ECX
        0x09,0xD8,       // OR EAX, EBX
        0x31,0xC8,       // XOR EAX, ECX
        0x43,            // INC EBX
        0x4A,            // DEC EDX
        0xF4
    };
    Block b=translate_subset(sample);
    const std::vector<uint32_t> expected={
        mov_reg_w(0,3), add_reg_w(0,0,1), sub_reg_w(0,0,3),
        and_reg_w(0,0,1), orr_reg_w(0,0,3), eor_w(0,0,1),
        add_imm12_w(3,3,1), sub_imm12_w(2,2,1), 0xD65F03C0u
    };
    return b.guest_bytes==sample.size() && b.words==expected;
}
inline bool immediate_test() {
    const std::vector<uint8_t> sample={
        0xC7,0xC0,0x2A,0,0,0,       // MOV EAX,42
        0x81,0xF8,0x2A,0,0,0,       // CMP EAX,42
        0x85,0xC0,                  // TEST EAX,EAX
        0x83,0xF8,0x2A,             // CMP EAX,+42
        0xF4
    };
    Block b=translate_subset(sample);
    const std::vector<uint32_t> expected={
        movz_w(0,42), movz_w(16,42), cmp_reg_w(0,16),
        ands_reg_w(0,0), movz_w(16,42), cmp_reg_w(0,16), 0xD65F03C0u
    };
    return b.guest_bytes==sample.size() && b.words==expected;
}
inline bool immediate_test() {
    const std::vector<uint8_t> sample={
        0xC7,0xC0,0x2A,0,0,0,
        0x81,0xF8,0x2A,0,0,0,
        0x85,0xC0,
        0x83,0xF8,0x2A,
        0xF4
    };
    Block b=translate_subset(sample);
    const std::vector<uint32_t> expected={
        movz_w(0,42), movz_w(16,42), cmp_reg_w(0,16),
        ands_reg_w(0,0), movz_w(16,42), cmp_reg_w(0,16), 0xD65F03C0u
    };
    return b.guest_bytes==sample.size() && b.words==expected;
}
inline bool branch_test() {
    const std::vector<uint8_t> jz={0xB8,0,0,0,0,0x3D,0,0,0,0,0x74,5,0xB8,1,0,0,0,0xF4};
    const std::vector<uint8_t> jnz={0xB8,0,0,0,0,0x3D,1,0,0,0,0x75,5,0xB8,1,0,0,0,0xF4};
    const std::vector<uint8_t> near_eq={0xB8,0,0,0,0,0x3D,0,0,0,0,0x0F,0x84,5,0,0,0,0xB8,1,0,0,0,0xF4};
    const std::vector<uint8_t> near_ne={0xB8,0,0,0,0,0x3D,1,0,0,0,0x0F,0x85,5,0,0,0,0xB8,1,0,0,0,0xF4};
    Block a=translate_subset(jz),b=translate_subset(jnz);
    Block na=translate_subset(near_eq),nb=translate_subset(near_ne);
    return a.words.size()==6 && b.words.size()==6 && na.words.size()==6 && nb.words.size()==6 &&
        a.words[3]==(0x54000000u|(2u<<5)) &&
        b.words[3]==(0x54000000u|(2u<<5)|1u) &&
        na.words[3]==(0x54000000u|(2u<<5)) &&
        nb.words[3]==(0x54000000u|(2u<<5)|1u);
}

}
