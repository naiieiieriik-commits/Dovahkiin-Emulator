#include <jni.h>
#include <cstdint>
#include <sstream>
#include <string>
#include <vector>

enum Reg { EAX, ECX, EDX, EBX, ESP, EBP, ESI, EDI };

struct Cpu {
    uint32_t r[8]{};
    uint32_t eip = 0;
    bool zf = false;
    bool halted = false;
};

static uint32_t read32(const std::vector<uint8_t>& c, size_t& p) {
    if (p + 4 > c.size()) throw std::runtime_error("Fin inesperado del código");
    uint32_t v = uint32_t(c[p]) | (uint32_t(c[p+1]) << 8) |
                 (uint32_t(c[p+2]) << 16) | (uint32_t(c[p+3]) << 24);
    p += 4; return v;
}

static std::string run(const std::vector<uint8_t>& code, Cpu& cpu, uint32_t limit) {
    uint32_t steps = 0;
    while (!cpu.halted && cpu.eip < code.size()) {
        if (++steps > limit) throw std::runtime_error("Límite de instrucciones alcanzado");
        size_t p = cpu.eip;
        uint8_t op = code[p++];
        if (op >= 0xB8 && op <= 0xBF) {
            cpu.r[op - 0xB8] = read32(code, p);
        } else if (op == 0x05) {
            cpu.r[EAX] += read32(code, p);
        } else if (op == 0x2D) {
            cpu.r[EAX] -= read32(code, p);
        } else if (op == 0x3D) {
            cpu.zf = (cpu.r[EAX] == read32(code, p));
        } else if (op == 0xEB) {
            if (p >= code.size()) throw std::runtime_error("Salto incompleto");
            int8_t rel = static_cast<int8_t>(code[p++]);
            cpu.eip = static_cast<uint32_t>(static_cast<int32_t>(p) + rel);
            continue;
        } else if (op == 0x90) {
        } else if (op == 0xF4) {
            cpu.halted = true;
        } else {
            std::ostringstream s; s << "Opcode no compatible: 0x" << std::hex << int(op);
            throw std::runtime_error(s.str());
        }
        cpu.eip = static_cast<uint32_t>(p);
    }
    std::ostringstream out;
    out << "Prueba del núcleo x86-32: correcta\\n"
        << "EAX=" << cpu.r[EAX] << "  EBX=" << cpu.r[EBX] << "\\n"
        << "EIP=" << cpu.eip << "  ZF=" << (cpu.zf ? 1 : 0)
        << "  Instrucciones=" << steps << "\\n"
        << "Aviso: intérprete educativo; aún no ejecuta Windows ni Oblivion.";
    return out.str();
}

extern "C" JNIEXPORT jstring JNICALL
Java_com_dovahkiin_emulator_MainActivity_nativeSelfTest(JNIEnv* env, jobject) {
    try {
        std::vector<uint8_t> code = {
            0xB8, 7,0,0,0,       // MOV EAX,7
            0x05, 5,0,0,0,       // ADD EAX,5
            0x2D, 2,0,0,0,       // SUB EAX,2
            0x3D,10,0,0,0,       // CMP EAX,10
            0xBB,42,0,0,0,       // MOV EBX,42
            0xF4                 // HLT
        };
        Cpu cpu;
        std::string result = run(code, cpu, 100);
        return env->NewStringUTF(result.c_str());
    } catch (const std::exception& e) {
        std::string msg = std::string("Fallo de prueba: ") + e.what();
        return env->NewStringUTF(msg.c_str());
    }
}
