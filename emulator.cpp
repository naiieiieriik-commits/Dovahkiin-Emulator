#include <jni.h>
#include <cstdint>
#include <sstream>
#include <stdexcept>
#include <string>
#include <vector>

enum Reg { EAX, ECX, EDX, EBX, ESP, EBP, ESI, EDI };
static constexpr uint32_t MEM_SIZE = 65536;
static constexpr uint32_t STACK_TOP = 0xF000;

struct Cpu {
    uint32_t r[8]{};
    uint32_t eip = 0;
    bool zf = false;
    bool halted = false;
    std::vector<uint8_t> mem = std::vector<uint8_t>(MEM_SIZE, 0);
};

static uint32_t read32(const std::vector<uint8_t>& m, uint32_t a) {
    if (a > m.size() || m.size() - a < 4) throw std::runtime_error("Lectura fuera de memoria");
    return uint32_t(m[a]) | (uint32_t(m[a+1]) << 8) |
           (uint32_t(m[a+2]) << 16) | (uint32_t(m[a+3]) << 24);
}
static void write32(std::vector<uint8_t>& m, uint32_t a, uint32_t v) {
    if (a > m.size() || m.size() - a < 4) throw std::runtime_error("Escritura fuera de memoria");
    for (int i=0;i<4;i++) m[a+i] = uint8_t(v >> (i*8));
}
static uint32_t fetch32(Cpu& c) {
    uint32_t v = read32(c.mem, c.eip);
    c.eip += 4;
    return v;
}
static void push(Cpu& c, uint32_t v) {
    if (c.r[ESP] < 4) throw std::runtime_error("Desbordamiento de pila");
    c.r[ESP] -= 4;
    write32(c.mem, c.r[ESP], v);
}
static uint32_t pop(Cpu& c) {
    uint32_t v = read32(c.mem, c.r[ESP]);
    if (c.r[ESP] > STACK_TOP - 4) throw std::runtime_error("Pila vacía");
    c.r[ESP] += 4;
    return v;
}
static uint32_t run(Cpu& c, uint32_t limit) {
    uint32_t steps = 0;
    while (!c.halted) {
        if (++steps > limit) throw std::runtime_error("Límite de instrucciones alcanzado");
        uint8_t op = c.mem[c.eip++];
        if (op >= 0xB8 && op <= 0xBF) c.r[op - 0xB8] = fetch32(c);
        else if (op == 0x05) c.r[EAX] += fetch32(c);
        else if (op == 0x2D) c.r[EAX] -= fetch32(c);
        else if (op == 0x3D) c.zf = (c.r[EAX] == fetch32(c));
        else if (op >= 0x50 && op <= 0x57) push(c, c.r[op - 0x50]);
        else if (op >= 0x58 && op <= 0x5F) c.r[op - 0x58] = pop(c);
        else if (op == 0xE8) { int32_t rel = static_cast<int32_t>(fetch32(c)); push(c, c.eip); c.eip = uint32_t(int64_t(c.eip) + rel); }
        else if (op == 0xC3) c.eip = pop(c);
        else if (op == 0xA1) c.r[EAX] = read32(c.mem, fetch32(c));
        else if (op == 0xA3) { uint32_t a = fetch32(c); write32(c.mem, a, c.r[EAX]); }
        else if (op == 0xEB) { int8_t rel = static_cast<int8_t>(c.mem[c.eip++]); c.eip = uint32_t(int64_t(c.eip) + rel); }
        else if (op == 0x90) {}
        else if (op == 0xF4) c.halted = true;
        else { std::ostringstream s; s << "Opcode no compatible: 0x" << std::hex << int(op); throw std::runtime_error(s.str()); }
        if (c.eip >= MEM_SIZE && !c.halted) throw std::runtime_error("EIP fuera de memoria");
    }
    return steps;
}
extern "C" JNIEXPORT jstring JNICALL
Java_com_dovahkiin_emulator_MainActivity_nativeSelfTest(JNIEnv* env, jobject) {
    try {
        Cpu c;
        c.r[ESP] = STACK_TOP;
        // MOV EAX, 7; ADD EAX, 5; SUB EAX, 2; CMP EAX, 10;
        // MOV EBX, 42; PUSH EBX; POP ECX; CALL subrutina; HLT;
        // subrutina: MOV EDX, 99; RET
        const uint8_t program[] = {
            0xB8,7,0,0,0, 0x05,5,0,0,0, 0x2D,2,0,0,0,
            0x3D,10,0,0,0, 0xBB,42,0,0,0, 0x53,0x59,
            0xE8,5,0,0,0, 0xF4, 0xBA,99,0,0,0, 0xC3
        };
        for (size_t i=0;i<sizeof(program);i++) c.mem[i]=program[i];
        // CALL at offset 26: return to 31; target offset 36
        c.mem[28]=1; c.mem[29]=0; c.mem[30]=0; c.mem[31]=0;
        uint32_t steps = run(c, 100);
        // Memory read/write check at guest address 0x1000
        write32(c.mem, 0x1000, 0x12345678);
        uint32_t memValue = read32(c.mem, 0x1000);
        bool ok = c.r[EAX]==10 && c.r[EBX]==42 && c.r[ECX]==42 &&
                  c.r[EDX]==99 && c.zf && c.r[ESP]==STACK_TOP &&
                  memValue==0x12345678;
        std::ostringstream out;
        out << (ok ? "PRUEBAS x86-32: CORRECTAS\n" : "PRUEBAS x86-32: FALLO\n")
            << "EAX=" << c.r[EAX] << "  EBX=" << c.r[EBX] << "  ECX=" << c.r[ECX] << "\n"
            << "EDX=" << c.r[EDX] << "  ESP=0x" << std::hex << c.r[ESP] << "\n"
            << "Pila PUSH/POP y CALL/RET: " << (c.r[ESP]==STACK_TOP && c.r[EDX]==99 ? "OK" : "FALLO") << "\n"
            << "Memoria 0x1000: " << (memValue==0x12345678 ? "LECTURA/ESCRITURA OK" : "FALLO") << "\n"
            << std::dec << "Instrucciones: " << steps << "\n"
            << "Aviso: núcleo experimental; no ejecuta Windows ni Oblivion.";
        return env->NewStringUTF(out.str().c_str());
    } catch (const std::exception& e) {
        std::string msg = std::string("Fallo de prueba: ") + e.what();
        return env->NewStringUTF(msg.c_str());
    }
}
