#include <jni.h>
#include <cstdint>
#include <sstream>
#include <stdexcept>
#include <string>
#include <vector>
enum Reg { EAX, ECX, EDX, EBX, ESP, EBP, ESI, EDI };
static constexpr uint32_t MEM_SIZE=65536, STACK_TOP=0xF000;
struct Cpu { uint32_t r[8]{}; uint32_t eip=0; bool zf=false, halted=false; std::vector<uint8_t> mem=std::vector<uint8_t>(MEM_SIZE,0); };
static uint8_t f8(Cpu&c){if(c.eip>=MEM_SIZE)throw std::runtime_error("EIP fuera de memoria");return c.mem[c.eip++];}
static uint32_t rd(const std::vector<uint8_t>&m,uint32_t a){if(a>m.size()||m.size()-a<4)throw std::runtime_error("Lectura fuera de memoria");return uint32_t(m[a])|(uint32_t(m[a+1])<<8)|(uint32_t(m[a+2])<<16)|(uint32_t(m[a+3])<<24);}
static void wr(std::vector<uint8_t>&m,uint32_t a,uint32_t v){if(a>m.size()||m.size()-a<4)throw std::runtime_error("Escritura fuera de memoria");for(int i=0;i<4;i++)m[a+i]=uint8_t(v>>(i*8));}
static uint32_t f32(Cpu&c){uint32_t v=rd(c.mem,c.eip);c.eip+=4;return v;}
struct Opnd{bool reg;uint8_t index;uint32_t addr;};
static Opnd decode(Cpu&c,uint8_t m){uint8_t mod=m>>6,rm=m&7;if(mod==3)return{true,rm,0};if(rm==4)throw std::runtime_error("Direccionamiento SIB aún no implementado");uint32_t a=(mod==0&&rm==5)?f32(c):c.r[rm];if(mod==1)a+=static_cast<int8_t>(f8(c));if(mod==2)a+=static_cast<int32_t>(f32(c));if(a>MEM_SIZE-4)throw std::runtime_error("Dirección efectiva fuera de memoria");return{false,0,a};}
static uint32_t getv(const Cpu&c,Opnd o){return o.reg?c.r[o.index]:rd(c.mem,o.addr);}
static void setv(Cpu&c,Opnd o,uint32_t v){if(o.reg)c.r[o.index]=v;else wr(c.mem,o.addr,v);}
static void push(Cpu&c,uint32_t v){if(c.r[ESP]<4)throw std::runtime_error("Desbordamiento de pila");c.r[ESP]-=4;wr(c.mem,c.r[ESP],v);}
static uint32_t pop(Cpu&c){if(c.r[ESP]>=STACK_TOP)throw std::runtime_error("Pila vacía");uint32_t v=rd(c.mem,c.r[ESP]);c.r[ESP]+=4;return v;}
static uint32_t run(Cpu&c,uint32_t limit){uint32_t n=0;while(!c.halted){if(++n>limit)throw std::runtime_error("Límite de instrucciones alcanzado");uint8_t op=f8(c);
if(op>=0xB8&&op<=0xBF)c.r[op-0xB8]=f32(c);
else if(op==0x05){c.r[EAX]+=f32(c);c.zf=c.r[EAX]==0;}
else if(op==0x2D){c.r[EAX]-=f32(c);c.zf=c.r[EAX]==0;}
else if(op==0x3D)c.zf=c.r[EAX]==f32(c);
else if(op>=0x50&&op<=0x57)push(c,c.r[op-0x50]);
else if(op>=0x58&&op<=0x5F)c.r[op-0x58]=pop(c);
else if(op==0xE8){int32_t d=static_cast<int32_t>(f32(c));push(c,c.eip);c.eip=uint32_t(int64_t(c.eip)+d);}
else if(op==0xC3)c.eip=pop(c);
else if(op==0xA1)c.r[EAX]=rd(c.mem,f32(c));
else if(op==0xA3){uint32_t a=f32(c);wr(c.mem,a,c.r[EAX]);}
else if(op==0x89||op==0x8B||op==0x01||op==0x03||op==0x21||op==0x23||op==0x09||op==0x0B||op==0x31||op==0x33||op==0x39||op==0x3B){uint8_t m=f8(c),reg=(m>>3)&7;Opnd rm=decode(c,m);uint32_t a=getv(c,rm),b=c.r[reg],v=0;switch(op){case 0x89:setv(c,rm,b);break;case 0x8B:c.r[reg]=a;break;case 0x01:v=a+b;setv(c,rm,v);c.zf=v==0;break;case 0x03:v=b+a;c.r[reg]=v;c.zf=v==0;break;case 0x21:v=a&b;setv(c,rm,v);c.zf=v==0;break;case 0x23:v=b&a;c.r[reg]=v;c.zf=v==0;break;case 0x09:v=a|b;setv(c,rm,v);c.zf=v==0;break;case 0x0B:v=b|a;c.r[reg]=v;c.zf=v==0;break;case 0x31:v=a^b;setv(c,rm,v);c.zf=v==0;break;case 0x33:v=b^a;c.r[reg]=v;c.zf=v==0;break;case 0x39:c.zf=a==b;break;case 0x3B:c.zf=b==a;break;}}
else if(op==0xC7){uint8_t m=f8(c);if(((m>>3)&7)!=0)throw std::runtime_error("Grupo C7 no compatible");Opnd o=decode(c,m);setv(c,o,f32(c));}
else if(op==0x81){uint8_t m=f8(c),g=(m>>3)&7;Opnd o=decode(c,m);uint32_t a=getv(c,o),imm=f32(c),v=a;if(g==0)v=a+imm;else if(g==1)v=a|imm;else if(g==4)v=a&imm;else if(g==5)v=a-imm;else if(g==6)v=a^imm;else if(g==7){c.zf=a==imm;continue;}else throw std::runtime_error("Operación 81 no compatible");setv(c,o,v);c.zf=v==0;}
else if(op==0x74||op==0x75||op==0xEB){int8_t d=static_cast<int8_t>(f8(c));if(op==0xEB||(op==0x74&&c.zf)||(op==0x75&&!c.zf))c.eip=uint32_t(int64_t(c.eip)+d);}
else if(op==0xE9){int32_t d=static_cast<int32_t>(f32(c));c.eip=uint32_t(int64_t(c.eip)+d);}
else if(op==0x90){}
else if(op==0xF4)c.halted=true;
else{std::ostringstream s;s<<"Opcode no compatible: 0x"<<std::hex<<int(op);throw std::runtime_error(s.str());}}
return n;}
extern "C" JNIEXPORT jstring JNICALL Java_com_dovahkiin_emulator_MainActivity_nativeSelfTest(JNIEnv*env,jobject){
try{Cpu c;c.r[ESP]=STACK_TOP;const uint8_t p[]={0xB8,0x78,0x56,0x34,0x12,0xA3,0,0x10,0,0,0x8B,0x1D,0,0x10,0,0,0x81,0xE3,0xFF,0,0,0,0x81,0xCB,0,1,0,0,0x81,0xF3,1,0,0,0,0x81,0xFB,0x77,1,0,0,0x74,1,0xF4,0x90,0xF4};for(size_t i=0;i<sizeof(p);i++)c.mem[i]=p[i];uint32_t n=run(c,100);uint32_t mv=rd(c.mem,0x1000);bool ok=c.r[EBX]==0x177&&c.zf&&c.halted&&mv==0x12345678;std::ostringstream o;o<<(ok?"PRUEBAS x86-32 v0.8: CORRECTAS\n":"PRUEBAS x86-32 v0.8: FALLO\n")<<"EBX=0x"<<std::hex<<c.r[EBX]<<" ZF="<<(c.zf?1:0)<<"\nMOV registro/memoria: "<<(mv==0x12345678?"OK":"FALLO")<<"\nAND / OR / XOR / CMP / JZ: "<<(ok?"OK":"FALLO")<<"\n"<<std::dec<<"Instrucciones: "<<n<<"\nAviso: núcleo experimental; no ejecuta Windows ni Oblivion.";return env->NewStringUTF(o.str().c_str());}catch(const std::exception&e){return env->NewStringUTF((std::string("Fallo de prueba: ")+e.what()).c_str());}}
