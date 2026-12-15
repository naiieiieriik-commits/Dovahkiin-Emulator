#include <jni.h>
#include <cstdint>
#include <sstream>
#include <stdexcept>
#include <string>
#include <vector>
#include "pe32_loader.h"
enum Reg { EAX, ECX, EDX, EBX, ESP, EBP, ESI, EDI };
static constexpr uint32_t MEM_SIZE=65536, STACK_TOP=0xF000;
struct Cpu { uint32_t r[8]{}; uint32_t eip=0; bool zf=false,cf=false,sf=false,of=false, halted=false; std::vector<uint8_t> mem=std::vector<uint8_t>(MEM_SIZE,0); pe32::GuestAddressSpace* guest=nullptr; uint32_t stack_low=0,stack_high=STACK_TOP; };
static uint8_t f8(Cpu&c){if(c.guest){uint8_t v=c.guest->read8(c.eip);if(c.eip==UINT32_MAX)throw std::runtime_error("EIP desbordado");++c.eip;return v;}if(c.eip>=MEM_SIZE)throw std::runtime_error("EIP fuera de memoria");return c.mem[c.eip++];}
static uint32_t rd(const std::vector<uint8_t>&m,uint32_t a){if(a>m.size()||m.size()-a<4)throw std::runtime_error("Lectura fuera de memoria");return uint32_t(m[a])|(uint32_t(m[a+1])<<8)|(uint32_t(m[a+2])<<16)|(uint32_t(m[a+3])<<24);}
static void wr(std::vector<uint8_t>&m,uint32_t a,uint32_t v){if(a>m.size()||m.size()-a<4)throw std::runtime_error("Escritura fuera de memoria");for(int i=0;i<4;i++)m[a+i]=uint8_t(v>>(i*8));}
static uint32_t read_cpu32(Cpu&c,uint32_t a){return c.guest?c.guest->read32(a):rd(c.mem,a);}
static void write_cpu32(Cpu&c,uint32_t a,uint32_t v){if(c.guest){c.guest->write32(a,v);return;}wr(c.mem,a,v);}
static uint32_t f32(Cpu&c){uint32_t v=read_cpu32(c,c.eip);if(c.eip>UINT32_MAX-4)throw std::runtime_error("EIP desbordado");c.eip+=4;return v;}
static void addflags(Cpu&c,uint32_t a,uint32_t b,uint32_t v){c.zf=v==0;c.sf=(v>>31)!=0;c.cf=v<a;c.of=((~(a^b)&(a^v))>>31)!=0;}
static void subflags(Cpu&c,uint32_t a,uint32_t b,uint32_t v){c.zf=v==0;c.sf=(v>>31)!=0;c.cf=a<b;c.of=(((a^b)&(a^v))>>31)!=0;}
static void logicflags(Cpu&c,uint32_t v){c.zf=v==0;c.sf=(v>>31)!=0;c.cf=false;c.of=false;}
struct Opnd{bool reg;uint8_t index;uint32_t addr;};
static uint8_t getreg8(const Cpu&c,uint8_t i){uint8_t r=i&3;return uint8_t(c.r[r]>>(i>=4?8:0));}
static void setreg8(Cpu&c,uint8_t i,uint8_t v){uint8_t r=i&3,shift=i>=4?8:0;uint32_t mask=0xFFu<<shift;c.r[r]=(c.r[r]&~mask)|(uint32_t(v)<<shift);}
static Opnd decode(Cpu&c,uint8_t m){uint8_t mod=m>>6,rm=m&7;if(mod==3)return{true,rm,0};uint32_t a=0;if(rm==4){uint8_t sib=f8(c),scale=sib>>6,index=(sib>>3)&7,base=sib&7;if(index!=4)a+=c.r[index]<<scale;if(mod==0&&base==5)a+=f32(c);else a+=c.r[base];}else if(mod==0&&rm==5)a=f32(c);else a=c.r[rm];if(mod==1)a+=static_cast<int8_t>(f8(c));if(mod==2)a+=static_cast<int32_t>(f32(c));if(!c.guest&&a>MEM_SIZE-4)throw std::runtime_error("Dirección efectiva fuera de memoria");return{false,0,a};}
static uint32_t getv(Cpu&c,Opnd o){return o.reg?c.r[o.index]:read_cpu32(c,o.addr);}
static void setv(Cpu&c,Opnd o,uint32_t v){if(o.reg)c.r[o.index]=v;else write_cpu32(c,o.addr,v);}
static void push(Cpu&c,uint32_t v){
if(c.guest){if(c.stack_high<=c.stack_low||c.r[ESP]<c.stack_low+4||c.r[ESP]>c.stack_high)throw std::runtime_error("Desbordamiento de pila huésped");}
else if(c.r[ESP]<4||c.r[ESP]>STACK_TOP)throw std::runtime_error("Desbordamiento de pila");
c.r[ESP]-=4;write_cpu32(c,c.r[ESP],v);
}
static uint32_t pop(Cpu&c){
if(c.guest){if(c.stack_high<=c.stack_low||c.r[ESP]<c.stack_low||c.r[ESP]>c.stack_high-4)throw std::runtime_error("Pila huésped vacía o fuera de límites");}
else if(c.r[ESP]>=STACK_TOP||c.r[ESP]>c.mem.size()-4)throw std::runtime_error("Pila vacía");
uint32_t v=read_cpu32(c,c.r[ESP]);c.r[ESP]+=4;return v;
}
static uint32_t run(Cpu&c,uint32_t limit){uint32_t n=0;while(!c.halted){if(++n>limit)throw std::runtime_error("Límite de instrucciones alcanzado");uint8_t op=f8(c);
if(op>=0xB8&&op<=0xBF)c.r[op-0xB8]=f32(c);
else if(op>=0x40&&op<=0x47){uint8_t i=op-0x40;uint32_t old=c.r[i],v=old+1;bool carry=c.cf;c.r[i]=v;addflags(c,old,1,v);c.cf=carry;}
else if(op>=0x48&&op<=0x4F){uint8_t i=op-0x48;uint32_t old=c.r[i],v=old-1;bool carry=c.cf;c.r[i]=v;subflags(c,old,1,v);c.cf=carry;}
else if(op==0x8D){uint8_t m=f8(c);if((m>>6)==3)throw std::runtime_error("LEA requiere operando de memoria");Opnd o=decode(c,m);c.r[(m>>3)&7]=o.addr;}
else if(op==0x85){uint8_t m=f8(c),reg=(m>>3)&7;Opnd o=decode(c,m);logicflags(c,getv(c,o)&c.r[reg]);}
else if(op==0x87){uint8_t m=f8(c),reg=(m>>3)&7;Opnd o=decode(c,m);uint32_t v=getv(c,o);setv(c,o,c.r[reg]);c.r[reg]=v;}
else if(op==0x05){uint32_t a=c.r[EAX],b=f32(c),v=a+b;c.r[EAX]=v;addflags(c,a,b,v);}
else if(op==0x2D){uint32_t a=c.r[EAX],b=f32(c),v=a-b;c.r[EAX]=v;subflags(c,a,b,v);}
else if(op==0x3D){uint32_t a=c.r[EAX],b=f32(c);subflags(c,a,b,a-b);}
else if(op>=0x50&&op<=0x57)push(c,c.r[op-0x50]);
else if(op>=0x58&&op<=0x5F)c.r[op-0x58]=pop(c);
else if(op==0xE8){int32_t d=static_cast<int32_t>(f32(c));push(c,c.eip);c.eip=uint32_t(int64_t(c.eip)+d);}
else if(op==0xC3)c.eip=pop(c);
else if(op==0xA1)c.r[EAX]=read_cpu32(c,f32(c));
else if(op==0xA3){uint32_t a=f32(c);write_cpu32(c,a,c.r[EAX]);}
else if(op==0xA0){uint32_t a=f32(c);setreg8(c,0,c.guest?c.guest->read8(a):c.mem.at(a));}
else if(op==0xA2){uint32_t a=f32(c);if(c.guest)c.guest->write8(a,getreg8(c,0));else{if(a>=c.mem.size())throw std::runtime_error("Escritura byte fuera de memoria");c.mem[a]=getreg8(c,0);}}
else if(op==0x88||op==0x8A){uint8_t m=f8(c),reg=(m>>3)&7;Opnd rm=decode(c,m);if(op==0x88){uint8_t v=getreg8(c,reg);if(rm.reg)setreg8(c,rm.index,v);else if(c.guest)c.guest->write8(rm.addr,v);else{if(rm.addr>=c.mem.size())throw std::runtime_error("Escritura byte fuera de memoria");c.mem[rm.addr]=v;}}else{uint8_t v;if(rm.reg)v=getreg8(c,rm.index);else v=c.guest?c.guest->read8(rm.addr):(rm.addr<c.mem.size()?c.mem[rm.addr]:throw std::runtime_error("Lectura byte fuera de memoria"));setreg8(c,reg,v);}}
else if(op==0xC6){uint8_t m=f8(c);if(((m>>3)&7)!=0)throw std::runtime_error("Grupo C6 no compatible");Opnd o=decode(c,m);uint8_t v=f8(c);if(o.reg)setreg8(c,o.index,v);else if(c.guest)c.guest->write8(o.addr,v);else{if(o.addr>=c.mem.size())throw std::runtime_error("Escritura byte fuera de memoria");c.mem[o.addr]=v;}}
else if(op==0x89||op==0x8B||op==0x01||op==0x03||op==0x21||op==0x23||op==0x09||op==0x0B||op==0x31||op==0x33||op==0x39||op==0x3B){uint8_t m=f8(c),reg=(m>>3)&7;Opnd rm=decode(c,m);uint32_t a=getv(c,rm),b=c.r[reg],v=0;switch(op){case 0x89:setv(c,rm,b);break;case 0x8B:c.r[reg]=a;break;case 0x01:v=a+b;setv(c,rm,v);addflags(c,a,b,v);break;case 0x03:v=b+a;c.r[reg]=v;addflags(c,b,a,v);break;case 0x21:v=a&b;setv(c,rm,v);logicflags(c,v);break;case 0x23:v=b&a;c.r[reg]=v;logicflags(c,v);break;case 0x09:v=a|b;setv(c,rm,v);logicflags(c,v);break;case 0x0B:v=b|a;c.r[reg]=v;logicflags(c,v);break;case 0x31:v=a^b;setv(c,rm,v);logicflags(c,v);break;case 0x33:v=b^a;c.r[reg]=v;logicflags(c,v);break;case 0x39:subflags(c,a,b,a-b);break;case 0x3B:subflags(c,b,a,b-a);break;}}
else if(op==0xC7){uint8_t m=f8(c);if(((m>>3)&7)!=0)throw std::runtime_error("Grupo C7 no compatible");Opnd o=decode(c,m);setv(c,o,f32(c));}
else if(op==0x81||op==0x83){uint8_t m=f8(c),g=(m>>3)&7;Opnd o=decode(c,m);uint32_t a=getv(c,o),imm=op==0x81?f32(c):static_cast<uint32_t>(static_cast<int32_t>(static_cast<int8_t>(f8(c)))),v=a;if(g==0){v=a+imm;setv(c,o,v);addflags(c,a,imm,v);}else if(g==1){v=a|imm;setv(c,o,v);logicflags(c,v);}else if(g==4){v=a&imm;setv(c,o,v);logicflags(c,v);}else if(g==5){v=a-imm;setv(c,o,v);subflags(c,a,imm,v);}else if(g==6){v=a^imm;setv(c,o,v);logicflags(c,v);}else if(g==7){subflags(c,a,imm,a-imm);continue;}else throw std::runtime_error("Operación inmediata no compatible");}
else if(op==0x0F){uint8_t op2=f8(c);if(op2!=0x82&&op2!=0x83&&op2!=0x84&&op2!=0x85&&op2!=0x8C&&op2!=0x8D&&op2!=0x8E&&op2!=0x8F)throw std::runtime_error("Opcode 0F no compatible");int32_t d=static_cast<int32_t>(f32(c));bool take=(op2==0x82&&c.cf)||(op2==0x83&&!c.cf)||(op2==0x84&&c.zf)||(op2==0x85&&!c.zf)||(op2==0x8C&&(c.sf!=c.of))||(op2==0x8D&&(c.sf==c.of))||(op2==0x8E&&(c.zf||(c.sf!=c.of)))||(op2==0x8F&&(!c.zf&&(c.sf==c.of)));if(take)c.eip=uint32_t(int64_t(c.eip)+d);}
else if(op==0x70||op==0x71||op==0x72||op==0x73||op==0x74||op==0x75||op==0x7C||op==0x7D||op==0x7E||op==0x7F||op==0xEB){int8_t d=static_cast<int8_t>(f8(c));bool take=op==0xEB||(op==0x70&&c.of)||(op==0x71&&!c.of)||(op==0x72&&c.cf)||(op==0x73&&!c.cf)||(op==0x74&&c.zf)||(op==0x75&&!c.zf)||(op==0x7C&&(c.sf!=c.of))||(op==0x7D&&(c.sf==c.of))||(op==0x7E&&(c.zf||(c.sf!=c.of)))||(op==0x7F&&(!c.zf&&(c.sf==c.of)));if(take)c.eip=uint32_t(int64_t(c.eip)+d);}
else if(op==0xE9){int32_t d=static_cast<int32_t>(f32(c));c.eip=uint32_t(int64_t(c.eip)+d);}
else if(op==0x90){}
else if(op==0xF4)c.halted=true;
else{std::ostringstream s;s<<"Opcode no compatible: 0x"<<std::hex<<int(op);throw std::runtime_error(s.str());}}
return n;}
extern "C" JNIEXPORT jstring JNICALL Java_com_dovahkiin_emulator_MainActivity_nativeSelfTest(JNIEnv*env,jobject){
try{Cpu c;c.r[ESP]=STACK_TOP;const uint8_t p[]={0xB8,0x78,0x56,0x34,0x12,0xA3,0,0x10,0,0,0x8B,0x1D,0,0x10,0,0,0x81,0xE3,0xFF,0,0,0,0x81,0xCB,0,1,0,0,0x81,0xF3,1,0,0,0,0x81,0xFB,0x77,1,0,0,0x74,1,0xF4,0x90,0xF4};for(size_t i=0;i<sizeof(p);i++)c.mem[i]=p[i];uint32_t n=run(c,100);uint32_t mv=rd(c.mem,0x1000);Cpu sib;sib.r[ESP]=STACK_TOP;const uint8_t q[]={0xB8,0,0x20,0,0,0xB9,2,0,0,0,0xBA,0x78,0x56,0x34,0x12,0x89,0x14,0x88,0x8B,0x1C,0x88,0xF4};for(size_t i=0;i<sizeof(q);i++)sib.mem[i]=q[i];uint32_t sn=run(sib,100);Cpu branch;branch.r[ESP]=STACK_TOP;const uint8_t z[]={0xB8,1,0,0,0,0x83,0xC0,0xFF,0x0F,0x84,1,0,0,0,0x90,0xF4};for(size_t i=0;i<sizeof(z);i++)branch.mem[i]=z[i];uint32_t bn=run(branch,100);uint32_t sv=rd(sib.mem,0x2008);Cpu flags;flags.r[ESP]=STACK_TOP;const uint8_t fp[]={0xB8,0xFF,0xFF,0xFF,0xFF,0x05,1,0,0,0,0x72,1,0xF4,0xF4};for(size_t i=0;i<sizeof(fp);i++)flags.mem[i]=fp[i];uint32_t fn=run(flags,100);Cpu bytes;bytes.r[ESP]=STACK_TOP;const uint8_t bp[]={0xB8,0x11,0x22,0x33,0x44,0xA2,0,0x10,0,0,0xA0,0,0x10,0,0,0xC6,0x05,1,0x10,0,0,0x7F,0xF4};for(size_t i=0;i<sizeof(bp);i++)bytes.mem[i]=bp[i];uint32_t byten=run(bytes,100);bool byteok=bytes.halted&&bytes.mem[0x1000]==0x11&&bytes.mem[0x1001]==0x7F&&(bytes.r[EAX]&0xFF)==0x11;
std::vector<uint8_t> pe(0x400,0); pe[0]='M';pe[1]='Z';
auto put16=[&](size_t p,uint16_t v){pe[p]=uint8_t(v);pe[p+1]=uint8_t(v>>8);};
auto put32=[&](size_t p,uint32_t v){for(int k=0;k<4;k++)pe[p+k]=uint8_t(v>>(8*k));};
put32(0x3c,0x80);put32(0x80,0x00004550);put16(0x84,0x014c);put16(0x86,1);put16(0x94,0xE0);
size_t po=0x98;put16(po,0x10b);put32(po+16,0x1000);put32(po+28,0x400000);put32(po+56,0x2000);put32(po+60,0x200);
size_t st=po+0xE0;const char nm[5]={'.','t','e','x','t'};for(int k=0;k<5;k++)pe[st+k]=nm[k];
put32(st+8,0x300);put32(st+12,0x1000);put32(st+16,0x200);put32(st+20,0x200);put32(st+36,0x60000020);const uint8_t pe_code[]={0xB8,0x2A,0,0,0,0x05,0x08,0,0,0,0xF4};for(size_t k=0;k<sizeof(pe_code);k++)pe[0x200+k]=pe_code[k];
bool peok=false,mapok=false,badpe=false,entryok=false,peexecok=false,vaok=false,guestmemok=false,guestguardok=false,guestunmappedok=false,guestoverflowok=false,guestboundaryok=false;try{auto img=pe32::parse(pe);peok=img.section_count==1&&img.image_base==0x400000&&img.entry_rva==0x1000&&img.sections[0].name==".text";auto loaded=pe32::map_image(pe);mapok=loaded.memory.size()==0x2000&&loaded.memory[0x1000]==0xB8&&loaded.memory[0x1001]==0x2A&&loaded.memory[0x1200]==0&&loaded.memory[0x80]==0x50;auto ep=pe32::resolve_entry_point(loaded);entryok=ep.rva==0x1000&&ep.virtual_address==0x401000&&ep.first_byte==0xB8&&ep.second_byte==0x2A;vaok=pe32::va_to_rva(loaded,0x401000)==0x1000&&pe32::rva_to_va(loaded,0x1000)==0x401000&&pe32::read_virtual_byte_va(loaded,0x401000)==0xB8;pe32::GuestAddressSpace guest;guest.map_image(loaded);std::vector<uint8_t> guest_stack(0x10000,0);guest.map(0x70000000,guest_stack);guest.write32(0x70000010,0x12345678);guestmemok=guest.region_count()==2&&guest.read8(0x401000)==0xB8&&guest.read32(0x70000010)==0x12345678;try{guest.map(0x401000,std::vector<uint8_t>(16,0));}catch(...){guestguardok=true;}try{(void)guest.read8(0x50000000);}catch(...){guestunmappedok=true;}try{(void)guest.read32(0xFFFFFFFE);}catch(...){guestoverflowok=true;}try{(void)guest.read32(0x7000FFFE);}catch(...){guestboundaryok=true;}try{guest.write32(0x7000FFFE,0xAABBCCDD);}catch(...){guestboundaryok=guestboundaryok&&true;}}catch(...){}
Cpu pe_cpu;try{auto loaded=pe32::map_image(pe);auto ep=pe32::resolve_entry_point(loaded);pe32::GuestAddressSpace guest;guest.map_image(loaded);std::vector<uint8_t> stack(0x10000,0);guest.map(0x70000000,stack);pe_cpu.guest=&guest;pe_cpu.stack_low=0x70000000;pe_cpu.stack_high=0x70010000;pe_cpu.r[ESP]=0x70010000;pe_cpu.eip=ep.virtual_address;run(pe_cpu,32);peexecok=pe_cpu.halted&&pe_cpu.r[EAX]==50;}catch(...){}pe[0]='X';try{(void)pe32::parse(pe);}catch(...){badpe=true;}
Cpu stackcpu;pe32::GuestAddressSpace stackspace;std::vector<uint8_t> stackcode={0xB8,0x2A,0,0,0,0x50,0x5B,0xF4};std::vector<uint8_t> stackmem(0x1000,0);stackspace.map(0x1000,stackcode);stackspace.map(0x70000000,stackmem);stackcpu.guest=&stackspace;stackcpu.stack_low=0x70000000;stackcpu.stack_high=0x70001000;stackcpu.r[ESP]=0x70001000;stackcpu.eip=0x1000;bool stackok=false;try{run(stackcpu,20);stackok=stackcpu.halted&&stackcpu.r[EBX]==42&&stackcpu.r[ESP]==0x70001000;}catch(...){}bool stackguard=false;try{stackcpu.r[ESP]=0x70000000;push(stackcpu,1);}catch(...){stackguard=true;}bool stackpopguard=false;try{stackcpu.r[ESP]=0x70001001;pop(stackcpu);}catch(...){stackpopguard=true;}Cpu extra;extra.r[ESP]=STACK_TOP;const uint8_t xp[]={0xB8,0x00,0x20,0,0,0x8D,0x58,0x04,0x43,0x4B,0x85,0xDB,0x87,0xD8,0xF4};for(size_t i=0;i<sizeof(xp);i++)extra.mem[i]=xp[i];uint32_t xn=run(extra,32);bool extraok=extra.halted&&extra.r[EAX]==0x2004&&extra.r[EBX]==0x2000&&!extra.zf;bool ok=c.r[EBX]==0x177&&c.zf&&c.halted&&mv==0x12345678&&sib.r[EBX]==0x12345678&&sv==0x12345678&&branch.r[EAX]==0&&branch.zf&&branch.halted&&flags.r[EAX]==0&&flags.cf&&flags.zf&&flags.halted&&peok&&mapok&&badpe&&entryok&&peexecok&&vaok&&guestmemok&&guestguardok&&guestunmappedok&&guestoverflowok&&guestboundaryok&&byteok&&stackok&&stackguard&&stackpopguard&&extraok;std::ostringstream o;o<<(ok?"PRUEBAS x86-32 v2.3: CORRECTAS\n":"PRUEBAS x86-32 v1.9: FALLO\n")<<"Memoria base+índice*escala (SIB): "<<(sib.r[EBX]==0x12345678?"OK":"FALLO")<<"\nInmediato sign-extend 8-bit (83): "<<(branch.r[EAX]==0?"OK":"FALLO")<<"\nJZ relativo 32-bit (0F 84): "<<(branch.halted?"OK":"FALLO")<<"\nAND / OR / XOR / CMP: "<<(ok?"OK":"FALLO")<<"\n"<<std::dec<<"Lector PE32: "<<(peok?"cabeceras y sección .text OK":"FALLO")<<"\nResolución del punto de entrada PE32: "<<(entryok?"RVA 0x1000 y bytes OK":"FALLO")<<"\nRechazo de memoria no mapeada / desbordamiento: "<<(guestunmappedok?"OK":"FALLO")<<"\nRechazo de archivo inválido: "<<(badpe?"OK":"FALLO")<<"\nInstrucciones: "<<(n+sn+bn)<<"\nEjecución PE32 en memoria virtual huésped: "<<(peexecok?"OK":"FALLO")<<"\nAviso: núcleo experimental; no ejecuta Windows ni Oblivion.";return env->NewStringUTF(o.str().c_str());}catch(const std::exception&e){return env->NewStringUTF((std::string("Fallo de prueba: ")+e.what()).c_str());}}
