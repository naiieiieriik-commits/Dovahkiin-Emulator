#include <jni.h>
#include <dlfcn.h>
#include <vulkan/vulkan.h>
#include <cstdint>
#include <cmath>
#include <ctime>
#include <cstring>
#include <atomic>
#include <algorithm>
#include <sstream>
#include <stdexcept>
#include <string>
#include <vector>
#include <unordered_map>
#include <unordered_set>
#include "pe32_loader.h"
#include "pe32_module_loader.h"
#include "win32_process_environment.h"
#include "d3d9_vk_formats.h"
#include "d3d9_guest_abi.h"
#include "d3d9_vk_bridge.h"
// El contrato ABI huésped se compila también en la biblioteca nativa Android.
#include "pe64_loader.h"
#include "aarch64_backend.h"
#include "aarch64_jit.h"
enum Reg { EAX, ECX, EDX, EBX, ESP, EBP, ESI, EDI };
struct GuestFileHandle { std::string path; uint32_t position=0; uint64_t external_size=0; bool readable=false,writable=false,external=false; };
struct GuestSyncObject { enum Type { Event, Mutex, Semaphore } type=Event; bool manual_reset=false,signaled=false; uint32_t count=0,maximum=0,owner=0,recursion=0; };
struct GuestFindEntry { std::string name; uint32_t attributes=0; uint64_t size=0; };
struct GuestFindHandle { std::vector<GuestFindEntry> entries; size_t next_index=0; };
static constexpr uint32_t MEM_SIZE=65536, STACK_TOP=0xF000;
// Shared input state: Android touch/gamepad events are exposed to Win32 polling APIs.
static std::atomic<uint8_t> g_virtual_keys[256]{};
static std::atomic<int32_t> g_virtual_mouse_x{0};
static std::atomic<int32_t> g_virtual_mouse_y{0};

struct GuestD3D9Buffer { std::vector<uint8_t> bytes; uint32_t guest_backing=0; uint32_t format=0,usage=0,pool=0; bool index_buffer=false; bool locked=false; uint32_t lock_offset=0,lock_size=0; };
struct Cpu { JNIEnv* jni_env=nullptr; jobject activity=nullptr; uint32_t r[8]{}; uint32_t eip=0; bool zf=false,cf=false,sf=false,of=false,pf=false,df=false, halted=false,exit_requested=false; std::vector<uint8_t> mem=std::vector<uint8_t>(MEM_SIZE,0); pe32::GuestAddressSpace* guest=nullptr; uint32_t stack_low=0,stack_high=STACK_TOP; std::vector<pe32::ApiBinding>* api_bindings=nullptr; std::vector<d3d9abi::GuestComMethodBinding> com_method_bindings; uint32_t next_com_thunk=0x7FFD0000u; pe32::ModuleLoader* module_loader=nullptr; uint32_t last_error=0,exit_code=0,tick_counter=0,virtual_time_ms=0,qpc_reads=0,next_alloc=0x50000000u,next_handle=0x100u; std::unordered_map<std::string,std::vector<uint8_t>> virtual_files; std::unordered_set<std::string> virtual_directories; std::unordered_map<uint32_t,GuestFileHandle> file_handles; std::unordered_map<uint32_t,GuestSyncObject> sync_handles; std::unordered_map<uint32_t,GuestFindHandle> find_handles; std::unordered_map<uint32_t,std::string> registry_handles; std::unordered_set<uint32_t> token_handles; std::unordered_map<uint32_t,uint32_t> heap_blocks; std::unordered_map<uint32_t,uint32_t> d3d9_device_fvf; std::unordered_map<uint32_t,GuestD3D9Buffer> d3d9_buffers; std::unordered_map<uint32_t,uint32_t> d3d9_stream_buffer,d3d9_stream_offset,d3d9_stream_stride,d3d9_index_buffer; std::unordered_map<uint32_t,std::unordered_map<uint32_t,uint32_t>> d3d9_render_states; std::unordered_map<uint32_t,std::unordered_map<uint32_t,d3d9vk::Matrix4>> d3d9_transforms; std::unordered_map<uint32_t,d3d9abi::Viewport9_32> d3d9_viewports; std::unordered_map<std::string,uint32_t> loaded_modules; std::unordered_map<uint32_t,uint32_t> module_refcounts; std::unordered_map<std::string,std::string> environment{{"path","C:\\Game"},{"temp","C:\\Temp"}}; std::string current_directory="C:\\Game",dll_directory; uint32_t search_path_mode=1u,dep_policy_flags=0u,next_redirection_cookie=0xD0A70002u; std::vector<uint32_t> wow64_redirection_cookies; uint32_t module_base=0x400000u; uint32_t process_command_line_a=0,process_command_line_w=0,process_environment_a=0,process_environment_w=0; bool process_data_ready=false; double x87[8]{}; uint8_t x87_top=0,x87_tag=0; uint16_t x87_control=0x037Fu,x87_status=0; uint8_t xmm[8][16]{}; uint32_t mxcsr=0x1F80u; uint32_t fs_base=0,gs_base=0,segment_override=0; std::string module_path="C:\\Game\\game.exe",command_line="\"C:\\Game\\game.exe\""; };
static void read_guest_bytes(Cpu& c,uint32_t address,uint8_t* out,uint32_t count){
 if(!out || uint64_t(address)+count>uint64_t(UINT32_MAX)+1u) throw std::runtime_error("SSE: lectura huésped desbordada");
 for(uint32_t i=0;i<count;i++) out[i]=c.guest?c.guest->read8(address+i):(address+i<c.mem.size()?c.mem[address+i]:throw std::runtime_error("SSE: lectura fuera de memoria"));
}
static void write_guest_bytes(Cpu& c,uint32_t address,const uint8_t* in,uint32_t count){
 if(!in || uint64_t(address)+count>uint64_t(UINT32_MAX)+1u) throw std::runtime_error("SSE: escritura huésped desbordada");
 for(uint32_t i=0;i<count;i++){if(c.guest)c.guest->write8(address+i,in[i]);else{if(address+i>=c.mem.size())throw std::runtime_error("SSE: escritura fuera de memoria");c.mem[address+i]=in[i];}}
}
static uint32_t read_cpu32(Cpu& c,uint32_t a);
static void write_cpu32(Cpu& c,uint32_t a,uint32_t v);
static double x87_st(const Cpu& c,unsigned i){return c.x87[(c.x87_top+i)&7u];}
static void x87_set(Cpu& c,unsigned i,double v){const unsigned physical=(c.x87_top+i)&7u;c.x87[physical]=v;c.x87_tag=uint8_t(c.x87_tag|(1u<<physical));}
static void x87_push(Cpu& c,double v){c.x87_top=uint8_t((c.x87_top-1u)&7u);c.x87[c.x87_top]=v;c.x87_tag=uint8_t(c.x87_tag|(1u<<c.x87_top));c.x87_status=uint16_t((c.x87_status&~0x3800u)|(uint16_t(c.x87_top)<<11u));}
static void x87_pop(Cpu& c){c.x87_tag=uint8_t(c.x87_tag&~(1u<<c.x87_top));c.x87_top=uint8_t((c.x87_top+1u)&7u);c.x87_status=uint16_t((c.x87_status&~0x3800u)|(uint16_t(c.x87_top)<<11u));}
static double x87_read_float(Cpu& c,uint32_t a){uint32_t bits=read_cpu32(c,a);float v;std::memcpy(&v,&bits,4);return double(v);}
static double x87_read_double(Cpu& c,uint32_t a){uint64_t bits=uint64_t(read_cpu32(c,a))|(uint64_t(read_cpu32(c,a+4u))<<32u);double v;std::memcpy(&v,&bits,8);return v;}
static void x87_write_float(Cpu& c,uint32_t a,double value){float v=float(value);uint32_t bits;std::memcpy(&bits,&v,4);write_cpu32(c,a,bits);}
static void x87_write_double(Cpu& c,uint32_t a,double value){uint64_t bits;std::memcpy(&bits,&value,8);write_cpu32(c,a,uint32_t(bits));write_cpu32(c,a+4u,uint32_t(bits>>32u));}
static void x87_set_compare(Cpu& c,double a,double b){
 constexpr uint16_t mask=uint16_t((1u<<8u)|(1u<<10u)|(1u<<14u));
 c.x87_status=uint16_t(c.x87_status&~mask);
 if(std::isnan(a)||std::isnan(b))c.x87_status=uint16_t(c.x87_status|mask);
 else if(a<b)c.x87_status=uint16_t(c.x87_status|(1u<<8u));
 else if(a==b)c.x87_status=uint16_t(c.x87_status|(1u<<14u));
}
static double x87_round_to_integer(double value,uint16_t control){
 if(!std::isfinite(value))return value;
 switch((control>>10u)&3u){
  case 1u:return std::floor(value);
  case 2u:return std::ceil(value);
  case 3u:return std::trunc(value);
  default:{
   const double lower=std::floor(value),fraction=value-lower;
   if(fraction<0.5)return lower;
   if(fraction>0.5)return lower+1.0;
   return std::fmod(std::fabs(lower),2.0)==0.0?lower:lower+1.0;
  }
 }
}
static int64_t x87_integer_result(double value,uint16_t control,unsigned bits,bool truncate){
 const double rounded=truncate?std::trunc(value):x87_round_to_integer(value,control);
 if(!std::isfinite(rounded))throw std::runtime_error("Conversión x87 de entero no finita");
 if(bits==64u){
  if(rounded < -9223372036854775808.0 || rounded >= 9223372036854775808.0)
   throw std::runtime_error("Conversión x87 m64 fuera de rango");
 }else{
  const double minimum=bits==32u?double(INT32_MIN):double(INT16_MIN);
  const double maximum=bits==32u?double(INT32_MAX):double(INT16_MAX);
  if(rounded<minimum||rounded>maximum)throw std::runtime_error("Conversión x87 fuera de rango");
 }
 return static_cast<int64_t>(rounded);
}
static int64_t x87_read_signed_integer(Cpu& c,uint32_t address,unsigned bits){
 if(bits==16u){
  const uint16_t value=uint16_t(c.guest?(uint16_t(c.guest->read8(address))|(uint16_t(c.guest->read8(address+1u))<<8u)):
    (uint16_t(c.mem.at(address))|(uint16_t(c.mem.at(address+1u))<<8u)));
  return static_cast<int16_t>(value);
 }
 if(bits==32u)return static_cast<int32_t>(read_cpu32(c,address));
 if(bits==64u){
  const uint64_t value=uint64_t(read_cpu32(c,address))|(uint64_t(read_cpu32(c,address+4u))<<32u);
  return static_cast<int64_t>(value);
 }
 throw std::runtime_error("Ancho entero x87 no compatible");
}
static void x87_write_integer_bits(Cpu& c,uint32_t address,uint64_t value,unsigned bits){
 const unsigned count=bits/8u;
 if(bits!=16u&&bits!=32u&&bits!=64u)throw std::runtime_error("Ancho entero x87 no compatible");
 if(c.guest){
  for(unsigned i=0;i<count;++i)c.guest->write8(address+i,uint8_t(value>>(i*8u)));
 }else{
  if(uint64_t(address)+count>c.mem.size())throw std::runtime_error("Escritura entera x87 fuera de memoria");
  for(unsigned i=0;i<count;++i)c.mem[address+i]=uint8_t(value>>(i*8u));
 }
}
static uint8_t f8(Cpu&c){if(c.guest){uint8_t v=c.guest->read8(c.eip);if(c.eip==UINT32_MAX)throw std::runtime_error("EIP desbordado");++c.eip;return v;}if(c.eip>=MEM_SIZE)throw std::runtime_error("EIP fuera de memoria");return c.mem[c.eip++];}
static uint32_t rd(const std::vector<uint8_t>&m,uint32_t a){if(a>m.size()||m.size()-a<4)throw std::runtime_error("Lectura fuera de memoria");return uint32_t(m[a])|(uint32_t(m[a+1])<<8)|(uint32_t(m[a+2])<<16)|(uint32_t(m[a+3])<<24);}
static void wr(std::vector<uint8_t>&m,uint32_t a,uint32_t v){if(a>m.size()||m.size()-a<4)throw std::runtime_error("Escritura fuera de memoria");for(int i=0;i<4;i++)m[a+i]=uint8_t(v>>(i*8));}
static uint32_t read_cpu32(Cpu&c,uint32_t a){return c.guest?c.guest->read32(a):rd(c.mem,a);}
static void write_cpu32(Cpu&c,uint32_t a,uint32_t v){if(c.guest){c.guest->write32(a,v);return;}wr(c.mem,a,v);}
static uint32_t f32(Cpu&c){if(c.guest&&c.eip>UINT32_MAX-4)throw std::runtime_error("EIP desbordado");uint32_t v=read_cpu32(c,c.eip);if(c.eip>UINT32_MAX-4)throw std::runtime_error("EIP desbordado");c.eip+=4;return v;}
static bool even_parity(uint8_t v){v^=v>>4;v&=0xF;return ((0x6996u>>v)&1u)==0;}
static void addflags(Cpu&c,uint32_t a,uint32_t b,uint32_t v){c.zf=v==0;c.sf=(v>>31)!=0;c.cf=v<a;c.of=((~(a^b)&(a^v))>>31)!=0;c.pf=even_parity(uint8_t(v));}
static void subflags(Cpu&c,uint32_t a,uint32_t b,uint32_t v){c.zf=v==0;c.sf=(v>>31)!=0;c.cf=a<b;c.of=(((a^b)&(a^v))>>31)!=0;c.pf=even_parity(uint8_t(v));}
static uint32_t adc(Cpu&c,uint32_t a,uint32_t b){uint32_t carry=c.cf?1u:0u;uint64_t sum=uint64_t(a)+b+carry;uint32_t v=uint32_t(sum);int64_t signed_sum=int64_t(static_cast<int32_t>(a))+int64_t(static_cast<int32_t>(b))+carry;c.cf=(sum>>32)!=0;c.zf=v==0;c.sf=(v>>31)!=0;c.of=signed_sum>INT32_MAX||signed_sum<INT32_MIN;c.pf=even_parity(uint8_t(v));return v;}
static uint32_t sbb(Cpu&c,uint32_t a,uint32_t b){uint32_t borrow=c.cf?1u:0u;uint64_t sub=uint64_t(b)+borrow;uint32_t v=uint32_t(uint64_t(a)-sub);int64_t signed_diff=int64_t(static_cast<int32_t>(a))-int64_t(static_cast<int32_t>(b))-borrow;c.cf=uint64_t(a)<sub;c.zf=v==0;c.sf=(v>>31)!=0;c.of=signed_diff>INT32_MAX||signed_diff<INT32_MIN;c.pf=even_parity(uint8_t(v));return v;}
static void logicflags(Cpu&c,uint32_t v){c.zf=v==0;c.sf=(v>>31)!=0;c.cf=false;c.of=false;c.pf=even_parity(uint8_t(v));}
static uint8_t add8(Cpu&c,uint8_t a,uint8_t b,bool with_carry=false){uint16_t sum=uint16_t(a)+b+(with_carry&&c.cf?1u:0u);uint8_t v=uint8_t(sum);int16_t ss=int16_t(static_cast<int8_t>(a))+int16_t(static_cast<int8_t>(b))+(with_carry&&c.cf?1:0);c.cf=sum>0xFF;c.of=ss>127||ss< -128;c.zf=v==0;c.sf=(v&0x80)!=0;c.pf=even_parity(v);return v;}
static uint8_t sub8(Cpu&c,uint8_t a,uint8_t b,bool with_borrow=false){uint16_t borrow=with_borrow&&c.cf?1u:0u;uint16_t rhs=uint16_t(b)+borrow;uint8_t v=uint8_t(uint16_t(a)-rhs);int16_t sd=int16_t(static_cast<int8_t>(a))-int16_t(static_cast<int8_t>(b))-(with_borrow&&c.cf?1:0);c.cf=uint16_t(a)<rhs;c.of=sd>127||sd< -128;c.zf=v==0;c.sf=(v&0x80)!=0;c.pf=even_parity(v);return v;}
static void logicflags8(Cpu&c,uint8_t v){c.zf=v==0;c.sf=(v&0x80)!=0;c.cf=false;c.of=false;c.pf=even_parity(v);}
struct Opnd{bool reg;uint8_t index;uint32_t addr;};
static uint8_t getreg8(const Cpu&c,uint8_t i){uint8_t r=i&3;return uint8_t(c.r[r]>>(i>=4?8:0));}
static void setreg8(Cpu&c,uint8_t i,uint8_t v){uint8_t r=i&3,shift=i>=4?8:0;uint32_t mask=0xFFu<<shift;c.r[r]=(c.r[r]&~mask)|(uint32_t(v)<<shift);}
static Opnd decode(Cpu&c,uint8_t m,bool check_access=true,uint32_t access_size=4){uint8_t mod=m>>6,rm=m&7;if(mod==3)return{true,rm,0};uint32_t a=0;if(rm==4){uint8_t sib=f8(c),scale=sib>>6,index=(sib>>3)&7,base=sib&7;if(index!=4)a+=c.r[index]<<scale;if(mod==0&&base==5)a+=f32(c);else a+=c.r[base];}else if(mod==0&&rm==5)a=f32(c);else a=c.r[rm];if(mod==1)a+=static_cast<int8_t>(f8(c));if(mod==2)a+=static_cast<int32_t>(f32(c));if(c.segment_override){const uint64_t segmented=uint64_t(a)+c.segment_override;if(segmented>UINT32_MAX)throw std::runtime_error("Dirección segmentada x86 desbordada");a=uint32_t(segmented);}if(check_access&&!c.guest&&(access_size>MEM_SIZE||a>MEM_SIZE-access_size))throw std::runtime_error("Dirección efectiva fuera de memoria");return{false,0,a};}
static void sse_load_operand(Cpu& c,uint8_t modrm,uint8_t reg,uint8_t out[16],uint8_t width){
 const uint8_t mod=modrm>>6u,rm=modrm&7u;
 if(mod==3u){std::memcpy(out,c.xmm[rm],16);return;}
 Opnd o=decode(c,modrm,false);
 read_guest_bytes(c,o.addr,out,width);
}
static void sse_store_operand(Cpu& c,uint8_t modrm,uint8_t reg,const uint8_t in[16],uint8_t width){
 const uint8_t mod=modrm>>6u,rm=modrm&7u;
 if(mod==3u){std::memcpy(c.xmm[rm],in,16);return;}
 Opnd o=decode(c,modrm,false);
 write_guest_bytes(c,o.addr,in,width);
}
static uint8_t read8_cpu(Cpu&c,Opnd o){if(o.reg)return getreg8(c,o.index);if(c.guest)return c.guest->read8(o.addr);if(o.addr>=c.mem.size())throw std::runtime_error("Lectura byte fuera de memoria");return c.mem[o.addr];}
static void write8_cpu(Cpu&c,Opnd o,uint8_t v){if(o.reg){setreg8(c,o.index,v);return;}if(c.guest){c.guest->write8(o.addr,v);return;}if(o.addr>=c.mem.size())throw std::runtime_error("Escritura byte fuera de memoria");c.mem[o.addr]=v;}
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
static std::string guest_string(Cpu& c,uint32_t address) {
    if(!c.guest) throw std::runtime_error("Cadena sin memoria huésped");
    std::string value;
    for(uint32_t i=0;i<260;i++) {
        if(address>UINT32_MAX-i) throw std::runtime_error("Cadena huésped desbordada");
        uint8_t ch=c.guest->read8(address+i);
        if(!ch) return value;
        if(ch<32 || ch>126) throw std::runtime_error("Ruta huésped contiene caracteres no compatibles");
        value.push_back(char(ch));
    }
    throw std::runtime_error("Ruta huésped demasiado larga");
}
static void guest_write_string(Cpu& c,uint32_t address,const std::string& value,uint32_t capacity) {
    if(!c.guest || !address || !capacity || uint64_t(address)+capacity>uint64_t(UINT32_MAX)+1) throw std::runtime_error("Buffer de cadena inválido");
    uint32_t count=uint32_t(std::min<size_t>(value.size(),size_t(capacity-1)));
    for(uint32_t i=0;i<count;i++) c.guest->write8(address+i,uint8_t(value[i]));
    c.guest->write8(address+count,0);
}
static void append_utf8(std::string& o,uint32_t cp){if(cp<=0x7Fu)o.push_back(char(cp));else if(cp<=0x7FFu){o.push_back(char(0xC0u|(cp>>6)));o.push_back(char(0x80u|(cp&63u)));}else if(cp<=0xFFFFu){o.push_back(char(0xE0u|(cp>>12)));o.push_back(char(0x80u|((cp>>6)&63u)));o.push_back(char(0x80u|(cp&63u)));}else{o.push_back(char(0xF0u|(cp>>18)));o.push_back(char(0x80u|((cp>>12)&63u)));o.push_back(char(0x80u|((cp>>6)&63u)));o.push_back(char(0x80u|(cp&63u)));}}
static std::vector<uint16_t> utf8_to_utf16(const std::string& s){std::vector<uint16_t> o;for(size_t i=0;i<s.size();){uint8_t b=uint8_t(s[i++]);uint32_t cp=0,min=0;size_t n=0;if(b<128)cp=b;else if((b&224)==192){cp=b&31;n=1;min=128;}else if((b&240)==224){cp=b&15;n=2;min=2048;}else if((b&248)==240){cp=b&7;n=3;min=65536;}else throw std::runtime_error("UTF-8 inválido");if(i+n>s.size())throw std::runtime_error("UTF-8 truncado");for(size_t k=0;k<n;k++){uint8_t t=uint8_t(s[i++]);if((t&192)!=128)throw std::runtime_error("UTF-8 inválido");cp=(cp<<6)|(t&63);}if(cp<min||cp>0x10FFFF||(cp>=0xD800&&cp<=0xDFFF))throw std::runtime_error("Unicode inválido");if(cp<=0xFFFF)o.push_back(uint16_t(cp));else{cp-=0x10000;o.push_back(uint16_t(0xD800+(cp>>10)));o.push_back(uint16_t(0xDC00+(cp&1023)));}}return o;}
static std::string utf16_to_utf8(const std::vector<uint16_t>& s){std::string o;for(size_t i=0;i<s.size();i++){uint32_t cp=s[i];if(cp>=0xD800&&cp<=0xDBFF){if(i+1>=s.size()||s[i+1]<0xDC00||s[i+1]>0xDFFF)throw std::runtime_error("Par sustituto incompleto");cp=0x10000+((cp-0xD800)<<10)+(uint32_t(s[++i])-0xDC00);}else if(cp>=0xDC00&&cp<=0xDFFF)throw std::runtime_error("Sustituto aislado");append_utf8(o,cp);}return o;}
static uint32_t utf16_length(const std::string& s){return uint32_t(utf8_to_utf16(s).size());}
static std::string guest_wide_string(Cpu& c,uint32_t a,uint32_t max=1024){if(!c.guest||!a)throw std::runtime_error("Cadena UTF-16 inválida");std::vector<uint16_t> u;for(uint32_t i=0;i<max;i++){uint64_t p=uint64_t(a)+uint64_t(i)*2;if(p+1>UINT32_MAX)throw std::runtime_error("UTF-16 desbordado");uint16_t v=uint16_t(c.guest->read8(uint32_t(p)))|(uint16_t(c.guest->read8(uint32_t(p+1)))<<8);if(!v)return utf16_to_utf8(u);u.push_back(v);}throw std::runtime_error("Cadena UTF-16 demasiado larga");}
static void guest_write_wide_string(Cpu& c,uint32_t a,const std::string& s,uint32_t cap){if(!c.guest||!a||!cap||uint64_t(a)+uint64_t(cap)*2>uint64_t(UINT32_MAX)+1)throw std::runtime_error("Buffer UTF-16 inválido");auto u=utf8_to_utf16(s);uint32_t n=uint32_t(std::min<size_t>(u.size(),cap-1));if(n&&n<u.size()&&u[n-1]>=0xD800&&u[n-1]<=0xDBFF)--n;for(uint32_t i=0;i<n;i++){c.guest->write8(a+i*2,uint8_t(u[i]));c.guest->write8(a+i*2+1,uint8_t(u[i]>>8));}c.guest->write8(a+n*2,0);c.guest->write8(a+n*2+1,0);}
static bool wildcard_match_ci(const std::string& pattern,const std::string& value) {
    size_t p=0,v=0,star=std::string::npos,mark=0;
    auto lower=[](char ch){return ch>='A'&&ch<='Z'?char(ch-'A'+'a'):ch;};
    while(v<value.size()) {
        if(p<pattern.size()&&(pattern[p]=='?'||lower(pattern[p])==lower(value[v]))) {++p;++v;continue;}
        if(p<pattern.size()&&pattern[p]=='*') {star=p++;mark=v;continue;}
        if(star!=std::string::npos) {p=star+1;v=++mark;continue;}
        return false;
    }
    while(p<pattern.size()&&pattern[p]=='*') ++p;
    return p==pattern.size();
}
static void write_find_data(Cpu& c,uint32_t address,const GuestFindEntry& entry) {
    if(!c.guest||!address||uint64_t(address)+320u>uint64_t(UINT32_MAX)+1) throw std::runtime_error("WIN32_FIND_DATAA inválido");
    for(uint32_t i=0;i<320;i++) c.guest->write8(address+i,0);
    c.guest->write32(address,entry.attributes);
    c.guest->write32(address+28,uint32_t(entry.size>>32));
    c.guest->write32(address+32,uint32_t(entry.size));
    guest_write_string(c,address+44,entry.name,260);
}
static uint32_t builtin_module_handle(const std::string& raw_name) {
    std::string name=raw_name;
    for(char& ch:name) if(ch>='A'&&ch<='Z') ch=char(ch-'A'+'a');
    const size_t slash=name.find_last_of("\\\\/");
    if(slash!=std::string::npos) name=name.substr(slash+1u);
    if(name=="kernel32.dll") return 0x76000000u;
    if(name=="kernelbase.dll") return 0x77000000u;
    if(name=="msvcrt.dll"||name=="msvcr71.dll"||name=="msvcr80.dll"||
       name=="msvcr90.dll"||name=="msvcr100.dll"||name=="msvcr110.dll"||
       name=="msvcr120.dll"||name=="msvcr140.dll"||name=="ucrtbase.dll") return 0x75000000u;
    if(name=="advapi32.dll") return 0x74000000u;
    if(name=="comctl32.dll") return 0x73000000u;
    if(name=="user32.dll") return 0x72000000u;
    if(name=="d3d9.dll") return 0x71000000u;
    if(name=="winmm.dll") return 0x78000000u;
    return 0u;
}
static std::string builtin_module_name(const std::string& raw_name) {
    std::string name=raw_name;
    for(char& ch:name) if(ch>='A'&&ch<='Z') ch=char(ch-'A'+'a');
    const size_t slash=name.find_last_of("\\\\/");
    if(slash!=std::string::npos) name=name.substr(slash+1u);
    return name;
}
static void register_import_modules(Cpu& c) {
    if(!c.api_bindings) return;
    for(const auto& binding:*c.api_bindings) {
        if(binding.library.empty()) continue;
        const std::string name=builtin_module_name(binding.library);
        const uint32_t handle=builtin_module_handle(name);
        if(!handle) continue;
        if(c.loaded_modules.emplace(name,handle).second) c.module_refcounts[handle]=1u;
    }
}
static std::string env_key(std::string value) {
    for(char& ch:value) if(ch>='A'&&ch<='Z') ch=char(ch-'A'+'a');
    return value;
}
static std::string canonical_virtual_path(const std::string& input) {
    if(input.empty() || input.size()>240 || input.find(':')!=std::string::npos || input[0]=='/' || input[0]=='\\')
        throw std::runtime_error("Ruta virtual no permitida");
    std::string normalized=input;
    for(char& ch:normalized) if(ch=='\\') ch='/';
    std::string output;size_t start=0;
    while(start<=normalized.size()) {
        size_t end=normalized.find('/',start);
        std::string part=normalized.substr(start,end==std::string::npos?std::string::npos:end-start);
        if(part=="..") throw std::runtime_error("Ruta virtual fuera de la raíz");
        if(!part.empty() && part!=".") {
            if(!output.empty()) output+='/';
            output+=part;
        }
        if(end==std::string::npos) break;
        start=end+1;
    }
    if(output.empty() || output.size()>240) throw std::runtime_error("Ruta virtual vacía o demasiado larga");
    return output;
}
static std::string canonical_game_path(const std::string& input) {
    if(input.empty() || input.size()>1024) throw std::runtime_error("Ruta de juego vacía o demasiado larga");
    std::string normalized=input;
    for(char& ch:normalized) if(ch=='\\') ch='/';
    // Acepta rutas absolutas Windows (C:/...) y rutas con raíz, pero SAF
    // solo podrá resolverlas dentro del árbol seleccionado por el usuario.
    if(normalized.size()>=2 && ((normalized[0]>='A'&&normalized[0]<='Z')||(normalized[0]>='a'&&normalized[0]<='z')) && normalized[1]==':')
        normalized.erase(0,2);
    while(!normalized.empty() && normalized.front()=='/') normalized.erase(normalized.begin());
    std::string output; size_t start=0;
    while(start<=normalized.size()) {
        size_t end=normalized.find('/',start);
        std::string part=normalized.substr(start,end==std::string::npos?std::string::npos:end-start);
        if(part=="..") throw std::runtime_error("Ruta de juego fuera de la carpeta seleccionada");
        if(!part.empty() && part!=".") { if(!output.empty()) output+='/'; output+=part; }
        if(end==std::string::npos) break;
        start=end+1;
    }
    if(output.empty() || output.size()>1024) throw std::runtime_error("Ruta de juego no válida");
    return output;
}
static bool make_dynamic_api(const std::string& name,uint32_t address,pe32::ApiBinding& out) {
 out.address=address;out.name=name;out.argument_bytes=0;out.callee_cleanup=true;
 if(name=="memcpy"){out.id=pe32::ApiId::MsvcrtMemcpy;out.argument_bytes=12;out.callee_cleanup=false;}
 else if(name=="memmove"){out.id=pe32::ApiId::MsvcrtMemmove;out.argument_bytes=12;out.callee_cleanup=false;}
 else if(name=="memset"){out.id=pe32::ApiId::MsvcrtMemset;out.argument_bytes=12;out.callee_cleanup=false;}
 else if(name=="memcmp"){out.id=pe32::ApiId::MsvcrtMemcmp;out.argument_bytes=12;out.callee_cleanup=false;}
 else if(name=="strlen"){out.id=pe32::ApiId::MsvcrtStrlen;out.argument_bytes=4;out.callee_cleanup=false;}
 else if(name=="strcpy"){out.id=pe32::ApiId::MsvcrtStrcpy;out.argument_bytes=8;out.callee_cleanup=false;}
 else if(name=="strcmp"){out.id=pe32::ApiId::MsvcrtStrcmp;out.argument_bytes=8;out.callee_cleanup=false;}
 else if(name=="malloc"){out.id=pe32::ApiId::MsvcrtMalloc;out.argument_bytes=4;out.callee_cleanup=false;}
 else if(name=="calloc"){out.id=pe32::ApiId::MsvcrtCalloc;out.argument_bytes=8;out.callee_cleanup=false;}
 else if(name=="realloc"){out.id=pe32::ApiId::MsvcrtRealloc;out.argument_bytes=8;out.callee_cleanup=false;}
 else if(name=="free"){out.id=pe32::ApiId::MsvcrtFree;out.argument_bytes=4;out.callee_cleanup=false;}
 else if(name=="Direct3DCreate9"){out.id=pe32::ApiId::Direct3DCreate9;out.argument_bytes=4;}
 else if(name=="InterlockedExchange"){out.id=pe32::ApiId::InterlockedExchange;out.argument_bytes=8;}
 else if(name=="InterlockedCompareExchange"){out.id=pe32::ApiId::InterlockedCompareExchange;out.argument_bytes=12;}
 else if(name=="GetCPInfo"){out.id=pe32::ApiId::GetCPInfo;out.argument_bytes=8;}
 else if(name=="InitCommonControls"){out.id=pe32::ApiId::InitCommonControls;out.argument_bytes=0;}
 else if(name=="GetDesktopWindow"){out.id=pe32::ApiId::GetDesktopWindow;out.argument_bytes=0;}
 else if(name=="GetActiveWindow"){out.id=pe32::ApiId::GetActiveWindow;out.argument_bytes=0;}
 else if(name=="GetForegroundWindow"){out.id=pe32::ApiId::GetForegroundWindow;out.argument_bytes=0;}
 else if(name=="IsWindow"){out.id=pe32::ApiId::IsWindow;out.argument_bytes=4;}
 else if(name=="GetWindowThreadProcessId"){out.id=pe32::ApiId::GetWindowThreadProcessId;out.argument_bytes=8;}
 else if(name=="GetKeyState"){out.id=pe32::ApiId::GetKeyState;out.argument_bytes=4;}
 else if(name=="GetAsyncKeyState"){out.id=pe32::ApiId::GetAsyncKeyState;out.argument_bytes=4;}
 else if(name=="GetCursorPos"){out.id=pe32::ApiId::GetCursorPos;out.argument_bytes=4;}
 else if(name=="SetCursorPos"){out.id=pe32::ApiId::SetCursorPos;out.argument_bytes=8;}
 else if(name=="GetDoubleClickTime"){out.id=pe32::ApiId::GetDoubleClickTime;out.argument_bytes=0;}
 else if(name=="CreateFileW"){out.id=pe32::ApiId::CreateFileW;out.argument_bytes=28;}
 else if(name=="DeleteFileW"){out.id=pe32::ApiId::DeleteFileW;out.argument_bytes=4;}
 else if(name=="GetFileAttributesW"){out.id=pe32::ApiId::GetFileAttributesW;out.argument_bytes=4;}
 else if(name=="CreateDirectoryW"){out.id=pe32::ApiId::CreateDirectoryW;out.argument_bytes=8;}
 else if(name=="RemoveDirectoryW"){out.id=pe32::ApiId::RemoveDirectoryW;out.argument_bytes=4;}
 else if(name=="GetCurrentDirectoryW"){out.id=pe32::ApiId::GetCurrentDirectoryW;out.argument_bytes=8;}
 else if(name=="SetCurrentDirectoryW"){out.id=pe32::ApiId::SetCurrentDirectoryW;out.argument_bytes=4;}
 else if(name=="GetEnvironmentVariableW"){out.id=pe32::ApiId::GetEnvironmentVariableW;out.argument_bytes=12;}
 else if(name=="SetEnvironmentVariableW"){out.id=pe32::ApiId::SetEnvironmentVariableW;out.argument_bytes=8;}
 else if(name=="GetModuleFileNameW"){out.id=pe32::ApiId::GetModuleFileNameW;out.argument_bytes=12;}
 else if(name=="GetFullPathNameW"){out.id=pe32::ApiId::GetFullPathNameW;out.argument_bytes=16;}
 else if(name=="GetTickCount")out.id=pe32::ApiId::GetTickCount;
 else if(name=="Sleep"){out.id=pe32::ApiId::Sleep;out.argument_bytes=4;}
 else if(name=="GetTickCount64")out.id=pe32::ApiId::GetTickCount64;
 else if(name=="QueryPerformanceCounter"){out.id=pe32::ApiId::QueryPerformanceCounter;out.argument_bytes=4;}
 else if(name=="QueryPerformanceFrequency"){out.id=pe32::ApiId::QueryPerformanceFrequency;out.argument_bytes=4;}
 else if(name=="GetLastError")out.id=pe32::ApiId::GetLastError;
 else if(name=="SetLastError"){out.id=pe32::ApiId::SetLastError;out.argument_bytes=4;}
 else if(name=="GetSystemTimeAsFileTime"){out.id=pe32::ApiId::GetSystemTimeAsFileTime;out.argument_bytes=4;}
 else if(name=="GetSystemTime"){out.id=pe32::ApiId::GetSystemTime;out.argument_bytes=4;}
 else if(name=="GetLocalTime"){out.id=pe32::ApiId::GetLocalTime;out.argument_bytes=4;}
 else if(name=="timeGetTime")out.id=pe32::ApiId::TimeGetTime;
 else if(name=="timeBeginPeriod"){out.id=pe32::ApiId::TimeBeginPeriod;out.argument_bytes=4;}
 else if(name=="timeEndPeriod"){out.id=pe32::ApiId::TimeEndPeriod;out.argument_bytes=4;}
 else if(name=="timeGetDevCaps"){out.id=pe32::ApiId::TimeGetDevCaps;out.argument_bytes=8;}
 else if(name=="timeGetSystemTime"){out.id=pe32::ApiId::TimeGetSystemTime;out.argument_bytes=8;}
 else if(name=="IsDebuggerPresent")out.id=pe32::ApiId::IsDebuggerPresent;
 else if(name=="GetSystemInfo"){out.id=pe32::ApiId::GetSystemInfo;out.argument_bytes=4;}
 else if(name=="GetNativeSystemInfo"){out.id=pe32::ApiId::GetNativeSystemInfo;out.argument_bytes=4;}
 else if(name=="GetProcessId"){out.id=pe32::ApiId::GetProcessId;out.argument_bytes=4;}
 else if(name=="GetThreadId"){out.id=pe32::ApiId::GetThreadId;out.argument_bytes=4;}
 else if(name=="GetExitCodeProcess"){out.id=pe32::ApiId::GetExitCodeProcess;out.argument_bytes=8;}
 else if(name=="GetExitCodeThread"){out.id=pe32::ApiId::GetExitCodeThread;out.argument_bytes=8;}
 else if(name=="CreateEventA"){out.id=pe32::ApiId::CreateEventA;out.argument_bytes=16;}
 else if(name=="CreateEventW"){out.id=pe32::ApiId::CreateEventW;out.argument_bytes=16;}
 else if(name=="SetEvent"){out.id=pe32::ApiId::SetEvent;out.argument_bytes=4;}
 else if(name=="ResetEvent"){out.id=pe32::ApiId::ResetEvent;out.argument_bytes=4;}
 else if(name=="CreateMutexA"){out.id=pe32::ApiId::CreateMutexA;out.argument_bytes=12;}
 else if(name=="CreateMutexW"){out.id=pe32::ApiId::CreateMutexW;out.argument_bytes=12;}
 else if(name=="ReleaseMutex"){out.id=pe32::ApiId::ReleaseMutex;out.argument_bytes=4;}
 else if(name=="CreateSemaphoreA"){out.id=pe32::ApiId::CreateSemaphoreA;out.argument_bytes=16;}
 else if(name=="CreateSemaphoreW"){out.id=pe32::ApiId::CreateSemaphoreW;out.argument_bytes=16;}
 else if(name=="ReleaseSemaphore"){out.id=pe32::ApiId::ReleaseSemaphore;out.argument_bytes=12;}
 else if(name=="WaitForSingleObject"){out.id=pe32::ApiId::WaitForSingleObject;out.argument_bytes=8;}
 else if(name=="WaitForMultipleObjects"){out.id=pe32::ApiId::WaitForMultipleObjects;out.argument_bytes=16;}
 else if(name=="GetVersion")out.id=pe32::ApiId::GetVersion;
 else if(name=="GetACP")out.id=pe32::ApiId::GetACP;
 else if(name=="GetOEMCP")out.id=pe32::ApiId::GetOEMCP;
 else if(name=="GetUserDefaultLCID")out.id=pe32::ApiId::GetUserDefaultLCID;
 else if(name=="GetSystemDefaultLCID")out.id=pe32::ApiId::GetSystemDefaultLCID;
 else if(name=="GetUserDefaultLangID")out.id=pe32::ApiId::GetUserDefaultLangID;
 else if(name=="GetSystemDefaultLangID")out.id=pe32::ApiId::GetSystemDefaultLangID;
 else if(name=="GetConsoleCP")out.id=pe32::ApiId::GetConsoleCP;
 else if(name=="GetConsoleOutputCP")out.id=pe32::ApiId::GetConsoleOutputCP;
 else if(name=="IsProcessorFeaturePresent"){out.id=pe32::ApiId::IsProcessorFeaturePresent;out.argument_bytes=4;}
 else if(name=="FormatMessageW"){out.id=pe32::ApiId::FormatMessageW;out.argument_bytes=28;}
 else if(name=="LocalFree"){out.id=pe32::ApiId::LocalFree;out.argument_bytes=4;}
  else if(name=="CreateHardLinkW"){out.id=pe32::ApiId::CreateHardLinkW;out.argument_bytes=12;}
 else if(name=="GetCurrentProcessId")out.id=pe32::ApiId::GetCurrentProcessId;
 else if(name=="GetCurrentThreadId")out.id=pe32::ApiId::GetCurrentThreadId;
 else if(name=="GetModuleHandleA"){out.id=pe32::ApiId::GetModuleHandleA;out.argument_bytes=4;}
 else if(name=="GetModuleHandleW"){out.id=pe32::ApiId::GetModuleHandleW;out.argument_bytes=4;}
 else if(name=="VirtualAlloc"){out.id=pe32::ApiId::VirtualAlloc;out.argument_bytes=16;}
 else if(name=="VirtualFree"){out.id=pe32::ApiId::VirtualFree;out.argument_bytes=12;}
 else if(name=="GetProcessHeap")out.id=pe32::ApiId::GetProcessHeap;
 else if(name=="HeapAlloc"){out.id=pe32::ApiId::HeapAlloc;out.argument_bytes=12;}
 else if(name=="HeapFree"){out.id=pe32::ApiId::HeapFree;out.argument_bytes=12;}
 else if(name=="HeapSize"){out.id=pe32::ApiId::HeapSize;out.argument_bytes=12;}
 else if(name=="CreateFileA"){out.id=pe32::ApiId::CreateFileA;out.argument_bytes=28;}
 else if(name=="ReadFile"){out.id=pe32::ApiId::ReadFile;out.argument_bytes=20;}
 else if(name=="WriteFile"){out.id=pe32::ApiId::WriteFile;out.argument_bytes=20;}
 else if(name=="CloseHandle"){out.id=pe32::ApiId::CloseHandle;out.argument_bytes=4;}
 else if(name=="GetFileAttributesA"){out.id=pe32::ApiId::GetFileAttributesA;out.argument_bytes=4;}
 else if(name=="CreateDirectoryA"){out.id=pe32::ApiId::CreateDirectoryA;out.argument_bytes=8;}
 else if(name=="RemoveDirectoryA"){out.id=pe32::ApiId::RemoveDirectoryA;out.argument_bytes=4;}
 else if(name=="MoveFileA"){out.id=pe32::ApiId::MoveFileA;out.argument_bytes=8;}
 else if(name=="CopyFileA"){out.id=pe32::ApiId::CopyFileA;out.argument_bytes=12;}
 else if(name=="GetFileSize"){out.id=pe32::ApiId::GetFileSize;out.argument_bytes=8;}
 else if(name=="DeleteFileA"){out.id=pe32::ApiId::DeleteFileA;out.argument_bytes=4;}
 else if(name=="FindFirstFileA"){out.id=pe32::ApiId::FindFirstFileA;out.argument_bytes=8;}
 else if(name=="FindNextFileA"){out.id=pe32::ApiId::FindNextFileA;out.argument_bytes=8;}
 else if(name=="FindClose"){out.id=pe32::ApiId::FindClose;out.argument_bytes=4;}
 else if(name=="SetFilePointer"){out.id=pe32::ApiId::SetFilePointer;out.argument_bytes=16;}
 else if(name=="SetEndOfFile"){out.id=pe32::ApiId::SetEndOfFile;out.argument_bytes=4;}
 else if(name=="FlushFileBuffers"){out.id=pe32::ApiId::FlushFileBuffers;out.argument_bytes=4;}
 else if(name=="GetFileType"){out.id=pe32::ApiId::GetFileType;out.argument_bytes=4;}
 else if(name=="GetFileSizeEx"){out.id=pe32::ApiId::GetFileSizeEx;out.argument_bytes=8;}
 else if(name=="GetFullPathNameA"){out.id=pe32::ApiId::GetFullPathNameA;out.argument_bytes=16;}
 else if(name=="GetCurrentDirectoryA"){out.id=pe32::ApiId::GetCurrentDirectoryA;out.argument_bytes=8;}
 else if(name=="SetCurrentDirectoryA"){out.id=pe32::ApiId::SetCurrentDirectoryA;out.argument_bytes=4;}
 else if(name=="GetEnvironmentVariableA"){out.id=pe32::ApiId::GetEnvironmentVariableA;out.argument_bytes=12;}
 else if(name=="SetEnvironmentVariableA"){out.id=pe32::ApiId::SetEnvironmentVariableA;out.argument_bytes=8;}
 else if(name=="GetCommandLineA")out.id=pe32::ApiId::GetCommandLineA;
 else if(name=="GetCommandLineW")out.id=pe32::ApiId::GetCommandLineW;
 else if(name=="GetEnvironmentStringsA")out.id=pe32::ApiId::GetEnvironmentStringsA;
 else if(name=="GetEnvironmentStringsW")out.id=pe32::ApiId::GetEnvironmentStringsW;
 else if(name=="FreeEnvironmentStringsA"){out.id=pe32::ApiId::FreeEnvironmentStringsA;out.argument_bytes=4;}
 else if(name=="FreeEnvironmentStringsW"){out.id=pe32::ApiId::FreeEnvironmentStringsW;out.argument_bytes=4;}
 else if(name=="GetModuleFileNameA"){out.id=pe32::ApiId::GetModuleFileNameA;out.argument_bytes=12;}
 else if(name=="GetModuleHandleA"){out.id=pe32::ApiId::GetModuleHandleA;out.argument_bytes=4;}
 else if(name=="GetProcessHeap")out.id=pe32::ApiId::GetProcessHeap;
 else if(name=="LoadLibraryA"){out.id=pe32::ApiId::LoadLibraryA;out.argument_bytes=4;}
 else if(name=="LoadLibraryW"){out.id=pe32::ApiId::LoadLibraryW;out.argument_bytes=4;}
 else if(name=="GetProcAddress"){out.id=pe32::ApiId::GetProcAddress;out.argument_bytes=8;}
 else if(name=="FreeLibrary"){out.id=pe32::ApiId::FreeLibrary;out.argument_bytes=4;}
 else if(name=="GetLongPathNameW"){out.id=pe32::ApiId::GetLongPathNameW;out.argument_bytes=12;}
 else if(name=="GetDiskFreeSpaceExW"){out.id=pe32::ApiId::GetDiskFreeSpaceExW;out.argument_bytes=16;}
 else if(name=="GetUserDefaultUILanguage"){out.id=pe32::ApiId::GetUserDefaultUILanguage;out.argument_bytes=0;}
 else if(name=="SetDllDirectoryW"){out.id=pe32::ApiId::SetDllDirectoryW;out.argument_bytes=4;}
 else if(name=="SetSearchPathMode"){out.id=pe32::ApiId::SetSearchPathMode;out.argument_bytes=4;}
 else if(name=="SetProcessDEPPolicy"){out.id=pe32::ApiId::SetProcessDEPPolicy;out.argument_bytes=4;}
 else if(name=="Wow64DisableWow64FsRedirection"){out.id=pe32::ApiId::Wow64DisableWow64FsRedirection;out.argument_bytes=4;}
 else if(name=="Wow64RevertWow64FsRedirection"){out.id=pe32::ApiId::Wow64RevertWow64FsRedirection;out.argument_bytes=4;}
 else return false;
 return true;
}
static jlong java_game_file_size(Cpu& c,const std::string& path) {
    if(!c.jni_env || !c.activity) return -1;
    jclass cls=c.jni_env->GetObjectClass(c.activity); if(!cls) return -1;
    jmethodID method=c.jni_env->GetMethodID(cls,"nativeGameFileSize","(Ljava/lang/String;)J");
    if(!method) { c.jni_env->ExceptionClear(); c.jni_env->DeleteLocalRef(cls); return -1; }
    jstring name=c.jni_env->NewStringUTF(path.c_str());
    jlong size=c.jni_env->CallLongMethod(c.activity,method,name);
    if(c.jni_env->ExceptionCheck()) { c.jni_env->ExceptionClear(); size=-1; }
    c.jni_env->DeleteLocalRef(name); c.jni_env->DeleteLocalRef(cls); return size;
}
static bool java_game_file_read(Cpu& c,const std::string& path,uint32_t offset,uint32_t count,std::vector<uint8_t>& output) {
    if(!c.jni_env || !c.activity || count>1024u*1024u) return false;
    jclass cls=c.jni_env->GetObjectClass(c.activity); if(!cls) return false;
    jmethodID method=c.jni_env->GetMethodID(cls,"nativeReadGameFile","(Ljava/lang/String;JI)[B");
    if(!method) { c.jni_env->ExceptionClear(); c.jni_env->DeleteLocalRef(cls); return false; }
    jstring name=c.jni_env->NewStringUTF(path.c_str());
    jbyteArray bytes=static_cast<jbyteArray>(c.jni_env->CallObjectMethod(c.activity,method,name,static_cast<jlong>(offset),static_cast<jint>(count)));
    bool ok=!c.jni_env->ExceptionCheck() && bytes;
    if(c.jni_env->ExceptionCheck()) c.jni_env->ExceptionClear();
    if(ok) {
        jsize length=c.jni_env->GetArrayLength(bytes); output.resize(static_cast<size_t>(length));
        if(length) c.jni_env->GetByteArrayRegion(bytes,0,length,reinterpret_cast<jbyte*>(output.data()));
        ok=!c.jni_env->ExceptionCheck(); if(c.jni_env->ExceptionCheck()) c.jni_env->ExceptionClear();
        c.jni_env->DeleteLocalRef(bytes);
    }
    c.jni_env->DeleteLocalRef(name); c.jni_env->DeleteLocalRef(cls); return ok;
}
static bool java_game_file_create(Cpu& c,const std::string& path,bool overwrite) {
    if(!c.jni_env || !c.activity) return false;
    jclass cls=c.jni_env->GetObjectClass(c.activity); if(!cls) return false;
    jmethodID method=c.jni_env->GetMethodID(cls,"nativeCreateGameFile","(Ljava/lang/String;Z)Z");
    if(!method) { c.jni_env->ExceptionClear(); c.jni_env->DeleteLocalRef(cls); return false; }
    jstring name=c.jni_env->NewStringUTF(path.c_str());
    jboolean ok=c.jni_env->CallBooleanMethod(c.activity,method,name,overwrite?JNI_TRUE:JNI_FALSE);
    if(c.jni_env->ExceptionCheck()) { c.jni_env->ExceptionClear(); ok=JNI_FALSE; }
    c.jni_env->DeleteLocalRef(name); c.jni_env->DeleteLocalRef(cls); return ok==JNI_TRUE;
}
static int java_game_file_write(Cpu& c,const std::string& path,uint32_t offset,const std::vector<uint8_t>& bytes) {
    if(!c.jni_env || !c.activity || bytes.size()>1024u*1024u) return -1;
    jclass cls=c.jni_env->GetObjectClass(c.activity); if(!cls) return -1;
    jmethodID method=c.jni_env->GetMethodID(cls,"nativeWriteGameFile","(Ljava/lang/String;J[B)I");
    if(!method) { c.jni_env->ExceptionClear(); c.jni_env->DeleteLocalRef(cls); return -1; }
    jstring name=c.jni_env->NewStringUTF(path.c_str());
    jbyteArray data=c.jni_env->NewByteArray(static_cast<jsize>(bytes.size()));
    if(!data) { c.jni_env->DeleteLocalRef(name); c.jni_env->DeleteLocalRef(cls); return -1; }
    if(!bytes.empty()) c.jni_env->SetByteArrayRegion(data,0,static_cast<jsize>(bytes.size()),reinterpret_cast<const jbyte*>(bytes.data()));
    jint written=-1;
    if(!c.jni_env->ExceptionCheck()) written=c.jni_env->CallIntMethod(c.activity,method,name,static_cast<jlong>(offset),data);
    if(c.jni_env->ExceptionCheck()) { c.jni_env->ExceptionClear(); written=-1; }
    c.jni_env->DeleteLocalRef(data); c.jni_env->DeleteLocalRef(name); c.jni_env->DeleteLocalRef(cls);
    return written;
}
static void register_guest_com_interface(
        Cpu& c, uint32_t object_address, uint32_t vtable_address,
        uint32_t first_thunk_address, d3d9abi::GuestComInterface interface_id);
static bool dispatch_api(Cpu& c) {
    if (!c.api_bindings) return false;
    for (size_t api_index=0;api_index<c.api_bindings->size();++api_index) {
        const pe32::ApiBinding api=(*c.api_bindings)[api_index];
        if (api.address!=c.eip) continue;
        c.eip=pop(c);
        uint32_t arg0=api.argument_bytes?read_cpu32(c,c.r[ESP]):0;
        auto arg=[&](uint32_t index)->uint32_t {
            if(index>UINT32_MAX/4 || c.r[ESP]>UINT32_MAX-index*4u)
                throw std::runtime_error("Argumento API fuera de rango");
            return read_cpu32(c,c.r[ESP]+index*4u);
        };
        auto ensure_process_data=[&]() {
            if(!c.guest) throw std::runtime_error("Datos de proceso sin memoria huésped");
            if(!c.process_data_ready || !c.process_command_line_a)
                throw std::runtime_error("Entorno de proceso Windows no inicializado");
        };
        auto allocate_guest_block=[&](uint32_t requested)->uint32_t {
            if(!c.guest) throw std::runtime_error("Heap huésped no disponible");
            const uint32_t size=requested?requested:1u;
            if(size>16u*1024u*1024u) throw std::runtime_error("Bloque CRT supera 16 MB");
            const uint64_t rounded=(uint64_t(size)+15u)&~uint64_t(15u);
            if(uint64_t(c.next_alloc)+rounded+4096u>UINT32_MAX)
                throw std::runtime_error("Heap huésped agotado");
            const uint32_t address=c.next_alloc;
            c.guest->map(address,std::vector<uint8_t>(size_t(rounded),0));
            c.heap_blocks.emplace(address,size);
            c.next_alloc=uint32_t(uint64_t(address)+rounded+4096u);
            return address;
        };
        auto release_guest_block=[&](uint32_t address)->bool {
            if(!address) return true;
            auto found=c.heap_blocks.find(address);
            if(found==c.heap_blocks.end() || !c.guest) return false;
            c.guest->unmap(address);
            c.heap_blocks.erase(found);
            return true;
        };
        switch(api.id) {
            case pe32::ApiId::Direct3DCreate9: {
                const uint32_t sdk_version = arg(0);
                // D3D_SDK_VERSION for the Direct3D 9 SDK ABI.
                if (!c.guest || sdk_version != 32u ||
                    uint64_t(c.next_com_thunk) + 17u * d3d9abi::kGuestComMethodStride + 0x100u > 0x7FFE0000u) {
                    c.r[EAX] = 0u;
                    c.last_error = 87u;
                    break;
                }
                const uint32_t object_address = allocate_guest_block(8u);
                const uint32_t vtable_address = allocate_guest_block(17u * 4u);
                const uint32_t thunk_address = c.next_com_thunk;
                c.next_com_thunk += 17u * d3d9abi::kGuestComMethodStride + 0x100u;
                register_guest_com_interface(
                    c, object_address, vtable_address, thunk_address,
                    d3d9abi::GuestComInterface::Direct3D9);
                c.r[EAX] = object_address;
                c.last_error = 0u;
                break;
            }
            case pe32::ApiId::MsvcrtMemcpy:
            case pe32::ApiId::MsvcrtMemmove: {
                const uint32_t destination=arg(0),source=arg(1),count=arg(2);
                if(!c.guest || count>16u*1024u*1024u || (!destination&&count) || (!source&&count) || uint64_t(destination)+count>uint64_t(UINT32_MAX)+1 || uint64_t(source)+count>uint64_t(UINT32_MAX)+1) {c.r[EAX]=0;c.last_error=87;break;}
                try {
                    std::vector<uint8_t> bytes(count);
                    for(uint32_t i=0;i<count;i++) bytes[i]=c.guest->read8(source+i);
                    for(uint32_t i=0;i<count;i++) c.guest->write8(destination+i,bytes[i]);
                    c.r[EAX]=destination;c.last_error=0;
                } catch(...) {c.r[EAX]=0;c.last_error=998;}
                break;
            }
            case pe32::ApiId::MsvcrtMemset: {
                const uint32_t destination=arg(0),value=arg(1)&0xFFu,count=arg(2);
                if(!c.guest || count>16u*1024u*1024u || (!destination&&count) || uint64_t(destination)+count>uint64_t(UINT32_MAX)+1) {c.r[EAX]=0;c.last_error=87;break;}
                try {for(uint32_t i=0;i<count;i++) c.guest->write8(destination+i,uint8_t(value));c.r[EAX]=destination;c.last_error=0;}
                catch(...) {c.r[EAX]=0;c.last_error=998;}
                break;
            }
            case pe32::ApiId::MsvcrtMemcmp: {
                const uint32_t left=arg(0),right=arg(1),count=arg(2);
                if(!c.guest || count>16u*1024u*1024u || uint64_t(left)+count>uint64_t(UINT32_MAX)+1 || uint64_t(right)+count>uint64_t(UINT32_MAX)+1) {c.r[EAX]=0xFFFFFFFFu;c.last_error=87;break;}
                try {
                    int result=0;
                    for(uint32_t i=0;i<count;i++){const uint8_t a=c.guest->read8(left+i),b=c.guest->read8(right+i);if(a!=b){result=a<b?-1:1;break;}}
                    c.r[EAX]=uint32_t(result);c.last_error=0;
                } catch(...) {c.r[EAX]=0xFFFFFFFFu;c.last_error=998;}
                break;
            }
            case pe32::ApiId::MsvcrtStrlen: {
                try {const std::string value=guest_string(c,arg0);c.r[EAX]=uint32_t(value.size());c.last_error=0;}
                catch(...) {c.r[EAX]=0xFFFFFFFFu;c.last_error=998;}
                break;
            }
            case pe32::ApiId::MsvcrtStrcpy: {
                try {const uint32_t destination=arg(0);const std::string value=guest_string(c,arg(1));if(uint64_t(destination)+value.size()+1>uint64_t(UINT32_MAX)+1) throw std::runtime_error("strcpy desbordado");guest_write_string(c,destination,value,uint32_t(value.size()+1));c.r[EAX]=destination;c.last_error=0;}
                catch(...) {c.r[EAX]=0;c.last_error=998;}
                break;
            }
            case pe32::ApiId::MsvcrtStrcmp: {
                try {const std::string left=guest_string(c,arg(0)),right=guest_string(c,arg(1));c.r[EAX]=uint32_t(left<right?-1:(left>right?1:0));c.last_error=0;}
                catch(...) {c.r[EAX]=0xFFFFFFFFu;c.last_error=998;}
                break;
            }
            case pe32::ApiId::MsvcrtMalloc: {
                try {c.r[EAX]=allocate_guest_block(arg0);c.last_error=0;}
                catch(...) {c.r[EAX]=0;c.last_error=8;}
                break;
            }
            case pe32::ApiId::MsvcrtCalloc: {
                const uint32_t count=arg(0),size=arg(1);
                if(count && size>16u*1024u*1024u/count) {c.r[EAX]=0;c.last_error=8;break;}
                try {c.r[EAX]=allocate_guest_block(count*size);c.last_error=0;}
                catch(...) {c.r[EAX]=0;c.last_error=8;}
                break;
            }
            case pe32::ApiId::MsvcrtRealloc: {
                const uint32_t old_address=arg(0),new_size=arg(1);
                if(!old_address) {try {c.r[EAX]=allocate_guest_block(new_size);c.last_error=0;}catch(...){c.r[EAX]=0;c.last_error=8;}break;}
                auto old=c.heap_blocks.find(old_address);
                if(old==c.heap_blocks.end() || !c.guest) {c.r[EAX]=0;c.last_error=87;break;}
                if(!new_size) {try {release_guest_block(old_address);c.r[EAX]=0;c.last_error=0;}catch(...){c.r[EAX]=0;c.last_error=8;}break;}
                const uint32_t old_size=old->second;
                try {
                    const uint32_t replacement=allocate_guest_block(new_size);
                    const uint32_t amount=std::min(old_size,new_size);
                    for(uint32_t i=0;i<amount;i++) c.guest->write8(replacement+i,c.guest->read8(old_address+i));
                    release_guest_block(old_address);c.r[EAX]=replacement;c.last_error=0;
                } catch(...) {c.r[EAX]=0;c.last_error=8;}
                break;
            }
            case pe32::ApiId::MsvcrtFree: {
                try {if(!release_guest_block(arg0)) {c.last_error=87;} else c.last_error=0;}
                catch(...) {c.last_error=87;}
                break;
            }
            case pe32::ApiId::InterlockedExchange:
            case pe32::ApiId::InterlockedCompareExchange: {
                const uint32_t target=arg(0), exchange=arg(1);
                if(!c.guest || !target || (target&3u)!=0u || uint64_t(target)+3u>UINT32_MAX) {c.r[EAX]=0;c.last_error=87;break;}
                try {
                    const uint32_t previous=c.guest->read32(target);
                    if(api.id==pe32::ApiId::InterlockedExchange) c.guest->write32(target,exchange);
                    else if(previous==arg(2)) c.guest->write32(target,exchange);
                    c.r[EAX]=previous;c.last_error=0;
                } catch(...) {c.r[EAX]=0;c.last_error=998;}
                break;
            }
            case pe32::ApiId::InitCommonControls: { c.r[EAX]=0; break; }
            case pe32::ApiId::GetDesktopWindow: { c.r[EAX]=0x10000u; c.last_error=0; break; }
            case pe32::ApiId::GetActiveWindow:
            case pe32::ApiId::GetForegroundWindow: { c.r[EAX]=0; c.last_error=0; break; }
            case pe32::ApiId::IsWindow: { c.r[EAX]=(arg0==0x10000u)?1u:0u; c.last_error=0; break; }
            case pe32::ApiId::GetWindowThreadProcessId: { uint32_t hwnd=arg(0),pid_out=arg(1); if(hwnd!=0x10000u){c.r[EAX]=0;c.last_error=1400;break;} try { if(pid_out){if(!c.guest||pid_out>UINT32_MAX-3u)throw std::runtime_error("PID output inválido");c.guest->write32(pid_out,1u);} c.r[EAX]=1u;c.last_error=0;} catch(...){c.r[EAX]=0;c.last_error=998;} break; }
            case pe32::ApiId::GetKeyState:
            case pe32::ApiId::GetAsyncKeyState: {
                const uint32_t key=arg0;
                if(key>255u){c.r[EAX]=0;c.last_error=87;}
                else {c.r[EAX]=g_virtual_keys[key].load(std::memory_order_relaxed)?0x8000u:0u;c.last_error=0;}
                break;
            }
            case pe32::ApiId::GetCursorPos: {
                const uint32_t point=arg0;
                if(!c.guest||!point||point>UINT32_MAX-7u){c.r[EAX]=0;c.last_error=87;break;}
                try {
                    c.guest->write32(point,static_cast<uint32_t>(g_virtual_mouse_x.load(std::memory_order_relaxed)));
                    c.guest->write32(point+4u,static_cast<uint32_t>(g_virtual_mouse_y.load(std::memory_order_relaxed)));
                    c.r[EAX]=1;c.last_error=0;
                } catch(...) {c.r[EAX]=0;c.last_error=998;}
                break;
            }
            case pe32::ApiId::SetCursorPos: {
                g_virtual_mouse_x.store(static_cast<int32_t>(arg(0)),std::memory_order_relaxed);
                g_virtual_mouse_y.store(static_cast<int32_t>(arg(1)),std::memory_order_relaxed);
                c.r[EAX]=1;c.last_error=0;break;
            }
            case pe32::ApiId::GetDoubleClickTime: { c.r[EAX]=500u;c.last_error=0;break; }
            case pe32::ApiId::RegOpenKeyExW: {
                const uint32_t root=arg(0), subkey_ptr=arg(1), options=arg(2), access=arg(3), result_ptr=arg(4);
                (void)options; (void)access;
                if(!c.guest || !result_ptr || uint64_t(result_ptr)+3u>UINT32_MAX) {c.r[EAX]=87;break;}
                try {
                    std::string subkey=subkey_ptr?guest_wide_string(c,subkey_ptr,512):std::string();
                    const bool predefined=(root==0x80000000u||root==0x80000001u||root==0x80000002u||root==0x80000003u||root==0x80000004u||root==0x80000005u||root==0x80000006u);
                    std::string parent;
                    if(predefined) parent=std::to_string(root);
                    else {auto it=c.registry_handles.find(root);if(it==c.registry_handles.end()){c.r[EAX]=6;break;}parent=it->second;}
                    std::string full=parent;
                    if(!subkey.empty()){if(!full.empty())full+="\\";full+=subkey;}
                    if(c.next_handle==0u) throw std::runtime_error("registry handle exhaustion");
                    const uint32_t handle=c.next_handle++;
                    c.registry_handles.emplace(handle,full);
                    c.guest->write32(result_ptr,handle);
                    c.r[EAX]=0;
                } catch(...) {c.r[EAX]=87;}
                break;
            }
            case pe32::ApiId::RegQueryValueExW: {
                const uint32_t key=arg(0);
                if(c.registry_handles.find(key)==c.registry_handles.end() &&
                   key!=0x80000000u&&key!=0x80000001u&&key!=0x80000002u&&key!=0x80000003u&&
                   key!=0x80000004u&&key!=0x80000005u&&key!=0x80000006u) c.r[EAX]=6;
                else c.r[EAX]=2; // ERROR_FILE_NOT_FOUND: no value exists in the isolated guest registry.
                break;
            }
            case pe32::ApiId::RegCloseKey: {
                const uint32_t key=arg(0);
                auto it=c.registry_handles.find(key);
                if(it!=c.registry_handles.end()){c.registry_handles.erase(it);c.r[EAX]=0;}
                else if(key==0x80000000u||key==0x80000001u||key==0x80000002u||key==0x80000003u||
                        key==0x80000004u||key==0x80000005u||key==0x80000006u)c.r[EAX]=0;
                else c.r[EAX]=6;
                break;
            }
            case pe32::ApiId::OpenProcessToken: {
                const uint32_t process=arg(0), desired=arg(1), output=arg(2);
                (void)desired;
                if(!c.guest||!output||uint64_t(output)+3u>UINT32_MAX||(process!=0xFFFFFFFFu&&process!=0u)){c.r[EAX]=0;c.last_error=87;break;}
                try {uint32_t handle=c.next_handle++;if(handle==0u)handle=c.next_handle++;c.token_handles.insert(handle);c.guest->write32(output,handle);c.r[EAX]=1;c.last_error=0;}
                catch(...){c.r[EAX]=0;c.last_error=8;}
                break;
            }
            case pe32::ApiId::LookupPrivilegeValueW: {
                const uint32_t name_ptr=arg(1), luid_ptr=arg(2);
                if(!c.guest||!name_ptr||!luid_ptr||uint64_t(luid_ptr)+7u>UINT32_MAX){c.r[EAX]=0;c.last_error=87;break;}
                try {
                    const std::string name=guest_wide_string(c,name_ptr,128);
                    uint32_t low=0;
                    if(name=="SeChangeNotifyPrivilege")low=23u;
                    else if(name=="SeBackupPrivilege")low=17u;
                    else if(name=="SeRestorePrivilege")low=18u;
                    else if(name=="SeShutdownPrivilege")low=19u;
                    else if(name=="SeSystemtimePrivilege")low=25u;
                    else if(name=="SeIncreaseWorkingSetPrivilege")low=33u;
                    else {c.r[EAX]=0;c.last_error=1313;break;}
                    c.guest->write32(luid_ptr,low);c.guest->write32(luid_ptr+4u,0u);c.r[EAX]=1;c.last_error=0;
                } catch(...){c.r[EAX]=0;c.last_error=87;}
                break;
            }
            case pe32::ApiId::AdjustTokenPrivileges: {
                const uint32_t token=arg(0);
                if(c.token_handles.find(token)==c.token_handles.end()&&token!=0xFFFFFFFFu){c.r[EAX]=0;c.last_error=6;}
                else {c.r[EAX]=1;c.last_error=1300;} // API call succeeds, but host grants no Windows privileges.
                break;
            }
            case pe32::ApiId::LoadLibraryA:
            case pe32::ApiId::LoadLibraryW: {
                try {
                    const std::string name=builtin_module_name(api.id==pe32::ApiId::LoadLibraryW?guest_wide_string(c,arg0):guest_string(c,arg0));
                    auto already_loaded=c.loaded_modules.find(name);
                    uint32_t handle=already_loaded!=c.loaded_modules.end()?already_loaded->second:builtin_module_handle(name);
                    if(!handle && c.module_loader) {
                        const auto& real=c.module_loader->load(name);
                        handle=real.base;
                    }
                    if(!handle) {c.r[EAX]=0;c.last_error=126;break;}
                    c.loaded_modules[name]=handle;
                    uint32_t& refs=c.module_refcounts[handle];
                    if(refs<UINT32_MAX) ++refs;
                    c.r[EAX]=handle;c.last_error=0;
                } catch(...) {c.r[EAX]=0;c.last_error=87;}
                break;
            }
            case pe32::ApiId::FreeLibrary: {
                const uint32_t module=arg0;
                auto it=c.module_refcounts.find(module);
                if(it==c.module_refcounts.end() || it->second==0) {c.r[EAX]=0;c.last_error=126;break;}
                if(it->second>1u) --it->second;
                c.r[EAX]=1;c.last_error=0;break;
            }
            case pe32::ApiId::LocalFree: { uint32_t address=arg0; c.r[EAX]=0; c.last_error=0; (void)address; break; }
            case pe32::ApiId::CreateHardLinkW: {
                // SAF/virtual files are not backed by a shared inode yet. Fail with
                // ERROR_NOT_SUPPORTED so callers can take their documented fallback.
                (void)arg(0); (void)arg(1); (void)arg(2);
                c.r[EAX]=0; c.last_error=50; break;
            }
            case pe32::ApiId::FormatMessageW: {
                uint32_t flags=arg(0), source=arg(1), message_id=arg(2), language=arg(3), buffer_arg=arg(4), capacity=arg(5);
                (void)source; (void)language; (void)arg(6);
                if(!c.guest || !buffer_arg) { c.r[EAX]=0; c.last_error=87; break; }
                std::string message;
                switch(message_id) {
                    case 0: message="The operation completed successfully."; break;
                    case 2: message="The system cannot find the file specified."; break;
                    case 3: message="The system cannot find the path specified."; break;
                    case 5: message="Access is denied."; break;
                    case 6: message="The handle is invalid."; break;
                    case 8: message="Not enough memory resources are available to process this command."; break;
                    case 87: message="The parameter is incorrect."; break;
                    case 126: message="The specified module could not be found."; break;
                    case 127: message="The specified procedure could not be found."; break;
                    case 50: message="The request is not supported."; break;
                     case 183: message="Cannot create a file when that file already exists."; break;
                    default: message="Unknown error."; break;
                }
                if((flags&0x00000200u)==0 && arg(6)!=0) { /* insertion arguments intentionally ignored in this subset */ }
                uint32_t wide_buffer=buffer_arg;
                if(flags&0x00000100u) {
                    if(capacity==0) { c.r[EAX]=0; c.last_error=87; break; }
                    uint32_t bytes_needed=uint32_t((message.size()+1)*2);
                    uint32_t alloc=(c.next_alloc+15u)&~15u;
                    uint64_t end=uint64_t(alloc)+std::max<uint32_t>(bytes_needed,512u);
                    if(end>UINT32_MAX) { c.r[EAX]=0; c.last_error=8; break; }
                    try { c.guest->map(alloc,std::vector<uint8_t>(std::max<uint32_t>(bytes_needed,512u),0)); c.next_alloc=uint32_t(end+4096u); c.guest->write32(buffer_arg,alloc); wide_buffer=alloc; capacity=uint32_t(std::max<uint32_t>(bytes_needed,512u)/2); }
                    catch(...) { c.r[EAX]=0; c.last_error=8; break; }
                }
                if(!wide_buffer || !capacity) { c.r[EAX]=0; c.last_error=87; break; }
                uint32_t count=uint32_t(std::min<size_t>(message.size(),capacity-1));
                try {
                    for(uint32_t i=0;i<count;i++) { c.guest->write8(wide_buffer+i*2,uint8_t(message[i])); c.guest->write8(wide_buffer+i*2+1,0); }
                    c.guest->write8(wide_buffer+count*2,0); c.guest->write8(wide_buffer+count*2+1,0);
                    c.r[EAX]=count; c.last_error=0;
                } catch(...) { c.r[EAX]=0; c.last_error=998; }
                break;
            }
            case pe32::ApiId::GetProcAddress: {
                uint32_t module=arg(0),name_ptr=arg(1);
                if(!module){c.r[EAX]=0;c.last_error=126;break;}
                try {
                    uint32_t address=0;
                    if(c.module_loader && c.module_loader->find_loaded_base(module)) {
                        if(name_ptr<=0xFFFFu) address=c.module_loader->resolve_loaded(module,"",uint16_t(name_ptr),true);
                        else address=c.module_loader->resolve_loaded(module,guest_string(c,name_ptr),0,false);
                    } else {
                        bool builtin=false;
                        for(const auto& loaded_module:c.loaded_modules) {
                            if(loaded_module.second==module) { builtin=true; break; }
                        }
                        if(!builtin || name_ptr<=0xFFFFu) {c.r[EAX]=0;c.last_error=127;break;}
                        const std::string name=guest_string(c,name_ptr);
                        for(const auto& candidate:*c.api_bindings) if(candidate.name==name){address=candidate.address;break;}
                        if(!address) {
                            pe32::ApiBinding dynamic_binding;
                            uint64_t candidate_address=0x7FFE1000ull+uint64_t(c.api_bindings->size())*16ull;
                            if(candidate_address>UINT32_MAX||!make_dynamic_api(name,uint32_t(candidate_address),dynamic_binding)) {
                                c.r[EAX]=0;c.last_error=127;break;
                            }
                            address=dynamic_binding.address;c.api_bindings->push_back(dynamic_binding);
                        }
                    }
                    c.r[EAX]=address;c.last_error=address?0u:127u;
                } catch(...) {c.r[EAX]=0;c.last_error=998;}
                break;
            }

            case pe32::ApiId::GetTickCount:c.r[EAX]=(c.tick_counter+=16);break;
            case pe32::ApiId::Sleep: {uint32_t delay=arg0;if(delay>24u*60u*60u*1000u){c.last_error=87;break;}c.virtual_time_ms+=delay;c.tick_counter+=delay;c.last_error=0;break;}
case pe32::ApiId::GetTickCount64:{uint64_t value=c.virtual_time_ms;c.r[EAX]=uint32_t(value);c.r[EDX]=uint32_t(value>>32);break;}
case pe32::ApiId::QueryPerformanceCounter:
case pe32::ApiId::QueryPerformanceFrequency:{uint32_t output=arg0;if(!c.guest||!output||output>UINT32_MAX-4u){c.r[EAX]=0;c.last_error=87;break;}try{uint64_t value=api.id==pe32::ApiId::QueryPerformanceFrequency?10000000ull:(uint64_t(c.virtual_time_ms)*10000ull+(++c.qpc_reads));c.guest->write32(output,uint32_t(value));c.guest->write32(output+4,uint32_t(value>>32));c.r[EAX]=1;c.last_error=0;}catch(...){c.r[EAX]=0;c.last_error=998;}break;}
case pe32::ApiId::GetSystemTimeAsFileTime:{uint32_t output=arg0;if(!c.guest||!output||output>UINT32_MAX-4u){c.last_error=87;break;}try{uint64_t value=116444736000000000ull+uint64_t(c.virtual_time_ms)*10000ull;c.guest->write32(output,uint32_t(value));c.guest->write32(output+4,uint32_t(value>>32));c.last_error=0;}catch(...){c.last_error=998;}break;}
case pe32::ApiId::GetSystemTime:case pe32::ApiId::GetLocalTime:{
 uint32_t output=arg0;
 if(!c.guest||!output||output>UINT32_MAX-15u){c.last_error=87;break;}
 const std::time_t seconds=static_cast<std::time_t>(c.virtual_time_ms/1000u);
 std::tm calendar{};
 std::tm* converted=(api.id==pe32::ApiId::GetLocalTime)?localtime_r(&seconds,&calendar):gmtime_r(&seconds,&calendar);
 if(!converted){c.last_error=87;break;}
 auto put_word=[&](uint32_t offset,uint16_t value){c.guest->write8(output+offset,uint8_t(value));c.guest->write8(output+offset+1u,uint8_t(value>>8u));};
 put_word(0,uint16_t(calendar.tm_year+1900));put_word(2,uint16_t(calendar.tm_mon+1));
 put_word(4,uint16_t(calendar.tm_wday));put_word(6,uint16_t(calendar.tm_mday));
 put_word(8,uint16_t(calendar.tm_hour));put_word(10,uint16_t(calendar.tm_min));
 put_word(12,uint16_t(calendar.tm_sec));put_word(14,uint16_t(c.virtual_time_ms%1000u));
 c.last_error=0;break;
}
case pe32::ApiId::TimeGetTime:c.r[EAX]=(c.tick_counter+=16u);break;
case pe32::ApiId::TimeBeginPeriod:case pe32::ApiId::TimeEndPeriod:c.r[EAX]=0;break;
case pe32::ApiId::TimeGetDevCaps:{
 uint32_t output=arg(0),size=arg(1);
 if(!c.guest||!output||output>UINT32_MAX-7u||size<8u){c.r[EAX]=11u;break;}
 try{c.guest->write32(output,1u);c.guest->write32(output+4u,1000u);c.r[EAX]=0u;}
 catch(...){c.r[EAX]=11u;}break;
}
case pe32::ApiId::TimeGetSystemTime:{
 uint32_t output=arg(0),size=arg(1);
 if(!c.guest||!output||output>UINT32_MAX-11u||size<12u){c.r[EAX]=11u;break;}
 try{c.guest->write32(output,1u);c.guest->write32(output+4u,c.tick_counter);c.guest->write32(output+8u,0u);c.r[EAX]=0u;}
 catch(...){c.r[EAX]=11u;}break;
}
case pe32::ApiId::IsDebuggerPresent:c.r[EAX]=0;break;
case pe32::ApiId::GetCurrentProcess:c.r[EAX]=0xFFFFFFFFu;break;
case pe32::ApiId::GetCurrentThread:c.r[EAX]=0xFFFFFFFEu;break;
case pe32::ApiId::GetVersion:c.r[EAX]=0x4A65000Au;break;
case pe32::ApiId::GetACP:c.r[EAX]=1252u;c.last_error=0;break;
 case pe32::ApiId::GetCPInfo:{uint32_t codepage=arg(0),output=arg(1);if(!c.guest||!output||uint64_t(output)+18u>uint64_t(UINT32_MAX)+1u||(codepage!=0u&&codepage!=1252u&&codepage!=437u&&codepage!=65001u)){c.r[EAX]=0;c.last_error=87;break;}try{uint32_t max_char=(codepage==65001u)?4u:1u;c.guest->write32(output,max_char);for(uint32_t i=4;i<18;i++)c.guest->write8(output+i,0);c.r[EAX]=1;c.last_error=0;}catch(...){c.r[EAX]=0;c.last_error=998;}break;}
case pe32::ApiId::GetOEMCP:c.r[EAX]=437u;c.last_error=0;break;
case pe32::ApiId::GetUserDefaultUILanguage:c.r[EAX]=0x0409u;c.last_error=0;break;
case pe32::ApiId::GetLongPathNameW:{
 uint32_t src=arg(0),dst=arg(1),capacity=arg(2);
 try {std::string path=guest_wide_string(c,src,1024);uint32_t needed=utf16_length(path);
  if(!dst||!capacity){c.r[EAX]=needed+1u;c.last_error=0;break;}
  if(capacity<=needed){c.r[EAX]=needed+1u;c.last_error=0;break;}
  guest_write_wide_string(c,dst,path,capacity);c.r[EAX]=needed;c.last_error=0;
 } catch(...){c.r[EAX]=0;c.last_error=87;} break;
}
case pe32::ApiId::GetDiskFreeSpaceExW:{
 uint32_t directory=arg(0),available=arg(1),total=arg(2),freeBytes=arg(3);
 try {
  if(!c.guest) throw std::runtime_error("guest memory unavailable");
  if(directory) (void)guest_wide_string(c,directory,1024);
  const uint64_t capacity=8ull*1024ull*1024ull*1024ull;
  for(uint32_t ptr:{available,total,freeBytes}) {
   if(ptr && uint64_t(ptr)+7u>uint64_t(UINT32_MAX)) throw std::runtime_error("output buffer overflow");
  }
  for(uint32_t ptr:{available,total,freeBytes}) if(ptr) {
   c.guest->write32(ptr,uint32_t(capacity));
   c.guest->write32(ptr+4u,uint32_t(capacity>>32));
  }
  c.r[EAX]=1;c.last_error=0;
 } catch(...){c.r[EAX]=0;c.last_error=998;} break;
}
case pe32::ApiId::SetDllDirectoryW:{
 try {std::string path=arg0?guest_wide_string(c,arg0,1024):std::string();c.dll_directory=path;c.r[EAX]=1;c.last_error=0;}
 catch(...){c.r[EAX]=0;c.last_error=87;} break;
}
case pe32::ApiId::SetSearchPathMode:{
 uint32_t flags=arg0;const bool valid=(flags==1u||flags==0x10000u||flags==0x8001u||flags==0x18000u);
 if(valid){c.search_path_mode=flags;c.r[EAX]=1;c.last_error=0;}else{c.r[EAX]=0;c.last_error=87;}break;
}
case pe32::ApiId::SetProcessDEPPolicy:{
 uint32_t flags=arg0;
 if(flags<=3u){c.dep_policy_flags=flags;c.r[EAX]=1;c.last_error=0;}
 else{c.r[EAX]=0;c.last_error=87;}break;
}
case pe32::ApiId::Wow64DisableWow64FsRedirection:{
 uint32_t oldValue=arg0;
 try {
  if(!c.guest||!oldValue||oldValue>UINT32_MAX-3u||c.next_redirection_cookie==0u)throw std::runtime_error("cookie");
  uint32_t cookie=c.next_redirection_cookie++;if(c.next_redirection_cookie==0u)c.next_redirection_cookie=0xD0A70002u;
  c.guest->write32(oldValue,cookie);c.wow64_redirection_cookies.push_back(cookie);c.r[EAX]=1;c.last_error=0;
 }catch(...){c.r[EAX]=0;c.last_error=87;}break;
}
case pe32::ApiId::Wow64RevertWow64FsRedirection:{
 uint32_t cookie=arg0;auto it=std::find(c.wow64_redirection_cookies.begin(),c.wow64_redirection_cookies.end(),cookie);
 if(it!=c.wow64_redirection_cookies.end()){c.wow64_redirection_cookies.erase(it);c.r[EAX]=1;c.last_error=0;}
 else{c.r[EAX]=0;c.last_error=87;}break;
}
case pe32::ApiId::GetUserDefaultLCID:case pe32::ApiId::GetSystemDefaultLCID:c.r[EAX]=0x0409u;c.last_error=0;break;
case pe32::ApiId::GetUserDefaultLangID:case pe32::ApiId::GetSystemDefaultLangID:c.r[EAX]=0x0409u;c.last_error=0;break;
case pe32::ApiId::GetConsoleCP:case pe32::ApiId::GetConsoleOutputCP:c.r[EAX]=437u;c.last_error=0;break;
case pe32::ApiId::IsProcessorFeaturePresent:{uint32_t feature=arg0;c.r[EAX]=(feature==0u||feature==6u)?1u:0u;c.last_error=0;break;}
case pe32::ApiId::GetSystemInfo:case pe32::ApiId::GetNativeSystemInfo:{uint32_t output=arg0;if(!c.guest||!output||output>UINT32_MAX-35u){c.last_error=87;break;}try{c.guest->write8(output,0);c.guest->write8(output+1,0);c.guest->write32(output+4,4096);c.guest->write32(output+8,0x00010000u);c.guest->write32(output+12,0x7FFEFFFFu);c.guest->write32(output+16,1);c.guest->write32(output+20,1);c.guest->write32(output+24,586);c.guest->write32(output+28,65536);c.guest->write8(output+32,6);c.guest->write8(output+33,0);c.guest->write8(output+34,0);c.guest->write8(output+35,0);c.last_error=0;}catch(...){c.last_error=998;}break;}

            case pe32::ApiId::GetCommandLineA:
            case pe32::ApiId::GetCommandLineW: {
                try {ensure_process_data();c.r[EAX]=(api.id==pe32::ApiId::GetCommandLineW)?c.process_command_line_w:c.process_command_line_a;c.last_error=0;}
                catch(...) {c.r[EAX]=0;c.last_error=8;}
                break;
            }
            case pe32::ApiId::GetEnvironmentStringsA:
            case pe32::ApiId::GetEnvironmentStringsW: {
                try {ensure_process_data();c.r[EAX]=(api.id==pe32::ApiId::GetEnvironmentStringsW)?c.process_environment_w:c.process_environment_a;c.last_error=0;}
                catch(...) {c.r[EAX]=0;c.last_error=8;}
                break;
            }
            case pe32::ApiId::FreeEnvironmentStringsA:
            case pe32::ApiId::FreeEnvironmentStringsW: {
                const uint32_t block=arg(0);
                const uint32_t expected=(api.id==pe32::ApiId::FreeEnvironmentStringsW)?c.process_environment_w:c.process_environment_a;
                if(block && block==expected){c.r[EAX]=1;c.last_error=0;}else{c.r[EAX]=0;c.last_error=87;}
                break;
            }
            case pe32::ApiId::GetModuleFileNameA:
            case pe32::ApiId::GetModuleFileNameW: {
                try {
                    uint32_t module=arg(0),buffer=arg(1),size=arg(2);
                    if(module && module!=c.module_base) {c.r[EAX]=0;c.last_error=6;break;}
                    if(!buffer || !size) {c.r[EAX]=0;c.last_error=122;break;}
                    if(api.id==pe32::ApiId::GetModuleFileNameW)guest_write_wide_string(c,buffer,c.module_path,size);else guest_write_string(c,buffer,c.module_path,size);
                    uint32_t length=api.id==pe32::ApiId::GetModuleFileNameW?utf16_length(c.module_path):uint32_t(c.module_path.size());
                    c.r[EAX]=length>=size?size:length;
                    c.last_error=length>=size?122u:0u;
                } catch(...) {c.r[EAX]=0;c.last_error=998;}
                break;
            }
            case pe32::ApiId::GetModuleHandleA:
            case pe32::ApiId::GetModuleHandleW: {
                try {
                    uint32_t name_ptr=arg0;
                    if(!name_ptr) {c.r[EAX]=c.module_base;c.last_error=0;break;}
                    std::string name=builtin_module_name(api.id==pe32::ApiId::GetModuleHandleW?guest_wide_string(c,name_ptr):guest_string(c,name_ptr));
                    std::string module=builtin_module_name(c.module_path);
                    auto loaded=c.loaded_modules.find(name);
                    if(loaded!=c.loaded_modules.end()) {c.r[EAX]=loaded->second;c.last_error=0;}
                    else if(c.module_loader && c.module_loader->find_loaded(name)) {
                        const auto* real=c.module_loader->find_loaded(name);
                        c.loaded_modules[name]=real->base;c.r[EAX]=real->base;c.last_error=0;
                    }
                    else if(name==module) {c.r[EAX]=c.module_base;c.last_error=0;}
                    else {c.r[EAX]=0;c.last_error=126;}
                } catch(...) {c.r[EAX]=0;c.last_error=87;}
                break;
            }
            
            case pe32::ApiId::GetCurrentDirectoryA:
            case pe32::ApiId::GetCurrentDirectoryW: {
                uint32_t size=arg(0),buffer=arg(1),required=uint32_t(c.current_directory.size()+1); if(api.id==pe32::ApiId::GetCurrentDirectoryW) required=utf16_length(c.current_directory)+1;
                if(!c.guest || !buffer || size<required) {c.r[EAX]=required;c.last_error=122;break;}
                try {if(api.id==pe32::ApiId::GetCurrentDirectoryW)guest_write_wide_string(c,buffer,c.current_directory,size);else guest_write_string(c,buffer,c.current_directory,size);c.r[EAX]=required-1;c.last_error=0;}
                catch(...) {c.r[EAX]=0;c.last_error=998;}
                break;
            }
            case pe32::ApiId::SetCurrentDirectoryA:
            case pe32::ApiId::SetCurrentDirectoryW: {
                try {
                    std::string path=(api.id==pe32::ApiId::SetCurrentDirectoryW)?guest_wide_string(c,arg0):guest_string(c,arg0);
                    if(path.empty() || path.size()>240 || path.find("..")!=std::string::npos) {c.r[EAX]=0;c.last_error=87;break;}
                    for(char& ch:path) if(ch=='/') ch='\\';
                    c.current_directory=path;c.r[EAX]=1;c.last_error=0;
                } catch(...) {c.r[EAX]=0;c.last_error=87;}
                break;
            }
            case pe32::ApiId::GetEnvironmentVariableA:
            case pe32::ApiId::GetEnvironmentVariableW: {
                try {
                    std::string key=env_key(api.id==pe32::ApiId::GetEnvironmentVariableW?guest_wide_string(c,arg(0)):guest_string(c,arg(0)));
                    auto found=c.environment.find(key);
                    if(found==c.environment.end()) {c.r[EAX]=0;c.last_error=203;break;}
                    uint32_t size=arg(2),buffer=arg(1),required=uint32_t(found->second.size()+1); if(api.id==pe32::ApiId::GetEnvironmentVariableW) required=utf16_length(found->second)+1;
                    if(!buffer || size<required) {c.r[EAX]=required;c.last_error=122;break;}
                    if(api.id==pe32::ApiId::GetEnvironmentVariableW)guest_write_wide_string(c,buffer,found->second,size);else guest_write_string(c,buffer,found->second,size);c.r[EAX]=required-1;c.last_error=0;
                } catch(...) {c.r[EAX]=0;c.last_error=998;}
                break;
            }
            case pe32::ApiId::SetEnvironmentVariableA:
            case pe32::ApiId::SetEnvironmentVariableW: {
                try {
                    std::string key=env_key(api.id==pe32::ApiId::SetEnvironmentVariableW?guest_wide_string(c,arg(0)):guest_string(c,arg(0)));
                    uint32_t value_ptr=arg(1);
                    if(key.empty() || key.size()>128) {c.r[EAX]=0;c.last_error=87;break;}
                    if(!value_ptr) c.environment.erase(key);
                    else {std::string value=api.id==pe32::ApiId::SetEnvironmentVariableW?guest_wide_string(c,value_ptr):guest_string(c,value_ptr);if(value.size()>2048) {c.r[EAX]=0;c.last_error=87;break;}c.environment[key]=value;}
                    c.r[EAX]=1;c.last_error=0;
                } catch(...) {c.r[EAX]=0;c.last_error=87;}
                break;
            }
            
            case pe32::ApiId::GetProcessHeap:c.r[EAX]=1;break;
            case pe32::ApiId::HeapAlloc: {
                uint32_t heap=arg(0),flags=arg(1),size=arg(2);
                if(!c.guest || heap!=1 || !size || (flags&~8u)!=0 || size>16u*1024u*1024u) {c.r[EAX]=0;c.last_error=87;break;}
                uint64_t rounded=(uint64_t(size)+15u)&~uint64_t(15u);
                if(uint64_t(c.next_alloc)+rounded+4096u>UINT32_MAX) {c.r[EAX]=0;c.last_error=8;break;}
                try {
                    uint32_t address=c.next_alloc;
                    c.guest->map(address,std::vector<uint8_t>(size_t(rounded),0));
                    c.heap_blocks.emplace(address,size);
                    c.next_alloc=uint32_t(uint64_t(address)+rounded+4096u);
                    c.r[EAX]=address;c.last_error=0;
                } catch(...) {c.r[EAX]=0;c.last_error=8;}
                break;
            }
            case pe32::ApiId::HeapFree: {
                uint32_t heap=arg(0),flags=arg(1),address=arg(2);
                auto block=c.heap_blocks.find(address);
                if(!c.guest || heap!=1 || flags!=0 || block==c.heap_blocks.end()) {c.r[EAX]=0;c.last_error=87;break;}
                try {c.guest->unmap(address);c.heap_blocks.erase(block);c.r[EAX]=1;c.last_error=0;}
                catch(...) {c.r[EAX]=0;c.last_error=8;}
                break;
            }
            case pe32::ApiId::HeapSize: {
                uint32_t heap=arg(0),flags=arg(1),address=arg(2);
                auto block=c.heap_blocks.find(address);
                if(heap!=1 || flags!=0 || block==c.heap_blocks.end()) {c.r[EAX]=UINT32_MAX;c.last_error=87;}
                else {c.r[EAX]=block->second;c.last_error=0;}
                break;
            }
            case pe32::ApiId::CreateEventA:case pe32::ApiId::CreateEventW: {
                GuestSyncObject object;object.type=GuestSyncObject::Event;object.manual_reset=arg(0)!=0;object.signaled=arg(1)!=0;
                if(c.next_handle<0x100u||c.next_handle==UINT32_MAX){c.r[EAX]=0;c.last_error=8;break;}
                uint32_t handle=c.next_handle++;c.sync_handles.emplace(handle,object);c.r[EAX]=handle;c.last_error=0;break;
            }
            case pe32::ApiId::SetEvent:case pe32::ApiId::ResetEvent: {
                auto it=c.sync_handles.find(arg0);
                if(it==c.sync_handles.end()||it->second.type!=GuestSyncObject::Event){c.r[EAX]=0;c.last_error=6;break;}
                it->second.signaled=(api.id==pe32::ApiId::SetEvent);c.r[EAX]=1;c.last_error=0;break;
            }
            case pe32::ApiId::CreateMutexA:case pe32::ApiId::CreateMutexW: {
                GuestSyncObject object;object.type=GuestSyncObject::Mutex;
                if(arg(0)){object.owner=1;object.recursion=1;}
                if(c.next_handle<0x100u||c.next_handle==UINT32_MAX){c.r[EAX]=0;c.last_error=8;break;}
                uint32_t handle=c.next_handle++;c.sync_handles.emplace(handle,object);c.r[EAX]=handle;c.last_error=0;break;
            }
            case pe32::ApiId::ReleaseMutex: {
                auto it=c.sync_handles.find(arg0);
                if(it==c.sync_handles.end()||it->second.type!=GuestSyncObject::Mutex||it->second.owner!=1||!it->second.recursion){c.r[EAX]=0;c.last_error=288;}
                else {if(--it->second.recursion==0)it->second.owner=0;c.r[EAX]=1;c.last_error=0;}break;
            }
            case pe32::ApiId::CreateSemaphoreA:case pe32::ApiId::CreateSemaphoreW: {
                uint32_t initial=arg(0),maximum=arg(1);
                if(!maximum||initial>maximum){c.r[EAX]=0;c.last_error=87;break;}
                GuestSyncObject object;object.type=GuestSyncObject::Semaphore;object.count=initial;object.maximum=maximum;
                if(c.next_handle<0x100u||c.next_handle==UINT32_MAX){c.r[EAX]=0;c.last_error=8;break;}
                uint32_t handle=c.next_handle++;c.sync_handles.emplace(handle,object);c.r[EAX]=handle;c.last_error=0;break;
            }
            case pe32::ApiId::ReleaseSemaphore: {
                auto it=c.sync_handles.find(arg(0));uint32_t release=arg(1),previous=arg(2);
                if(it==c.sync_handles.end()||it->second.type!=GuestSyncObject::Semaphore||!release||release>it->second.maximum-it->second.count){c.r[EAX]=0;c.last_error=298;break;}
                try {if(previous){if(!c.guest)throw std::runtime_error("Guest memory missing");c.guest->write32(previous,it->second.count);}it->second.count+=release;c.r[EAX]=1;c.last_error=0;}
                catch(...){c.r[EAX]=0;c.last_error=998;}break;
            }
            case pe32::ApiId::WaitForSingleObject:case pe32::ApiId::WaitForMultipleObjects: {
                const bool multiple=api.id==pe32::ApiId::WaitForMultipleObjects;
                const uint32_t count=multiple?arg(0):1u;
                const uint32_t handles=multiple?arg(1):0u;
                const uint32_t wait_all=multiple?arg(2):0u;
                const uint32_t timeout=multiple?arg(3):arg(1);
                if(!count||count>64u||(multiple&&(!handles||wait_all>1u))) {
                    c.r[EAX]=0xFFFFFFFFu;c.last_error=87;break;
                }
                std::vector<uint32_t> ids;ids.reserve(count);
                try {
                    for(uint32_t i=0;i<count;i++) {
                        if(multiple) {
                            const uint64_t slot=uint64_t(handles)+uint64_t(i)*4u;
                            if(!c.guest||slot>UINT32_MAX-3u) throw std::runtime_error("Array de handles fuera del espacio huésped");
                            ids.push_back(c.guest->read32(uint32_t(slot)));
                        } else ids.push_back(arg(0));
                    }
                } catch(...) {c.r[EAX]=0xFFFFFFFFu;c.last_error=998;break;}
                bool valid_handles=true;
                for(size_t i=0;i<ids.size();i++) {
                    if(c.sync_handles.find(ids[i])==c.sync_handles.end()) {
                        c.r[EAX]=0xFFFFFFFFu;c.last_error=6;valid_handles=false;break;
                    }
                    if(std::find(ids.begin(),ids.begin()+static_cast<std::ptrdiff_t>(i),ids[i])!=ids.begin()+static_cast<std::ptrdiff_t>(i)) {
                        c.r[EAX]=0xFFFFFFFFu;c.last_error=87;valid_handles=false;break;
                    }
                }
                if(!valid_handles) break;
                auto ready=[&](uint32_t id)->bool {
                    const auto& o=c.sync_handles.at(id);
                    if(o.type==GuestSyncObject::Event) return o.signaled;
                    if(o.type==GuestSyncObject::Mutex) return o.owner==0||o.owner==1;
                    return o.count>0;
                };
                int selected=-1;bool all_ready=true;
                for(uint32_t i=0;i<count;i++) {
                    const bool is_ready=ready(ids[i]);
                    if(!is_ready) all_ready=false;
                    if(selected<0&&is_ready) selected=int(i);
                }
                if((wait_all&&all_ready)||(!wait_all&&selected>=0)) {
                    auto consume=[&](uint32_t id) {
                        auto& o=c.sync_handles.at(id);
                        if(o.type==GuestSyncObject::Event) {if(!o.manual_reset)o.signaled=false;}
                        else if(o.type==GuestSyncObject::Mutex) {
                            if(o.owner==0) {o.owner=1;o.recursion=1;}
                            else if(o.owner==1&&o.recursion<UINT32_MAX) ++o.recursion;
                        } else if(o.count) --o.count;
                    };
                    if(wait_all) {
                        for(uint32_t id:ids) consume(id);
                        c.r[EAX]=0; // WAIT_OBJECT_0
                    } else {
                        consume(ids[size_t(selected)]);
                        c.r[EAX]=uint32_t(selected); // WAIT_OBJECT_0 + index
                    }
                } else if(timeout==0xFFFFFFFFu) {
                    c.r[EAX]=0xFFFFFFFFu;c.last_error=50; // El motor aún no puede bloquear un hilo indefinidamente.
                } else {
                    if(timeout) {c.virtual_time_ms+=timeout;c.tick_counter+=timeout;}
                    c.r[EAX]=0x102u; // WAIT_TIMEOUT en el modelo cooperativo actual.
                }
                break;
            }
            case pe32::ApiId::GetCurrentProcessId:c.r[EAX]=1;break;
            case pe32::ApiId::GetCurrentThreadId:c.r[EAX]=1;break;
            case pe32::ApiId::GetProcessId:{uint32_t handle=arg0;c.r[EAX]=(handle==0xFFFFFFFFu)?1u:0u;c.last_error=(handle==0xFFFFFFFFu)?0u:6u;break;}
            case pe32::ApiId::GetThreadId:{uint32_t handle=arg0;c.r[EAX]=(handle==0xFFFFFFFEu)?1u:0u;c.last_error=(handle==0xFFFFFFFEu)?0u:6u;break;}
            case pe32::ApiId::GetExitCodeProcess:case pe32::ApiId::GetExitCodeThread:{uint32_t handle=arg(0),output=arg(1);bool valid=(api.id==pe32::ApiId::GetExitCodeProcess)?(handle==0xFFFFFFFFu):(handle==0xFFFFFFFEu);if(!valid||!c.guest||!output){c.r[EAX]=0;c.last_error=6;break;}try{c.guest->write32(output,259u);c.r[EAX]=1;c.last_error=0;}catch(...){c.r[EAX]=0;c.last_error=998;}break;}
            case pe32::ApiId::GetLastError:c.r[EAX]=c.last_error;break;
            case pe32::ApiId::SetLastError:c.last_error=arg0;break;
            case pe32::ApiId::ExitProcess:c.exit_code=arg0;c.exit_requested=true;c.halted=true;break;
            case pe32::ApiId::VirtualAlloc: {
                uint32_t requested=arg(0),size=arg(1),flags=arg(2),protect=arg(3);
                (void)requested;
                if(!c.guest || requested!=0 || !size || size>32u*1024u*1024u ||
                   flags!=0x3000u ||
                   (protect!=0x04u && protect!=0x40u && protect!=0x20u && protect!=0x02u)) {
                    c.r[EAX]=0;c.last_error=87;break;
                }
                uint64_t rounded=(uint64_t(size)+4095u)&~uint64_t(4095u);
                if(rounded>UINT32_MAX || uint64_t(c.next_alloc)+rounded+4096u>UINT32_MAX) {
                    c.r[EAX]=0;c.last_error=8;break;
                }
                try {
                    uint32_t base=c.next_alloc;
                    c.guest->map(base,std::vector<uint8_t>(size_t(rounded),0));
                    c.next_alloc=uint32_t(uint64_t(base)+rounded+4096u);
                    c.r[EAX]=base;c.last_error=0;
                } catch(...) {c.r[EAX]=0;c.last_error=8;}
                break;
            }
            case pe32::ApiId::VirtualFree: {
                uint32_t address=arg(0),size=arg(1),type=arg(2);
                if(!c.guest || size!=0 || type!=0x8000u) {c.r[EAX]=0;c.last_error=87;break;}
                try {c.guest->unmap(address);c.r[EAX]=1;c.last_error=0;}
                catch(...) {c.r[EAX]=0;c.last_error=487;}
                break;
            }
            case pe32::ApiId::CreateFileA:
            case pe32::ApiId::CreateFileW: {
                try {
                    std::string raw_path=(api.id==pe32::ApiId::CreateFileW)?guest_wide_string(c,arg(0)):guest_string(c,arg(0));
                    // Relative paths belong to the isolated in-memory VFS. Only rooted
                    // Windows paths are forwarded to the selected SAF game directory.
                    const bool external_target =
                        (raw_path.size()>=2 &&
                         ((raw_path[0]>='A'&&raw_path[0]<='Z') ||
                          (raw_path[0]>='a'&&raw_path[0]<='z')) &&
                         raw_path[1]==':') ||
                        (!raw_path.empty() && (raw_path[0]=='\\' || raw_path[0]=='/'));
                    std::string path;
                    try { path=canonical_virtual_path(raw_path); } catch(...) { path=canonical_game_path(raw_path); }
                    uint32_t access=arg(1),disposition=arg(4);
                    bool read=(access&0x80000000u)!=0,write=(access&0x40000000u)!=0;
                    if((access&~0xC0000000u)!=0 || (!read&&!write) || disposition<1 || disposition>5) {
                        c.r[EAX]=0xFFFFFFFFu;c.last_error=87;break;
                    }
                    auto it=c.virtual_files.find(path);
                    const bool virtual_exists=(it!=c.virtual_files.end());
                    jlong external_size=virtual_exists?-1:java_game_file_size(c,path);
                    const bool external_exists=external_size>=0;
                    const bool exists=virtual_exists||external_exists;
                    if(disposition==1 && exists) {c.r[EAX]=0xFFFFFFFFu;c.last_error=80;break;}
                    if(disposition==3 && !exists) {c.r[EAX]=0xFFFFFFFFu;c.last_error=2;break;}
                    if(disposition==5 && !exists) {c.r[EAX]=0xFFFFFFFFu;c.last_error=2;break;}
                    const bool create=(disposition==1 || disposition==2 || disposition==4) && !exists;
                    const bool truncate=(disposition==2 || disposition==5);
                    if(external_target && (external_exists || create || truncate)) {
                        if(!write && (create || truncate)) {c.r[EAX]=0xFFFFFFFFu;c.last_error=5;break;}
                        if(create || (truncate && external_exists)) {
                            if(!java_game_file_create(c,path,truncate)) {c.r[EAX]=0xFFFFFFFFu;c.last_error=5;break;}
                            external_size=0;
                        }
                        if(external_exists || create || truncate) {
                            GuestFileHandle handle;handle.path=path;handle.readable=read;handle.writable=write;handle.external=true;
                            handle.external_size=external_size<0?0u:static_cast<uint64_t>(external_size);
                            uint32_t id=c.next_handle++;if(id<0x100u) {c.r[EAX]=0xFFFFFFFFu;c.last_error=8;break;}
                            c.file_handles.emplace(id,handle);c.r[EAX]=id;c.last_error=0;break;
                        }
                    }
                    if(disposition==1 && virtual_exists) {c.r[EAX]=0xFFFFFFFFu;c.last_error=80;break;}
                    if(!virtual_exists) it=c.virtual_files.emplace(path,std::vector<uint8_t>{}).first;
                    if(truncate) it->second.clear();
                    GuestFileHandle handle;handle.path=path;handle.readable=read;handle.writable=write;
                    uint32_t id=c.next_handle++;if(id<0x100u) {c.r[EAX]=0xFFFFFFFFu;c.last_error=8;break;}
                    c.file_handles.emplace(id,handle);c.r[EAX]=id;c.last_error=0;
                } catch(...) {c.r[EAX]=0xFFFFFFFFu;c.last_error=87;}
                break;
            }
            case pe32::ApiId::ReadFile:
            case pe32::ApiId::WriteFile: {
                uint32_t id=arg(0),buffer=arg(1),count=arg(2),transferred=arg(3);
                auto it=c.file_handles.find(id);
                if(it==c.file_handles.end() || !c.guest || count>16u*1024u*1024u ||
                   uint64_t(buffer)+count>uint64_t(UINT32_MAX)+1 ||
                   (transferred && uint64_t(transferred)+4>uint64_t(UINT32_MAX)+1)) {
                    c.r[EAX]=0;c.last_error=6;break;
                }
                auto file=c.virtual_files.find(it->second.path);
                if(it->second.external) {
                    if(api.id==pe32::ApiId::ReadFile) {
                        if(!it->second.readable) {c.r[EAX]=0;c.last_error=5;break;}
                        uint32_t amount=uint32_t(std::min<uint64_t>(std::min<uint32_t>(count,1024u*1024u),it->second.position<it->second.external_size?it->second.external_size-it->second.position:0));
                        std::vector<uint8_t> chunk;
                        if(!java_game_file_read(c,it->second.path,it->second.position,amount,chunk)) {c.r[EAX]=0;c.last_error=998;break;}
                        try { for(size_t i=0;i<chunk.size();i++) c.guest->write8(buffer+uint32_t(i),chunk[i]);
                            it->second.position+=uint32_t(chunk.size());if(transferred)c.guest->write32(transferred,uint32_t(chunk.size()));
                            c.r[EAX]=1;c.last_error=0;
                        } catch(...) {c.r[EAX]=0;c.last_error=998;}
                    } else {
                        if(!it->second.writable) {c.r[EAX]=0;c.last_error=5;break;}
                        if(count>1024u*1024u || uint64_t(it->second.position)+count>UINT32_MAX) {c.r[EAX]=0;c.last_error=8;break;}
                        std::vector<uint8_t> chunk(count);
                        try {for(uint32_t i=0;i<count;i++) chunk[i]=c.guest->read8(buffer+i);}
                        catch(...) {c.r[EAX]=0;c.last_error=998;break;}
                        int written=java_game_file_write(c,it->second.path,it->second.position,chunk);
                        if(written<0 || uint32_t(written)!=count) {c.r[EAX]=0;c.last_error=29;break;}
                        it->second.position+=count;it->second.external_size=std::max<uint64_t>(it->second.external_size,it->second.position);
                        if(transferred)c.guest->write32(transferred,count);
                        c.r[EAX]=1;c.last_error=0;
                    }
                    break;
                }
                if(file==c.virtual_files.end()) {c.r[EAX]=0;c.last_error=6;break;}
                if(api.id==pe32::ApiId::ReadFile) {
                    if(!it->second.readable) {c.r[EAX]=0;c.last_error=5;break;}
                    uint32_t available=it->second.position<file->second.size()?uint32_t(file->second.size()-it->second.position):0;
                    uint32_t amount=std::min(count,available);
                    try {
                        for(uint32_t i=0;i<amount;i++) c.guest->write8(buffer+i,file->second[it->second.position+i]);
                        it->second.position+=amount;if(transferred)c.guest->write32(transferred,amount);
                        c.r[EAX]=1;c.last_error=0;
                    } catch(...) {c.r[EAX]=0;c.last_error=998;}
                } else {
                    if(!it->second.writable) {c.r[EAX]=0;c.last_error=5;break;}
                    if(uint64_t(it->second.position)+count>16u*1024u*1024u) {c.r[EAX]=0;c.last_error=8;break;}
                    try {
                        if(file->second.size()<uint64_t(it->second.position)+count) file->second.resize(size_t(it->second.position)+count);
                        for(uint32_t i=0;i<count;i++) file->second[it->second.position+i]=c.guest->read8(buffer+i);
                        it->second.position+=count;if(transferred)c.guest->write32(transferred,count);
                        c.r[EAX]=1;c.last_error=0;
                    } catch(...) {c.r[EAX]=0;c.last_error=998;}
                }
                break;
            }
            case pe32::ApiId::CloseHandle: {
                uint32_t id=arg0;
                const bool file_closed=c.file_handles.erase(id)!=0;const bool sync_closed=c.sync_handles.erase(id)!=0;const bool find_closed=c.find_handles.erase(id)!=0;c.r[EAX]=(file_closed||sync_closed||find_closed)?1u:0u;c.last_error=c.r[EAX]?0u:6u;
                break;
            }
            case pe32::ApiId::SetFilePointer: {
                uint32_t id=arg(0),high_ptr=arg(2),method=arg(3);
                auto handle=c.file_handles.find(id);
                if(handle==c.file_handles.end() || high_ptr || method>2) {c.r[EAX]=UINT32_MAX;c.last_error=87;break;}
                auto file=c.virtual_files.find(handle->second.path);
                if(handle->second.external) {
                    int64_t base=method==0?0:(method==1?handle->second.position:int64_t(handle->second.external_size));
                    int64_t target=base+int64_t(int32_t(arg(1)));
                    if(target<0 || uint64_t(target)>handle->second.external_size) {c.r[EAX]=UINT32_MAX;c.last_error=87;break;}
                    handle->second.position=uint32_t(target);c.r[EAX]=handle->second.position;c.last_error=0;break;
                }
                if(file==c.virtual_files.end()) {c.r[EAX]=UINT32_MAX;c.last_error=6;break;}
                int64_t base=method==0?0:(method==1?handle->second.position:int64_t(file->second.size()));
                int64_t target=base+int64_t(int32_t(arg(1)));
                if(target<0 || target>16*1024*1024) {c.r[EAX]=UINT32_MAX;c.last_error=87;break;}
                handle->second.position=uint32_t(target);c.r[EAX]=handle->second.position;c.last_error=0;
                break;
            }
            case pe32::ApiId::GetFileSize: {
                uint32_t id=arg(0),high_ptr=arg(1);
                auto handle=c.file_handles.find(id);
                if(handle==c.file_handles.end()) {c.r[EAX]=UINT32_MAX;c.last_error=6;break;}
                auto file=c.virtual_files.find(handle->second.path);
                if(handle->second.external) {
                    uint64_t size=handle->second.external_size;
                    try {if(high_ptr)c.guest->write32(high_ptr,uint32_t(size>>32));c.r[EAX]=uint32_t(size);c.last_error=0;}
                    catch(...) {c.r[EAX]=UINT32_MAX;c.last_error=998;}
                    break;
                }
                if(file==c.virtual_files.end()) {c.r[EAX]=UINT32_MAX;c.last_error=6;break;}
                uint64_t size=file->second.size();
                try {if(high_ptr)c.guest->write32(high_ptr,uint32_t(size>>32));c.r[EAX]=uint32_t(size);c.last_error=0;}
                catch(...) {c.r[EAX]=UINT32_MAX;c.last_error=998;}
                break;
            }
            case pe32::ApiId::GetFileType: {
                auto handle=c.file_handles.find(arg0);
                c.r[EAX]=handle==c.file_handles.end()?0u:1u;c.last_error=handle==c.file_handles.end()?6u:0u;
                break;
            }
            case pe32::ApiId::GetFileSizeEx: {
                uint32_t id=arg(0),output=arg(1);
                auto handle=c.file_handles.find(id);
                if(handle==c.file_handles.end() || !c.guest || !output || output>UINT32_MAX-4u) {c.r[EAX]=0;c.last_error=handle==c.file_handles.end()?6u:87u;break;}
                auto file=c.virtual_files.find(handle->second.path);
                if(handle->second.external) {
                    try {uint64_t size=handle->second.external_size;c.guest->write32(output,uint32_t(size));c.guest->write32(output+4,uint32_t(size>>32));c.r[EAX]=1;c.last_error=0;}
                    catch(...) {c.r[EAX]=0;c.last_error=998;}
                    break;
                }
                if(file==c.virtual_files.end()) {c.r[EAX]=0;c.last_error=2;break;}
                try {
                    uint64_t size=file->second.size();
                    c.guest->write32(output,uint32_t(size));c.guest->write32(output+4,uint32_t(size>>32));
                    c.r[EAX]=1;c.last_error=0;
                } catch(...) {c.r[EAX]=0;c.last_error=998;}
                break;
            }
            case pe32::ApiId::GetFullPathNameA:
            case pe32::ApiId::GetFullPathNameW: {
                try {
                    std::string path=canonical_virtual_path(api.id==pe32::ApiId::GetFullPathNameW?guest_wide_string(c,arg(0)):guest_string(c,arg(0)));
                    for(char& ch:path) if(ch=='/') ch='\\';
                    std::string full=c.current_directory;
                    if(full.empty() || (full.back()!='\\' && full.back()!='/')) full+='\\';
                    full+=path;
                    uint32_t size=arg(1),buffer=arg(2),part=arg(3),required=uint32_t(full.size()+1); if(api.id==pe32::ApiId::GetFullPathNameW)required=utf16_length(full)+1;
                    if(!buffer || !size || size<required) {c.r[EAX]=required;c.last_error=122;break;}
                    if(api.id==pe32::ApiId::GetFullPathNameW)guest_write_wide_string(c,buffer,full,size);else guest_write_string(c,buffer,full,size);
                    size_t slash=full.find_last_of("\\/");
                    if(part) {uint32_t offset=api.id==pe32::ApiId::GetFullPathNameW?(slash==std::string::npos?0u:utf16_length(full.substr(0,slash+1))*2u):uint32_t(slash==std::string::npos?0:slash+1);if(buffer>UINT32_MAX-offset) throw std::runtime_error("Puntero de nombre de archivo desbordado");c.guest->write32(part,buffer+offset);}
                    c.r[EAX]=required-1;c.last_error=0;
                } catch(...) {c.r[EAX]=0;c.last_error=998;}
                break;
            }
            case pe32::ApiId::GetFileAttributesA:
            case pe32::ApiId::GetFileAttributesW: {
                try {
                    std::string raw_path=api.id==pe32::ApiId::GetFileAttributesW?guest_wide_string(c,arg0):guest_string(c,arg0);
                    std::string path;
                    try { path=canonical_virtual_path(raw_path); } catch(...) { path=canonical_game_path(raw_path); }
                    auto file=c.virtual_files.find(path);
                    if(c.virtual_directories.count(path)) {c.r[EAX]=0x10u;c.last_error=0;}
                    else if(file!=c.virtual_files.end()) {c.r[EAX]=0x80u;c.last_error=0;}
                    else if(java_game_file_size(c,path)>=0) {c.r[EAX]=0x80u;c.last_error=0;}
                    else {c.r[EAX]=UINT32_MAX;c.last_error=2;}
                } catch(...) {c.r[EAX]=UINT32_MAX;c.last_error=87;}
                break;
            }
            case pe32::ApiId::CreateDirectoryA:
            case pe32::ApiId::CreateDirectoryW: {
                try {
                    std::string path=canonical_virtual_path(api.id==pe32::ApiId::CreateDirectoryW?guest_wide_string(c,arg(0)):guest_string(c,arg(0)));
                    if(c.virtual_files.count(path)||c.virtual_directories.count(path)) {c.r[EAX]=0;c.last_error=183;break;}
                    size_t slash=path.find_last_of('/');
                    if(slash!=std::string::npos && !c.virtual_directories.count(path.substr(0,slash))) {c.r[EAX]=0;c.last_error=3;break;}
                    c.virtual_directories.insert(path);c.r[EAX]=1;c.last_error=0;
                } catch(...) {c.r[EAX]=0;c.last_error=87;}
                break;
            }
            case pe32::ApiId::RemoveDirectoryA:
            case pe32::ApiId::RemoveDirectoryW: {
                try {
                    std::string path=canonical_virtual_path(api.id==pe32::ApiId::RemoveDirectoryW?guest_wide_string(c,arg(0)):guest_string(c,arg(0)));
                    if(!c.virtual_directories.count(path)) {c.r[EAX]=0;c.last_error=3;break;}
                    const std::string prefix=path+"/";
                    bool has_child=false;
                    for(const auto& item:c.virtual_directories) if(item.size()>prefix.size()&&item.compare(0,prefix.size(),prefix)==0) {has_child=true;break;}
                    if(!has_child) for(const auto& item:c.virtual_files) if(item.first.size()>prefix.size()&&item.first.compare(0,prefix.size(),prefix)==0) {has_child=true;break;}
                    if(has_child) {c.r[EAX]=0;c.last_error=145;break;}
                    c.virtual_directories.erase(path);c.r[EAX]=1;c.last_error=0;
                } catch(...) {c.r[EAX]=0;c.last_error=87;}
                break;
            }
            case pe32::ApiId::MoveFileA:case pe32::ApiId::CopyFileA: {
                try {
                    std::string source=canonical_virtual_path(guest_string(c,arg(0)));
                    std::string destination=canonical_virtual_path(guest_string(c,arg(1)));
                    if(source==destination) {c.r[EAX]=0;c.last_error=87;break;}
                    auto file=c.virtual_files.find(source);
                    if(file==c.virtual_files.end()) {c.r[EAX]=0;c.last_error=2;break;}
                    bool source_open=false;
                    for(const auto& item:c.file_handles) if(item.second.path==source) {source_open=true;break;}
                    if(source_open) {c.r[EAX]=0;c.last_error=5;break;}
                    size_t slash=destination.find_last_of('/');
                    if(slash!=std::string::npos&&!c.virtual_directories.count(destination.substr(0,slash))) {c.r[EAX]=0;c.last_error=3;break;}
                    if(api.id==pe32::ApiId::MoveFileA) {
                        if(c.virtual_files.count(destination)||c.virtual_directories.count(destination)) {c.r[EAX]=0;c.last_error=80;break;}
                        // Copy the payload out and erase by key before insertion: emplace may
                        // rehash unordered_map and invalidate the original iterator.
                        std::vector<uint8_t> payload=std::move(file->second);
                        c.virtual_files.erase(source);
                        c.virtual_files.emplace(destination,std::move(payload));
                    } else {
                        const bool fail_if_exists=arg(2)!=0;
                        if(c.virtual_directories.count(destination)||(fail_if_exists&&c.virtual_files.count(destination))) {c.r[EAX]=0;c.last_error=80;break;}
                        c.virtual_files[destination]=file->second;
                    }
                    c.r[EAX]=1;c.last_error=0;
                } catch(...) {c.r[EAX]=0;c.last_error=87;}
                break;
            }
            case pe32::ApiId::FindFirstFileA: {
                try {
                    std::string raw=guest_string(c,arg(0));
                    for(char& ch:raw) if(ch=='\\') ch='/';
                    const size_t slash=raw.find_last_of('/');
                    const std::string parent=slash==std::string::npos?std::string():raw.substr(0,slash);
                    const std::string pattern=slash==std::string::npos?raw:raw.substr(slash+1);
                    if(pattern.empty()||pattern.find(':')!=std::string::npos||pattern=="..") {c.r[EAX]=UINT32_MAX;c.last_error=87;break;}
                    std::string directory;
                    if(!parent.empty()) {
                        const bool absolute_windows=(parent.size()>=2 &&
                            ((parent[0]>='A'&&parent[0]<='Z')||(parent[0]>='a'&&parent[0]<='z')) &&
                            parent[1]==':') || parent[0]=='/';
                        if(absolute_windows) {
                            // Convert C:\\Game\\Data to a path relative to the
                            // emulated process working directory (normally C:\\Game).
                            std::string absolute=canonical_game_path(parent);
                            std::string working=canonical_game_path(c.current_directory);
                            if(absolute==working) directory.clear();
                            else if(absolute.size()>working.size() &&
                                    absolute.compare(0,working.size(),working)==0 &&
                                    absolute[working.size()]=='/')
                                directory=absolute.substr(working.size()+1);
                            else directory=absolute;
                        } else directory=canonical_virtual_path(parent);
                    }
                    if(!directory.empty()&&!c.virtual_directories.count(directory)) {c.r[EAX]=UINT32_MAX;c.last_error=3;break;}
                    GuestFindHandle found;
                    auto add=[&](const std::string& full,const std::string& name,uint32_t attributes,uint64_t size) {
                        size_t cut=full.find_last_of('/');
                        std::string actual_parent=cut==std::string::npos?std::string():full.substr(0,cut);
                        if(actual_parent==directory&&wildcard_match_ci(pattern,name)) found.entries.push_back({name,attributes,size});
                    };
                    for(const auto& item:c.virtual_files) {
                        size_t cut=item.first.find_last_of('/');
                        std::string name=cut==std::string::npos?item.first:item.first.substr(cut+1);
                        add(item.first,name,0x80u,item.second.size());
                    }
                    for(const auto& item:c.virtual_directories) {
                        size_t cut=item.find_last_of('/');
                        std::string name=cut==std::string::npos?item:item.substr(cut+1);
                        add(item,name,0x10u,0);
                    }
                    std::sort(found.entries.begin(),found.entries.end(),[](const GuestFindEntry& a,const GuestFindEntry& b){return a.name<b.name;});
                    if(found.entries.empty()) {c.r[EAX]=UINT32_MAX;c.last_error=2;break;}
                    const uint32_t output=arg(1);
                    if(c.next_handle<0x100u||c.next_handle==UINT32_MAX) {c.r[EAX]=UINT32_MAX;c.last_error=8;break;}
                    const uint32_t id=c.next_handle++;
                    write_find_data(c,output,found.entries[0]);
                    found.next_index=1;
                    c.find_handles.emplace(id,std::move(found));c.r[EAX]=id;c.last_error=0;
                } catch(...) {c.r[EAX]=UINT32_MAX;c.last_error=87;}
                break;
            }
            case pe32::ApiId::FindNextFileA: {
                auto found=c.find_handles.find(arg(0));
                if(found==c.find_handles.end()) {c.r[EAX]=0;c.last_error=6;break;}
                if(found->second.next_index>=found->second.entries.size()) {c.r[EAX]=0;c.last_error=18;break;}
                try {
                    write_find_data(c,arg(1),found->second.entries[found->second.next_index]);
                    ++found->second.next_index;c.r[EAX]=1;c.last_error=0;
                } catch(...) {c.r[EAX]=0;c.last_error=998;}
                break;
            }
            case pe32::ApiId::FindClose: {
                const bool closed=c.find_handles.erase(arg(0))!=0;
                c.r[EAX]=closed?1u:0u;c.last_error=closed?0u:6u;
                break;
            }
            case pe32::ApiId::SetEndOfFile: {
                uint32_t id=arg0;
                auto handle=c.file_handles.find(id);
                if(handle==c.file_handles.end() || !handle->second.writable || !c.virtual_files.count(handle->second.path)) {
                    c.r[EAX]=0;c.last_error=handle==c.file_handles.end()?6u:5u;break;
                }
                try {
                    auto& data=c.virtual_files[handle->second.path];
                    if(handle->second.position>16u*1024u*1024u) throw std::runtime_error("Tamaño virtual excedido");
                    data.resize(handle->second.position,0);
                    c.r[EAX]=1;c.last_error=0;
                } catch(...) {c.r[EAX]=0;c.last_error=8;}
                break;
            }
            case pe32::ApiId::FlushFileBuffers: {
                uint32_t id=arg0;
                auto handle=c.file_handles.find(id);
                bool valid=handle!=c.file_handles.end() && handle->second.writable && (handle->second.external || c.virtual_files.count(handle->second.path));
                c.r[EAX]=valid?1u:0u;c.last_error=valid?0u:(handle==c.file_handles.end()?6u:5u);
                break;
            }
            case pe32::ApiId::DeleteFileA:
            case pe32::ApiId::DeleteFileW: {
                try {
                    std::string path=canonical_virtual_path(api.id==pe32::ApiId::DeleteFileW?guest_wide_string(c,arg0):guest_string(c,arg0));
                    bool opened=false;for(const auto& item:c.file_handles)if(item.second.path==path){opened=true;break;}
                    if(opened) {c.r[EAX]=0;c.last_error=5;} else if(c.virtual_files.erase(path)==0) {c.r[EAX]=0;c.last_error=2;}
                    else {c.r[EAX]=1;c.last_error=0;}
                } catch(...) {c.r[EAX]=0;c.last_error=87;}
                break;
            }
        }
        if (api.argument_bytes && api.callee_cleanup) {
            if (api.argument_bytes>UINT32_MAX-c.r[ESP]) throw std::runtime_error("Limpieza de argumentos API desbordada");
            c.r[ESP]+=api.argument_bytes;
            if(c.guest&&(c.r[ESP]<c.stack_low||c.r[ESP]>c.stack_high))
                throw std::runtime_error("Limpieza API fuera de pila huésped");
        }
        return true;
    }
    return false;
}
static bool condition(const Cpu&c,uint8_t cc){switch(cc&15){case 0:return c.of;case 1:return !c.of;case 2:return c.cf;case 3:return !c.cf;case 4:return c.zf;case 5:return !c.zf;case 6:return c.cf||c.zf;case 7:return !c.cf&&!c.zf;case 8:return c.sf;case 9:return !c.sf;case 10:return c.pf;case 11:return !c.pf;case 12:return c.sf!=c.of;case 13:return c.sf==c.of;case 14:return c.zf||(c.sf!=c.of);default:return !c.zf&&(c.sf==c.of);}}
static uint16_t read16_cpu(Cpu&c,Opnd o){if(o.reg)return uint16_t(c.r[o.index]);uint8_t lo=c.guest?c.guest->read8(o.addr):c.mem.at(o.addr);uint32_t a=o.addr+1;uint8_t hi=c.guest?c.guest->read8(a):c.mem.at(a);return uint16_t(lo|(uint16_t(hi)<<8));}
// Registers a COM object's guest vtable and its per-slot interpreter thunks.
// The caller must map the object and vtable storage before registration.
static void register_guest_com_interface(
        Cpu& c, uint32_t object_address, uint32_t vtable_address,
        uint32_t first_thunk_address, d3d9abi::GuestComInterface interface_id) {
    if (!c.guest || !object_address || object_address > UINT32_MAX - 4u ||
        !vtable_address || !first_thunk_address)
        throw std::runtime_error("COM: direcciones de objeto/vtable inválidas");
    const uint32_t count =
        interface_id == d3d9abi::GuestComInterface::Direct3D9 ? 17u :
        interface_id == d3d9abi::GuestComInterface::Direct3DDevice9 ? 119u :
        interface_id == d3d9abi::GuestComInterface::Direct3DVertexBuffer9 ? 14u :
        interface_id == d3d9abi::GuestComInterface::Direct3DIndexBuffer9 ? 14u : 0u;
    if (!count) throw std::runtime_error("COM: interfaz huésped desconocida");
    if (uint64_t(vtable_address) + uint64_t(count) * 4u > uint64_t(UINT32_MAX) + 1u)
        throw std::runtime_error("COM: tabla huésped desbordada");
    std::vector<uint32_t> entries(count);
    if (!d3d9abi::initialize_guest_vtable(
            entries.data(), count, first_thunk_address))
        throw std::runtime_error("COM: direcciones de thunk desbordadas");

    // Validate the complete writable ranges before changing the object.
    (void)c.guest->read32(object_address);
    (void)c.guest->read32(object_address + 4u);
    if (uint64_t(vtable_address) + uint64_t(count) * 4u > uint64_t(UINT32_MAX) + 1u)
        throw std::runtime_error("COM: tabla huésped desbordada");
    (void)c.guest->read32(vtable_address + (count - 1u) * 4u);
    for (uint32_t i = 0; i < count; ++i) {
        const d3d9abi::GuestComMethodBinding binding{
            entries[i], object_address, interface_id, uint16_t(i)};
        for (const auto& existing : c.com_method_bindings) {
            if (existing.entry_address == binding.entry_address)
                throw std::runtime_error("COM: dirección de thunk duplicada");
        }
    }
    for (uint32_t i = 0; i < count; ++i) {
        c.guest->write32(vtable_address + i * 4u, entries[i]);
        c.com_method_bindings.push_back({
            entries[i], object_address, interface_id, uint16_t(i)});
    }
    c.guest->write32(object_address, vtable_address);
    c.guest->write32(object_address + 4u, 1u);
}

// Allocate tracked guest memory for COM objects created by COM methods.
static uint32_t allocate_guest_com_block(Cpu& c, uint32_t requested) {
    if (!c.guest) throw std::runtime_error("COM: heap huésped no disponible");
    const uint32_t size = requested ? requested : 1u;
    if (size > 16u * 1024u * 1024u)
        throw std::runtime_error("COM: bloque demasiado grande");
    const uint64_t rounded = (uint64_t(size) + 15u) & ~uint64_t(15u);
    if (uint64_t(c.next_alloc) + rounded + 4096u > UINT32_MAX)
        throw std::runtime_error("COM: heap huésped agotado");
    const uint32_t address = c.next_alloc;
    c.guest->map(address, std::vector<uint8_t>(size_t(rounded), 0));
    c.heap_blocks.emplace(address, size);
    c.next_alloc = uint32_t(uint64_t(address) + rounded + 4096u);
    return address;
}

// Dispatches guest x86 COM thunks. Graphics calls are implemented only
// where a matching Vulkan bridge operation exists.
static bool dispatch_com_method(Cpu& c) {
    if (!c.guest || c.com_method_bindings.empty()) return false;
    d3d9abi::GuestComMethodBinding binding{};
    if (!d3d9abi::resolve_guest_com_method(
            c.com_method_bindings.data(),
            uint32_t(c.com_method_bindings.size()), c.eip, &binding))
        return false;

    c.eip = pop(c);
    if (c.r[ESP] < c.stack_low || c.r[ESP] > c.stack_high - 4u)
        throw std::runtime_error("COM: pila huésped fuera de límites");
    const uint32_t this_pointer = read_cpu32(c, c.r[ESP]);
    if (this_pointer != binding.object_address)
        throw std::runtime_error("COM: puntero this no coincide con el objeto registrado");
    const uint32_t vtable = c.guest->read32(this_pointer);
    const uint32_t references = c.guest->read32(this_pointer + 4u);
    if (!vtable)
        throw std::runtime_error("COM: objeto sin vtable huésped");
    if (uint64_t(vtable) + uint64_t(binding.slot) * 4u > UINT32_MAX)
        throw std::runtime_error("COM: dirección de slot desbordada");
    if (c.guest->read32(vtable + uint32_t(binding.slot) * 4u) != binding.entry_address)
        throw std::runtime_error("COM: vtable no coincide con el thunk invocado");

    const uint32_t slot = binding.slot;
    if (references == 0u)
        throw std::runtime_error("COM: llamada sobre objeto liberado");
    auto retain_buffer_reference = [&c](uint32_t buffer) {
        if (!buffer) return true;
        const uint32_t refs = c.guest->read32(buffer + 4u);
        if (refs == 0u || refs == UINT32_MAX) return false;
        c.guest->write32(buffer + 4u, refs + 1u);
        return true;
    };
    auto release_buffer_reference = [&c](uint32_t buffer) {
        if (!buffer) return;
        const uint32_t refs = c.guest->read32(buffer + 4u);
        if (refs == 0u)
            throw std::runtime_error("D3D9 buffer: Release con contador cero");
        c.guest->write32(buffer + 4u, refs - 1u);
        if (refs == 1u)
            c.d3d9_buffers.erase(buffer);
    };
    if (slot == 0u) { // IUnknown::QueryInterface(this, riid, out)
        if (c.r[ESP] > c.stack_high - 12u)
            throw std::runtime_error("COM QueryInterface: argumentos fuera de pila");
        const uint32_t output = read_cpu32(c, c.r[ESP] + 8u);
        if (!output)
            throw std::runtime_error("COM QueryInterface: salida nula");
        write_cpu32(c, output, 0u);
        c.r[EAX] = 0x80004002u; // E_NOINTERFACE; no interface is advertised yet.
        c.r[ESP] += 12u;
        return true;
    }
    if (slot == 1u) { // IUnknown::AddRef(this)
        if (references == UINT32_MAX)
            throw std::runtime_error("COM AddRef: contador desbordado");
        c.guest->write32(this_pointer + 4u, references + 1u);
        c.r[EAX] = references + 1u;
        c.r[ESP] += 4u;
        return true;
    }
    if (slot == 2u) { // IUnknown::Release(this)
        const uint32_t remaining = references - 1u;
        c.guest->write32(this_pointer + 4u, remaining);
        if (remaining == 0u &&
            (binding.interface_id == d3d9abi::GuestComInterface::Direct3DVertexBuffer9 ||
             binding.interface_id == d3d9abi::GuestComInterface::Direct3DIndexBuffer9))
            c.d3d9_buffers.erase(this_pointer);
        c.r[EAX] = remaining;
        c.r[ESP] += 4u;
        return true;
    }
    // Minimal, honest adapter discovery for the future D3D9 factory:
    // one virtual adapter exists, but no display modes or native monitor
    // handle are advertised until a real presentation backend is connected.
    if (binding.interface_id == d3d9abi::GuestComInterface::Direct3D9) {
        if (slot == 4u) { // GetAdapterCount(this)
            c.r[EAX] = 1u;
            c.r[ESP] += 4u;
            return true;
        }
        if (slot == 6u) { // GetAdapterModeCount(this, adapter, format)
            if (c.r[ESP] > c.stack_high - 12u)
                throw std::runtime_error("COM GetAdapterModeCount: argumentos fuera de pila");
            c.r[EAX] = 0u;
            c.r[ESP] += 12u;
            return true;
        }
        if (slot == 15u) { // GetAdapterMonitor(this, adapter)
            if (c.r[ESP] > c.stack_high - 8u)
                throw std::runtime_error("COM GetAdapterMonitor: argumentos fuera de pila");
            c.r[EAX] = 0u; // No Android HMONITOR is exposed as a Win32 handle.
            c.r[ESP] += 8u;
            return true;
        }
        if (slot == 16u) { // CreateDevice: expose only the implemented Vulkan-backed clear path.
            if (c.r[ESP] > c.stack_high - 28u)
                throw std::runtime_error("COM CreateDevice: argumentos fuera de pila");
            const uint32_t adapter = read_cpu32(c, c.r[ESP] + 4u);
            const uint32_t parameters = read_cpu32(c, c.r[ESP] + 20u);
            const uint32_t output = read_cpu32(c, c.r[ESP] + 24u);
            if (!output)
                throw std::runtime_error("COM CreateDevice: salida nula");
            write_cpu32(c, output, 0u);
            if (adapter != 0u || !parameters || !d3d9vk::is_presenter_ready()) {
                c.r[EAX] = 0x8876086Au; // D3DERR_NOTAVAILABLE until a live Vulkan surface exists.
                c.r[ESP] += 28u;
                return true;
            }
            // Validate the guest D3DPRESENT_PARAMETERS block before publishing
            // an interface. The first implementation supports a windowed
            // surface and a basic Clear/BeginScene/EndScene/Present subset.
            const uint32_t width = read_cpu32(c, parameters);
            const uint32_t height = read_cpu32(c, parameters + 4u);
            const uint32_t windowed = read_cpu32(c, parameters + 32u);
            if (width > 4096u || height > 4096u || (!windowed && (!width || !height))) {
                c.r[EAX] = 0x8876086Au;
                c.r[ESP] += 28u;
                return true;
            }
            if (uint64_t(c.next_com_thunk) +
                    119u * d3d9abi::kGuestComMethodStride + 0x100u > 0x7FFE0000u)
                throw std::runtime_error("COM CreateDevice: espacio de thunks agotado");
            const uint32_t device = allocate_guest_com_block(c, 8u);
            const uint32_t vtable = allocate_guest_com_block(c, 119u * 4u);
            const uint32_t thunk = c.next_com_thunk;
            c.next_com_thunk += 119u * d3d9abi::kGuestComMethodStride + 0x100u;
            register_guest_com_interface(c, device, vtable, thunk,
                                         d3d9abi::GuestComInterface::Direct3DDevice9);
            c.d3d9_device_fvf[device] = 0u;
            d3d9abi::Viewport9_32 initialViewport{};
            initialViewport.width = width;
            initialViewport.height = height;
            initialViewport.min_z = 0.0f;
            initialViewport.max_z = 1.0f;
            if (!initialViewport.width || !initialViewport.height) {
                initialViewport.width = 1280u;
                initialViewport.height = 720u;
            }
            c.d3d9_viewports[device] = initialViewport;
            d3d9vk::set_viewport(initialViewport.x, initialViewport.y,
                initialViewport.width, initialViewport.height,
                initialViewport.min_z, initialViewport.max_z);
            c.d3d9_transforms[device][2u] = d3d9vk::identity_matrix();
            c.d3d9_transforms[device][3u] = d3d9vk::identity_matrix();
            c.d3d9_transforms[device][256u] = d3d9vk::identity_matrix();
            write_cpu32(c, output, device);
            c.r[EAX] = 0u; // D3D_OK
            c.r[ESP] += 28u;
            return true;
        }
    }
    if (binding.interface_id == d3d9abi::GuestComInterface::Direct3DDevice9) {
        auto transform_d3d9_vertices = [&c, this_pointer](std::vector<d3d9vk::Vertex>& vertices) {
            const auto found = c.d3d9_transforms.find(this_pointer);
            const d3d9vk::Matrix4 identity = d3d9vk::identity_matrix();
            const auto get = [&](uint32_t type) -> const d3d9vk::Matrix4& {
                if (found == c.d3d9_transforms.end()) return identity;
                const auto matrix = found->second.find(type);
                return matrix == found->second.end() ? identity : matrix->second;
            };
            return d3d9vk::transform_vertices(vertices, get(256u), get(2u), get(3u));
        };
        // First vertical slice of the D3D9 device ABI. Vulkan presentation
        // consumes the Clear color; scene delimiters and Present are validated
        // ABI calls while the presenter owns the Android swapchain.
        if (slot == 3u) { // TestCooperativeLevel
            c.r[EAX] = 0u; c.r[ESP] += 4u; return true;
        }
        if (slot == 17u) { // Present(this, source, destination, window, dirty)
            if (c.r[ESP] > c.stack_high - 20u)
                throw std::runtime_error("D3D9 Present: argumentos fuera de pila");
            c.r[EAX] = d3d9vk::is_presenter_ready() ? 0u : 0x88760868u;
            c.r[ESP] += 20u; return true;
        }
        if (slot == 41u || slot == 42u) { // BeginScene / EndScene
            c.r[EAX] = d3d9vk::is_presenter_ready() ? 0u : 0x88760868u;
            c.r[ESP] += 4u; return true;
        }
        if (slot == 26u || slot == 27u) { // CreateVertexBuffer / CreateIndexBuffer
            if (c.r[ESP] > c.stack_high - 28u) throw std::runtime_error("D3D9 CreateBuffer: argumentos fuera de pila");
            const uint32_t length=read_cpu32(c,c.r[ESP]+4u), format=read_cpu32(c,c.r[ESP]+12u);
            const uint32_t usage=read_cpu32(c,c.r[ESP]+8u),pool=read_cpu32(c,c.r[ESP]+16u), output=read_cpu32(c,c.r[ESP]+20u);
            if(!output)throw std::runtime_error("D3D9 CreateBuffer: salida nula"); write_cpu32(c,output,0u);
            const bool vertex=slot==26u;
            if(!length||length>16u*1024u*1024u||pool>2u||(vertex?d3d9vk::fvf_vertex_size(format)==0u:(format!=101u&&format!=102u))){c.r[EAX]=0x8876086Cu;c.r[ESP]+=28u;return true;}
            if(uint64_t(c.next_com_thunk)+14u*d3d9abi::kGuestComMethodStride+0x100u>0x7FFE0000u)throw std::runtime_error("D3D9 CreateBuffer: espacio de thunks agotado");
            const uint32_t object=allocate_guest_com_block(c,8u),vtable=allocate_guest_com_block(c,56u),thunk=c.next_com_thunk;
            c.next_com_thunk+=15u*d3d9abi::kGuestComMethodStride+0x100u;
            const auto iid=vertex?d3d9abi::GuestComInterface::Direct3DVertexBuffer9:d3d9abi::GuestComInterface::Direct3DIndexBuffer9;
            register_guest_com_interface(c,object,vtable,thunk,iid);
            GuestD3D9Buffer resource;resource.bytes.resize(length);resource.format=format;resource.index_buffer=!vertex;resource.usage=usage;resource.pool=pool;
            c.d3d9_buffers.emplace(object,std::move(resource));write_cpu32(c,output,object);
            c.r[EAX]=0u;c.r[ESP]+=28u;return true;
        }
        if (slot == 44u) { // SetTransform: WORLD, VIEW, PROJECTION
            if (c.r[ESP] > c.stack_high - 12u)
                throw std::runtime_error("D3D9 SetTransform: argumentos fuera de pila");
            const uint32_t state = read_cpu32(c, c.r[ESP] + 4u);
            const uint32_t address = read_cpu32(c, c.r[ESP] + 8u);
            if ((state != 2u && state != 3u && state != 256u) || !address ||
                uint64_t(address) + 64u > uint64_t(UINT32_MAX) + 1u) {
                c.r[EAX] = 0x8876086Cu;
            } else {
                d3d9vk::Matrix4 matrix{};
                for (uint32_t n = 0; n < 16u; ++n) {
                    const uint32_t bits = c.guest->read32(address + n * 4u);
                    std::memcpy(&matrix.m[n], &bits, sizeof(float));
                    if (!std::isfinite(matrix.m[n]))
                        throw std::runtime_error("D3D9 SetTransform: matriz no finita");
                }
                c.d3d9_transforms[this_pointer][state] = matrix;
                c.r[EAX] = 0u;
            }
            c.r[ESP] += 12u;
            return true;
        }
        if (slot == 45u) { // GetTransform
            if (c.r[ESP] > c.stack_high - 12u)
                throw std::runtime_error("D3D9 GetTransform: argumentos fuera de pila");
            const uint32_t state = read_cpu32(c, c.r[ESP] + 4u);
            const uint32_t address = read_cpu32(c, c.r[ESP] + 8u);
            auto device = c.d3d9_transforms.find(this_pointer);
            if (!address || uint64_t(address) + 64u > uint64_t(UINT32_MAX) + 1u ||
                (state != 2u && state != 3u && state != 256u) ||
                device == c.d3d9_transforms.end()) {
                c.r[EAX] = 0x8876086Cu;
            } else {
                auto matrix = device->second.find(state);
                if (matrix == device->second.end()) {
                    c.r[EAX] = 0x8876086Cu;
                } else {
                    for (uint32_t n = 0; n < 16u; ++n) {
                        uint32_t bits;
                        std::memcpy(&bits, &matrix->second.m[n], sizeof(float));
                        write_cpu32(c, address + n * 4u, bits);
                    }
                    c.r[EAX] = 0u;
                }
            }
            c.r[ESP] += 12u;
            return true;
        }
        if (slot == 47u) { // SetViewport
            if (c.r[ESP] > c.stack_high - 8u)
                throw std::runtime_error("D3D9 SetViewport: argumentos fuera de pila");
            const uint32_t address = read_cpu32(c, c.r[ESP] + 4u);
            if (!address || uint64_t(address) + sizeof(d3d9abi::Viewport9_32) > uint64_t(UINT32_MAX) + 1u) {
                c.r[EAX] = 0x8876086Cu;
            } else {
                d3d9abi::Viewport9_32 viewport{};
                viewport.x = c.guest->read32(address);
                viewport.y = c.guest->read32(address + 4u);
                viewport.width = c.guest->read32(address + 8u);
                viewport.height = c.guest->read32(address + 12u);
                uint32_t minBits = c.guest->read32(address + 16u);
                uint32_t maxBits = c.guest->read32(address + 20u);
                std::memcpy(&viewport.min_z, &minBits, sizeof(float));
                std::memcpy(&viewport.max_z, &maxBits, sizeof(float));
                const bool valid = viewport.width && viewport.height &&
                    viewport.width <= 4096u && viewport.height <= 4096u &&
                    uint64_t(viewport.x) + viewport.width <= 8192u &&
                    uint64_t(viewport.y) + viewport.height <= 8192u &&
                    std::isfinite(viewport.min_z) && std::isfinite(viewport.max_z) &&
                    viewport.min_z >= 0.0f && viewport.max_z <= 1.0f &&
                    viewport.min_z <= viewport.max_z;
                if (!valid) c.r[EAX] = 0x8876086Cu;
                else {
                    c.d3d9_viewports[this_pointer] = viewport;
                    d3d9vk::set_viewport(viewport.x, viewport.y, viewport.width,
                                         viewport.height, viewport.min_z, viewport.max_z);
                    c.r[EAX] = 0u;
                }
            }
            c.r[ESP] += 8u;
            return true;
        }
        if (slot == 48u) { // GetViewport
            if (c.r[ESP] > c.stack_high - 8u)
                throw std::runtime_error("D3D9 GetViewport: argumentos fuera de pila");
            const uint32_t output = read_cpu32(c, c.r[ESP] + 4u);
            auto it = c.d3d9_viewports.find(this_pointer);
            if (!output || it == c.d3d9_viewports.end()) c.r[EAX] = 0x8876086Cu;
            else {
                const auto& vp = it->second;
                write_cpu32(c, output, vp.x);
                write_cpu32(c, output + 4u, vp.y);
                write_cpu32(c, output + 8u, vp.width);
                write_cpu32(c, output + 12u, vp.height);
                uint32_t minBits, maxBits;
                std::memcpy(&minBits, &vp.min_z, sizeof(float));
                std::memcpy(&maxBits, &vp.max_z, sizeof(float));
                write_cpu32(c, output + 16u, minBits);
                write_cpu32(c, output + 20u, maxBits);
                c.r[EAX] = 0u;
            }
            c.r[ESP] += 8u;
            return true;
        }
        if (slot == 57u) { // SetRenderState: supported fixed-function state subset
            if (c.r[ESP] > c.stack_high - 12u)
                throw std::runtime_error("D3D9 SetRenderState: argumentos fuera de pila");
            const uint32_t state = read_cpu32(c, c.r[ESP] + 4u);
            const uint32_t value = read_cpu32(c, c.r[ESP] + 8u);
            const bool supported = state == 7u || state == 14u || state == 19u ||
                state == 20u || state == 22u || state == 27u || state == 28u ||
                state == 137u || state == 139u || state == 141u;
            if (!supported || (state == 7u && value > 1u) ||
                (state == 14u && value > 1u) || (state == 27u && value > 1u) ||
                (state == 28u && value > 1u) || (state == 22u && value > 3u)) {
                c.r[EAX] = 0x8876086Cu;
            } else {
                c.d3d9_render_states[this_pointer][state] = value;
                c.r[EAX] = 0u;
            }
            c.r[ESP] += 12u;
            return true;
        }
        if (slot == 58u) { // GetRenderState
            if (c.r[ESP] > c.stack_high - 12u)
                throw std::runtime_error("D3D9 GetRenderState: argumentos fuera de pila");
            const uint32_t state = read_cpu32(c, c.r[ESP] + 4u);
            const uint32_t output = read_cpu32(c, c.r[ESP] + 8u);
            auto device = c.d3d9_render_states.find(this_pointer);
            if (!output || device == c.d3d9_render_states.end()) {
                c.r[EAX] = 0x8876086Cu;
            } else {
                auto value = device->second.find(state);
                if (value == device->second.end()) c.r[EAX] = 0x8876086Cu;
                else { write_cpu32(c, output, value->second); c.r[EAX] = 0u; }
            }
            c.r[ESP] += 12u;
            return true;
        }
        if (slot == 89u) { // SetFVF: first supported declaration is XYZ | DIFFUSE (0x42).
            if (c.r[ESP] > c.stack_high - 8u)
                throw std::runtime_error("D3D9 SetFVF: argumentos fuera de pila");
            const uint32_t fvf = read_cpu32(c, c.r[ESP] + 4u);
            if (d3d9vk::fvf_vertex_size(fvf)!=0u) {
                c.d3d9_device_fvf[this_pointer] = fvf;
                c.r[EAX] = 0u;
            } else {
                c.r[EAX] = 0x8876086Cu;
            }
            c.r[ESP] += 8u;
            return true;
        }
        if(slot==100u){ // SetStreamSource; the device owns one COM reference while bound.
            if(c.r[ESP]>c.stack_high-20u)throw std::runtime_error("D3D9 SetStreamSource: pila inválida");
            const uint32_t stream=read_cpu32(c,c.r[ESP]+4u),buffer=read_cpu32(c,c.r[ESP]+8u),offset=read_cpu32(c,c.r[ESP]+12u),stride=read_cpu32(c,c.r[ESP]+16u);
            const uint32_t previous=c.d3d9_stream_buffer[this_pointer];
            if(stream!=0u)c.r[EAX]=0x8876086Cu;
            else if(buffer==0u){
                if(offset!=0u||stride!=0u)c.r[EAX]=0x8876086Cu;
                else{
                    if(previous)release_buffer_reference(previous);
                    c.d3d9_stream_buffer[this_pointer]=0u;
                    c.d3d9_stream_offset[this_pointer]=0u;
                    c.d3d9_stream_stride[this_pointer]=0u;
                    c.r[EAX]=0u;
                }
            }else{
                auto it=c.d3d9_buffers.find(buffer);
                if(it==c.d3d9_buffers.end()||it->second.index_buffer||
                   stride<d3d9vk::fvf_vertex_size(c.d3d9_device_fvf[this_pointer])||
                   stride>256u||offset>it->second.bytes.size())c.r[EAX]=0x8876086Cu;
                else if(buffer==previous){
                    c.d3d9_stream_offset[this_pointer]=offset;
                    c.d3d9_stream_stride[this_pointer]=stride;
                    c.r[EAX]=0u;
                }else if(!retain_buffer_reference(buffer)){
                    c.r[EAX]=0x8876086Cu;
                }else{
                    if(previous)release_buffer_reference(previous);
                    c.d3d9_stream_buffer[this_pointer]=buffer;
                    c.d3d9_stream_offset[this_pointer]=offset;
                    c.d3d9_stream_stride[this_pointer]=stride;
                    c.r[EAX]=0u;
                }
            }
            c.r[ESP]+=20u;return true;
        }
        if(slot==104u){ // SetIndices; the device owns one COM reference while bound.
            if(c.r[ESP]>c.stack_high-8u)throw std::runtime_error("D3D9 SetIndices: pila inválida");
            const uint32_t buffer=read_cpu32(c,c.r[ESP]+4u),previous=c.d3d9_index_buffer[this_pointer];
            auto it=c.d3d9_buffers.find(buffer);
            if(buffer&&(it==c.d3d9_buffers.end()||!it->second.index_buffer))c.r[EAX]=0x8876086Cu;
            else if(buffer==previous)c.r[EAX]=0u;
            else if(buffer&&!retain_buffer_reference(buffer))c.r[EAX]=0x8876086Cu;
            else{
                if(previous)release_buffer_reference(previous);
                c.d3d9_index_buffer[this_pointer]=buffer;
                c.r[EAX]=0u;
            }
            c.r[ESP]+=8u;return true;
        }
        if(slot==101u){ // GetStreamSource
            if(c.r[ESP]>c.stack_high-20u)throw std::runtime_error("D3D9 GetStreamSource: pila inválida");
            const uint32_t stream=read_cpu32(c,c.r[ESP]+4u),output=read_cpu32(c,c.r[ESP]+8u);
            const uint32_t offset_out=read_cpu32(c,c.r[ESP]+12u),stride_out=read_cpu32(c,c.r[ESP]+16u);
            if(stream!=0u||!output)c.r[EAX]=0x8876086Cu;
            else{
                const uint32_t buffer=c.d3d9_stream_buffer[this_pointer];
                if(buffer&&!c.d3d9_buffers.count(buffer))c.r[EAX]=0x8876086Cu;
                else{
                    write_cpu32(c,output,buffer);
                    if(offset_out)write_cpu32(c,offset_out,c.d3d9_stream_offset[this_pointer]);
                    if(stride_out)write_cpu32(c,stride_out,c.d3d9_stream_stride[this_pointer]);
                    if(buffer){const uint32_t refs=c.guest->read32(buffer+4u);if(refs==UINT32_MAX)throw std::runtime_error("D3D9 GetStreamSource: AddRef desbordado");c.guest->write32(buffer+4u,refs+1u);}
                    c.r[EAX]=0u;
                }
            }
            c.r[ESP]+=20u;return true;
        }
        if(slot==105u){ // GetIndices
            if(c.r[ESP]>c.stack_high-8u)throw std::runtime_error("D3D9 GetIndices: pila inválida");
            const uint32_t output=read_cpu32(c,c.r[ESP]+4u),buffer=c.d3d9_index_buffer[this_pointer];
            if(!output)c.r[EAX]=0x8876086Cu;
            else if(buffer&&!c.d3d9_buffers.count(buffer))c.r[EAX]=0x8876086Cu;
            else{
                write_cpu32(c,output,buffer);
                if(buffer){const uint32_t refs=c.guest->read32(buffer+4u);if(refs==UINT32_MAX)throw std::runtime_error("D3D9 GetIndices: AddRef desbordado");c.guest->write32(buffer+4u,refs+1u);}
                c.r[EAX]=0u;
            }
            c.r[ESP]+=8u;return true;
        }
        if(slot==90u){ // GetFVF
            if(c.r[ESP]>c.stack_high-8u)throw std::runtime_error("D3D9 GetFVF: pila inválida");
            const uint32_t output=read_cpu32(c,c.r[ESP]+4u);if(!output)c.r[EAX]=0x8876086Cu;
            else{write_cpu32(c,output,c.d3d9_device_fvf[this_pointer]);c.r[EAX]=0u;}c.r[ESP]+=8u;return true;
        }
        if (slot == 81u) { // DrawPrimitive: bound vertex buffer
            if (c.r[ESP] > c.stack_high - 16u)
                throw std::runtime_error("D3D9 DrawPrimitive: argumentos fuera de pila");
            const uint32_t primitive_type=read_cpu32(c,c.r[ESP]+4u);
            const uint32_t start_vertex=read_cpu32(c,c.r[ESP]+8u);
            const uint32_t primitive_count=read_cpu32(c,c.r[ESP]+12u);
            const uint32_t buffer=c.d3d9_stream_buffer[this_pointer];
            const uint32_t offset=c.d3d9_stream_offset[this_pointer];
            const uint32_t stride=c.d3d9_stream_stride[this_pointer];
            auto it=c.d3d9_buffers.find(buffer);
            const uint64_t vertex_count64=primitive_type==4u?uint64_t(primitive_count)*3u:
                (primitive_type==5u||primitive_type==6u)?uint64_t(primitive_count)+2u:0u;
            if(d3d9vk::fvf_vertex_size(c.d3d9_device_fvf[this_pointer])==0u||it==c.d3d9_buffers.end()||
               it->second.index_buffer||it->second.locked||!primitive_count||
               primitive_count>d3d9vk::kMaxVertices/3u||vertex_count64>d3d9vk::kMaxVertices||
               stride<16u||stride>256u||uint64_t(offset)+uint64_t(start_vertex)*stride>=it->second.bytes.size()){
                c.r[EAX]=0x8876086Cu;c.r[ESP]+=16u;return true;
            }
            if(!d3d9vk::is_presenter_ready()){c.r[EAX]=0x88760868u;c.r[ESP]+=16u;return true;}
            d3d9vk::BufferResource source;
            source.bytes.assign(it->second.bytes.begin()+offset,it->second.bytes.end());
            std::vector<d3d9vk::Vertex> decoded,triangles;
            if(!d3d9vk::decode_fvf_vertices(source,start_vertex,uint32_t(vertex_count64),stride,c.d3d9_device_fvf[this_pointer],decoded)){
                c.r[EAX]=0x8876086Cu;c.r[ESP]+=16u;return true;
            }
            if(!d3d9vk::expand_primitive_topology(decoded,primitive_type,primitive_count,triangles)){
                c.r[EAX]=0x8876086Cu;c.r[ESP]+=16u;return true;
            }
            c.r[EAX]=transform_d3d9_vertices(triangles)&&d3d9vk::submit_triangle_list(triangles)?0u:0x8876086Cu;
            c.r[ESP]+=16u;return true;
        }
        if (slot == 82u) { // DrawIndexedPrimitive: bound vertex and index buffers
            if (c.r[ESP] > c.stack_high - 28u)
                throw std::runtime_error("D3D9 DrawIndexedPrimitive: argumentos fuera de pila");
            const uint32_t primitive_type=read_cpu32(c,c.r[ESP]+4u);
            const int32_t base_vertex=int32_t(read_cpu32(c,c.r[ESP]+8u));
            const uint32_t min_vertex=read_cpu32(c,c.r[ESP]+12u);
            const uint32_t num_vertices=read_cpu32(c,c.r[ESP]+16u);
            const uint32_t start_index=read_cpu32(c,c.r[ESP]+20u);
            const uint32_t primitive_count=read_cpu32(c,c.r[ESP]+24u);
            const uint32_t vb=c.d3d9_stream_buffer[this_pointer],ib=c.d3d9_index_buffer[this_pointer];
            const uint32_t offset=c.d3d9_stream_offset[this_pointer],stride=c.d3d9_stream_stride[this_pointer];
            auto vi=c.d3d9_buffers.find(vb),ii=c.d3d9_buffers.find(ib);
            const uint64_t index_count64=primitive_type==4u?uint64_t(primitive_count)*3u:
                (primitive_type==5u||primitive_type==6u)?uint64_t(primitive_count)+2u:0u;
            if(d3d9vk::fvf_vertex_size(c.d3d9_device_fvf[this_pointer])==0u||vi==c.d3d9_buffers.end()||
               ii==c.d3d9_buffers.end()||vi->second.index_buffer||!ii->second.index_buffer||
               vi->second.locked||ii->second.locked||!primitive_count||!num_vertices||
               primitive_count>d3d9vk::kMaxVertices/3u||index_count64>d3d9vk::kMaxVertices||
               num_vertices>d3d9vk::kMaxVertices||stride<16u||stride>256u||
               (ii->second.format!=101u&&ii->second.format!=102u)||
               uint64_t(min_vertex)+num_vertices>UINT32_MAX||
               uint64_t(offset)+(uint64_t(min_vertex)+num_vertices)*stride>vi->second.bytes.size()||
               (uint64_t(start_index)+index_count64)*(ii->second.format==101u?2u:4u)>ii->second.bytes.size()){
                c.r[EAX]=0x8876086Cu;c.r[ESP]+=28u;return true;
            }
            if(!d3d9vk::is_presenter_ready()){c.r[EAX]=0x88760868u;c.r[ESP]+=28u;return true;}
            d3d9vk::BufferResource index_source;index_source.bytes=ii->second.bytes;
            std::vector<uint32_t> raw_indices;
            const uint32_t width=ii->second.format==101u?2u:4u;
            if(!d3d9vk::decode_buffer_indices(index_source,start_index,uint32_t(index_count64),width,raw_indices)){
                c.r[EAX]=0x8876086Cu;c.r[ESP]+=28u;return true;
            }
            std::vector<uint32_t> local_indices;local_indices.reserve(raw_indices.size());
            const int64_t raw_begin=int64_t(min_vertex),raw_end=raw_begin+num_vertices;
            int64_t min_absolute=INT64_MAX,max_absolute=-1;
            bool indices_ok=true;
            for(uint32_t raw:raw_indices){
                // D3D9 validates the index-buffer value against [MinVertexIndex,
                // MinVertexIndex+NumVertices), then applies BaseVertexIndex to
                // obtain the actual vertex-buffer address.
                if(int64_t(raw)<raw_begin||int64_t(raw)>=raw_end){indices_ok=false;break;}
                const int64_t absolute=int64_t(base_vertex)+int64_t(raw);
                if(absolute<0||absolute>UINT32_MAX){indices_ok=false;break;}
                min_absolute=std::min(min_absolute,absolute);
                max_absolute=std::max(max_absolute,absolute);
                local_indices.push_back(uint32_t(absolute));
            }
            if(!indices_ok||min_absolute<0||max_absolute<min_absolute||
               uint64_t(offset)+uint64_t(max_absolute+1)*stride>vi->second.bytes.size()){
                c.r[EAX]=0x8876086Cu;c.r[ESP]+=28u;return true;
            }
            d3d9vk::BufferResource vertex_source;
            const uint64_t vertex_start=uint64_t(offset)+uint64_t(min_absolute)*stride;
            vertex_source.bytes.assign(vi->second.bytes.begin()+size_t(vertex_start),vi->second.bytes.end());
            const uint32_t decoded_count=uint32_t(max_absolute-min_absolute+1);
            std::vector<d3d9vk::Vertex> decoded,triangles;
            if(!d3d9vk::decode_fvf_vertices(vertex_source,0u,decoded_count,stride,c.d3d9_device_fvf[this_pointer],decoded)){
                c.r[EAX]=0x8876086Cu;c.r[ESP]+=28u;return true;
            }
            std::vector<d3d9vk::Vertex> indexed_vertices;indexed_vertices.reserve(local_indices.size());
            for(uint32_t index:local_indices)indexed_vertices.push_back(decoded[index-uint32_t(min_absolute)]);
            if(!d3d9vk::expand_primitive_topology(indexed_vertices,primitive_type,primitive_count,triangles)){
                c.r[EAX]=0x8876086Cu;c.r[ESP]+=28u;return true;
            }
            c.r[EAX]=transform_d3d9_vertices(triangles)&&d3d9vk::submit_triangle_list(triangles)?0u:0x8876086Cu;
            c.r[ESP]+=28u;return true;
        }
        if (slot == 83u) { // DrawPrimitiveUP: triangle list + XYZ|DIFFUSE
            if (c.r[ESP] > c.stack_high - 20u)
                throw std::runtime_error("D3D9 DrawPrimitiveUP: argumentos fuera de pila");
            const uint32_t primitive_type = read_cpu32(c, c.r[ESP] + 4u);
            const uint32_t primitive_count = read_cpu32(c, c.r[ESP] + 8u);
            const uint32_t vertices_address = read_cpu32(c, c.r[ESP] + 12u);
            const uint32_t stride = read_cpu32(c, c.r[ESP] + 16u);
            if (c.d3d9_device_fvf[this_pointer] != 0x42u || primitive_type != 4u ||
                !primitive_count || primitive_count > 1365u || !vertices_address ||
                stride < 16u || stride > 256u) {
                c.r[EAX] = 0x8876086Cu;
                c.r[ESP] += 20u;
                return true;
            }
            if (!d3d9vk::is_presenter_ready()) {
                c.r[EAX] = 0x88760868u;
                c.r[ESP] += 20u;
                return true;
            }
            const uint32_t vertex_count = primitive_count * 3u;
            std::vector<d3d9vk::Vertex> vertices;
            vertices.reserve(vertex_count);
            for (uint32_t i = 0; i < vertex_count; ++i) {
                const uint64_t address = uint64_t(vertices_address) + uint64_t(i) * stride;
                if (address + 16u > UINT32_MAX)
                    throw std::runtime_error("D3D9 DrawPrimitiveUP: dirección de vértice desbordada");
                const uint32_t xbits = c.guest->read32(uint32_t(address));
                const uint32_t ybits = c.guest->read32(uint32_t(address + 4u));
                const uint32_t zbits = c.guest->read32(uint32_t(address + 8u));
                const uint32_t argb = c.guest->read32(uint32_t(address + 12u));
                d3d9vk::Vertex vertex{};
                std::memcpy(&vertex.x, &xbits, sizeof(float));
                std::memcpy(&vertex.y, &ybits, sizeof(float));
                std::memcpy(&vertex.z, &zbits, sizeof(float));
                vertex.rgba = ((argb >> 16u) & 0xFFu) | (argb & 0x0000FF00u) |
                              ((argb & 0xFFu) << 16u) | (argb & 0xFF000000u);
                if (!std::isfinite(vertex.x) || !std::isfinite(vertex.y) || !std::isfinite(vertex.z))
                    throw std::runtime_error("D3D9 DrawPrimitiveUP: vértice no finito");
                vertices.push_back(vertex);
            }
            c.r[EAX] = transform_d3d9_vertices(vertices) && d3d9vk::submit_triangle_list(vertices) ? 0u : 0x8876086Cu;
            c.r[ESP] += 20u;
            return true;
        }
        if (slot == 84u) { // DrawIndexedPrimitiveUP: triangle list + XYZ|DIFFUSE
            if (c.r[ESP] > c.stack_high - 36u)
                throw std::runtime_error("D3D9 DrawIndexedPrimitiveUP: argumentos fuera de pila");
            const uint32_t primitive_type = read_cpu32(c, c.r[ESP] + 4u);
            const uint32_t min_vertex = read_cpu32(c, c.r[ESP] + 8u);
            const uint32_t num_vertices = read_cpu32(c, c.r[ESP] + 12u);
            const uint32_t primitive_count = read_cpu32(c, c.r[ESP] + 16u);
            const uint32_t indices_address = read_cpu32(c, c.r[ESP] + 20u);
            const uint32_t index_format = read_cpu32(c, c.r[ESP] + 24u);
            const uint32_t vertices_address = read_cpu32(c, c.r[ESP] + 28u);
            const uint32_t stride = read_cpu32(c, c.r[ESP] + 32u);
            if (!primitive_count) {
                c.r[EAX] = 0u;
                c.r[ESP] += 36u;
                return true;
            }
            const uint32_t index_width = index_format == 101u ? 2u :
                                         index_format == 102u ? 4u : 0u;
            const uint64_t index_count64 = uint64_t(primitive_count) * 3u;
            const uint64_t vertex_end = uint64_t(min_vertex) + num_vertices;
            if (c.d3d9_device_fvf[this_pointer] != 0x42u || primitive_type != 4u ||
                !indices_address || !vertices_address || !index_width ||
                index_count64 > d3d9vk::kMaxVertices || !num_vertices ||
                vertex_end > 4096u || stride < 16u || stride > 256u) {
                c.r[EAX] = 0x8876086Cu;
                c.r[ESP] += 36u;
                return true;
            }
            if (!d3d9vk::is_presenter_ready()) {
                c.r[EAX] = 0x88760868u;
                c.r[ESP] += 36u;
                return true;
            }
            std::vector<uint32_t> indices;
            indices.reserve(size_t(index_count64));
            std::vector<d3d9vk::Vertex> source_vertices(static_cast<std::size_t>(vertex_end), d3d9vk::Vertex{});
            std::vector<uint8_t> loaded(size_t(vertex_end), 0u);
            for (uint32_t i = 0; i < uint32_t(index_count64); ++i) {
                const uint64_t index_address = uint64_t(indices_address) + uint64_t(i) * index_width;
                if (index_address + index_width > uint64_t(UINT32_MAX) + 1u)
                    throw std::runtime_error("D3D9 DrawIndexedPrimitiveUP: índice desbordado");
                uint32_t index = c.guest->read8(uint32_t(index_address));
                if (index_width == 2u) {
                    index |= uint32_t(c.guest->read8(uint32_t(index_address + 1u))) << 8u;
                } else {
                    index |= uint32_t(c.guest->read8(uint32_t(index_address + 1u))) << 8u;
                    index |= uint32_t(c.guest->read8(uint32_t(index_address + 2u))) << 16u;
                    index |= uint32_t(c.guest->read8(uint32_t(index_address + 3u))) << 24u;
                }
                if (index < min_vertex || uint64_t(index) >= vertex_end) {
                    c.r[EAX] = 0x8876086Cu;
                    c.r[ESP] += 36u;
                    return true;
                }
                indices.push_back(index);
                if (!loaded[index]) {
                    const uint64_t address = uint64_t(vertices_address) + uint64_t(index) * stride;
                    if (address + 16u > uint64_t(UINT32_MAX) + 1u)
                        throw std::runtime_error("D3D9 DrawIndexedPrimitiveUP: vértice desbordado");
                    const uint32_t xbits = c.guest->read32(uint32_t(address));
                    const uint32_t ybits = c.guest->read32(uint32_t(address + 4u));
                    const uint32_t zbits = c.guest->read32(uint32_t(address + 8u));
                    const uint32_t argb = c.guest->read32(uint32_t(address + 12u));
                    d3d9vk::Vertex vertex{};
                    std::memcpy(&vertex.x, &xbits, sizeof(float));
                    std::memcpy(&vertex.y, &ybits, sizeof(float));
                    std::memcpy(&vertex.z, &zbits, sizeof(float));
                    vertex.rgba = ((argb >> 16u) & 0xFFu) | (argb & 0x0000FF00u) |
                                  ((argb & 0xFFu) << 16u) | (argb & 0xFF000000u);
                    if (!std::isfinite(vertex.x) || !std::isfinite(vertex.y) ||
                        !std::isfinite(vertex.z))
                        throw std::runtime_error("D3D9 DrawIndexedPrimitiveUP: vértice no finito");
                    source_vertices[index] = vertex;
                    loaded[index] = 1u;
                }
            }
            std::vector<d3d9vk::Vertex> expanded;
            if (!d3d9vk::expand_indexed_triangle_list(source_vertices, indices,
                                                       min_vertex, num_vertices, expanded)) {
                c.r[EAX] = 0x8876086Cu;
            } else {
                c.r[EAX] = transform_d3d9_vertices(expanded) && d3d9vk::submit_triangle_list(expanded) ? 0u : 0x8876086Cu;
            }
            c.r[ESP] += 36u;
            return true;
        }
        if (slot == 43u) { // Clear(this, count, rects, flags, color, z, stencil)
            if (c.r[ESP] > c.stack_high - 32u)
                throw std::runtime_error("D3D9 Clear: argumentos fuera de pila");
            const uint32_t rect_count = read_cpu32(c, c.r[ESP] + 4u);
            const uint32_t flags = read_cpu32(c, c.r[ESP] + 12u);
            const uint32_t color = read_cpu32(c, c.r[ESP] + 16u);
            // This vertical slice supports only a full-surface color clear.
            // Do not silently claim success for depth/stencil or rect clears.
            if ((flags & 0x7u) == 0u || (flags & ~0x7u) != 0u ||
                (flags & 0x6u) != 0u || rect_count != 0u) {
                c.r[EAX] = 0x8876086Cu; // D3DERR_INVALIDCALL
            } else if (!d3d9vk::is_presenter_ready()) {
                c.r[EAX] = 0x88760868u; // D3DERR_DEVICELOST
            } else {
                d3d9vk::clear(color);
                c.r[EAX] = 0u; // D3D_OK
            }
            c.r[ESP] += 28u; return true;
        }
    }
    if(binding.interface_id==d3d9abi::GuestComInterface::Direct3DVertexBuffer9 ||
       binding.interface_id==d3d9abi::GuestComInterface::Direct3DIndexBuffer9){
        auto it=c.d3d9_buffers.find(this_pointer);
        if(it==c.d3d9_buffers.end())throw std::runtime_error("D3D9 Buffer COM: recurso inexistente");
        auto& resource=it->second;
        if(slot==11u){
            if(c.r[ESP]>c.stack_high-20u)throw std::runtime_error("D3D9 Buffer Lock: pila inválida");
            const uint32_t offset=read_cpu32(c,c.r[ESP]+4u),requested=read_cpu32(c,c.r[ESP]+8u),output=read_cpu32(c,c.r[ESP]+12u);
            if(!output)throw std::runtime_error("D3D9 Buffer Lock: salida nula");write_cpu32(c,output,0u);
            const uint32_t size=requested?requested:(offset<=resource.bytes.size()?uint32_t(resource.bytes.size())-offset:0u);
            if(resource.locked||offset>resource.bytes.size()||size>resource.bytes.size()-offset)c.r[EAX]=0x8876086Cu;
            else{
                if(!resource.guest_backing)resource.guest_backing=allocate_guest_com_block(c,uint32_t(resource.bytes.size()));
                for(uint32_t n=0;n<resource.bytes.size();++n)c.guest->write8(resource.guest_backing+n,resource.bytes[n]);
                resource.locked=true;resource.lock_offset=offset;resource.lock_size=size;write_cpu32(c,output,resource.guest_backing+offset);c.r[EAX]=0u;
            }c.r[ESP]+=20u;return true;
        }
        if(slot==12u){
            if(c.r[ESP]>c.stack_high-4u)throw std::runtime_error("D3D9 Buffer Unlock: pila inválida");
            if(!resource.locked||!resource.guest_backing)c.r[EAX]=0x8876086Cu;
            else{for(uint32_t n=0;n<resource.bytes.size();++n)resource.bytes[n]=c.guest->read8(resource.guest_backing+n);resource.locked=false;resource.lock_offset=resource.lock_size=0;c.r[EAX]=0u;}
            c.r[ESP]+=4u;return true;
        }
        if(slot==13u){
            if(c.r[ESP]>c.stack_high-8u)throw std::runtime_error("D3D9 Buffer GetDesc: pila inválida");
            const uint32_t output=read_cpu32(c,c.r[ESP]+4u);
            if(!output)c.r[EAX]=0x8876086Cu;
            else{write_cpu32(c,output+0u,resource.index_buffer?resource.format:100u);write_cpu32(c,output+4u,resource.index_buffer?7u:6u);write_cpu32(c,output+8u,resource.usage);write_cpu32(c,output+12u,resource.pool);write_cpu32(c,output+16u,uint32_t(resource.bytes.size()));if(!resource.index_buffer)write_cpu32(c,output+20u,resource.format);c.r[EAX]=0u;}
            c.r[ESP]+=8u;return true;
        }
    }
    throw std::runtime_error(
        "COM D3D9: método gráfico todavía no implementado (slot " +
        std::to_string(slot) + ")");
}

static std::string g_com_test_diagnostic = "sin ejecutar";
static bool guest_com_dispatch_self_test() {
    g_com_test_diagnostic = "iniciando";
    try {
        pe32::GuestAddressSpace memory;
        constexpr uint32_t object = 0x30000000u;
        constexpr uint32_t vtable = 0x30001000u;
        constexpr uint32_t stack = 0x70000000u;
        constexpr uint32_t thunk = 0x22000000u;
        memory.map(object, std::vector<uint8_t>(8u, 0u));
        memory.map(vtable, std::vector<uint8_t>(17u * 4u, 0u));
        memory.map(stack, std::vector<uint8_t>(0x100u, 0u));
        Cpu cpu;
        cpu.guest = &memory;
        cpu.stack_low = stack;
        cpu.stack_high = stack + 0x100u;
        // Exercise the exported Direct3DCreate9 factory through the same
        // API dispatcher used by the guest x86 import table.
        std::vector<pe32::ApiBinding> api_bindings(1);
        api_bindings[0].id = pe32::ApiId::Direct3DCreate9;
        api_bindings[0].address = 0x7FFE1000u;
        api_bindings[0].argument_bytes = 4u;
        api_bindings[0].callee_cleanup = true;
        cpu.api_bindings = &api_bindings;
        memory.write32(stack, 0x401000u);
        memory.write32(stack + 4u, 32u);
        cpu.r[ESP] = stack;
        cpu.eip = 0x7FFE1000u;
        if (!dispatch_api(cpu) || cpu.eip != 0x401000u ||
            cpu.r[ESP] != stack + 8u || cpu.r[EAX] == 0u ||
            cpu.com_method_bindings.size() != 17u) { g_com_test_diagnostic = "factory Direct3DCreate9"; return false; }
        const uint32_t factory_object = cpu.r[EAX];
        // Unsupported SDK versions must fail without creating a second object.
        memory.write32(stack + 0x80u, 0x401002u);
        memory.write32(stack + 0x84u, 31u);
        cpu.r[ESP] = stack + 0x80u;
        cpu.eip = 0x7FFE1000u;
        if (!dispatch_api(cpu) || cpu.eip != 0x401002u ||
            cpu.r[ESP] != stack + 0x88u || cpu.r[EAX] != 0u ||
            cpu.com_method_bindings.size() != 17u) { g_com_test_diagnostic = "rechazo SDK no compatible"; return false; }
        const uint32_t factory_vtable = memory.read32(factory_object);
        if (!factory_vtable || memory.read32(factory_vtable) != cpu.next_com_thunk -
                (17u * d3d9abi::kGuestComMethodStride + 0x100u)) { g_com_test_diagnostic = "vtable de fábrica"; return false; }

        // Query the virtual adapter count on the factory-created object.
        const uint32_t factory_thunk = cpu.com_method_bindings[4].entry_address;
        memory.write32(stack + 0x10u, 0x401004u);
        memory.write32(stack + 0x14u, factory_object);
        cpu.r[ESP] = stack + 0x10u;
        cpu.eip = factory_thunk;
        if (!dispatch_com_method(cpu) || cpu.r[EAX] != 1u ||
            cpu.r[ESP] != stack + 0x18u) { g_com_test_diagnostic = "GetAdapterCount"; return false; }

        register_guest_com_interface(cpu, object, vtable, thunk,
                                     d3d9abi::GuestComInterface::Direct3D9);

        // AddRef: [return address][this]
        memory.write32(stack, 0x401000u);
        memory.write32(stack + 4u, object);
        cpu.r[ESP] = stack;
        cpu.eip = thunk + 16u;
        if (!dispatch_com_method(cpu) || cpu.eip != 0x401000u ||
            cpu.r[EAX] != 2u || cpu.r[ESP] != stack + 8u ||
            memory.read32(object + 4u) != 2u) { g_com_test_diagnostic = "AddRef"; return false; }

        // QueryInterface is deliberately unsupported but must clear *out and
        // return E_NOINTERFACE with the correct stdcall stack cleanup.
        memory.write32(stack + 0x10u, 0x401004u);
        memory.write32(stack + 0x14u, object);
        memory.write32(stack + 0x18u, 0x30002000u);
        memory.write32(stack + 0x1Cu, stack + 0x40u);
        memory.write32(stack + 0x40u, 0xFFFFFFFFu);
        cpu.r[ESP] = stack + 0x10u;
        cpu.eip = thunk;
        if (!dispatch_com_method(cpu) || cpu.eip != 0x401004u ||
            cpu.r[EAX] != 0x80004002u || cpu.r[ESP] != stack + 0x20u ||
            memory.read32(stack + 0x40u) != 0u) { g_com_test_diagnostic = "QueryInterface"; return false; }

        // D3D9 adapter discovery reports one virtual adapter but no modes.
        memory.write32(stack + 0x20u, 0x40100Cu);
        memory.write32(stack + 0x24u, object);
        cpu.r[ESP] = stack + 0x20u;
        cpu.eip = thunk + 4u * 16u;
        if (!dispatch_com_method(cpu) || cpu.eip != 0x40100Cu ||
            cpu.r[EAX] != 1u || cpu.r[ESP] != stack + 0x28u) { g_com_test_diagnostic = "GetAdapterModeCount"; return false; }
        memory.write32(stack + 0x30u, 0x401010u);
        memory.write32(stack + 0x34u, object);
        memory.write32(stack + 0x38u, 0u); // adapter
        memory.write32(stack + 0x3Cu, 0u); // D3DFMT_UNKNOWN
        cpu.r[ESP] = stack + 0x30u;
        cpu.eip = thunk + 6u * 16u;
        if (!dispatch_com_method(cpu) || cpu.eip != 0x401010u ||
            cpu.r[EAX] != 0u || cpu.r[ESP] != stack + 0x40u) { g_com_test_diagnostic = "GetAdapterDisplayMode"; return false; }

        // CreateDevice must not leak a fake device while no graphics backend
        // is connected; it clears the output pointer and returns NOTAVAILABLE.
        memory.write32(stack + 0x40u, 0x401012u);
        memory.write32(stack + 0x44u, object);
        for (uint32_t i = 0; i < 5u; ++i) memory.write32(stack + 0x48u + i * 4u, 0u);
        memory.write32(stack + 0x5Cu, stack + 0x70u);
        memory.write32(stack + 0x70u, 0xFFFFFFFFu);
        cpu.r[ESP] = stack + 0x40u;
        cpu.eip = thunk + 16u * d3d9abi::kGuestComMethodStride;
        if (!dispatch_com_method(cpu) || cpu.eip != 0x401012u ||
            cpu.r[EAX] != 0x8876086Au || cpu.r[ESP] != stack + 0x60u ||
            memory.read32(stack + 0x70u) != 0u) { g_com_test_diagnostic = "CreateDevice sin presenter"; return false; }

        // With a live Vulkan presenter, CreateDevice exposes a real guest
        // COM device object and Clear forwards its ARGB value to the presenter.
        memory.write32(stack + 0x80u, 800u);  // BackBufferWidth
        memory.write32(stack + 0x84u, 600u);  // BackBufferHeight
        memory.write32(stack + 0xA0u, 1u);    // Windowed
        memory.write32(stack + 0x20u, 0x401020u);
        memory.write32(stack + 0x24u, factory_object);
        memory.write32(stack + 0x28u, 0u); // adapter
        memory.write32(stack + 0x2Cu, 1u); // HAL
        memory.write32(stack + 0x30u, 0u); // focus window
        memory.write32(stack + 0x34u, 0u); // behavior flags
        memory.write32(stack + 0x38u, stack + 0x80u);
        memory.write32(stack + 0x3Cu, stack + 0xF0u);
        memory.write32(stack + 0xF0u, 0u);
        d3d9vk::set_presenter_ready(true);
        cpu.r[ESP] = stack + 0x20u;
        cpu.eip = cpu.com_method_bindings[16].entry_address;
        if (!dispatch_com_method(cpu) || cpu.r[EAX] != 0u ||
            cpu.r[ESP] != stack + 0x40u) {
            d3d9vk::set_presenter_ready(false);
            g_com_test_diagnostic = "objeto device / slot Clear"; return false;
        }
        const uint32_t device_object = memory.read32(stack + 0xF0u);
        auto clear_binding = std::find_if(cpu.com_method_bindings.begin(),
            cpu.com_method_bindings.end(), [](const d3d9abi::GuestComMethodBinding& b) {
                return b.interface_id == d3d9abi::GuestComInterface::Direct3DDevice9 &&
                       b.slot == 43u;
            });
        if (!device_object || clear_binding == cpu.com_method_bindings.end()) {
            d3d9vk::set_presenter_ready(false);
            g_com_test_diagnostic = "Clear: rechazo depth"; return false;
        }
        // Exercise the device viewport ABI end-to-end: SetViewport must
        // preserve all six D3DVIEWPORT9 fields and GetViewport must return
        // the exact guest-visible values. Invalid dimensions must be rejected.
        auto viewport_binding = std::find_if(cpu.com_method_bindings.begin(),
            cpu.com_method_bindings.end(), [](const d3d9abi::GuestComMethodBinding& b) {
                return b.interface_id == d3d9abi::GuestComInterface::Direct3DDevice9 &&
                       b.slot == 47u;
            });
        auto get_viewport_binding = std::find_if(cpu.com_method_bindings.begin(),
            cpu.com_method_bindings.end(), [](const d3d9abi::GuestComMethodBinding& b) {
                return b.interface_id == d3d9abi::GuestComInterface::Direct3DDevice9 &&
                       b.slot == 48u;
            });
        if (viewport_binding == cpu.com_method_bindings.end() ||
            get_viewport_binding == cpu.com_method_bindings.end()) {
            d3d9vk::set_presenter_ready(false);
            g_com_test_diagnostic = "SetViewport/GetViewport bindings"; return false;
        }
        const uint32_t viewport_address = stack + 0xE0u;
        memory.write32(viewport_address + 0u, 10u);
        memory.write32(viewport_address + 4u, 20u);
        memory.write32(viewport_address + 8u, 640u);
        memory.write32(viewport_address + 12u, 480u);
        uint32_t min_z_bits = 0x3DCCCCCDu; // 0.1f
        uint32_t max_z_bits = 0x3F666666u; // 0.9f
        memory.write32(viewport_address + 16u, min_z_bits);
        memory.write32(viewport_address + 20u, max_z_bits);
        memory.write32(stack + 0x80u, 0x401021u);
        memory.write32(stack + 0x84u, device_object);
        memory.write32(stack + 0x88u, viewport_address);
        cpu.r[ESP] = stack + 0x80u;
        cpu.eip = viewport_binding->entry_address;
        const bool set_viewport_ok = dispatch_com_method(cpu) &&
            cpu.r[EAX] == 0u && cpu.r[ESP] == stack + 0x8Cu;
        memory.write32(stack + 0x80u, 0x401021u);
        memory.write32(stack + 0x84u, device_object);
        memory.write32(stack + 0x88u, viewport_address);
        cpu.r[ESP] = stack + 0x80u;
        cpu.eip = get_viewport_binding->entry_address;
        const bool get_viewport_ok = dispatch_com_method(cpu) &&
            cpu.r[EAX] == 0u && memory.read32(viewport_address + 0u) == 10u &&
            memory.read32(viewport_address + 4u) == 20u &&
            memory.read32(viewport_address + 8u) == 640u &&
            memory.read32(viewport_address + 12u) == 480u &&
            memory.read32(viewport_address + 16u) == min_z_bits &&
            memory.read32(viewport_address + 20u) == max_z_bits;
        memory.write32(viewport_address + 8u, 0u); // zero width is invalid
        memory.write32(stack + 0x80u, 0x401021u);
        memory.write32(stack + 0x84u, device_object);
        memory.write32(stack + 0x88u, viewport_address);
        cpu.r[ESP] = stack + 0x80u;
        cpu.eip = viewport_binding->entry_address;
        const bool rejects_invalid_viewport = dispatch_com_method(cpu) &&
            cpu.r[EAX] == 0x8876086Cu;
        // Invalid depth ranges and overflowing viewport bounds must also fail
        // without replacing the last valid viewport state.
        memory.write32(viewport_address + 0u, 10u);
        memory.write32(viewport_address + 4u, 20u);
        memory.write32(viewport_address + 8u, 640u);
        memory.write32(viewport_address + 12u, 480u);
        memory.write32(viewport_address + 16u, 0x3F000000u); // 0.5f
        memory.write32(viewport_address + 20u, 0x3E800000u); // 0.25f < minZ
        memory.write32(stack + 0x80u, 0x401021u);
        memory.write32(stack + 0x84u, device_object);
        memory.write32(stack + 0x88u, viewport_address);
        cpu.r[ESP] = stack + 0x80u;
        cpu.eip = viewport_binding->entry_address;
        const bool rejects_reversed_depth = dispatch_com_method(cpu) &&
            cpu.r[EAX] == 0x8876086Cu;
        memory.write32(viewport_address + 16u, min_z_bits);
        memory.write32(viewport_address + 20u, max_z_bits);
        memory.write32(viewport_address + 0u, 8190u);
        memory.write32(viewport_address + 4u, 0u);
        memory.write32(viewport_address + 8u, 4u); // x + width exceeds 8192
        memory.write32(viewport_address + 12u, 480u);
        memory.write32(stack + 0x80u, 0x401021u);
        memory.write32(stack + 0x84u, device_object);
        memory.write32(stack + 0x88u, viewport_address);
        cpu.r[ESP] = stack + 0x80u;
        cpu.eip = viewport_binding->entry_address;
        const bool rejects_overflow_bounds = dispatch_com_method(cpu) &&
            cpu.r[EAX] == 0x8876086Cu;
        memory.write32(stack + 0x80u, 0x401021u);
        memory.write32(stack + 0x84u, device_object);
        memory.write32(stack + 0x88u, viewport_address);
        cpu.r[ESP] = stack + 0x80u;
        cpu.eip = get_viewport_binding->entry_address;
        const bool preserves_valid_viewport = dispatch_com_method(cpu) &&
            cpu.r[EAX] == 0u && memory.read32(viewport_address + 0u) == 10u &&
            memory.read32(viewport_address + 4u) == 20u &&
            memory.read32(viewport_address + 8u) == 640u &&
            memory.read32(viewport_address + 12u) == 480u &&
            memory.read32(viewport_address + 16u) == min_z_bits &&
            memory.read32(viewport_address + 20u) == max_z_bits;
        if (!set_viewport_ok || !get_viewport_ok || !rejects_invalid_viewport ||
            !rejects_reversed_depth || !rejects_overflow_bounds ||
            !preserves_valid_viewport) {
            d3d9vk::set_presenter_ready(false);
            g_com_test_diagnostic = "SetViewport/GetViewport round trip"; return false;
        }

        // Create a vertex buffer, bind it, and verify GetStreamSource returns
        // the exact object/offset/stride while AddRef'ing the returned interface.
        auto create_vb_binding = std::find_if(cpu.com_method_bindings.begin(),
            cpu.com_method_bindings.end(), [](const d3d9abi::GuestComMethodBinding& b) {
                return b.interface_id == d3d9abi::GuestComInterface::Direct3DDevice9 && b.slot == 26u;
            });
        auto set_stream_binding = std::find_if(cpu.com_method_bindings.begin(),
            cpu.com_method_bindings.end(), [](const d3d9abi::GuestComMethodBinding& b) {
                return b.interface_id == d3d9abi::GuestComInterface::Direct3DDevice9 && b.slot == 100u;
            });
        auto get_stream_binding = std::find_if(cpu.com_method_bindings.begin(),
            cpu.com_method_bindings.end(), [](const d3d9abi::GuestComMethodBinding& b) {
                return b.interface_id == d3d9abi::GuestComInterface::Direct3DDevice9 && b.slot == 101u;
            });
        auto create_ib_binding = std::find_if(cpu.com_method_bindings.begin(),
            cpu.com_method_bindings.end(), [](const d3d9abi::GuestComMethodBinding& b) {
                return b.interface_id == d3d9abi::GuestComInterface::Direct3DDevice9 && b.slot == 27u;
            });
        auto set_indices_binding = std::find_if(cpu.com_method_bindings.begin(),
            cpu.com_method_bindings.end(), [](const d3d9abi::GuestComMethodBinding& b) {
                return b.interface_id == d3d9abi::GuestComInterface::Direct3DDevice9 && b.slot == 104u;
            });
        auto get_indices_binding = std::find_if(cpu.com_method_bindings.begin(),
            cpu.com_method_bindings.end(), [](const d3d9abi::GuestComMethodBinding& b) {
                return b.interface_id == d3d9abi::GuestComInterface::Direct3DDevice9 && b.slot == 105u;
            });
        if (create_vb_binding == cpu.com_method_bindings.end() ||
            set_stream_binding == cpu.com_method_bindings.end() ||
            get_stream_binding == cpu.com_method_bindings.end() ||
            create_ib_binding == cpu.com_method_bindings.end() ||
            set_indices_binding == cpu.com_method_bindings.end() ||
            get_indices_binding == cpu.com_method_bindings.end()) {
            d3d9vk::set_presenter_ready(false);
            g_com_test_diagnostic = "buffer getter bindings"; return false;
        }
        // Keep entry addresses, not vector iterators: creating each COM buffer
        // appends method bindings and may reallocate the vector.
        const uint32_t create_vb_entry=create_vb_binding->entry_address;
        const uint32_t set_stream_entry=set_stream_binding->entry_address;
        const uint32_t get_stream_entry=get_stream_binding->entry_address;
        const uint32_t create_ib_entry=create_ib_binding->entry_address;
        const uint32_t set_indices_entry=set_indices_binding->entry_address;
        const uint32_t get_indices_entry=get_indices_binding->entry_address;
        memory.write32(stack + 0x80u, 0x401023u);
        memory.write32(stack + 0x84u, device_object);
        memory.write32(stack + 0x88u, 96u);
        memory.write32(stack + 0x8Cu, 0u);
        memory.write32(stack + 0x90u, 0x42u); // XYZ | DIFFUSE
        memory.write32(stack + 0x94u, 0u);
        memory.write32(stack + 0x98u, stack + 0xB0u);
        memory.write32(stack + 0x9Cu, 0u);
        cpu.r[ESP] = stack + 0x80u;
        cpu.eip = create_vb_entry;
        const bool create_vb_ok = dispatch_com_method(cpu) && cpu.r[EAX] == 0u &&
            cpu.r[ESP] == stack + 0x9Cu && memory.read32(stack + 0xB0u) != 0u;
        const uint32_t vertex_buffer = memory.read32(stack + 0xB0u);
        memory.write32(stack + 0x80u, 0x401024u);
        memory.write32(stack + 0x84u, device_object);
        memory.write32(stack + 0x88u, 0u);
        memory.write32(stack + 0x8Cu, vertex_buffer);
        memory.write32(stack + 0x90u, 4u);
        memory.write32(stack + 0x94u, 16u);
        cpu.r[ESP] = stack + 0x80u;
        cpu.eip = set_stream_entry;
        const bool set_stream_ok = create_vb_ok && dispatch_com_method(cpu) &&
            cpu.r[EAX] == 0u && cpu.r[ESP] == stack + 0x98u;
        memory.write32(stack + 0x80u, 0x401025u);
        memory.write32(stack + 0x84u, device_object);
        memory.write32(stack + 0x88u, 0u);
        memory.write32(stack + 0x8Cu, stack + 0xB4u);
        memory.write32(stack + 0x90u, stack + 0xB8u);
        memory.write32(stack + 0x94u, stack + 0xBCu);
        cpu.r[ESP] = stack + 0x80u;
        cpu.eip = get_stream_entry;
        const bool get_stream_ok = set_stream_ok && dispatch_com_method(cpu) &&
            cpu.r[EAX] == 0u && memory.read32(stack + 0xB4u) == vertex_buffer &&
            memory.read32(stack + 0xB8u) == 4u && memory.read32(stack + 0xBCu) == 16u &&
            memory.read32(vertex_buffer + 4u) == 3u;

        // Repeat the round trip for the index-buffer binding.
        memory.write32(stack + 0x80u, 0x401026u);
        memory.write32(stack + 0x84u, device_object);
        memory.write32(stack + 0x88u, 64u);
        memory.write32(stack + 0x8Cu, 0u);
        memory.write32(stack + 0x90u, 101u); // D3DFMT_INDEX16
        memory.write32(stack + 0x94u, 0u);
        memory.write32(stack + 0x98u, stack + 0xB0u);
        memory.write32(stack + 0x9Cu, 0u);
        cpu.r[ESP] = stack + 0x80u;
        cpu.eip = create_ib_entry;
        const bool create_ib_ok = dispatch_com_method(cpu) && cpu.r[EAX] == 0u &&
            cpu.r[ESP] == stack + 0x9Cu && memory.read32(stack + 0xB0u) != 0u;
        const uint32_t index_buffer = memory.read32(stack + 0xB0u);
        memory.write32(stack + 0x80u, 0x401027u);
        memory.write32(stack + 0x84u, device_object);
        memory.write32(stack + 0x88u, index_buffer);
        cpu.r[ESP] = stack + 0x80u;
        cpu.eip = set_indices_entry;
        const bool set_indices_ok = create_ib_ok && dispatch_com_method(cpu) &&
            cpu.r[EAX] == 0u && cpu.r[ESP] == stack + 0x8Cu;
        memory.write32(stack + 0x80u, 0x401028u);
        memory.write32(stack + 0x84u, device_object);
        memory.write32(stack + 0x88u, stack + 0xB4u);
        cpu.r[ESP] = stack + 0x80u;
        cpu.eip = get_indices_entry;
        const bool get_indices_ok = set_indices_ok && dispatch_com_method(cpu) &&
            cpu.r[EAX] == 0u && memory.read32(stack + 0xB4u) == index_buffer &&
            memory.read32(index_buffer + 4u) == 3u;
        if (!get_stream_ok || !get_indices_ok) {
            d3d9vk::set_presenter_ready(false);
            g_com_test_diagnostic = "GetStreamSource/GetIndices round trip"; return false;
        }

        // Verify the device-held references are released on unbind and that
        // the final guest Release retires the backing resource.
        auto find_buffer_release = [&cpu](d3d9abi::GuestComInterface iid) {
            auto it = std::find_if(cpu.com_method_bindings.begin(), cpu.com_method_bindings.end(),
                [iid](const d3d9abi::GuestComMethodBinding& b) {
                    return b.interface_id == iid && b.slot == 2u;
                });
            return it == cpu.com_method_bindings.end() ? 0u : it->entry_address;
        };
        const uint32_t vb_release_entry=find_buffer_release(d3d9abi::GuestComInterface::Direct3DVertexBuffer9);
        const uint32_t ib_release_entry=find_buffer_release(d3d9abi::GuestComInterface::Direct3DIndexBuffer9);
        if(!vb_release_entry||!ib_release_entry){
            d3d9vk::set_presenter_ready(false);
            g_com_test_diagnostic = "buffer Release bindings"; return false;
        }
        memory.write32(stack + 0x80u, 0x401029u);
        memory.write32(stack + 0x84u, vertex_buffer);
        cpu.r[ESP]=stack+0x80u;cpu.eip=vb_release_entry;
        const bool release_vb_getter=dispatch_com_method(cpu)&&cpu.r[EAX]==2u;
        memory.write32(stack + 0x80u, 0x40102Au);
        memory.write32(stack + 0x84u, device_object);
        memory.write32(stack + 0x88u, 0u);
        memory.write32(stack + 0x8Cu, 0u);
        memory.write32(stack + 0x90u, 0u);
        memory.write32(stack + 0x94u, 0u);
        cpu.r[ESP]=stack+0x80u;cpu.eip=set_stream_entry;
        const bool unbind_vb=release_vb_getter&&dispatch_com_method(cpu)&&
            cpu.r[EAX]==0u&&memory.read32(vertex_buffer+4u)==1u;
        memory.write32(stack + 0x80u, 0x40102Bu);
        memory.write32(stack + 0x84u, vertex_buffer);
        cpu.r[ESP]=stack+0x80u;cpu.eip=vb_release_entry;
        const bool release_vb_owner=unbind_vb&&dispatch_com_method(cpu)&&
            cpu.r[EAX]==0u&&cpu.d3d9_buffers.count(vertex_buffer)==0u;

        memory.write32(stack + 0x80u, 0x40102Cu);
        memory.write32(stack + 0x84u, index_buffer);
        cpu.r[ESP]=stack+0x80u;cpu.eip=ib_release_entry;
        const bool release_ib_getter=dispatch_com_method(cpu)&&cpu.r[EAX]==2u;
        memory.write32(stack + 0x80u, 0x40102Du);
        memory.write32(stack + 0x84u, device_object);
        memory.write32(stack + 0x88u, 0u);
        cpu.r[ESP]=stack+0x80u;cpu.eip=set_indices_entry;
        const bool unbind_ib=release_ib_getter&&dispatch_com_method(cpu)&&
            cpu.r[EAX]==0u&&memory.read32(index_buffer+4u)==1u;
        memory.write32(stack + 0x80u, 0x40102Eu);
        memory.write32(stack + 0x84u, index_buffer);
        cpu.r[ESP]=stack+0x80u;cpu.eip=ib_release_entry;
        const bool release_ib_owner=unbind_ib&&dispatch_com_method(cpu)&&
            cpu.r[EAX]==0u&&cpu.d3d9_buffers.count(index_buffer)==0u;
        if(!release_vb_owner||!release_ib_owner){
            d3d9vk::set_presenter_ready(false);
            g_com_test_diagnostic = "D3D9 buffer reference lifetime"; return false;
        }

        memory.write32(stack + 0xC0u, 0x401022u);
        memory.write32(stack + 0xC4u, device_object);
        memory.write32(stack + 0xC8u, 0u); // rect count
        memory.write32(stack + 0xCCu, 0u); // rects
        memory.write32(stack + 0xD0u, 0x2u); // unsupported depth-only clear
        memory.write32(stack + 0xD4u, 0xFF336699u);
        memory.write32(stack + 0xD8u, 0x3F800000u); // z = 1.0f
        memory.write32(stack + 0xDCu, 0u);
        const uint32_t initial_clear = d3d9vk::current_clear();
        cpu.r[ESP] = stack + 0xC0u;
        cpu.eip = clear_binding->entry_address;
        const bool rejects_depth_clear = dispatch_com_method(cpu) &&
            cpu.r[EAX] == 0x8876086Cu &&
            d3d9vk::current_clear() == initial_clear;

        // Rectangular clears are rejected until Vulkan scissor/clear support exists.
        memory.write32(stack + 0xC8u, 1u);
        memory.write32(stack + 0xD0u, 0x1u);
        cpu.r[ESP] = stack + 0xC0u;
        cpu.eip = clear_binding->entry_address;
        const bool rejects_rect_clear = dispatch_com_method(cpu) &&
            cpu.r[EAX] == 0x8876086Cu &&
            d3d9vk::current_clear() == initial_clear;

        // Full-surface target clear is the supported path.
        memory.write32(stack + 0xC8u, 0u);
        cpu.r[ESP] = stack + 0xC0u;
        cpu.eip = clear_binding->entry_address;
        const bool clear_ok = dispatch_com_method(cpu) &&
            cpu.r[EAX] == 0u && d3d9vk::current_clear() == 0xFF336699u;
        d3d9vk::set_presenter_ready(false);
        if (!rejects_depth_clear || !rejects_rect_clear || !clear_ok) { g_com_test_diagnostic = "Clear: rechazo rectángulo"; return false; }

        // Release returns the remaining reference count and balances AddRef.
        memory.write32(stack + 0x50u, 0x401014u);
        memory.write32(stack + 0x54u, object);
        cpu.r[ESP] = stack + 0x50u;
        cpu.eip = thunk + 32u;
        if (!dispatch_com_method(cpu) || cpu.eip != 0x401014u ||
            cpu.r[EAX] != 1u || memory.read32(object + 4u) != 1u) { g_com_test_diagnostic = "Release AddRef balance"; return false; }
        memory.write32(stack + 0x60u, 0x401018u);
        memory.write32(stack + 0x64u, object);
        cpu.r[ESP] = stack + 0x60u;
        cpu.eip = thunk + 32u;
        if (!dispatch_com_method(cpu) || cpu.eip != 0x401018u ||
            cpu.r[EAX] != 0u || memory.read32(object + 4u) != 0u) {
            g_com_test_diagnostic = "Release final";
            return false;
        }
        g_com_test_diagnostic = "OK";
        return true;
    } catch (...) {
        g_com_test_diagnostic = "Release primera referencia"; return false;
    }
}

static uint32_t run(Cpu&c,uint32_t limit){uint32_t n=0;while(!c.halted){if(++n>limit)throw std::runtime_error("Límite de instrucciones alcanzado");if(dispatch_com_method(c))continue;if(dispatch_api(c))continue;uint8_t op=f8(c);bool repeat=false,repeat_equal=false;uint8_t mandatory_prefix=0;c.segment_override=0;while(op==0xF2||op==0xF3||op==0x64||op==0x65||op==0x66){if(op==0x64)c.segment_override=c.fs_base;else if(op==0x65)c.segment_override=c.gs_base;else if(op==0x66)mandatory_prefix=0x66;else{repeat=true;repeat_equal=(op==0xF3);mandatory_prefix=op;}op=f8(c);}
if(op==0xFC)c.df=false;
else if(op==0xFD)c.df=true;
else if(op==0xA4||op==0xA5||op==0xAA||op==0xAB||op==0xAC||op==0xAD||op==0xA6||op==0xA7||op==0xAE||op==0xAF){bool wide=(op&1)!=0;uint32_t width=wide?4u:1u;uint32_t iterations=repeat?c.r[ECX]:1u;if(iterations>limit-n)throw std::runtime_error("REP excede el presupuesto de instrucciones");for(uint32_t k=0;k<iterations;k++){uint32_t lhs=0,rhs=0;if(op==0xA4||op==0xA5){if(width==1){uint8_t v=c.guest?c.guest->read8(c.r[ESI]):(c.r[ESI]<c.mem.size()?c.mem[c.r[ESI]]:throw std::runtime_error("MOVS lectura fuera de memoria"));if(c.guest)c.guest->write8(c.r[EDI],v);else{if(c.r[EDI]>=c.mem.size())throw std::runtime_error("MOVS escritura fuera de memoria");c.mem[c.r[EDI]]=v;}}else write_cpu32(c,c.r[EDI],read_cpu32(c,c.r[ESI]));}else if(op==0xAA||op==0xAB){if(width==1){uint8_t v=getreg8(c,0);if(c.guest)c.guest->write8(c.r[EDI],v);else{if(c.r[EDI]>=c.mem.size())throw std::runtime_error("STOS escritura fuera de memoria");c.mem[c.r[EDI]]=v;}}else write_cpu32(c,c.r[EDI],c.r[EAX]);}else if(op==0xAC||op==0xAD){if(width==1){uint8_t v=c.guest?c.guest->read8(c.r[ESI]):(c.r[ESI]<c.mem.size()?c.mem[c.r[ESI]]:throw std::runtime_error("LODS lectura fuera de memoria"));setreg8(c,0,v);}else c.r[EAX]=read_cpu32(c,c.r[ESI]);}else if(op==0xA6||op==0xA7){if(width==1){lhs=c.guest?c.guest->read8(c.r[ESI]):(c.r[ESI]<c.mem.size()?c.mem[c.r[ESI]]:throw std::runtime_error("CMPS lectura fuera de memoria"));rhs=(op==0xA6)?(c.guest?c.guest->read8(c.r[EDI]):(c.r[EDI]<c.mem.size()?c.mem[c.r[EDI]]:throw std::runtime_error("CMPS lectura fuera de memoria"))):getreg8(c,0);}else{lhs=read_cpu32(c,c.r[ESI]);rhs=op==0xA7?read_cpu32(c,c.r[EDI]):c.r[EAX];}subflags(c,lhs,rhs,lhs-rhs);}if(op==0xAE||op==0xAF){if(width==1){lhs=getreg8(c,0);rhs=c.guest?c.guest->read8(c.r[EDI]):(c.r[EDI]<c.mem.size()?c.mem[c.r[EDI]]:throw std::runtime_error("SCAS lectura fuera de memoria"));}else{lhs=c.r[EAX];rhs=read_cpu32(c,c.r[EDI]);}subflags(c,lhs,rhs,lhs-rhs);}if(op==0xA4||op==0xA5||op==0xAC||op==0xAD||op==0xA6||op==0xA7)c.r[ESI]+=c.df?uint32_t(0-width):width;if(op==0xA4||op==0xA5||op==0xAA||op==0xAB||op==0xA6||op==0xA7||op==0xAE||op==0xAF)c.r[EDI]+=c.df?uint32_t(0-width):width;if(repeat){--c.r[ECX];if((op==0xA6||op==0xA7||op==0xAE||op==0xAF)&&((repeat_equal&&!c.zf)||(!repeat_equal&&c.zf)))break;}if(k+1<iterations&&repeat)++n;} }
else if(op>=0xB8&&op<=0xBF)c.r[op-0xB8]=f32(c);
else if(op>=0xB0&&op<=0xB7)setreg8(c,op-0xB0,f8(c));
else if(op>=0x40&&op<=0x47){uint8_t i=op-0x40;uint32_t old=c.r[i],v=old+1;bool carry=c.cf;c.r[i]=v;addflags(c,old,1,v);c.cf=carry;}
else if(op>=0x48&&op<=0x4F){uint8_t i=op-0x48;uint32_t old=c.r[i],v=old-1;bool carry=c.cf;c.r[i]=v;subflags(c,old,1,v);c.cf=carry;}
else if(op==0x8D){uint8_t m=f8(c);if((m>>6)==3)throw std::runtime_error("LEA requiere operando de memoria");Opnd o=decode(c,m,false);c.r[(m>>3)&7]=o.addr;}
else if(op==0x85){uint8_t m=f8(c),reg=(m>>3)&7;Opnd o=decode(c,m);logicflags(c,getv(c,o)&c.r[reg]);}
else if(op==0x00||op==0x02||op==0x08||op==0x0A||op==0x10||op==0x12||op==0x18||op==0x1A||op==0x20||op==0x22||op==0x28||op==0x2A||op==0x30||op==0x32||op==0x38||op==0x3A){uint8_t m=f8(c),reg=(m>>3)&7;Opnd rm=decode(c,m,true,1);bool to_reg=(op&2)!=0;uint8_t left=to_reg?getreg8(c,reg):read8_cpu(c,rm);uint8_t right=to_reg?read8_cpu(c,rm):getreg8(c,reg);uint8_t family=op&0xF8,v=left;if(family==0x00)v=add8(c,left,right);else if(family==0x10)v=add8(c,left,right,true);else if(family==0x28)v=sub8(c,left,right);else if(family==0x18)v=sub8(c,left,right,true);else if(family==0x38){(void)sub8(c,left,right);continue;}else if(family==0x08){v=left|right;logicflags8(c,v);}else if(family==0x20){v=left&right;logicflags8(c,v);}else if(family==0x30){v=left^right;logicflags8(c,v);}if(to_reg)setreg8(c,reg,v);else write8_cpu(c,rm,v);}
else if(op==0x80){uint8_t m=f8(c),g=(m>>3)&7;Opnd o=decode(c,m,true,1);uint8_t a=read8_cpu(c,o),imm=f8(c),v=a;if(g==0)v=add8(c,a,imm);else if(g==1){v=a|imm;logicflags8(c,v);}else if(g==2)v=add8(c,a,imm,true);else if(g==3)v=sub8(c,a,imm,true);else if(g==4){v=a&imm;logicflags8(c,v);}else if(g==5)v=sub8(c,a,imm);else if(g==6){v=a^imm;logicflags8(c,v);}else{(void)sub8(c,a,imm);continue;}write8_cpu(c,o,v);}
else if(op==0x04||op==0x0C||op==0x14||op==0x1C||op==0x24||op==0x2C||op==0x34||op==0x3C){uint8_t a=getreg8(c,0),imm=f8(c),v=a;if(op==0x04)v=add8(c,a,imm);else if(op==0x14)v=add8(c,a,imm,true);else if(op==0x2C)v=sub8(c,a,imm);else if(op==0x1C)v=sub8(c,a,imm,true);else if(op==0x3C){(void)sub8(c,a,imm);continue;}else if(op==0x0C){v=a|imm;logicflags8(c,v);}else if(op==0x24){v=a&imm;logicflags8(c,v);}else if(op==0x34){v=a^imm;logicflags8(c,v);}setreg8(c,0,v);}

else if(op==0x87){uint8_t m=f8(c),reg=(m>>3)&7;Opnd o=decode(c,m);uint32_t v=getv(c,o);setv(c,o,c.r[reg]);c.r[reg]=v;}
else if(op==0x05){uint32_t a=c.r[EAX],b=f32(c),v=a+b;c.r[EAX]=v;addflags(c,a,b,v);}
else if(op==0x15){uint32_t b=f32(c);c.r[EAX]=adc(c,c.r[EAX],b);}
else if(op==0x1D){uint32_t b=f32(c);c.r[EAX]=sbb(c,c.r[EAX],b);}
else if(op==0x2D){uint32_t a=c.r[EAX],b=f32(c),v=a-b;c.r[EAX]=v;subflags(c,a,b,v);}
else if(op==0x3D){uint32_t a=c.r[EAX],b=f32(c);subflags(c,a,b,a-b);}
else if(op>=0x50&&op<=0x57)push(c,c.r[op-0x50]);
else if(op>=0x58&&op<=0x5F)c.r[op-0x58]=pop(c);
else if(op==0xE8){int32_t d=static_cast<int32_t>(f32(c));push(c,c.eip);c.eip=uint32_t(int64_t(c.eip)+d);}
else if(op==0xFF){uint8_t m=f8(c),g=(m>>3)&7;Opnd o=decode(c,m);uint32_t value=getv(c,o);if(g==2){push(c,c.eip);c.eip=value;}else if(g==4)c.eip=value;else if(g==6)push(c,value);else throw std::runtime_error("Grupo FF no compatible");}
else if(op==0xC3)c.eip=pop(c);
else if(op==0xC2){uint16_t extra=uint16_t(f8(c));extra|=uint16_t(f8(c))<<8;c.eip=pop(c);if(extra>UINT32_MAX-c.r[ESP])throw std::runtime_error("Ajuste RET desbordado");c.r[ESP]+=extra;if(c.guest&&(c.r[ESP]<c.stack_low||c.r[ESP]>c.stack_high))throw std::runtime_error("RET fuera de pila huésped");}
else if(op==0x60){uint32_t original=c.r[ESP];push(c,c.r[EAX]);push(c,c.r[ECX]);push(c,c.r[EDX]);push(c,c.r[EBX]);push(c,original);push(c,c.r[EBP]);push(c,c.r[ESI]);push(c,c.r[EDI]);}
else if(op==0x61){c.r[EDI]=pop(c);c.r[ESI]=pop(c);c.r[EBP]=pop(c);(void)pop(c);c.r[EBX]=pop(c);c.r[EDX]=pop(c);c.r[ECX]=pop(c);c.r[EAX]=pop(c);}
else if(op==0xC9){c.r[ESP]=c.r[EBP];c.r[EBP]=pop(c);}
else if(op==0xA1)c.r[EAX]=read_cpu32(c,f32(c));
else if(op==0xA3){uint32_t a=f32(c);write_cpu32(c,a,c.r[EAX]);}
else if(op==0xA0){uint32_t a=f32(c);setreg8(c,0,c.guest?c.guest->read8(a):c.mem.at(a));}
else if(op==0xA2){uint32_t a=f32(c);if(c.guest)c.guest->write8(a,getreg8(c,0));else{if(a>=c.mem.size())throw std::runtime_error("Escritura byte fuera de memoria");c.mem[a]=getreg8(c,0);}}
else if(op==0x88||op==0x8A){uint8_t m=f8(c),reg=(m>>3)&7;Opnd rm=decode(c,m,true,1);if(op==0x88){uint8_t v=getreg8(c,reg);if(rm.reg)setreg8(c,rm.index,v);else if(c.guest)c.guest->write8(rm.addr,v);else{if(rm.addr>=c.mem.size())throw std::runtime_error("Escritura byte fuera de memoria");c.mem[rm.addr]=v;}}else{uint8_t v;if(rm.reg)v=getreg8(c,rm.index);else v=c.guest?c.guest->read8(rm.addr):(rm.addr<c.mem.size()?c.mem[rm.addr]:throw std::runtime_error("Lectura byte fuera de memoria"));setreg8(c,reg,v);}}
else if(op==0xC6){uint8_t m=f8(c);if(((m>>3)&7)!=0)throw std::runtime_error("Grupo C6 no compatible");Opnd o=decode(c,m,true,1);uint8_t v=f8(c);if(o.reg)setreg8(c,o.index,v);else if(c.guest)c.guest->write8(o.addr,v);else{if(o.addr>=c.mem.size())throw std::runtime_error("Escritura byte fuera de memoria");c.mem[o.addr]=v;}}
else if(op==0x89||op==0x8B||op==0x01||op==0x03||op==0x21||op==0x23||op==0x09||op==0x0B||op==0x31||op==0x33||op==0x39||op==0x3B||op==0x11||op==0x13||op==0x19||op==0x1B){uint8_t m=f8(c),reg=(m>>3)&7;Opnd rm=decode(c,m);uint32_t a=getv(c,rm),b=c.r[reg],v=0;switch(op){case 0x89:setv(c,rm,b);break;case 0x8B:c.r[reg]=a;break;case 0x11:v=adc(c,a,b);setv(c,rm,v);break;case 0x13:v=adc(c,b,a);c.r[reg]=v;break;case 0x19:v=sbb(c,a,b);setv(c,rm,v);break;case 0x1B:v=sbb(c,b,a);c.r[reg]=v;break;case 0x01:v=a+b;setv(c,rm,v);addflags(c,a,b,v);break;case 0x03:v=b+a;c.r[reg]=v;addflags(c,b,a,v);break;case 0x21:v=a&b;setv(c,rm,v);logicflags(c,v);break;case 0x23:v=b&a;c.r[reg]=v;logicflags(c,v);break;case 0x09:v=a|b;setv(c,rm,v);logicflags(c,v);break;case 0x0B:v=b|a;c.r[reg]=v;logicflags(c,v);break;case 0x31:v=a^b;setv(c,rm,v);logicflags(c,v);break;case 0x33:v=b^a;c.r[reg]=v;logicflags(c,v);break;case 0x39:subflags(c,a,b,a-b);break;case 0x3B:subflags(c,b,a,b-a);break;}}
else if(op==0xC1||op==0xD1||op==0xD3){uint8_t m=f8(c),g=(m>>3)&7;Opnd o=decode(c,m);uint32_t value=getv(c,o);uint32_t count=op==0xD1?1u:(op==0xD3?(c.r[ECX]&0xFFu):f8(c));count&=31u;if(count){uint32_t result=value;bool carry=false;if(g==4||g==6){carry=((value>>(32-count))&1u)!=0;result=value<<count;}else if(g==5){carry=((value>>(count-1))&1u)!=0;result=value>>count;}else if(g==7){carry=((value>>(count-1))&1u)!=0;result=uint32_t(static_cast<int32_t>(value)>>count);}else throw std::runtime_error("Desplazamiento no compatible");setv(c,o,result);c.cf=carry;c.zf=result==0;c.sf=(result>>31)!=0;c.pf=even_parity(uint8_t(result));if(count==1){if(g==4||g==6)c.of=((result>>31)!=0)^carry;else if(g==5)c.of=(value>>31)!=0;else c.of=false;}}}
else if(op==0x68)push(c,f32(c));
else if(op==0x6A)push(c,static_cast<uint32_t>(static_cast<int32_t>(static_cast<int8_t>(f8(c)))));
else if(op==0x69||op==0x6B){uint8_t m=f8(c),reg=(m>>3)&7;Opnd o=decode(c,m);int32_t imm=op==0x69?static_cast<int32_t>(f32(c)):static_cast<int32_t>(static_cast<int8_t>(f8(c)));int64_t product=int64_t(static_cast<int32_t>(getv(c,o)))*int64_t(imm);uint32_t low=uint32_t(uint64_t(product));c.r[reg]=low;bool overflow=product!=int64_t(static_cast<int32_t>(low));c.cf=c.of=overflow;}
 else if(op==0xF7){uint8_t m=f8(c),g=(m>>3)&7;Opnd o=decode(c,m);uint32_t v=getv(c,o);if(g==0){uint32_t imm=f32(c);logicflags(c,v&imm);}else if(g==2){setv(c,o,~v);}else if(g==3){uint32_t result=0u-v;subflags(c,0u,v,result);setv(c,o,result);}else if(g==4){uint64_t p=uint64_t(c.r[EAX])*v;c.r[EAX]=uint32_t(p);c.r[EDX]=uint32_t(p>>32);c.cf=c.of=c.r[EDX]!=0;}else if(g==5){int64_t p=int64_t(static_cast<int32_t>(c.r[EAX]))*int64_t(static_cast<int32_t>(v));uint64_t bits=static_cast<uint64_t>(p);c.r[EAX]=uint32_t(bits);c.r[EDX]=uint32_t(bits>>32);bool overflow=p!=int64_t(static_cast<int32_t>(uint32_t(p)));c.cf=c.of=overflow;}else if(g==6){if(v==0)throw std::runtime_error("DIV por cero");uint64_t dividend=(uint64_t(c.r[EDX])<<32)|c.r[EAX];uint64_t q=dividend/v;if(q>UINT32_MAX)throw std::runtime_error("Desbordamiento DIV");c.r[EAX]=uint32_t(q);c.r[EDX]=uint32_t(dividend%v);}else if(g==7){int32_t divisor=static_cast<int32_t>(v);if(divisor==0)throw std::runtime_error("IDIV por cero");int64_t dividend=int64_t(static_cast<int32_t>(c.r[EDX]))*4294967296LL+int64_t(c.r[EAX]);if(dividend==INT64_MIN&&divisor==-1)throw std::runtime_error("Desbordamiento IDIV");int64_t q=dividend/divisor,rem=dividend%divisor;if(q<INT32_MIN||q>INT32_MAX)throw std::runtime_error("Desbordamiento IDIV");c.r[EAX]=uint32_t(static_cast<int32_t>(q));c.r[EDX]=uint32_t(static_cast<int32_t>(rem));}else throw std::runtime_error("Grupo F7 no compatible");}
else if(op==0xC7){uint8_t m=f8(c);if(((m>>3)&7)!=0)throw std::runtime_error("Grupo C7 no compatible");Opnd o=decode(c,m);setv(c,o,f32(c));}
else if(op==0x81||op==0x83){uint8_t m=f8(c),g=(m>>3)&7;Opnd o=decode(c,m);uint32_t a=getv(c,o),imm=op==0x81?f32(c):static_cast<uint32_t>(static_cast<int32_t>(static_cast<int8_t>(f8(c)))),v=a;if(g==0){v=a+imm;setv(c,o,v);addflags(c,a,imm,v);}else if(g==1){v=a|imm;setv(c,o,v);logicflags(c,v);}else if(g==2){v=adc(c,a,imm);setv(c,o,v);}else if(g==3){v=sbb(c,a,imm);setv(c,o,v);}else if(g==4){v=a&imm;setv(c,o,v);logicflags(c,v);}else if(g==5){v=a-imm;setv(c,o,v);subflags(c,a,imm,v);}else if(g==6){v=a^imm;setv(c,o,v);logicflags(c,v);}else if(g==7){subflags(c,a,imm,a-imm);continue;}else throw std::runtime_error("Operación inmediata no compatible");}
else if(op==0x0F){uint8_t op2=f8(c);if(op2>=0x80&&op2<=0x8F){int32_t d=static_cast<int32_t>(f32(c));if(condition(c,op2&15))c.eip=uint32_t(int64_t(c.eip)+d);}else if(op2==0xA2){uint32_t leaf=c.r[EAX];if(leaf==0){c.r[EAX]=1;c.r[EBX]=0x756E6547u;c.r[EDX]=0x49656E69u;c.r[ECX]=0x6C65746Eu;}else if(leaf==1){c.r[EAX]=0x00000663u;c.r[EBX]=0;c.r[ECX]=0;c.r[EDX]=0x07008101u;}else{c.r[EAX]=0;c.r[EBX]=0;c.r[ECX]=0;c.r[EDX]=0;}}
else if(op2==0xAE){uint8_t m=f8(c);uint8_t group=(m>>3u)&7u;if((m>>6u)==3u||(group!=0u&&group!=1u))throw std::runtime_error("FXSAVE/FXRSTOR: forma ModRM no compatible");Opnd o=decode(c,m,false);if((o.addr&15u)!=0u)throw std::runtime_error("FXSAVE/FXRSTOR: dirección sin alinear a 16 bytes");uint8_t area[512]{};if(group==0u){area[0]=uint8_t(c.x87_control);area[1]=uint8_t(c.x87_control>>8u);area[2]=uint8_t(c.x87_status);area[3]=uint8_t(c.x87_status>>8u);area[4]=c.x87_tag;uint32_t mx=c.mxcsr&0x0000FFBFu;std::memcpy(area+24,&mx,4);for(unsigned i=0;i<8;i++){double value=x87_st(c,i);std::memcpy(area+32+i*16u,&value,8);}for(unsigned i=0;i<8;i++)std::memcpy(area+160+i*16u,c.xmm[i],16);write_guest_bytes(c,o.addr,area,512);}else{read_guest_bytes(c,o.addr,area,512);c.x87_control=uint16_t(area[0])|(uint16_t(area[1])<<8u);c.x87_status=uint16_t(area[2])|(uint16_t(area[3])<<8u);c.x87_top=uint8_t((c.x87_status>>11u)&7u);c.x87_tag=area[4];uint32_t mx=0;std::memcpy(&mx,area+24,4);c.mxcsr=mx&0x0000FFBFu;for(unsigned i=0;i<8;i++){double value=0;std::memcpy(&value,area+32+i*16u,8);x87_set(c,i,value);}c.x87_tag=area[4];for(unsigned i=0;i<8;i++)std::memcpy(c.xmm[i],area+160+i*16u,16);}}
else if(op2==0x10||op2==0x11||op2==0x14||op2==0x15||op2==0x28||op2==0x29||op2==0x51||op2==0x54||op2==0x55||op2==0x56||op2==0x57||op2==0x58||op2==0x59||op2==0x5C||op2==0x5D||op2==0x5E||op2==0x5F||op2==0xC2||op2==0xC6){
 uint8_t m=f8(c),dst=(m>>3u)&7u,src[16]{};
 const bool move_load=(op2==0x10||op2==0x28),move_store=(op2==0x11||op2==0x29);
 const bool aligned=(op2==0x28||op2==0x29);
 const bool scalar=(mandatory_prefix==0xF2||mandatory_prefix==0xF3);
 const uint8_t width=scalar?(mandatory_prefix==0xF2?8u:4u):16u;
 if(op2==0x51){
  const bool packed_double=mandatory_prefix==0x66,scalar_double=mandatory_prefix==0xF2,scalar_single=mandatory_prefix==0xF3;
  sse_load_operand(c,m,dst,src,(scalar_double?8u:scalar_single?4u:16u));
  if(scalar_double){double a;std::memcpy(&a,src,8);a=std::sqrt(a);std::memcpy(c.xmm[dst],&a,8);}
  else if(scalar_single){float a;std::memcpy(&a,src,4);a=std::sqrt(a);std::memcpy(c.xmm[dst],&a,4);}
  else if(packed_double){for(unsigned i=0;i<2;i++){double a;std::memcpy(&a,src+i*8u,8);a=std::sqrt(a);std::memcpy(c.xmm[dst]+i*8u,&a,8);}}
  else {for(unsigned i=0;i<4;i++){float a;std::memcpy(&a,src+i*4u,4);a=std::sqrt(a);std::memcpy(c.xmm[dst]+i*4u,&a,4);}}
 }else if(op2==0x54||op2==0x55||op2==0x56){
  if(mandatory_prefix!=0u&&mandatory_prefix!=0x66)throw std::runtime_error("SSE lógica: prefijo no compatible");
  sse_load_operand(c,m,dst,src,16u);
  for(unsigned i=0;i<16;i++){if(op2==0x54)c.xmm[dst][i]&=src[i];else if(op2==0x55)c.xmm[dst][i]=uint8_t((~c.xmm[dst][i])&src[i]);else c.xmm[dst][i]|=src[i];}
 }else if(op2==0xC2){
  const uint8_t predicate=f8(c)&7u;
  const bool pd=mandatory_prefix==0x66,sd=mandatory_prefix==0xF2,ss=mandatory_prefix==0xF3;
  const unsigned laneBytes=(pd||sd)?8u:4u;
  const unsigned lanes=(sd||ss)?1u:16u/laneBytes;
  sse_load_operand(c,m,dst,src,(sd||ss)?laneBytes:16u);
  for(unsigned i=0;i<lanes;i++){
   bool unordered=false,less=false,equal=false;
   if(laneBytes==8u){double a,b;std::memcpy(&a,c.xmm[dst]+i*8u,8);std::memcpy(&b,src+i*8u,8);unordered=std::isnan(a)||std::isnan(b);less=a<b;equal=a==b;}
   else{float a,b;std::memcpy(&a,c.xmm[dst]+i*4u,4);std::memcpy(&b,src+i*4u,4);unordered=std::isnan(a)||std::isnan(b);less=a<b;equal=a==b;}
   bool result=false;switch(predicate){case 0:result=!unordered&&less;break;case 1:result=!unordered&&equal;break;case 2:result=!unordered&&(less||equal);break;case 3:result=unordered;break;case 4:result=unordered||less;break;case 5:result=unordered||!equal;break;case 6:result=unordered||!(less||equal);break;case 7:result=!unordered;break;}
   if(laneBytes==8u){uint64_t mask=result?UINT64_MAX:0;std::memcpy(c.xmm[dst]+i*8u,&mask,8);}else{uint32_t mask=result?UINT32_MAX:0;std::memcpy(c.xmm[dst]+i*4u,&mask,4);}
  }
 }else if(op2==0x5D||op2==0x5F){
  const bool pd=mandatory_prefix==0x66,sd=mandatory_prefix==0xF2,ss=mandatory_prefix==0xF3;
  if(mandatory_prefix!=0u&&!pd&&!sd&&!ss)throw std::runtime_error("MIN/MAX: prefijo no compatible");
  const unsigned laneBytes=(pd||sd)?8u:4u;
  const unsigned lanes=(sd||ss)?1u:16u/laneBytes;
  sse_load_operand(c,m,dst,src,(sd||ss)?laneBytes:16u);
  for(unsigned i=0;i<lanes;i++){
   bool takeSource=false;
   if(laneBytes==8u){double a,b;std::memcpy(&a,c.xmm[dst]+i*8u,8);std::memcpy(&b,src+i*8u,8);takeSource=std::isnan(a)||std::isnan(b)||a==b||(op2==0x5D?b<a:b>a);if(takeSource)std::memcpy(c.xmm[dst]+i*8u,&b,8);}
   else{float a,b;std::memcpy(&a,c.xmm[dst]+i*4u,4);std::memcpy(&b,src+i*4u,4);takeSource=std::isnan(a)||std::isnan(b)||a==b||(op2==0x5D?b<a:b>a);if(takeSource)std::memcpy(c.xmm[dst]+i*4u,&b,4);}
  }
 }else if(op2==0xC6){
  const uint8_t imm=f8(c);const bool pd=mandatory_prefix==0x66;uint8_t old[16];std::memcpy(old,c.xmm[dst],16);sse_load_operand(c,m,dst,src,16u);
  uint8_t result[16];
  if(pd){std::memcpy(result,old+(imm&1u)*8u,8);std::memcpy(result+8,src+((imm>>1u)&1u)*8u,8);}
  else {for(unsigned i=0;i<2;i++){std::memcpy(result+i*4u,old+((imm>>(i*2u))&3u)*4u,4);std::memcpy(result+8u+i*4u,src+((imm>>(4u+i*2u))&3u)*4u,4);}}
  std::memcpy(c.xmm[dst],result,16);
 }else if(op2==0x14||op2==0x15){
  if(mandatory_prefix!=0u&&mandatory_prefix!=0x66)throw std::runtime_error("UNPCK: prefijo no compatible");
  uint8_t old[16];std::memcpy(old,c.xmm[dst],16);sse_load_operand(c,m,dst,src,16u);
  if(mandatory_prefix==0x66){const unsigned lane=op2==0x14?0u:1u;std::memcpy(c.xmm[dst],old+lane*8u,8);std::memcpy(c.xmm[dst]+8,src+lane*8u,8);}
  else {const unsigned lane=op2==0x14?0u:2u;for(unsigned i=0;i<2;i++){std::memcpy(c.xmm[dst]+i*8u,old+(lane+i)*4u,4);std::memcpy(c.xmm[dst]+i*8u+4u,src+(lane+i)*4u,4);}}
 }else if(move_load){
  if((m>>6u)==3u){if(scalar)std::memcpy(c.xmm[dst],c.xmm[m&7u],width);else std::memcpy(c.xmm[dst],c.xmm[m&7u],16);}
  else {Opnd mem=decode(c,m,false);if(aligned&&(mem.addr&15u)!=0u)throw std::runtime_error("SSE: acceso MOVAPS desalineado");read_guest_bytes(c,mem.addr,src,width);if(scalar){std::memset(c.xmm[dst],0,16);std::memcpy(c.xmm[dst],src,width);}else std::memcpy(c.xmm[dst],src,16);}
 }else if(move_store){
  if((m>>6u)==3u){if(scalar)std::memcpy(c.xmm[m&7u],c.xmm[dst],width);else std::memcpy(c.xmm[m&7u],c.xmm[dst],16);}
  else {Opnd mem=decode(c,m,false);if(aligned&&(mem.addr&15u)!=0u)throw std::runtime_error("SSE: acceso MOVAPS desalineado");write_guest_bytes(c,mem.addr,c.xmm[dst],width);}
 }else{
  sse_load_operand(c,m,dst,src,width);
  if(op2==0x57){for(unsigned i=0;i<16;i++)c.xmm[dst][i]^=src[i];}
  else if(mandatory_prefix==0x66){
   for(unsigned i=0;i<2;i++){double a,b,v;std::memcpy(&a,c.xmm[dst]+i*8,8);std::memcpy(&b,src+i*8,8);if(op2==0x58)v=a+b;else if(op2==0x59)v=a*b;else if(op2==0x5C)v=a-b;else v=a/b;std::memcpy(c.xmm[dst]+i*8,&v,8);}
  }else{
   const unsigned lanes=scalar?1u:4u;
   for(unsigned i=0;i<lanes;i++){float a,b,v;std::memcpy(&a,c.xmm[dst]+i*4,4);std::memcpy(&b,src+i*4,4);if(op2==0x58)v=a+b;else if(op2==0x59)v=a*b;else if(op2==0x5C)v=a-b;else v=a/b;std::memcpy(c.xmm[dst]+i*4,&v,4);}
  }
 }
 }
 else if(op2==0x6E||op2==0x7E){
 if(mandatory_prefix!=0x66)throw std::runtime_error("MOVD SSE2 requiere prefijo 66");
 uint8_t m=f8(c),xmmreg=(m>>3u)&7u;Opnd rm=decode(c,m,false);
 if(op2==0x6E){uint32_t value=rm.reg?c.r[rm.index]:read_cpu32(c,rm.addr);std::memset(c.xmm[xmmreg],0,16);std::memcpy(c.xmm[xmmreg],&value,4);}
 else{uint32_t value=0;std::memcpy(&value,c.xmm[xmmreg],4);if(rm.reg)c.r[rm.index]=value;else write_cpu32(c,rm.addr,value);}
}
else if(op2==0x6F||op2==0x7F){
 const bool aligned=mandatory_prefix==0x66,unaligned=mandatory_prefix==0xF3;
 if(!aligned&&!unaligned)throw std::runtime_error("MOVDQA/MOVDQU requiere prefijo 66/F3");
 uint8_t m=f8(c),xmmreg=(m>>3u)&7u;const bool load=op2==0x6F;
 if((m>>6u)==3u){if(load)std::memcpy(c.xmm[xmmreg],c.xmm[m&7u],16);else std::memcpy(c.xmm[m&7u],c.xmm[xmmreg],16);}
 else{Opnd rm=decode(c,m,false);if(aligned&&(rm.addr&15u)!=0u)throw std::runtime_error("SSE2: acceso MOVDQA desalineado");if(load)read_guest_bytes(c,rm.addr,c.xmm[xmmreg],16);else write_guest_bytes(c,rm.addr,c.xmm[xmmreg],16);}
}
else if(op2>=0xC8&&op2<=0xCF){uint8_t reg=op2-0xC8;uint32_t v=c.r[reg];c.r[reg]=(v>>24)|((v>>8)&0x0000FF00u)|((v<<8)&0x00FF0000u)|(v<<24);}
else if(op2==0xBC||op2==0xBD){uint8_t m=f8(c),reg=(m>>3)&7;Opnd rm=decode(c,m);uint32_t v=getv(c,rm);if(v==0)c.zf=true;else{uint32_t bit=0;if(op2==0xBC){while(((v>>bit)&1u)==0)++bit;}else{bit=31;while(((v>>bit)&1u)==0)--bit;}c.r[reg]=bit;c.zf=false;}}
else if(op2==0xC0||op2==0xC1){uint8_t m=f8(c),reg=(m>>3)&7;bool byte=(op2==0xC0);Opnd rm=decode(c,m,true,byte?1:4);if(byte){uint8_t dst=read8_cpu(c,rm),src=getreg8(c,reg),sum=add8(c,dst,src);write8_cpu(c,rm,sum);setreg8(c,reg,dst);}else{uint32_t dst=getv(c,rm),src=c.r[reg],sum=dst+src;addflags(c,dst,src,sum);setv(c,rm,sum);c.r[reg]=dst;}}
else if(op2==0xB0||op2==0xB1){uint8_t m=f8(c),reg=(m>>3)&7;bool byte=(op2==0xB0);Opnd rm=decode(c,m,true,byte?1:4);if(byte){uint8_t acc=getreg8(c,0),dst=read8_cpu(c,rm);(void)sub8(c,acc,dst);if(acc==dst)write8_cpu(c,rm,getreg8(c,reg));else setreg8(c,0,dst);}else{uint32_t acc=c.r[EAX],dst=getv(c,rm);subflags(c,acc,dst,acc-dst);if(acc==dst)setv(c,rm,c.r[reg]);else c.r[EAX]=dst;}}
else if(op2==0xAF){uint8_t m=f8(c),reg=(m>>3)&7;Opnd rm=decode(c,m);int64_t p=int64_t(static_cast<int32_t>(c.r[reg]))*int64_t(static_cast<int32_t>(getv(c,rm)));uint32_t low=uint32_t(uint64_t(p));c.r[reg]=low;bool overflow=p!=int64_t(static_cast<int32_t>(low));c.cf=c.of=overflow;}
else if(op2>=0x40&&op2<=0x4F){uint8_t m=f8(c),reg=(m>>3)&7;Opnd rm=decode(c,m);if(condition(c,op2&15))c.r[reg]=getv(c,rm);}else if(op2>=0x90&&op2<=0x9F){uint8_t m=f8(c),reg=(m>>3)&7;Opnd rm=decode(c,m);uint8_t v=condition(c,op2&15)?1:0;if(rm.reg)setreg8(c,rm.index,v);else if(c.guest)c.guest->write8(rm.addr,v);else{if(rm.addr>=c.mem.size())throw std::runtime_error("SETcc fuera de memoria");c.mem[rm.addr]=v;}}else if(op2==0xB6||op2==0xB7||op2==0xBE||op2==0xBF){uint8_t m=f8(c),reg=(m>>3)&7;Opnd rm=decode(c,m);uint32_t v;if(op2==0xB6||op2==0xBE){uint8_t x=rm.reg?getreg8(c,rm.index):(c.guest?c.guest->read8(rm.addr):c.mem.at(rm.addr));v=(op2==0xBE)?uint32_t(static_cast<int32_t>(static_cast<int8_t>(x))):uint32_t(x);}else{uint16_t x=read16_cpu(c,rm);v=(op2==0xBF)?uint32_t(static_cast<int32_t>(static_cast<int16_t>(x))):uint32_t(x);}c.r[reg]=v;}else throw std::runtime_error("Opcode 0F no compatible");}
else if(op==0x70||op==0x71||op==0x72||op==0x73||op==0x74||op==0x75||op==0x7C||op==0x7D||op==0x7E||op==0x7F||op==0xEB){int8_t d=static_cast<int8_t>(f8(c));bool take=op==0xEB||(op==0x70&&c.of)||(op==0x71&&!c.of)||(op==0x72&&c.cf)||(op==0x73&&!c.cf)||(op==0x74&&c.zf)||(op==0x75&&!c.zf)||(op==0x7C&&(c.sf!=c.of))||(op==0x7D&&(c.sf==c.of))||(op==0x7E&&(c.zf||(c.sf!=c.of)))||(op==0x7F&&(!c.zf&&(c.sf==c.of)));if(take)c.eip=uint32_t(int64_t(c.eip)+d);}
else if(op==0xE9){int32_t d=static_cast<int32_t>(f32(c));c.eip=uint32_t(int64_t(c.eip)+d);}
else if(op==0x90){}
else if(op==0xF4)c.halted=true;
else if(op==0x9B){}
else if(op>=0xD8&&op<=0xDF){
 uint8_t m=f8(c),mod=m>>6u,g=(m>>3u)&7u,rm=m&7u;
 if(mod==3u){
  if(op==0xD9&&g==0u)x87_push(c,x87_st(c,rm));
  else if(op==0xD9&&g==1u){double a=x87_st(c,0);x87_set(c,0,x87_st(c,rm));x87_set(c,rm,a);}
  else if(op==0xD8&&(g==0u||g==1u||g==4u||g==5u||g==6u||g==7u)){double a=x87_st(c,0),b=x87_st(c,rm);if(g==0u)a+=b;else if(g==1u)a*=b;else if(g==4u)a-=b;else if(g==5u)a=b-a;else if(g==6u)a/=b;else a=b/a;x87_set(c,0,a);}
  else if(op==0xD8&&g==2u){x87_set_compare(c,x87_st(c,0),x87_st(c,rm));}
  else if(op==0xD8&&g==3u){x87_set_compare(c,x87_st(c,0),x87_st(c,rm));x87_pop(c);}
  else if(op==0xDE&&m==0xD9u){x87_set_compare(c,x87_st(c,0),x87_st(c,1));x87_pop(c);x87_pop(c);}
  else if(op==0xDE&&g==0u){double a=x87_st(c,0)+x87_st(c,rm);x87_set(c,rm,a);x87_pop(c);}
  else if(op==0xDE&&g==1u){double a=x87_st(c,0)*x87_st(c,rm);x87_set(c,rm,a);x87_pop(c);}
  else if(op==0xDE&&g==4u){double a=x87_st(c,rm)-x87_st(c,0);x87_set(c,rm,a);x87_pop(c);}
  else if(op==0xDE&&g==5u){double a=x87_st(c,0)-x87_st(c,rm);x87_set(c,rm,a);x87_pop(c);}
  else if(op==0xDE&&g==6u){double a=x87_st(c,rm)/x87_st(c,0);x87_set(c,rm,a);x87_pop(c);}
  else if(op==0xDE&&g==7u){double a=x87_st(c,0)/x87_st(c,rm);x87_set(c,rm,a);x87_pop(c);}
  else if(op==0xD9&&m==0xE0u)x87_set(c,0,-x87_st(c,0)); // FCHS
  else if(op==0xD9&&m==0xE1u)x87_set(c,0,std::fabs(x87_st(c,0))); // FABS
  else if(op==0xD9&&m==0xE4u)x87_set_compare(c,x87_st(c,0),0.0); // FTST
  else if(op==0xD9&&m==0xE5u){ // FXAM
   constexpr uint16_t cc=uint16_t((1u<<8u)|(1u<<9u)|(1u<<10u)|(1u<<14u));
   c.x87_status=uint16_t(c.x87_status&~cc);
   const double v=x87_st(c,0);
   if(std::signbit(v))c.x87_status=uint16_t(c.x87_status|(1u<<9u));
   if(std::isnan(v))c.x87_status=uint16_t(c.x87_status|(1u<<8u));
   else if(std::isinf(v))c.x87_status=uint16_t(c.x87_status|((1u<<8u)|(1u<<10u)));
   else if(v==0.0)c.x87_status=uint16_t(c.x87_status|(1u<<14u));
   else c.x87_status=uint16_t(c.x87_status|(1u<<10u));
  }
  else if(op==0xD9&&m>=0xE8u&&m<=0xEEu){
   static const double constants[]={1.0,3.32192809488736234787,1.44269504088896340736,
     3.14159265358979323846,0.30102999566398119521,0.69314718055994530942,0.0};
   x87_push(c,constants[m-0xE8u]);
  }
  else if(op==0xD9&&m==0xF0u)x87_set(c,0,std::exp2(x87_st(c,0))-1.0); // F2XM1
  else if(op==0xD9&&m==0xF1u){x87_set(c,1,x87_st(c,1)*std::log2(x87_st(c,0)));x87_pop(c);} // FYL2X
  else if(op==0xD9&&m==0xF2u){const double t=std::tan(x87_st(c,0));x87_push(c,1.0);x87_set(c,1,t);} // FPTAN
  else if(op==0xD9&&m==0xF3u){x87_set(c,1,std::atan2(x87_st(c,1),x87_st(c,0)));x87_pop(c);} // FPATAN
  else if(op==0xD9&&m==0xF4u){int exponent=0;const double fraction=std::frexp(x87_st(c,0),&exponent);const double significand=fraction*2.0;const double power=double(exponent-1);x87_push(c,power);x87_set(c,1,significand);} // FXTRACT
  else if(op==0xD9&&m==0xF5u){x87_set(c,0,std::remainder(x87_st(c,0),x87_st(c,1)));c.x87_status=uint16_t(c.x87_status&~(1u<<10u));} // FPREM1
  else if(op==0xD9&&m==0xF6u)c.x87_top=uint8_t((c.x87_top-1u)&7u); // FDECSTP
  else if(op==0xD9&&m==0xF7u)c.x87_top=uint8_t((c.x87_top+1u)&7u); // FINCSTP
  else if(op==0xD9&&m==0xF8u){x87_set(c,0,std::fmod(x87_st(c,0),x87_st(c,1)));c.x87_status=uint16_t(c.x87_status&~(1u<<10u));} // FPREM
  else if(op==0xD9&&m==0xF9u){x87_set(c,1,x87_st(c,1)*std::log2(x87_st(c,0)+1.0));x87_pop(c);} // FYL2XP1
  else if(op==0xD9&&m==0xFAu)x87_set(c,0,std::sqrt(x87_st(c,0))); // FSQRT
  else if(op==0xD9&&m==0xFBu){const double v=x87_st(c,0),sn=std::sin(v),cs=std::cos(v);x87_set(c,0,sn);x87_push(c,cs);} // FSINCOS
  else if(op==0xD9&&m==0xFCu)x87_set(c,0,x87_round_to_integer(x87_st(c,0),c.x87_control)); // FRNDINT
  else if(op==0xD9&&m==0xFDu){const double scale=std::trunc(x87_st(c,1));const int power=scale>1023.0?1024:(scale< -1023.0?-1024:int(scale));x87_set(c,0,std::scalbn(x87_st(c,0),power));} // FSCALE
  else if(op==0xD9&&m==0xFEu)x87_set(c,0,std::sin(x87_st(c,0))); // FSIN
  else if(op==0xD9&&m==0xFFu)x87_set(c,0,std::cos(x87_st(c,0))); // FCOS
  else if(op==0xDB&&m==0xE0u){} // FENI, obsolete no-op
  else if(op==0xDB&&m==0xE1u){} // FDISI, obsolete no-op
  else if(op==0xDB&&m==0xE2u)c.x87_status=uint16_t(c.x87_status&~0x80FFu); // FNCLEX
  else if(op==0xDB&&m==0xE3u){c.x87_top=0;c.x87_status=0;c.x87_control=0x037Fu;for(double& v:c.x87)v=0.0;}
  else if(op==0xDB&&m==0xE4u){} // FSETPM, obsolete no-op
  else if(op==0xDF&&m==0xE0u)c.r[EAX]=(c.x87_status&0xFFFFu);
  else throw std::runtime_error("Opcode x87 registro no compatible");
 }else{
  const bool wide=(op==0xDC||op==0xDD);
  const uint32_t memWidth=(op==0xDE || (op==0xDF&&g!=5u&&g!=7u) ||
      (op==0xD9&&(g==5u||g==7u)))?2u:
      ((op==0xDF&&(g==5u||g==7u))?8u:(wide?8u:4u));
  Opnd mem=decode(c,m,true,memWidth);
  if(mem.reg)throw std::runtime_error("Operando x87 inválido");
  if(op==0xD9&&g==0u)x87_push(c,x87_read_float(c,mem.addr));
  else if(op==0xD9&&g==2u)x87_write_float(c,mem.addr,x87_st(c,0));
  else if(op==0xD9&&g==3u){x87_write_float(c,mem.addr,x87_st(c,0));x87_pop(c);}
  else if(op==0xDD&&g==0u)x87_push(c,x87_read_double(c,mem.addr));
  else if(op==0xDD&&g==2u)x87_write_double(c,mem.addr,x87_st(c,0));
  else if(op==0xDD&&g==3u){x87_write_double(c,mem.addr,x87_st(c,0));x87_pop(c);}
  // Integer/control-word transfers used by Win32 games and runtimes.
  else if(op==0xD9&&g==5u)c.x87_control=read16_cpu(c,mem); // FLDCW m16
  else if(op==0xD9&&g==7u)x87_write_integer_bits(c,mem.addr,c.x87_control,16u); // FNSTCW m16
  else if(op==0xDB&&g==0u)x87_push(c,double(x87_read_signed_integer(c,mem.addr,32u))); // FILD m32
  else if(op==0xDF&&g==0u)x87_push(c,double(x87_read_signed_integer(c,mem.addr,16u))); // FILD m16
  else if(op==0xDF&&g==5u)x87_push(c,double(x87_read_signed_integer(c,mem.addr,64u))); // FILD m64
  else if(op==0xDB&&(g==1u||g==2u||g==3u)){
   const int64_t value=x87_integer_result(x87_st(c,0),c.x87_control,32u,g==1u);
   x87_write_integer_bits(c,mem.addr,uint64_t(value),32u);
   if(g!=2u)x87_pop(c); // FISTTP/FISTP pop; FIST keeps ST0
  }else if(op==0xDF&&(g==1u||g==2u||g==3u)){
   const int64_t value=x87_integer_result(x87_st(c,0),c.x87_control,16u,g==1u);
   x87_write_integer_bits(c,mem.addr,uint64_t(value),16u);
   if(g!=2u)x87_pop(c);
  }else if(op==0xDD&&g==1u){
   const int64_t value=x87_integer_result(x87_st(c,0),c.x87_control,64u,true);
   x87_write_integer_bits(c,mem.addr,uint64_t(value),64u);x87_pop(c); // FISTTP m64
  }else if(op==0xDF&&g==7u){
   const int64_t value=x87_integer_result(x87_st(c,0),c.x87_control,64u,false);
   x87_write_integer_bits(c,mem.addr,uint64_t(value),64u);x87_pop(c); // FISTP m64
  }
  else if((op==0xD8||op==0xDC)&&(g==2u||g==3u)){
   const double b=wide?x87_read_double(c,mem.addr):x87_read_float(c,mem.addr);
   x87_set_compare(c,x87_st(c,0),b);
   if(g==3u)x87_pop(c);
  }else if(op==0xDA&&(g==2u||g==3u)){
   const double b=double(static_cast<int32_t>(read_cpu32(c,mem.addr)));
   x87_set_compare(c,x87_st(c,0),b);
   if(g==3u)x87_pop(c);
  }else if(op==0xDE&&(g==2u||g==3u)){
   const double b=double(static_cast<int16_t>(read16_cpu(c,mem)));
   x87_set_compare(c,x87_st(c,0),b);
   if(g==3u)x87_pop(c);
  }
  else if((op==0xD8||op==0xDC)&&(g==0u||g==1u||g==4u||g==5u||g==6u||g==7u)){
   double b=wide?x87_read_double(c,mem.addr):x87_read_float(c,mem.addr),a=x87_st(c,0);
   if(g==0u)a+=b;else if(g==1u)a*=b;else if(g==4u)a-=b;else if(g==5u)a=b-a;else if(g==6u)a/=b;else a=b/a;x87_set(c,0,a);
  }else throw std::runtime_error("Opcode x87 memoria no compatible");
 }
}
else{std::ostringstream s;s<<"Opcode no compatible: 0x"<<std::hex<<int(op);throw std::runtime_error(s.str());}}
return n;}


extern "C" JNIEXPORT jstring JNICALL Java_com_dovahkiin_emulator_MainActivity_nativeTryRunPe(JNIEnv* env,jobject thiz,jbyteArray input) {
 try {
  if(!input) throw std::runtime_error("No hay ejecutable seleccionado.");
  const jsize length=env->GetArrayLength(input);
  if(length<=0 || length>128*1024*1024) throw std::runtime_error("Tamaño no válido: límite de 128 MB.");
  std::vector<uint8_t> bytes(static_cast<size_t>(length));
  env->GetByteArrayRegion(input,0,length,reinterpret_cast<jbyte*>(bytes.data()));
  if(env->ExceptionCheck()) { env->ExceptionClear(); throw std::runtime_error("No se pudo leer el ejecutable."); }
  auto image=pe32::map_image(bytes);
  const auto entry=pe32::resolve_entry_point(image);
  auto bindings=pe32::bind_imports(image);
  pe32::GuestAddressSpace guest;
  guest.map_image(image);
  guest.map(0x70000000u,std::vector<uint8_t>(0x00100000u,0));
  guest.map(0x7FFE0000u,std::vector<uint8_t>(0x00010000u,0));
  const auto process_environment=win32env::initialize(
      guest,image.metadata.image_base,"C:\\Game\\selected.exe",
      "\"C:\\Game\\selected.exe\"","C:\\Game",
      image.metadata.entry_rva,image.metadata.size_of_image);
  Cpu cpu;
  cpu.jni_env=env;cpu.activity=thiz;
  cpu.guest=&guest;
  cpu.api_bindings=&bindings;
  register_import_modules(cpu);
  cpu.stack_low=0x70000000u;
  cpu.stack_high=0x70100000u;
  // El entrypoint Windows recibe una dirección de retorno del cargador.
  // El centinela HLT permite detectar un RET normal sin salir del espacio huésped.
  constexpr uint32_t return_trap=0x7FFEFFF0u;
  guest.write8(return_trap,0xF4u);
  cpu.r[ESP]=cpu.stack_high-16u;
  guest.write32(cpu.r[ESP],return_trap);
  cpu.r[EBP]=0;
  cpu.eip=entry.virtual_address;
  cpu.module_base=image.metadata.image_base;
  cpu.module_path="C:\\Game\\selected.exe";
  cpu.command_line="\"C:\\Game\\selected.exe\"";
  cpu.current_directory="C:\\Game";
  cpu.process_data_ready=true;
  cpu.fs_base=process_environment.teb;
  cpu.process_command_line_a=process_environment.command_line_ansi;
  cpu.process_command_line_w=process_environment.command_line_wide;
  cpu.process_environment_a=process_environment.environment_ansi;
  cpu.process_environment_w=process_environment.environment;
  const uint32_t budget=1000000u;
  const uint32_t executed=run(cpu,budget);
  std::ostringstream out;
  out<<"PRUEBA DE ARRANQUE PE32\n";
  out<<"El punto de entrada se ejecutó dentro de la máquina huésped.\n";
  out<<"Instrucciones/despachos: "<<executed<<" de presupuesto "<<budget<<"\n";
  out<<"EIP final: 0x"<<std::hex<<cpu.eip<<std::dec<<"\n";
  out<<"Código de salida: "<<cpu.exit_code<<"\n";
  if(cpu.eip==return_trap+1u && cpu.exit_code==0) out<<"RESULTADO: el punto de entrada regresó al centinela del anfitrión; retorno PE32 detectado.\n";
  else out<<"RESULTADO: el proceso terminó mediante ExitProcess o HLT dentro del entorno simulado.\n";
  out<<"EAX: 0x"<<std::hex<<cpu.r[EAX]<<" ECX: 0x"<<cpu.r[ECX]<<" EDX: 0x"<<cpu.r[EDX]<<" ESP: 0x"<<cpu.r[ESP]<<std::dec<<"\n";
  out<<"Este es un intento limitado del punto de entrada en el intérprete x86 huésped; no equivale a inicio gráfico ni confirma compatibilidad completa.";
  const std::string report=out.str();
  return env->NewStringUTF(report.c_str());
 } catch(const std::exception& e) {
  const std::string message=e.what();
  std::ostringstream out;
  out<<"ARRANQUE NO COMPLETADO\n"<<message<<"\n";
  if(message.find("Biblioteca Windows aún no compatible")!=std::string::npos ||
     message.find("API Windows aún no implementada")!=std::string::npos ||
     message.find("Importación por ordinal")!=std::string::npos)
    out<<"Falta implementar o enlazar una dependencia Windows requerida por este ejecutable.";
  else if(message.find("Opcode no compatible")!=std::string::npos)
    out<<"El intérprete encontró una instrucción x86 que todavía no está implementada.";
  else if(message.find("Límite de instrucciones")!=std::string::npos)
    out<<"El ejecutable no terminó dentro del presupuesto seguro de instrucciones.";
  else
    out<<"El entorno aislado detuvo la prueba; no se ejecutó código nativo Android.";
  const std::string report=out.str();
  return env->NewStringUTF(report.c_str());
 }
}

extern "C" JNIEXPORT jstring JNICALL Java_com_dovahkiin_emulator_MainActivity_nativeInspectPe(JNIEnv* env,jobject,jbyteArray input) {
 try {
  if(!input) throw std::runtime_error("No se recibió ningún archivo.");
  const jsize length=env->GetArrayLength(input);
  if(length<=0 || length>128*1024*1024) throw std::runtime_error("Tamaño no válido: el límite es 128 MB.");
  std::vector<uint8_t> bytes(static_cast<size_t>(length));
  env->GetByteArrayRegion(input,0,length,reinterpret_cast<jbyte*>(bytes.data()));
  if(env->ExceptionCheck()) { env->ExceptionClear(); throw std::runtime_error("No se pudo leer el archivo seleccionado."); }
  // PE32+ AMD64: análisis de arquitectura e importaciones solamente.
  // La ejecución x86-64 queda bloqueada hasta disponer de CPU, ABI y APIs de 64 bits reales.
  if(bytes.size()>=0x40 && bytes[0]=='M' && bytes[1]=='Z') {
   const uint32_t pe_offset=pe64::u32(bytes,0x3c);
   if(pe_offset<=bytes.size() && bytes.size()-pe_offset>=6 &&
      pe64::u32(bytes,pe_offset)==0x00004550u && pe64::u16(bytes,size_t(pe_offset)+4)==0x8664u) {
    const pe64::Image meta64=pe64::parse(bytes);
    const pe64::LoadedImage image64=pe64::map_image(bytes);
    const auto imports64=pe64::parse_imports(image64);
    std::vector<std::string> libraries64;
    std::vector<std::string> unresolved64;
    size_t ordinal64=0;
    for(const auto& symbol:imports64) {
     if(std::find(libraries64.begin(),libraries64.end(),symbol.library)==libraries64.end())
      libraries64.push_back(symbol.library);
     if(symbol.by_ordinal) ++ordinal64;
     const std::string item=symbol.library+"!"+
       (symbol.by_ordinal?("ordinal "+std::to_string(symbol.ordinal)):symbol.name);
     if(std::find(unresolved64.begin(),unresolved64.end(),item)==unresolved64.end())
      unresolved64.push_back(item);
    }
    std::ostringstream report64;
    report64<<"ANÁLISIS PE32+ COMPLETADO\n";
    report64<<"Arquitectura: x86-64 AMD64 (PE32+)\n";
    report64<<"ImageBase: 0x"<<std::hex<<meta64.image_base
      <<" · Entry RVA: 0x"<<meta64.entry_rva
      <<" · Entry VA: 0x"<<(meta64.image_base+meta64.entry_rva)<<std::dec<<"\n";
    report64<<"Secciones: "<<meta64.section_count<<" · Imagen virtual: "
      <<(meta64.size_of_image/1024)<<" KB\n";
    report64<<"DLL importadas: "<<libraries64.size()
      <<" · símbolos importados: "<<imports64.size()
      <<" · importaciones por ordinal: "<<ordinal64<<"\n";
    report64<<"DLL detectadas:\n";
    for(const auto& lib:libraries64) report64<<" • "<<lib<<"\n";
    if(!unresolved64.empty()) {
     report64<<"IMPORTACIONES DETECTADAS (aún sin enlazador x64):\n";
     const size_t shown=std::min<size_t>(unresolved64.size(),80);
     for(size_t i=0;i<shown;i++) report64<<" • "<<unresolved64[i]<<"\n";
     if(unresolved64.size()>shown) report64<<" • ... y "<<(unresolved64.size()-shown)<<" más\n";
    }
    report64<<"Prueba interna del lector PE32+: "<<(pe64::self_test()?"OK":"FALLO")<<"\n";
    report64<<"Reubicaciones AMD64 DIR64: implementadas y cubiertas por prueba sintética.\n";
    report64<<"RESULTADO: PE32+ válido; formato, secciones e importaciones analizados.\n";
    report64<<"EJECUCIÓN: NO DISPONIBLE. Este análisis no carga DLL, no enlaza APIs x64 y no ejecuta el programa.";
    const std::string text64=report64.str();
    return env->NewStringUTF(text64.c_str());
   }
  }
  const pe32::Image meta=pe32::parse(bytes);
  pe32::LoadedImage image=pe32::map_image(bytes);
  const pe32::EntryPoint entry=pe32::resolve_entry_point(image);
  const auto imports=pe32::parse_imports(image);
  const std::vector<std::string> supported={
   "memcpy","memmove","memset","memcmp","strlen","strcpy","strcmp","malloc","calloc","realloc","free",
   "GetCPInfo","GetTickCount","GetCurrentProcessId","GetCurrentThreadId","GetLastError","SetLastError","ExitProcess",
   "VirtualAlloc","VirtualFree","CreateFileA","ReadFile","WriteFile","CloseHandle","SetFilePointer","GetFileSize",
   "DeleteFileA","GetFileAttributesA","FindFirstFileA","FindNextFileA","FindClose","SetEndOfFile","FlushFileBuffers","GetProcessHeap","HeapAlloc","HeapFree",
   "HeapSize","GetCurrentDirectoryA","SetCurrentDirectoryA","GetEnvironmentVariableA","SetEnvironmentVariableA",
   "GetCommandLineA","GetCommandLineW","GetEnvironmentStringsA","GetEnvironmentStringsW","FreeEnvironmentStringsA","FreeEnvironmentStringsW","GetModuleFileNameA","GetModuleHandleA","GetFileType","GetFileSizeEx","GetFullPathNameA",
   "Sleep","QueryPerformanceCounter","QueryPerformanceFrequency","GetTickCount64","GetSystemTimeAsFileTime","GetSystemTime","GetLocalTime","timeGetTime","timeBeginPeriod","timeEndPeriod","timeGetDevCaps","timeGetSystemTime",
   "IsDebuggerPresent","GetCurrentProcess","GetCurrentThread","GetSystemInfo","GetVersion","CreateHardLinkW",
   "LoadLibraryA","LoadLibraryW","GetModuleHandleW","GetProcAddress","FreeLibrary",
   "InitCommonControls","GetDesktopWindow","GetActiveWindow","GetForegroundWindow","IsWindow","GetWindowThreadProcessId","GetKeyState","GetAsyncKeyState","GetCursorPos","SetCursorPos","GetDoubleClickTime","RegOpenKeyExW","RegQueryValueExW","RegCloseKey","OpenProcessToken","LookupPrivilegeValueW","AdjustTokenPrivileges"
  };
  auto lower=[](std::string value){for(char& c:value)if(c>='A'&&c<='Z')c=char(c-'A'+'a');return value;};
  std::vector<std::string> missing;
  std::vector<std::string> libraries;
  size_t supported_count=0,ordinal_count=0;
  for(const auto& symbol:imports){
   const std::string lib=lower(symbol.library);
   if(std::find(libraries.begin(),libraries.end(),symbol.library)==libraries.end()) libraries.push_back(symbol.library);
   const bool crt=(lib=="msvcrt.dll"||lib=="msvcr71.dll"||lib=="msvcr80.dll"||lib=="msvcr90.dll"||lib=="msvcr100.dll"||lib=="msvcr110.dll"||
       lib=="msvcr120.dll"||lib=="msvcr140.dll"||lib=="ucrtbase.dll");
   bool ok=((lib=="kernel32.dll"||lib=="kernelbase.dll"||lib=="advapi32.dll"||lib=="comctl32.dll"||lib=="user32.dll"||crt)&&!symbol.by_ordinal&&
       std::find(supported.begin(),supported.end(),symbol.name)!=supported.end());
   if(ok) ++supported_count;
   else {
    if(symbol.by_ordinal) ++ordinal_count;
    std::string item=symbol.library+"!"+(symbol.by_ordinal?("ordinal "+std::to_string(symbol.ordinal)):symbol.name);
    if(std::find(missing.begin(),missing.end(),item)==missing.end()) missing.push_back(item);
   }
  }
  std::ostringstream out;
  out<<"ANÁLISIS PE32 COMPLETADO\n";
  out<<"Arquitectura: x86 de 32 bits (I386)\n";
  out<<"ImageBase: 0x"<<std::hex<<meta.image_base<<" · Entry RVA: 0x"<<meta.entry_rva
     <<" · Entry VA: 0x"<<entry.virtual_address<<std::dec<<"\n";
  out<<"Secciones: "<<meta.section_count<<" · Imagen virtual: "<<(meta.size_of_image/1024)<<" KB\n";
  out<<"DLL importadas: "<<libraries.size()<<" · símbolos importados: "<<imports.size()<<"\n";
  out<<"Símbolos reconocidos por el catálogo actual: "<<supported_count<<"\n";
  out<<"Símbolos/DLL aún no compatibles: "<<missing.size()<<" · importaciones por ordinal: "<<ordinal_count<<"\n";
  out<<"DLL detectadas:\n";
  for(const auto& lib:libraries) out<<" • "<<lib<<"\n";
  if(!missing.empty()){
   out<<"PRIMERAS DEPENDENCIAS PENDIENTES:\n";
   const size_t shown=std::min<size_t>(missing.size(),60);
   for(size_t i=0;i<shown;i++) out<<" • "<<missing[i]<<"\n";
   if(missing.size()>shown) out<<" • ... y "<<(missing.size()-shown)<<" más\n";
  }
  out<<"RESULTADO: archivo PE32 válido y punto de entrada localizado; todavía no se ejecutó.\n";
  out<<"El análisis no carga DLL reales ni implementa DirectX/Windows. Es una comprobación de compatibilidad previa.";
  const std::string report=out.str();
  return env->NewStringUTF(report.c_str());
 } catch(const std::exception& e) {
  return env->NewStringUTF((std::string("NO SE PUDO ANALIZAR: ")+e.what()).c_str());
 }
}

extern "C" JNIEXPORT jstring JNICALL
Java_com_dovahkiin_emulator_MainActivity_nativeTestDllLoader(JNIEnv* env,jobject thiz,jstring input_path) {
 try {
  if(!input_path) throw std::runtime_error("Selecciona Oblivion.exe desde la carpeta indexada.");
  const char* raw=env->GetStringUTFChars(input_path,nullptr);
  if(!raw) throw std::runtime_error("No se pudo convertir la ruta del EXE.");
  const std::string exe_path=canonical_game_path(raw);
  env->ReleaseStringUTFChars(input_path,raw);
  Cpu cpu; cpu.jni_env=env; cpu.activity=thiz;
  auto read_whole_file=[&](const std::string& path)->std::vector<uint8_t> {
   const jlong size=java_game_file_size(cpu,path);
   if(size<=0 || size>128ll*1024ll*1024ll)
    throw std::runtime_error("Archivo no encontrado, vacío o supera 128 MB: "+path);
   std::vector<uint8_t> bytes(static_cast<size_t>(size));
   uint32_t offset=0;
   while(uint64_t(offset)<uint64_t(size)) {
    const uint32_t count=uint32_t(std::min<uint64_t>(1024u*1024u,uint64_t(size)-offset));
    std::vector<uint8_t> part;
    if(!java_game_file_read(cpu,path,offset,count,part) || part.size()!=count)
     throw std::runtime_error("Lectura SAF incompleta de "+path+" en offset "+std::to_string(offset));
    std::copy(part.begin(),part.end(),bytes.begin()+offset);
    offset+=count;
   }
   return bytes;
  };
  const std::vector<uint8_t> exe_bytes=read_whole_file(exe_path);
  pe32::LoadedImage main_image=pe32::map_image(exe_bytes);
  pe32::GuestAddressSpace guest;
  guest.map_image(main_image);
  const std::string win_path="C:\\Game\\"+win32env::basename_windows(exe_path);
  const auto process=win32env::initialize(guest,main_image.metadata.image_base,win_path,
      "\""+win_path+"\"","C:\\Game",main_image.metadata.entry_rva,main_image.metadata.size_of_image);
  uint32_t next_entry=0x7FF90000u;
  std::unordered_map<uint32_t,uint32_t> entry_by_base;
  std::unordered_map<std::string,uint32_t> system_bases,system_offsets;
  std::vector<pe32::ApiBinding> known_apis;
  uint32_t known_api_count=0,placeholder_api_count=0,real_dll_count=0;
  const std::set<std::string> system_libraries={
   "kernel32.dll","kernelbase.dll","ntdll.dll","user32.dll","gdi32.dll",
   "advapi32.dll","shell32.dll","ole32.dll","oleaut32.dll","comctl32.dll",
   "winmm.dll","version.dll","ws2_32.dll","msvcrt.dll","msvcr71.dll",
   "msvcr80.dll","msvcr90.dll","msvcr100.dll","msvcr110.dll","msvcr120.dll",
   "msvcr140.dll","ucrtbase.dll","d3d9.dll","d3d8.dll","ddraw.dll"
  };
  auto builtin_resolver=[&](const pe32::ImportSymbol& symbol)->uint32_t {
   const std::string library=pe32::lower_ascii(symbol.library);
   if(system_libraries.find(library)==system_libraries.end()) return 0;
   uint32_t base=0;
   auto found=system_bases.find(library);
   if(found==system_bases.end()) {
    const uint32_t index=uint32_t(system_bases.size());
    base=0x71000000u+index*0x10000u;
    guest.map(base,std::vector<uint8_t>(0x10000u,0xC3u));
    if(next_entry>=0x7FFB0000u) throw std::runtime_error("Se agotaron entradas LDR para DLL de sistema.");
    win32env::append_module(guest,next_entry,base,0,0x10000u,"C:\\Windows\\System32\\"+library);
    entry_by_base[base]=next_entry; next_entry+=0x1000u;
    system_bases.emplace(library,base); system_offsets.emplace(library,0u);
   } else base=found->second;
   uint32_t& offset=system_offsets[library];
   if(offset>0xFFF0u) throw std::runtime_error("Se agotaron stubs de API para "+library);
   const uint32_t address=base+offset; offset+=4u;
   if(!symbol.by_ordinal) {
    pe32::ApiBinding binding;
    if(make_dynamic_api(symbol.name,address,binding)) {
     binding.library=library; known_apis.push_back(binding); ++known_api_count;
    } else ++placeholder_api_count;
   } else ++placeholder_api_count;
   return address;
  };
  pe32::ModuleLoader loader(guest,
   [&](const std::string& name)->std::vector<uint8_t> {
    auto bytes=read_whole_file(name); ++real_dll_count; return bytes;
   },
   builtin_resolver,
   [&](const std::string& path,uint32_t base,uint32_t entry_rva,uint32_t image_size) {
    if(next_entry>0x7FFBE000u) throw std::runtime_error("Se agotaron entradas LDR para DLL.");
    win32env::append_module(guest,next_entry,base,entry_rva,image_size,"C:\\Game\\"+path);
    entry_by_base[base]=next_entry; next_entry+=0x1000u;
   },
   [&](const std::string&,uint32_t base) {
    auto found=entry_by_base.find(base);
    if(found!=entry_by_base.end()) { win32env::remove_module(guest,found->second); entry_by_base.erase(found); }
   });
  const auto imports=pe32::parse_imports(main_image);
  for(const auto& symbol:imports) {
   uint32_t address=builtin_resolver(symbol);
   if(!address) address=loader.resolve_import(symbol);
   if(!address) throw std::runtime_error("IAT principal no resuelta: "+symbol.library+"!"+
       (symbol.by_ordinal?("#"+std::to_string(symbol.ordinal)):symbol.name));
   guest.write32(main_image.metadata.image_base+symbol.iat_rva,address);
  }
  std::ostringstream out;
  out<<"PRUEBA DE CARGADOR RECURSIVO PE32 + SAF\n";
  out<<"EXE: "<<exe_path<<"\nImageBase: 0x"<<std::hex<<main_image.metadata.image_base<<std::dec<<"\n";
  out<<"Importaciones directas: "<<imports.size()<<" · DLL únicas: "<<(system_bases.size()+loader.module_count())<<"\n";
  out<<"DLL PE reales cargadas recursivamente: "<<loader.module_count()<<" · lecturas de DLL: "<<real_dll_count<<"\n";
  out<<"APIs Windows conocidas: "<<known_api_count<<" · stubs provisionales: "<<placeholder_api_count<<"\n";
  out<<"TEB FS base: 0x"<<std::hex<<process.teb<<" · PEB: 0x"<<process.peb<<std::dec<<"\n";
  out<<"Lista PEB InMemoryOrder:";
  const uint32_t head=win32env::LDR_DATA_ADDRESS+0x14u;
  uint32_t link=guest.read32(head); size_t count=0;
  while(link!=head && count<256u) {
   const uint32_t entry=link-0x08u;
   const std::string name=win32env::read_unicode_ascii(guest,entry+0x2Cu);
   out<<"\n  "<<name<<" · 0x"<<std::hex<<guest.read32(entry+0x18u)<<std::dec;
   link=guest.read32(link); ++count;
  }
  out<<"\nMódulos en PEB (incluido EXE): "<<count+1u<<"\n";
  out<<"Resultado: dependencias PE no-sistema encontradas fueron mapeadas; APIs del sistema usan stubs provisionales. No ejecuta Oblivion ni implementa aún Direct3D 9.";
  return env->NewStringUTF(out.str().c_str());
 } catch(const std::exception& e) {
  return env->NewStringUTF((std::string("CARGADOR DLL PE32: FALLO\n")+e.what()).c_str());
 }
}


extern "C" JNIEXPORT jstring JNICALL
Java_com_dovahkiin_emulator_MainActivity_nativeTryRunGame(JNIEnv* env,jobject thiz,jstring input_path) {
 try {
  if(!input_path) throw std::runtime_error("Selecciona Oblivion.exe desde la carpeta extraída.");
  const char* raw=env->GetStringUTFChars(input_path,nullptr);
  if(!raw) throw std::runtime_error("No se pudo convertir la ruta del EXE.");
  const std::string exe_path=canonical_game_path(raw);
  env->ReleaseStringUTFChars(input_path,raw);
  Cpu host; host.jni_env=env; host.activity=thiz;
  auto read_whole_file=[&](const std::string& path)->std::vector<uint8_t> {
   const jlong size=java_game_file_size(host,path);
   if(size<=0 || size>128ll*1024ll*1024ll)
    throw std::runtime_error("Archivo no encontrado, vacío o supera 128 MB: "+path);
   std::vector<uint8_t> bytes(static_cast<size_t>(size));
   uint32_t offset=0;
   while(uint64_t(offset)<uint64_t(size)) {
    const uint32_t count=uint32_t(std::min<uint64_t>(1024u*1024u,uint64_t(size)-offset));
    std::vector<uint8_t> part;
    if(!java_game_file_read(host,path,offset,count,part) || part.size()!=count)
     throw std::runtime_error("Lectura SAF incompleta de "+path+" en offset "+std::to_string(offset));
    std::copy(part.begin(),part.end(),bytes.begin()+offset);
    offset+=count;
   }
   return bytes;
  };

  const std::vector<uint8_t> exe_bytes=read_whole_file(exe_path);
  pe32::LoadedImage main_image=pe32::map_image(exe_bytes);
  const pe32::EntryPoint entry=pe32::resolve_entry_point(main_image);
  pe32::GuestAddressSpace guest;
  guest.map_image(main_image);
  guest.map(0x70000000u,std::vector<uint8_t>(0x00100000u,0));
  guest.map(0x7FFE0000u,std::vector<uint8_t>(0x00010000u,0));
  const std::string win_path="C:\\Game\\"+win32env::basename_windows(exe_path);
  const auto process=win32env::initialize(guest,main_image.metadata.image_base,win_path,
      "\""+win_path+"\"","C:\\Game",main_image.metadata.entry_rva,main_image.metadata.size_of_image);

  uint32_t next_entry=0x7FFB0000u;
  std::unordered_map<uint32_t,uint32_t> entry_by_base;
  std::unordered_map<std::string,uint32_t> system_bases,system_offsets;
  std::vector<pe32::ApiBinding> known_apis;
  std::vector<std::string> unresolved_apis;
  std::unordered_map<uint32_t,std::string> unresolved_by_address;
  uint32_t known_api_count=0,placeholder_api_count=0,real_dll_count=0;
  const std::set<std::string> system_libraries={
   "kernel32.dll","kernelbase.dll","ntdll.dll","user32.dll","gdi32.dll",
   "advapi32.dll","shell32.dll","ole32.dll","oleaut32.dll","comctl32.dll",
   "winmm.dll","version.dll","ws2_32.dll","msvcrt.dll","msvcr71.dll",
   "msvcr80.dll","msvcr90.dll","msvcr100.dll","msvcr110.dll","msvcr120.dll",
   "msvcr140.dll","ucrtbase.dll","d3d9.dll","d3d8.dll","ddraw.dll"
  };
  auto builtin_resolver=[&](const pe32::ImportSymbol& symbol)->uint32_t {
   const std::string library=pe32::lower_ascii(symbol.library);
   if(system_libraries.find(library)==system_libraries.end()) return 0;
   uint32_t base=0;
   auto found=system_bases.find(library);
   if(found==system_bases.end()) {
    const uint32_t index=uint32_t(system_bases.size());
    base=0x71000000u+index*0x10000u;
    guest.map(base,std::vector<uint8_t>(0x10000u,0xF4u));
    if(next_entry>0x7FFBE000u) throw std::runtime_error("Se agotaron entradas LDR para DLL de sistema.");
    win32env::append_module(guest,next_entry,base,0,0x10000u,"C:\\Windows\\System32\\"+library);
    entry_by_base[base]=next_entry; next_entry+=0x1000u;
    system_bases.emplace(library,base); system_offsets.emplace(library,0u);
   } else base=found->second;
   uint32_t& offset=system_offsets[library];
   if(offset>0xFFF0u) throw std::runtime_error("Se agotaron stubs de API para "+library);
   const uint32_t address=base+offset; offset+=4u;
   if(!symbol.by_ordinal) {
    pe32::ApiBinding binding;
    if(make_dynamic_api(symbol.name,address,binding)) {
     binding.library=library; known_apis.push_back(binding); ++known_api_count;
    } else {
     ++placeholder_api_count;
     unresolved_apis.push_back(symbol.library+"!"+symbol.name);
     unresolved_by_address[address]=symbol.library+"!"+symbol.name;
    }
   } else {
    ++placeholder_api_count;
    unresolved_apis.push_back(symbol.library+"!#"+std::to_string(symbol.ordinal));
    unresolved_by_address[address]=symbol.library+"!#"+std::to_string(symbol.ordinal);
   }
   return address;
  };

  pe32::ModuleLoader loader(guest,
   [&](const std::string& name)->std::vector<uint8_t> {
    auto bytes=read_whole_file(name); ++real_dll_count; return bytes;
   },
   builtin_resolver,
   [&](const std::string& path,uint32_t base,uint32_t entry_rva,uint32_t image_size) {
    if(next_entry>0x7FFBE000u) throw std::runtime_error("Se agotaron entradas LDR para DLL.");
    win32env::append_module(guest,next_entry,base,entry_rva,image_size,"C:\\Game\\"+path);
    entry_by_base[base]=next_entry; next_entry+=0x1000u;
   },
   [&](const std::string&,uint32_t base) {
    auto found=entry_by_base.find(base);
    if(found!=entry_by_base.end()) { win32env::remove_module(guest,found->second); entry_by_base.erase(found); }
   });

  const auto imports=pe32::parse_imports(main_image);
  for(const auto& symbol:imports) {
   uint32_t address=builtin_resolver(symbol);
   if(!address) address=loader.resolve_import(symbol);
   if(!address) throw std::runtime_error("IAT principal no resuelta: "+symbol.library+"!"+
       (symbol.by_ordinal?("#"+std::to_string(symbol.ordinal)):symbol.name));
   guest.write32(main_image.metadata.image_base+symbol.iat_rva,address);
  }

  std::ostringstream out;
  out<<"INTENTO DE INICIO WIN32 x86-32\n";
  out<<"Ejecutable: "<<exe_path<<"\n";
  out<<"PE32: válido · ImageBase=0x"<<std::hex<<main_image.metadata.image_base
     <<" · EntryPoint=0x"<<entry.virtual_address<<std::dec<<"\n";
  out<<"Importaciones directas: "<<imports.size()<<"\n";
  out<<"DLL PE reales cargadas recursivamente: "<<loader.module_count()
     <<" · lecturas de DLL: "<<real_dll_count<<"\n";
  out<<"DLL de sistema modeladas: "<<system_bases.size()
     <<" · APIs reconocidas: "<<known_api_count
     <<" · APIs todavía provisionales: "<<placeholder_api_count<<"\n";
  if(placeholder_api_count) {
   out<<"Aviso: hay "<<placeholder_api_count<<" APIs aún sin implementación; sus stubs detienen el proceso con un error identificable si el juego las llama.\n";
   std::sort(unresolved_apis.begin(),unresolved_apis.end());
   unresolved_apis.erase(std::unique(unresolved_apis.begin(),unresolved_apis.end()),unresolved_apis.end());
   for(size_t i=0;i<std::min<size_t>(unresolved_apis.size(),40u);++i) out<<" • pendiente: "<<unresolved_apis[i]<<"\n";
   if(unresolved_apis.size()>40u) out<<" • ... y "<<(unresolved_apis.size()-40u)<<" más\n";
  }

  Cpu cpu;
  cpu.jni_env=env; cpu.activity=thiz; cpu.guest=&guest;
  cpu.api_bindings=&known_apis; cpu.module_loader=&loader;
  cpu.stack_low=0x70000000u; cpu.stack_high=0x70100000u;
  cpu.module_base=main_image.metadata.image_base;
  cpu.module_path=win_path; cpu.command_line="\""+win_path+"\"";
  cpu.current_directory="C:\\Game";
  cpu.process_data_ready=true; cpu.fs_base=process.teb;
  cpu.process_command_line_a=process.command_line_ansi;
  cpu.process_command_line_w=process.command_line_wide;
  cpu.process_environment_a=process.environment_ansi;
  cpu.process_environment_w=process.environment;
  register_import_modules(cpu);
  // Imported system DLLs are already represented by guest stubs and PEB entries.
  // Publish their real guest bases so GetModuleHandle/LoadLibrary/GetProcAddress agree.
  for(const auto& item:system_bases) {
   cpu.loaded_modules[item.first]=item.second;
   cpu.module_refcounts[item.second]=1u;
  }
  for(const std::string& name:loader.load_order()) {
   const auto* module=loader.find_loaded(name);
   if(module) { cpu.loaded_modules[name]=module->base; cpu.module_refcounts[module->base]=1u; }
  }

  constexpr uint32_t return_trap=0x7FFEFFF0u;
  guest.write8(return_trap,0xF4u);
  auto invoke_guest=[&](uint32_t address,const std::vector<uint32_t>& args,uint32_t budget)->uint32_t {
   for(uint32_t& reg:cpu.r) reg=0;
   cpu.halted=false; cpu.exit_requested=false; cpu.exit_code=0; cpu.last_error=0;
   cpu.eip=address;
   const uint32_t sp=cpu.stack_high-0x100u;
   guest.write32(sp,return_trap);
   for(size_t i=0;i<args.size();++i) guest.write32(sp+4u+uint32_t(i)*4u,args[i]);
   cpu.r[ESP]=sp; cpu.r[EBP]=0;
   const uint32_t executed=run(cpu,budget);
   if(!cpu.halted) throw std::runtime_error("La rutina huésped no terminó dentro del presupuesto.");
   if(cpu.eip!=return_trap+1u && !cpu.exit_requested) {
    auto missing=unresolved_by_address.find(cpu.eip?cpu.eip-1u:0u);
    if(missing!=unresolved_by_address.end())
     throw std::runtime_error("Primera API Windows no implementada alcanzada: "+missing->second);
    throw std::runtime_error("La rutina huésped se detuvo antes de regresar al centinela (EIP=0x"+
      [&](){std::ostringstream x;x<<std::hex<<cpu.eip;return x.str();}()+").");
   }
   return executed;
  };

  // Allocate a per-process TLS slot vector and one zero-initialized block per PE module.
  constexpr uint32_t tls_slots_base=0x78000000u;
  guest.map(tls_slots_base,std::vector<uint8_t>(0x1000u,0));
  guest.write32(process.teb+0x2Cu,tls_slots_base);
  uint32_t tls_next=0x78001000u;
  uint32_t tls_index=0;
  std::unordered_map<std::string,std::vector<uint32_t>> dll_tls_callbacks;
  auto prepare_tls=[&](const pe32::LoadedImage& image,uint32_t base)->std::vector<uint32_t> {
   const pe32::TlsInfo info=pe32::parse_tls(image);
   if(!info.present) return {};
   if(tls_index>=64u) throw std::runtime_error("El proceso supera 64 módulos con TLS estático.");
   const uint64_t total64=uint64_t(info.raw_size)+info.zero_fill;
   if(total64>16u*1024u*1024u) throw std::runtime_error("Bloque TLS supera 16 MiB.");
   const uint32_t allocation=uint32_t(std::max<uint64_t>(1u,total64));
   const uint32_t page_size=(allocation+0xFFFu)&~0xFFFu;
   if(uint64_t(tls_next)+page_size>0x7F000000u) throw std::runtime_error("Se agotó el espacio reservado para TLS.");
   guest.map(tls_next,std::vector<uint8_t>(page_size,0));
   for(uint32_t i=0;i<info.raw_size;i++) guest.write8(tls_next+i,guest.read8(base+info.raw_start_rva+i));
   guest.write32(tls_slots_base+tls_index*4u,tls_next);
   if(info.index_rva) guest.write32(base+info.index_rva,tls_index);
   tls_next+=page_size;
   ++tls_index;
   return info.callbacks;
  };
  const std::vector<std::string> initial_order=loader.load_order();
  for(auto it=initial_order.rbegin();it!=initial_order.rend();++it) {
   const auto* module=loader.find_loaded(*it);
   if(module) dll_tls_callbacks[*it]=prepare_tls(module->image,module->base);
  }
  const std::vector<uint32_t> exe_tls_callbacks=prepare_tls(main_image,main_image.metadata.image_base);

  std::set<std::string> attached;
  bool added=true;
  uint32_t dll_attach_calls=0,tls_callback_calls=0;
  while(added) {
   added=false;
   const std::vector<std::string> order=loader.load_order();
   for(auto it=order.rbegin();it!=order.rend();++it) {
    if(attached.find(*it)!=attached.end()) continue;
    const auto* module=loader.find_loaded(*it);
    attached.insert(*it); added=true;
    if(!module) continue;
    auto callbacks=dll_tls_callbacks.find(*it);
    if(callbacks==dll_tls_callbacks.end()) {
     dll_tls_callbacks[*it]=prepare_tls(module->image,module->base);
     callbacks=dll_tls_callbacks.find(*it);
    }
    for(uint32_t callback:callbacks->second) {
     (void)invoke_guest(callback,{module->base,1u,0u},1000000u);
     ++tls_callback_calls;
    }
    if(!module->image.metadata.entry_rva) continue;
    const uint32_t result=invoke_guest(module->base+module->image.metadata.entry_rva,
                                       {module->base,1u,0u},2000000u);
    ++dll_attach_calls;
    if(result==0u) throw std::runtime_error("DllMain rechazó DLL_PROCESS_ATTACH: "+*it);
   }
  }
  for(uint32_t callback:exe_tls_callbacks) {
   (void)invoke_guest(callback,{main_image.metadata.image_base,1u,0u},1000000u);
   ++tls_callback_calls;
  }

  const uint32_t executed=invoke_guest(entry.virtual_address,{},10000000u);
  out<<"PEB/TEB: inicializados · módulos en PEB: "<<loader.module_count()+system_bases.size()+1u<<"\n";
  out<<"TLS estático: "<<tls_index<<" módulos · callbacks ejecutados: "<<tls_callback_calls<<"\n";
  out<<"DllMain ejecutados: "<<dll_attach_calls<<"\n";
  out<<"Instrucciones x86 ejecutadas en entrypoint: "<<executed<<"\n";
  out<<"EIP final: 0x"<<std::hex<<cpu.eip<<std::dec<<" · EAX=0x"<<std::hex<<cpu.r[EAX]<<std::dec<<"\n";
  if(cpu.exit_requested) out<<"RESULTADO: el proceso terminó mediante ExitProcess (código "<<cpu.exit_code<<").\\n";
  else if(cpu.eip==return_trap+1u) out<<"RESULTADO: el entrypoint regresó al cargador huésped.\\n";
  else out<<"RESULTADO: el proceso se detuvo fuera del centinela.\\n";
  out<<"LIMITACIONES ACTIVAS: todavía faltan APIs Win32 específicas, ventana gráfica y backend Direct3D 9 completo; este intento identifica el primer bloqueo real sin fingir compatibilidad.";
  return env->NewStringUTF(out.str().c_str());
 } catch(const std::exception& e) {
  return env->NewStringUTF((std::string("INICIO WIN32 x86-32 NO COMPLETADO\n")+e.what()).c_str());
 }
}

extern "C" JNIEXPORT jstring JNICALL Java_com_dovahkiin_emulator_MainActivity_nativeTestGameFileBridge(JNIEnv* env,jobject thiz,jstring input_path) {
 try {
  if(!input_path) throw std::runtime_error("No se recibió una ruta de archivo.");
  const char* raw=env->GetStringUTFChars(input_path,nullptr);
  if(!raw) throw std::runtime_error("No se pudo convertir la ruta.");
  std::string path(raw);
  env->ReleaseStringUTFChars(input_path,raw);
  Cpu cpu; cpu.jni_env=env; cpu.activity=thiz;
  jlong size=java_game_file_size(cpu,path);
  if(size<0) throw std::runtime_error("SAF no encontró el archivo o no pudo consultar su tamaño: "+path);
  std::vector<uint8_t> bytes;
  uint32_t requested=uint32_t(std::min<jlong>(size,32));
  if(requested && !java_game_file_read(cpu,path,0,requested,bytes))
   throw std::runtime_error("JNI pudo consultar el archivo, pero falló la lectura inicial.");
  if(bytes.size()!=requested) throw std::runtime_error("Lectura inicial incompleta: se esperaban "+std::to_string(requested)+" bytes y llegaron "+std::to_string(bytes.size())+".");
  const char* hex="0123456789ABCDEF";
  std::string preview;
  for(uint8_t value:bytes) { if(!preview.empty()) preview+=' '; preview+=hex[value>>4]; preview+=hex[value&15]; }
  std::vector<uint8_t> pvd;
  bool pvdRead=size>=0x8007 && java_game_file_read(cpu,path,0x8000,7,pvd) && pvd.size()==7;
  bool iso9660=pvdRead && pvd[0]==1 && pvd[1]=='C' && pvd[2]=='D' && pvd[3]=='0' && pvd[4]=='0' && pvd[5]=='1' && pvd[6]==1;
  std::ostringstream out;
  out<<"PUENTE JNI + SAF: CORRECTO\nRuta: "<<path<<"\nTamaño: "<<size<<" bytes\nLectura inicial: "<<bytes.size()<<" bytes";
  if(!preview.empty()) out<<"\nHex: "<<preview;
  else out<<"\nArchivo vacío: lectura confirmada.";
  out<<"\nLectura sector ISO 16 (0x8000): "<<(pvdRead?"OK":"NO DISPONIBLE");
  out<<"\nFirma ISO-9660 CD001: "<<(iso9660?"DETECTADA":(pvdRead?"NO DETECTADA":"NO COMPROBADA"));
  out<<"\nEsta prueba confirma lectura SAF por JNI. CD001 detectada confirma descriptor primario ISO-9660; no ejecuta Windows ni Oblivion.";
  return env->NewStringUTF(out.str().c_str());
 } catch(const std::exception& e) {
  return env->NewStringUTF((std::string("PUENTE JNI + SAF: FALLO\n")+e.what()).c_str());
 }
}

extern "C" JNIEXPORT jstring JNICALL Java_com_dovahkiin_emulator_MainActivity_nativeSelfTest(JNIEnv*env,jobject){
try{Cpu c;c.r[ESP]=STACK_TOP;const uint8_t p[]={0xB8,0x78,0x56,0x34,0x12,0xA3,0,0x10,0,0,0x8B,0x1D,0,0x10,0,0,0x81,0xE3,0xFF,0,0,0,0x81,0xCB,0,1,0,0,0x81,0xF3,1,0,0,0,0x81,0xFB,0x77,1,0,0,0x74,1,0xF4,0x90,0xF4};for(size_t i=0;i<sizeof(p);i++)c.mem[i]=p[i];uint32_t n=run(c,100);uint32_t mv=rd(c.mem,0x1000);Cpu sib;sib.r[ESP]=STACK_TOP;const uint8_t q[]={0xB8,0,0x20,0,0,0xB9,2,0,0,0,0xBA,0x78,0x56,0x34,0x12,0x89,0x14,0x88,0x8B,0x1C,0x88,0xF4};for(size_t i=0;i<sizeof(q);i++)sib.mem[i]=q[i];uint32_t sn=run(sib,100);Cpu branch;branch.r[ESP]=STACK_TOP;const uint8_t z[]={0xB8,1,0,0,0,0x83,0xC0,0xFF,0x0F,0x84,1,0,0,0,0x90,0xF4};for(size_t i=0;i<sizeof(z);i++)branch.mem[i]=z[i];uint32_t bn=run(branch,100);uint32_t sv=rd(sib.mem,0x2008);Cpu flags;flags.r[ESP]=STACK_TOP;const uint8_t fp[]={0xB8,0xFF,0xFF,0xFF,0xFF,0x05,1,0,0,0,0x72,1,0xF4,0xF4};for(size_t i=0;i<sizeof(fp);i++)flags.mem[i]=fp[i];uint32_t fn=run(flags,100);Cpu bytes;bytes.r[ESP]=STACK_TOP;const uint8_t bp[]={0xB8,0x11,0x22,0x33,0x44,0xA2,0,0x10,0,0,0xA0,0,0x10,0,0,0xC6,0x05,1,0x10,0,0,0x7F,0xF4};for(size_t i=0;i<sizeof(bp);i++)bytes.mem[i]=bp[i];uint32_t byten=run(bytes,100);bool byteok=bytes.halted&&bytes.mem[0x1000]==0x11&&bytes.mem[0x1001]==0x7F&&(bytes.r[EAX]&0xFF)==0x11;
std::vector<uint8_t> pe(0x400,0); pe[0]='M';pe[1]='Z';
auto put16=[&](size_t p,uint16_t v){pe[p]=uint8_t(v);pe[p+1]=uint8_t(v>>8);};
auto put32=[&](size_t p,uint32_t v){for(int k=0;k<4;k++)pe[p+k]=uint8_t(v>>(8*k));};
put32(0x3c,0x80);put32(0x80,0x00004550);put16(0x84,0x014c);put16(0x86,1);put16(0x94,0xE0);
size_t po=0x98;put16(po,0x10b);put32(po+16,0x1000);put32(po+28,0x400000);put32(po+56,0x2000);put32(po+60,0x200);put32(po+92,16);put32(po+104,0x1100);put32(po+108,40);put32(po+136,0x1180);put32(po+140,12);
size_t st=po+0xE0;const char nm[5]={'.','t','e','x','t'};for(int k=0;k<5;k++)pe[st+k]=nm[k];
put32(st+8,0x300);put32(st+12,0x1000);put32(st+16,0x200);put32(st+20,0x200);put32(st+36,0x60000020);const uint8_t pe_code[]={0xB8,0x2A,0,0,0,0x05,0x08,0,0,0,0xF4};for(size_t k=0;k<sizeof(pe_code);k++)pe[0x200+k]=pe_code[k];
put32(0x220,0x401234);
put32(0x300,0x1150);put32(0x30C,0x1140);put32(0x310,0x1160);
const char dllname[]="KERNEL32.dll";for(size_t k=0;k<sizeof(dllname);k++)pe[0x340+k]=uint8_t(dllname[k]);
put32(0x350,0x1170);put32(0x360,0x1170);put16(0x370,0);const char importname[]="GetTickCount";for(size_t k=0;k<sizeof(importname);k++)pe[0x372+k]=uint8_t(importname[k]);
put32(0x380,0x1000);put32(0x384,12);put16(0x388,0x3020);put16(0x38A,0);
bool peok=false,mapok=false,badpe=false,entryok=false,peexecok=false,vaok=false,relocok=false,importok=false,apiok=false,apiStateOk=false,exitApiOk=false,virtualMemOk=false,fileApiOk=false,fileExtraApiOk=false,findApiOk=false,heapApiOk=false,processApiOk=false,moduleApiOk=false,fileMetaApiOk=false,pathApiOk=false,windowsPathOk=false,guestmemok=false,guestguardok=false,guestunmappedok=false,guestoverflowok=false,guestreadboundaryok=false,guestwriteboundaryok=false;try{auto img=pe32::parse(pe);peok=img.section_count==1&&img.image_base==0x400000&&img.entry_rva==0x1000&&img.sections[0].name==".text";auto loaded=pe32::map_image(pe);mapok=loaded.memory.size()==0x2000&&loaded.memory[0x1000]==0xB8&&loaded.memory[0x1001]==0x2A&&loaded.memory[0x1200]==0&&loaded.memory[0x80]==0x50;auto ep=pe32::resolve_entry_point(loaded);entryok=ep.rva==0x1000&&ep.virtual_address==0x401000&&ep.first_byte==0xB8&&ep.second_byte==0x2A;vaok=pe32::va_to_rva(loaded,0x401000)==0x1000&&pe32::rva_to_va(loaded,0x1000)==0x401000&&pe32::read_virtual_byte_va(loaded,0x401000)==0xB8;auto imports=pe32::parse_imports(loaded);importok=imports.size()==1&&imports[0].library=="KERNEL32.dll"&&imports[0].name=="GetTickCount"&&imports[0].iat_rva==0x1160;auto relocated=pe32::map_image(pe);pe32::apply_relocations(relocated,0x500000);relocok=relocated.metadata.image_base==0x500000&&pe32::image_u32(relocated,0x1020)==0x501234;auto api_image=pe32::map_image(pe);auto api_bindings=pe32::bind_imports(api_image);pe32::GuestAddressSpace api_space;api_space.map_image(api_image);api_space.map(0x60000000,std::vector<uint8_t>{0xFF,0x15,0x60,0x11,0x40,0,0xF4});api_space.map(0x70000000,std::vector<uint8_t>(0x10000,0));Cpu api_cpu;api_cpu.guest=&api_space;api_cpu.api_bindings=&api_bindings;api_cpu.stack_low=0x70000000;api_cpu.stack_high=0x70010000;api_cpu.r[ESP]=0x70010000;api_cpu.eip=0x60000000;run(api_cpu,16);apiok=api_cpu.halted&&api_cpu.r[EAX]==16&&api_bindings.size()==1&&api_bindings[0].address==api_space.read32(0x401160);
std::vector<pe32::ApiBinding> state_apis={{pe32::ApiId::SetLastError,0x7FFE0000u,4,"SetLastError"},{pe32::ApiId::GetLastError,0x7FFE0010u,0,"GetLastError"}};
std::vector<uint8_t> state_code;auto emit32=[&](std::vector<uint8_t>& out,uint32_t v){for(int k=0;k<4;k++)out.push_back(uint8_t(v>>(8*k)));};state_code.push_back(0x68);emit32(state_code,0x1234);auto emit_call=[&](std::vector<uint8_t>& out,uint32_t base,uint32_t target){uint32_t next=base+uint32_t(out.size())+5;out.push_back(0xE8);emit32(out,target-next);};emit_call(state_code,0x60001000,0x7FFE0000u);emit_call(state_code,0x60001000,0x7FFE0010u);state_code.push_back(0xF4);
pe32::GuestAddressSpace state_space;state_space.map(0x60001000,state_code);state_space.map(0x70000000,std::vector<uint8_t>(0x10000,0));Cpu state_cpu;state_cpu.guest=&state_space;state_cpu.api_bindings=&state_apis;state_cpu.stack_low=0x70000000;state_cpu.stack_high=0x70010000;state_cpu.r[ESP]=0x70010000;state_cpu.eip=0x60001000;run(state_cpu,24);apiStateOk=state_cpu.halted&&state_cpu.r[EAX]==0x1234&&state_cpu.last_error==0x1234;
std::vector<pe32::ApiBinding> exit_apis={{pe32::ApiId::ExitProcess,0x7FFE0020u,4,"ExitProcess"}};std::vector<uint8_t> exit_code;exit_code.push_back(0x68);emit32(exit_code,7);emit_call(exit_code,0x60002000,0x7FFE0020u);pe32::GuestAddressSpace exit_space;exit_space.map(0x60002000,exit_code);exit_space.map(0x70000000,std::vector<uint8_t>(0x10000,0));Cpu exit_cpu;exit_cpu.guest=&exit_space;exit_cpu.api_bindings=&exit_apis;exit_cpu.stack_low=0x70000000;exit_cpu.stack_high=0x70010000;exit_cpu.r[ESP]=0x70010000;exit_cpu.eip=0x60002000;run(exit_cpu,16);exitApiOk=exit_cpu.halted&&exit_cpu.exit_code==7;
std::vector<pe32::ApiBinding> memory_apis={{pe32::ApiId::VirtualAlloc,0x7FFE0030u,16,"VirtualAlloc"},{pe32::ApiId::VirtualFree,0x7FFE0040u,12,"VirtualFree"}};
std::vector<uint8_t> memory_code;auto push_imm=[&](uint32_t v){memory_code.push_back(0x68);emit32(memory_code,v);};push_imm(0x04);push_imm(0x3000);push_imm(0x2000);push_imm(0);emit_call(memory_code,0x60003000,0x7FFE0030u);memory_code.push_back(0x89);memory_code.push_back(0xC3);push_imm(0x8000);push_imm(0);memory_code.push_back(0x50);emit_call(memory_code,0x60003000,0x7FFE0040u);memory_code.push_back(0xF4);
pe32::GuestAddressSpace memory_space;memory_space.map(0x60003000,memory_code);memory_space.map(0x70000000,std::vector<uint8_t>(0x10000,0));Cpu memory_cpu;memory_cpu.guest=&memory_space;memory_cpu.api_bindings=&memory_apis;memory_cpu.stack_low=0x70000000;memory_cpu.stack_high=0x70010000;memory_cpu.r[ESP]=0x70010000;memory_cpu.eip=0x60003000;run(memory_cpu,64);bool allocation_gone=false;try{(void)memory_space.read8(0x50000000);}catch(...){allocation_gone=true;}virtualMemOk=memory_cpu.halted&&memory_cpu.r[EBX]==0x50000000&&memory_cpu.r[EAX]==1&&memory_space.region_count()==2&&allocation_gone;
std::vector<pe32::ApiBinding> file_apis={{pe32::ApiId::CreateFileA,0x7FFE0050u,28,"CreateFileA"},{pe32::ApiId::WriteFile,0x7FFE0060u,20,"WriteFile"},{pe32::ApiId::CloseHandle,0x7FFE0070u,4,"CloseHandle"},{pe32::ApiId::ReadFile,0x7FFE0080u,20,"ReadFile"},{pe32::ApiId::SetFilePointer,0x7FFE0090u,16,"SetFilePointer"},{pe32::ApiId::GetFileSize,0x7FFE00A0u,8,"GetFileSize"},{pe32::ApiId::DeleteFileA,0x7FFE00B0u,4,"DeleteFileA"}};
pe32::GuestAddressSpace file_space;file_space.map(0x60004000,std::vector<uint8_t>(0x1000,0));file_space.map(0x60005000,std::vector<uint8_t>(0x1000,0));file_space.map(0x70000000,std::vector<uint8_t>(0x10000,0));const char save_path[]="save.dat";for(size_t z=0;z<sizeof(save_path);z++)file_space.write8(0x60005000+uint32_t(z),uint8_t(save_path[z]));const char save_data[]="TEST";for(size_t z=0;z<4;z++)file_space.write8(0x60005020+uint32_t(z),uint8_t(save_data[z]));
std::vector<uint8_t> file_code;auto fpush=[&](uint32_t v){file_code.push_back(0x68);emit32(file_code,v);};fpush(0);fpush(0);fpush(2);fpush(0);fpush(0);fpush(0xC0000000u);fpush(0x60005000);emit_call(file_code,0x60006000,0x7FFE0050u);file_code.push_back(0x89);file_code.push_back(0xC3);fpush(0);fpush(0x70000010);fpush(4);fpush(0x60005020);file_code.push_back(0x53);emit_call(file_code,0x60006000,0x7FFE0060u);
fpush(0);fpush(0);fpush(3);fpush(0);fpush(0);fpush(0x80000000u);fpush(0x60005000);emit_call(file_code,0x60006000,0x7FFE0050u);file_code.push_back(0x89);file_code.push_back(0xC7);
fpush(0);fpush(0x70000014);fpush(4);fpush(0x60005030);file_code.push_back(0x57);emit_call(file_code,0x60006000,0x7FFE0080u);
fpush(0);fpush(0);fpush(0);file_code.push_back(0x57);emit_call(file_code,0x60006000,0x7FFE0090u);file_code.push_back(0x89);file_code.push_back(0xC5);
fpush(0);file_code.push_back(0x57);emit_call(file_code,0x60006000,0x7FFE00A0u);file_code.push_back(0x89);file_code.push_back(0xC6);
file_code.push_back(0x57);emit_call(file_code,0x60006000,0x7FFE0070u);file_code.push_back(0x53);emit_call(file_code,0x60006000,0x7FFE0070u);
fpush(0x60005000);emit_call(file_code,0x60006000,0x7FFE00B0u);file_code.push_back(0xF4);file_space.map(0x60006000,file_code);Cpu file_cpu;file_cpu.guest=&file_space;file_cpu.api_bindings=&file_apis;file_cpu.stack_low=0x70000000;file_cpu.stack_high=0x70010000;file_cpu.r[ESP]=0x70010000;file_cpu.eip=0x60006000;run(file_cpu,128);auto saved=file_cpu.virtual_files.find("save.dat");fileApiOk=file_cpu.halted&&file_cpu.r[EAX]==1&&file_cpu.r[EBP]==0&&file_cpu.r[ESI]==4&&file_cpu.file_handles.empty()&&file_cpu.virtual_files.count("save.dat")==0&&file_space.read32(0x70000010)==4&&file_space.read32(0x70000014)==4&&file_space.read8(0x60005030)=='T'&&file_space.read8(0x60005033)=='T';

// Regression: file metadata, truncation at current pointer and flush.
std::vector<pe32::ApiBinding> extra_file_apis={{pe32::ApiId::GetFileAttributesA,0x7FFE00C0u,4,"GetFileAttributesA"},{pe32::ApiId::SetEndOfFile,0x7FFE00D0u,4,"SetEndOfFile"},{pe32::ApiId::FlushFileBuffers,0x7FFE00E0u,4,"FlushFileBuffers"}};
pe32::GuestAddressSpace extra_file_space;extra_file_space.map(0x60007000,std::vector<uint8_t>(0x1000,0));extra_file_space.map(0x70000000,std::vector<uint8_t>(0x10000,0));
const char extra_path[]="meta.dat";for(size_t z=0;z<sizeof(extra_path);z++)extra_file_space.write8(0x60007000+uint32_t(z),uint8_t(extra_path[z]));
std::vector<uint8_t> extra_file_code;auto efpush=[&](uint32_t v){extra_file_code.push_back(0x68);emit32(extra_file_code,v);};
efpush(0x60007000);emit_call(extra_file_code,0x60008000,0x7FFE00C0u);extra_file_code.push_back(0x89);extra_file_code.push_back(0xC6);
efpush(0x100);emit_call(extra_file_code,0x60008000,0x7FFE00D0u);extra_file_code.push_back(0x89);extra_file_code.push_back(0xC3);
efpush(0x100);emit_call(extra_file_code,0x60008000,0x7FFE00E0u);extra_file_code.push_back(0xF4);
extra_file_space.map(0x60008000,extra_file_code);Cpu extra_file_cpu;extra_file_cpu.guest=&extra_file_space;extra_file_cpu.api_bindings=&extra_file_apis;extra_file_cpu.stack_low=0x70000000;extra_file_cpu.stack_high=0x70010000;extra_file_cpu.r[ESP]=0x70010000;extra_file_cpu.eip=0x60008000;extra_file_cpu.virtual_files["meta.dat"]={'A','B','C','D','E'};GuestFileHandle extra_handle;extra_handle.path="meta.dat";extra_handle.writable=true;extra_handle.position=3;extra_file_cpu.file_handles.emplace(0x100,extra_handle);run(extra_file_cpu,32);fileExtraApiOk=extra_file_cpu.halted&&extra_file_cpu.r[ESI]==0x80u&&extra_file_cpu.r[EBX]==1u&&extra_file_cpu.virtual_files["meta.dat"].size()==3&&extra_file_cpu.file_handles.count(0x100)==1;


 // Runtime regression for FindFirstFileA / FindNextFileA / FindClose.
 // Covers absolute Windows paths, '*' wildcard, result ordering, end-of-enumeration,
 // invalid handles and the WIN32_FIND_DATAA filename layout.
 std::vector<pe32::ApiBinding> find_apis={
  {pe32::ApiId::FindFirstFileA,0x7FFE0400u,8,"FindFirstFileA"},
  {pe32::ApiId::FindNextFileA,0x7FFE0410u,8,"FindNextFileA"},
  {pe32::ApiId::FindClose,0x7FFE0420u,4,"FindClose"}
 };
 pe32::GuestAddressSpace find_space;
  // The executable test buffer is mapped once, after its bytes are assembled.
 find_space.map(0x6000E000,std::vector<uint8_t>(0x1000,0));
 find_space.map(0x70000000,std::vector<uint8_t>(0x10000,0));
 const std::string find_pattern="C:\\Game\\Data\\*.esm";
 for(size_t k=0;k<find_pattern.size();k++) find_space.write8(0x6000E000+uint32_t(k),uint8_t(find_pattern[k]));
 find_space.write8(0x6000E000+uint32_t(find_pattern.size()),0);
 std::vector<uint8_t> find_code;
 auto find_push=[&](uint32_t v){find_code.push_back(0x68);emit32(find_code,v);};
 auto find_call=[&](uint32_t target){emit_call(find_code,0x6000D000,target);};
 find_push(0x6000E100);find_push(0x6000E000);find_call(0x7FFE0400u);
 find_code.push_back(0x89);find_code.push_back(0xC3);
 find_push(0x6000E200);find_code.push_back(0x53);find_call(0x7FFE0410u);
 find_code.push_back(0x89);find_code.push_back(0xC6);
 find_push(0x6000E300);find_code.push_back(0x53);find_call(0x7FFE0410u);
 find_code.push_back(0x89);find_code.push_back(0xC7);
 find_push(0x6000E400);find_code.push_back(0x53);find_call(0x7FFE0410u);
 find_code.push_back(0x89);find_code.push_back(0xC5);
 find_code.push_back(0x53);find_call(0x7FFE0420u);
 find_code.push_back(0x89);find_code.push_back(0xC1);
 find_code.push_back(0x53);find_call(0x7FFE0420u);
 find_code.push_back(0x89);find_code.push_back(0xC2);
 find_code.push_back(0xF4);
 find_space.map(0x6000D000,find_code);
 Cpu find_cpu;find_cpu.guest=&find_space;find_cpu.api_bindings=&find_apis;
 find_cpu.stack_low=0x70000000;find_cpu.stack_high=0x70010000;find_cpu.r[ESP]=0x70010000;find_cpu.eip=0x6000D000;
 find_cpu.virtual_directories.insert("Data");
 find_cpu.virtual_files["Data/Oblivion.esm"]={1,2,3};
 find_cpu.virtual_files["Data/Skyrim.esm"]={4,5};
 find_cpu.virtual_files["Data/Update.esm"]={6};
 find_cpu.virtual_files["Data/readme.txt"]={7};
 run(find_cpu,128);
 auto find_name=[&](uint32_t address){return guest_string(find_cpu,address+44);};
 findApiOk=find_cpu.halted&&find_cpu.r[EBX]>=0x100u&&find_cpu.r[ESI]==1&&
  find_cpu.r[EDI]==1&&find_cpu.r[EBP]==0&&find_cpu.r[ECX]==1&&find_cpu.r[EDX]==0&&
  find_name(0x6000E100)=="Oblivion.esm"&&find_name(0x6000E200)=="Skyrim.esm"&&
  find_name(0x6000E300)=="Update.esm"&&find_space.read32(0x6000E100)==0x80u&&
  find_cpu.find_handles.empty()&&find_cpu.last_error==6u;
 // '?' wildcard regression on a relative path: exactly one-character filename.
 pe32::GuestAddressSpace question_space;
  // The question-wildcard test buffer is mapped once, after its bytes are assembled.
 question_space.map(0x60010000,std::vector<uint8_t>(0x1000,0));
 question_space.map(0x70000000,std::vector<uint8_t>(0x10000,0));
 const std::string question_pattern="Data/?.txt";
 for(size_t k=0;k<question_pattern.size();k++) question_space.write8(0x60010000+uint32_t(k),uint8_t(question_pattern[k]));
 question_space.write8(0x60010000+uint32_t(question_pattern.size()),0);
 std::vector<uint8_t> question_code;
 auto question_push=[&](uint32_t v){question_code.push_back(0x68);emit32(question_code,v);};
 question_push(0x60010100);question_push(0x60010000);emit_call(question_code,0x6000F000,0x7FFE0400u);
 question_code.push_back(0x89);question_code.push_back(0xC3);
 question_push(0x60010200);question_code.push_back(0x53);emit_call(question_code,0x6000F000,0x7FFE0410u);
 question_code.push_back(0x89);question_code.push_back(0xC6);
 question_code.push_back(0x53);emit_call(question_code,0x6000F000,0x7FFE0420u);
 question_code.push_back(0xF4);
 question_space.map(0x6000F000,question_code);
 Cpu question_cpu;question_cpu.guest=&question_space;question_cpu.api_bindings=&find_apis;
 question_cpu.stack_low=0x70000000;question_cpu.stack_high=0x70010000;question_cpu.r[ESP]=0x70010000;question_cpu.eip=0x6000F000;
 question_cpu.virtual_directories.insert("Data");
 question_cpu.virtual_files["Data/a.txt"]={'a'};
 question_cpu.virtual_files["Data/ab.txt"]={'b'};
 run(question_cpu,96);
 findApiOk=findApiOk&&question_cpu.halted&&question_cpu.r[EBX]>=0x100u&&question_cpu.r[ESI]==0&&
  guest_string(question_cpu,0x6001012C)=="a.txt"&&question_cpu.find_handles.empty();

std::vector<pe32::ApiBinding> heap_apis={{pe32::ApiId::GetProcessHeap,0x7FFE0100u,0,"GetProcessHeap"},{pe32::ApiId::HeapAlloc,0x7FFE0110u,12,"HeapAlloc"},{pe32::ApiId::HeapSize,0x7FFE0120u,12,"HeapSize"},{pe32::ApiId::HeapFree,0x7FFE0130u,12,"HeapFree"}};
pe32::GuestAddressSpace heap_space;heap_space.map(0x60009000,std::vector<uint8_t>(0x1000,0));heap_space.map(0x70000000,std::vector<uint8_t>(0x10000,0));
std::vector<uint8_t> heap_code;auto hp=[&](uint32_t v){heap_code.push_back(0x68);emit32(heap_code,v);};emit_call(heap_code,0x6000A000,0x7FFE0100u);heap_code.push_back(0x89);heap_code.push_back(0xC2);
hp(64);hp(8);hp(1);emit_call(heap_code,0x6000A000,0x7FFE0110u);heap_code.push_back(0x89);heap_code.push_back(0xC6);
heap_code.push_back(0x56);hp(0);hp(1);emit_call(heap_code,0x6000A000,0x7FFE0120u);heap_code.push_back(0x89);heap_code.push_back(0xC3);
heap_code.push_back(0x56);hp(0);hp(1);emit_call(heap_code,0x6000A000,0x7FFE0130u);heap_code.push_back(0xF4);
heap_space.map(0x6000A000,heap_code);Cpu heap_cpu;heap_cpu.guest=&heap_space;heap_cpu.api_bindings=&heap_apis;heap_cpu.stack_low=0x70000000;heap_cpu.stack_high=0x70010000;heap_cpu.r[ESP]=0x70010000;heap_cpu.eip=0x6000A000;run(heap_cpu,64);heapApiOk=heap_cpu.halted&&heap_cpu.r[ESI]>=0x50000000u&&heap_cpu.r[EBX]==64&&heap_cpu.r[EAX]==1&&heap_cpu.heap_blocks.empty();

std::vector<pe32::ApiBinding> process_apis={{pe32::ApiId::SetCurrentDirectoryA,0x7FFE0200u,4,"SetCurrentDirectoryA"},{pe32::ApiId::GetCurrentDirectoryA,0x7FFE0210u,8,"GetCurrentDirectoryA"},{pe32::ApiId::SetEnvironmentVariableA,0x7FFE0220u,8,"SetEnvironmentVariableA"},{pe32::ApiId::GetEnvironmentVariableA,0x7FFE0230u,12,"GetEnvironmentVariableA"}};
pe32::GuestAddressSpace process_space;process_space.map(0x6000B000,std::vector<uint8_t>(0x1000,0));process_space.map(0x70000000,std::vector<uint8_t>(0x10000,0));
const std::string cwd_value="D:\\Arena",env_key_value="MODE",env_value="RPG";
auto write_guest_text=[&](uint32_t at,const std::string& value){for(size_t k=0;k<value.size();k++)process_space.write8(at+uint32_t(k),uint8_t(value[k]));process_space.write8(at+uint32_t(value.size()),0);};
write_guest_text(0x6000B000,cwd_value);write_guest_text(0x6000B100,env_key_value);write_guest_text(0x6000B120,env_value);
std::vector<uint8_t> process_code;auto pp=[&](uint32_t v){process_code.push_back(0x68);emit32(process_code,v);};
pp(0x6000B000);emit_call(process_code,0x6000C000,0x7FFE0200u);
pp(0x6000B200);pp(64);emit_call(process_code,0x6000C000,0x7FFE0210u);process_code.push_back(0x89);process_code.push_back(0xC6);
pp(0x6000B120);pp(0x6000B100);emit_call(process_code,0x6000C000,0x7FFE0220u);
pp(64);pp(0x6000B220);pp(0x6000B100);emit_call(process_code,0x6000C000,0x7FFE0230u);process_code.push_back(0x89);process_code.push_back(0xC3);process_code.push_back(0xF4);
process_space.map(0x6000C000,process_code);Cpu process_cpu;process_cpu.guest=&process_space;process_cpu.api_bindings=&process_apis;process_cpu.stack_low=0x70000000;process_cpu.stack_high=0x70010000;process_cpu.r[ESP]=0x70010000;process_cpu.eip=0x6000C000;run(process_cpu,64);processApiOk=process_cpu.halted&&process_cpu.r[ESI]==8&&process_cpu.r[EBX]==3&&process_cpu.current_directory==cwd_value&&guest_string(process_cpu,0x6000B200)==cwd_value&&guest_string(process_cpu,0x6000B220)==env_value&&process_cpu.environment["mode"]==env_value;

std::vector<pe32::ApiBinding> module_apis={{pe32::ApiId::GetCommandLineA,0x7FFE0300u,0,"GetCommandLineA"},{pe32::ApiId::GetModuleFileNameA,0x7FFE0310u,12,"GetModuleFileNameA"},{pe32::ApiId::GetModuleHandleA,0x7FFE0320u,4,"GetModuleHandleA"}};
pe32::GuestAddressSpace module_space;module_space.map(0x6000D000,std::vector<uint8_t>(0x1000,0));module_space.map(0x70000000,std::vector<uint8_t>(0x10000,0));
const std::string module_name="game.exe";for(size_t k=0;k<module_name.size();k++)module_space.write8(0x6000D000u+uint32_t(k),uint8_t(module_name[k]));module_space.write8(0x6000D000u+uint32_t(module_name.size()),0);
std::vector<uint8_t> module_code;auto mp=[&](uint32_t v){module_code.push_back(0x68);emit32(module_code,v);};
emit_call(module_code,0x6000E000,0x7FFE0300u);module_code.push_back(0x89);module_code.push_back(0xC6);
mp(64);mp(0x6000D100);mp(0);emit_call(module_code,0x6000E000,0x7FFE0310u);module_code.push_back(0x89);module_code.push_back(0xC3);
mp(0x6000D000);emit_call(module_code,0x6000E000,0x7FFE0320u);module_code.push_back(0xF4);
module_space.map(0x6000E000,module_code);Cpu module_cpu;module_cpu.guest=&module_space;module_cpu.api_bindings=&module_apis;module_cpu.stack_low=0x70000000;module_cpu.stack_high=0x70010000;module_cpu.r[ESP]=0x70010000;module_cpu.eip=0x6000E000;const auto module_process=win32env::initialize(module_space,module_cpu.module_base,module_cpu.module_path,module_cpu.command_line,module_cpu.current_directory);module_cpu.process_data_ready=true;module_cpu.process_command_line_a=module_process.command_line_ansi;module_cpu.process_command_line_w=module_process.command_line_wide;module_cpu.process_environment_a=module_process.environment_ansi;module_cpu.process_environment_w=module_process.environment;run(module_cpu,64);moduleApiOk=module_cpu.halted&&module_cpu.r[ESI]==module_process.command_line_ansi&&module_cpu.r[EBX]==module_cpu.module_path.size()&&module_cpu.r[EAX]==module_cpu.module_base&&guest_string(module_cpu,module_process.command_line_ansi)==module_cpu.command_line&&guest_string(module_cpu,0x6000D100)==module_cpu.module_path;

std::vector<pe32::ApiBinding> file_meta_apis={{pe32::ApiId::GetFileType,0x7FFE0400u,4,"GetFileType"},{pe32::ApiId::GetFileSizeEx,0x7FFE0410u,8,"GetFileSizeEx"},{pe32::ApiId::GetFullPathNameA,0x7FFE0420u,16,"GetFullPathNameA"}};
pe32::GuestAddressSpace file_meta_space;file_meta_space.map(0x6000F000,std::vector<uint8_t>(0x1000,0));file_meta_space.map(0x70000000,std::vector<uint8_t>(0x10000,0));
const std::string meta_name="save.dat";for(size_t k=0;k<meta_name.size();k++)file_meta_space.write8(0x6000F080u+uint32_t(k),uint8_t(meta_name[k]));file_meta_space.write8(0x6000F080u+uint32_t(meta_name.size()),0);
std::vector<uint8_t> file_meta_code;auto fmp=[&](uint32_t v){file_meta_code.push_back(0x68);emit32(file_meta_code,v);};
fmp(0x101);emit_call(file_meta_code,0x60010000,0x7FFE0400u);file_meta_code.push_back(0x89);file_meta_code.push_back(0xC6);
fmp(0x6000F300);fmp(0x101);emit_call(file_meta_code,0x60010000,0x7FFE0410u);file_meta_code.push_back(0x89);file_meta_code.push_back(0xC3);
fmp(0x6000F200);fmp(0x6000F100);fmp(64);fmp(0x6000F080);emit_call(file_meta_code,0x60010000,0x7FFE0420u);file_meta_code.push_back(0x89);file_meta_code.push_back(0xC7);file_meta_code.push_back(0xF4);
file_meta_space.map(0x60010000,file_meta_code);Cpu file_meta_cpu;file_meta_cpu.guest=&file_meta_space;file_meta_cpu.api_bindings=&file_meta_apis;file_meta_cpu.stack_low=0x70000000;file_meta_cpu.stack_high=0x70010000;file_meta_cpu.r[ESP]=0x70010000;file_meta_cpu.eip=0x60010000;file_meta_cpu.virtual_files["save.dat"]={'1','2','3','4','5'};GuestFileHandle meta_handle;meta_handle.path="save.dat";meta_handle.readable=true;file_meta_cpu.file_handles.emplace(0x101,meta_handle);run(file_meta_cpu,64);fileMetaApiOk=file_meta_cpu.halted&&file_meta_cpu.r[ESI]==1&&file_meta_cpu.r[EBX]==1&&file_meta_cpu.r[EDI]==16&&file_meta_space.read32(0x6000F300)==5&&guest_string(file_meta_cpu,0x6000F100)=="C:\\Game\\save.dat"&&file_meta_space.read32(0x6000F200)==0x6000F108;

std::vector<pe32::ApiBinding> path_apis={{pe32::ApiId::CreateFileA,0x7FFE0500u,28,"CreateFileA"},{pe32::ApiId::GetFileAttributesA,0x7FFE0510u,4,"GetFileAttributesA"}};
pe32::GuestAddressSpace path_space;path_space.map(0x60011000,std::vector<uint8_t>(0x1000,0));path_space.map(0x70000000,std::vector<uint8_t>(0x10000,0));
const std::string odd_path="folder\\.\\save.dat",normal_path="folder/save.dat",bad_path="../secret";
auto put_path=[&](uint32_t at,const std::string& value){for(size_t k=0;k<value.size();k++)path_space.write8(at+uint32_t(k),uint8_t(value[k]));path_space.write8(at+uint32_t(value.size()),0);};
put_path(0x60011000,odd_path);put_path(0x60011100,normal_path);put_path(0x60011200,bad_path);
std::vector<uint8_t> path_code;auto xp=[&](uint32_t v){path_code.push_back(0x68);emit32(path_code,v);};
xp(0);xp(0x80);xp(1);xp(0);xp(0);xp(0x40000000u);xp(0x60011000);emit_call(path_code,0x60012000,0x7FFE0500u);path_code.push_back(0x89);path_code.push_back(0xC6);
xp(0x60011100);emit_call(path_code,0x60012000,0x7FFE0510u);path_code.push_back(0x89);path_code.push_back(0xC3);
xp(0x60011200);emit_call(path_code,0x60012000,0x7FFE0510u);path_code.push_back(0x89);path_code.push_back(0xC7);path_code.push_back(0xF4);
path_space.map(0x60012000,path_code);Cpu path_cpu;path_cpu.guest=&path_space;path_cpu.api_bindings=&path_apis;path_cpu.stack_low=0x70000000;path_cpu.stack_high=0x70010000;path_cpu.r[ESP]=0x70010000;path_cpu.eip=0x60012000;run(path_cpu,64);bool pathHandleOk=path_cpu.r[ESI]>=0x100u;bool pathAttrOk=path_cpu.r[EBX]==0x80u;bool pathTraversalOk=path_cpu.r[EDI]==UINT32_MAX;bool pathFileOk=path_cpu.virtual_files.count("folder/save.dat")==1;bool pathErrorOk=path_cpu.last_error==87;pathApiOk=path_cpu.halted&&pathHandleOk&&pathAttrOk&&pathTraversalOk&&pathFileOk&&pathErrorOk;
try {
    const std::string absolute=canonical_game_path("C:\\Program Files\\Oblivion\\Data\\foo.bsa");
    const std::string rooted=canonical_game_path("\\Data\\Meshes\\tree.nif");
    bool traversalBlocked=false;
    try { (void)canonical_game_path("C:\\Oblivion\\..\\Windows\\system.ini"); }
    catch(...) { traversalBlocked=true; }
    windowsPathOk=absolute=="Program Files/Oblivion/Data/foo.bsa" &&
                  rooted=="Data/Meshes/tree.nif" && traversalBlocked;
} catch(...) { windowsPathOk=false; }
pe32::GuestAddressSpace guest;guest.map_image(loaded);std::vector<uint8_t> guest_stack(0x10000,0);guest.map(0x70000000,guest_stack);guest.write32(0x70000010,0x12345678);guestmemok=guest.region_count()==2&&guest.read8(0x401000)==0xB8&&guest.read32(0x70000010)==0x12345678;try{guest.map(0x401000,std::vector<uint8_t>(16,0));}catch(...){guestguardok=true;}try{(void)guest.read8(0x50000000);}catch(...){guestunmappedok=true;}try{(void)guest.read32(0xFFFFFFFE);}catch(...){guestoverflowok=true;}try{(void)guest.read32(0x7000FFFE);}catch(...){guestreadboundaryok=true;}try{guest.write32(0x7000FFFE,0xAABBCCDD);}catch(...){guestwriteboundaryok=true;}}catch(...){}
Cpu pe_cpu;try{auto loaded=pe32::map_image(pe);auto ep=pe32::resolve_entry_point(loaded);pe32::GuestAddressSpace guest;guest.map_image(loaded);std::vector<uint8_t> stack(0x10000,0);guest.map(0x70000000,stack);pe_cpu.guest=&guest;pe_cpu.stack_low=0x70000000;pe_cpu.stack_high=0x70010000;pe_cpu.r[ESP]=0x70010000;pe_cpu.eip=ep.virtual_address;run(pe_cpu,32);peexecok=pe_cpu.halted&&pe_cpu.r[EAX]==50;}catch(...){}pe[0]='X';try{(void)pe32::parse(pe);}catch(...){badpe=true;}
Cpu stackcpu;pe32::GuestAddressSpace stackspace;std::vector<uint8_t> stackcode={0xB8,0x2A,0,0,0,0x50,0x5B,0xF4};std::vector<uint8_t> stackmem(0x1000,0);stackspace.map(0x1000,stackcode);stackspace.map(0x70000000,stackmem);stackcpu.guest=&stackspace;stackcpu.stack_low=0x70000000;stackcpu.stack_high=0x70001000;stackcpu.r[ESP]=0x70001000;stackcpu.eip=0x1000;bool stackok=false;try{run(stackcpu,20);stackok=stackcpu.halted&&stackcpu.r[EBX]==42&&stackcpu.r[ESP]==0x70001000;}catch(...){}bool stackguard=false;try{stackcpu.r[ESP]=0x70000000;push(stackcpu,1);}catch(...){stackguard=true;}bool stackpopguard=false;try{stackcpu.r[ESP]=0x70001001;pop(stackcpu);}catch(...){stackpopguard=true;}Cpu extra;extra.r[ESP]=STACK_TOP;const uint8_t xp[]={0xB8,0x00,0x20,0,0,0x8D,0x58,0x04,0x43,0x4B,0x85,0xDB,0x87,0xD8,0xF4};for(size_t i=0;i<sizeof(xp);i++)extra.mem[i]=xp[i];uint32_t xn=run(extra,32);bool extraok=extra.halted&&extra.r[EAX]==0x2004&&extra.r[EBX]==0x2000&&!extra.zf;Cpu shifts;shifts.r[ESP]=STACK_TOP;const uint8_t sp[]={0xB8,3,0,0,0,0xC1,0xE0,2,0xC1,0xE8,1,0xF4};for(size_t i=0;i<sizeof(sp);i++)shifts.mem[i]=sp[i];uint32_t shn=run(shifts,20);bool shiftok=shifts.halted&&shifts.r[EAX]==6;Cpu ext2;ext2.r[ESP]=STACK_TOP;const uint8_t e2[]={0xB8,0x80,0,0,0,0x0F,0xB6,0xD8,0x0F,0xBE,0xC8,0x3D,0x80,0,0,0,0x0F,0x94,0xC2,0x0F,0x44,0xF0,0xF4};for(size_t i=0;i<sizeof(e2);i++)ext2.mem[i]=e2[i];uint32_t e2n=run(ext2,32);bool ext2ok=ext2.halted&&ext2.r[EBX]==128&&ext2.r[ECX]==0xFFFFFF80&&getreg8(ext2,2)==1&&ext2.r[ESI]==128;Cpu mul;mul.r[ESP]=STACK_TOP;const uint8_t mp[]={0xB8,6,0,0,0,0xBB,7,0,0,0,0xF7,0xE3,0xF4};for(size_t i=0;i<sizeof(mp);i++)mul.mem[i]=mp[i];uint32_t mn=run(mul,20);bool mulok=mul.halted&&mul.r[EAX]==42&&mul.r[EDX]==0;Cpu imultest;imultest.r[ESP]=STACK_TOP;const uint8_t ip[]={0xB8,6,0,0,0,0xBB,0xF9,0xFF,0xFF,0xFF,0xF7,0xEB,0xB9,3,0,0,0,0x0F,0xAF,0xC1,0x6A,0xFF,0x5E,0xF4};for(size_t i=0;i<sizeof(ip);i++)imultest.mem[i]=ip[i];uint32_t in=run(imultest,40);bool imulok=imultest.halted&&imultest.r[EAX]==uint32_t(-126)&&imultest.r[EDX]==0xFFFFFFFFu&&imultest.r[ESI]==0xFFFFFFFFu&&!imultest.cf&&!imultest.of;
Cpu bytearith;bytearith.r[ESP]=STACK_TOP;const uint8_t ba[]={0xB8,0,0x7F,0,0,0xBB,0,1,0,0,0x00,0xFC,0xB1,0xFF,0x80,0xE9,1,0x0C,0x80,0x3C,0x80,0xF4};for(size_t i=0;i<sizeof(ba);i++)bytearith.mem[i]=ba[i];run(bytearith,32);bool bytearithok=bytearith.halted&&bytearith.r[EAX]==0x00008080u&&getreg8(bytearith,1)==0xFE&&bytearith.zf;Cpu bytecarry;bytecarry.r[ESP]=STACK_TOP;const uint8_t bc[]={0xB0,0,0x3C,1,0x1C,0,0x14,0,0xF4};for(size_t i=0;i<sizeof(bc);i++)bytecarry.mem[i]=bc[i];run(bytecarry,16);bool bytecarryok=bytecarry.halted&&getreg8(bytecarry,0)==0&&bytecarry.cf;Cpu pusha;pusha.r[ESP]=STACK_TOP;pusha.r[EAX]=1;pusha.r[ECX]=2;pusha.r[EDX]=3;pusha.r[EBX]=4;pusha.r[EBP]=6;pusha.r[ESI]=7;pusha.r[EDI]=8;const uint8_t pa[]={0x60,0xB8,0,0,0,0,0x61,0xF4};for(size_t i=0;i<sizeof(pa);i++)pusha.mem[i]=pa[i];run(pusha,24);bool pushaok=pusha.halted&&pusha.r[EAX]==1&&pusha.r[ECX]==2&&pusha.r[EDX]==3&&pusha.r[EBX]==4&&pusha.r[EBP]==6&&pusha.r[ESI]==7&&pusha.r[EDI]==8&&pusha.r[ESP]==STACK_TOP;Cpu adcsbb;adcsbb.r[ESP]=STACK_TOP;const uint8_t asb[]={0xB8,0xFF,0xFF,0xFF,0xFF,0x05,1,0,0,0,0x15,1,0,0,0,0x89,0xC2,0xBB,1,0,0,0,0xB8,0,0,0,0,0x39,0xD8,0x1B,0xC3,0xF4};for(size_t i=0;i<sizeof(asb);i++)adcsbb.mem[i]=asb[i];run(adcsbb,32);bool adcsbbok=adcsbb.halted&&adcsbb.r[EDX]==2&&adcsbb.r[EAX]==0xFFFFFFFEu&&adcsbb.cf;Cpu divtest;divtest.r[ESP]=STACK_TOP;const uint8_t dp[]={0xB8,100,0,0,0,0xBB,7,0,0,0,0x31,0xD2,0xF7,0xF3,0xF4};for(size_t i=0;i<sizeof(dp);i++)divtest.mem[i]=dp[i];uint32_t dn=run(divtest,24);bool divok=divtest.halted&&divtest.r[EAX]==14&&divtest.r[EDX]==2;Cpu idivtest;idivtest.r[ESP]=STACK_TOP;const uint8_t idp[]={0xB8,0xF4,0xFF,0xFF,0xFF,0xBA,0xFF,0xFF,0xFF,0xFF,0xBB,2,0,0,0,0xF7,0xFB,0xF4};for(size_t i=0;i<sizeof(idp);i++)idivtest.mem[i]=idp[i];run(idivtest,24);bool idivok=idivtest.halted&&idivtest.r[EAX]==0xFFFFFFFAu&&idivtest.r[EDX]==0;Cpu divzero;divzero.r[ESP]=STACK_TOP;const uint8_t dzp[]={0x31,0xC9,0xF7,0xF1,0xF4};for(size_t i=0;i<sizeof(dzp);i++)divzero.mem[i]=dzp[i];bool divzerook=false;try{run(divzero,10);}catch(...){divzerook=true;}Cpu leatest;leatest.r[ESP]=STACK_TOP;leatest.r[EAX]=0xFFFFFFFFu;const uint8_t lp[]={0x8D,0x18,0xF4};for(size_t i=0;i<sizeof(lp);i++)leatest.mem[i]=lp[i];run(leatest,8);bool leaok=leatest.halted&&leatest.r[EBX]==0xFFFFFFFFu;Cpu stringtest;stringtest.r[ESP]=STACK_TOP;stringtest.r[ESI]=0x1000;stringtest.r[EDI]=0x2000;stringtest.r[ECX]=4;const uint8_t stringdata[]={0x11,0x22,0x33,0x44};for(size_t i=0;i<4;i++)stringtest.mem[0x1000+i]=stringdata[i];const uint8_t stringcode[]={0xF3,0xA4,0xF4};for(size_t i=0;i<sizeof(stringcode);i++)stringtest.mem[i]=stringcode[i];run(stringtest,16);bool stringok=stringtest.halted&&stringtest.r[ECX]==0&&stringtest.r[ESI]==0x1004&&stringtest.r[EDI]==0x2004&&std::equal(stringdata,stringdata+4,stringtest.mem.begin()+0x2000);Cpu stringreverse;stringreverse.r[ESP]=STACK_TOP;stringreverse.r[ESI]=0x1003;stringreverse.r[EDI]=0x2003;stringreverse.r[ECX]=4;stringreverse.mem[0x1000]=0x11;stringreverse.mem[0x1001]=0x22;stringreverse.mem[0x1002]=0x33;stringreverse.mem[0x1003]=0x44;stringreverse.mem[0]=0xFD;stringreverse.mem[1]=0xF3;stringreverse.mem[2]=0xA4;stringreverse.mem[3]=0xF4;run(stringreverse,16);stringok=stringok&&stringreverse.halted&&stringreverse.df&&stringreverse.r[ECX]==0&&stringreverse.r[ESI]==0x0FFFu&&stringreverse.r[EDI]==0x1FFF&&stringreverse.mem[0x2000]==0x11&&stringreverse.mem[0x2003]==0x44;Cpu stos;stos.r[ESP]=STACK_TOP;stos.r[EAX]=0xAABBCCDD;stos.r[EDI]=0x3000;stos.r[ECX]=2;const uint8_t stoscode[]={0xF3,0xAB,0xF4};for(size_t i=0;i<sizeof(stoscode);i++)stos.mem[i]=stoscode[i];run(stos,16);stringok=stringok&&stos.halted&&stos.r[ECX]==0&&rd(stos.mem,0x3000)==0xAABBCCDD&&rd(stos.mem,0x3004)==0xAABBCCDD;Cpu cmps;cmps.r[ESP]=STACK_TOP;cmps.r[ESI]=0x1000;cmps.r[EDI]=0x2000;cmps.r[ECX]=3;cmps.mem[0x1000]=1;cmps.mem[0x1001]=2;cmps.mem[0x1002]=3;cmps.mem[0x2000]=1;cmps.mem[0x2001]=9;cmps.mem[0x2002]=3;const uint8_t cmpscode[]={0xF3,0xA6,0xF4};for(size_t i=0;i<sizeof(cmpscode);i++)cmps.mem[i]=cmpscode[i];run(cmps,16);stringok=stringok&&cmps.halted&&cmps.r[ECX]==1&&cmps.r[ESI]==0x1002&&cmps.r[EDI]==0x2002&&!cmps.zf;Cpu scas;scas.r[ESP]=STACK_TOP;scas.r[EAX]=0x22;scas.r[EDI]=0x3000;scas.r[ECX]=3;scas.mem[0x3000]=0x11;scas.mem[0x3001]=0x22;scas.mem[0x3002]=0x33;const uint8_t scascode[]={0xF2,0xAE,0xF4};for(size_t i=0;i<sizeof(scascode);i++)scas.mem[i]=scascode[i];run(scas,16);stringok=stringok&&scas.halted&&scas.r[ECX]==1&&scas.r[EDI]==0x3002&&scas.zf;
Cpu extraops;extraops.r[ESP]=STACK_TOP;const uint8_t eop[]={0xB8,0x11,0x22,0x33,0x44,0x0F,0xC8,0x89,0xC7,0xB8,0x80,0,0,0,0x0F,0xBC,0xC8,0x89,0xCE,0xB8,5,0,0,0,0xBB,5,0,0,0,0xB9,9,0,0,0,0x0F,0xB1,0xCB,0x89,0xDA,0xB8,5,0,0,0,0xBB,3,0,0,0,0x0F,0xC1,0xD8,0xF4};for(size_t i=0;i<sizeof(eop);i++)extraops.mem[i]=eop[i];run(extraops,64);bool extraopsok=extraops.halted&&extraops.r[EAX]==8&&extraops.r[EBX]==5&&extraops.r[EDX]==9&&extraops.r[ESI]==7&&extraops.r[EDI]==0x11223344u;
Cpu cpuidtest;cpuidtest.r[ESP]=STACK_TOP;const uint8_t cp[]={0xB8,0,0,0,0,0x0F,0xA2,0xF4};for(size_t i=0;i<sizeof(cp);i++)cpuidtest.mem[i]=cp[i];run(cpuidtest,16);bool cpuidok=cpuidtest.halted&&cpuidtest.r[EAX]==1&&cpuidtest.r[EBX]==0x756E6547u&&cpuidtest.r[EDX]==0x49656E69u&&cpuidtest.r[ECX]==0x6C65746Eu;
Cpu ssetest;ssetest.r[ESP]=STACK_TOP;const uint8_t ssecode[]={0x0F,0x10,0x05,0x00,0x10,0x00,0x00,0x0F,0x11,0x05,0x10,0x10,0x00,0x00,0x0F,0x57,0xC0,0xF4};for(size_t i=0;i<sizeof(ssecode);i++)ssetest.mem[i]=ssecode[i];const uint8_t sseinput[16]={0x00,0x00,0x80,0x3F,0x00,0x00,0x00,0x40,0x00,0x00,0x40,0x40,0x00,0x00,0x80,0x40};for(size_t i=0;i<16;i++)ssetest.mem[0x1000+i]=sseinput[i];bool sseok=false;try{run(ssetest,32);sseok=ssetest.halted&&std::equal(sseinput,sseinput+16,ssetest.mem.begin()+0x1010)&&std::all_of(std::begin(ssetest.xmm[0]),std::end(ssetest.xmm[0]),[](uint8_t v){return v==0;});}catch(...){sseok=false;}
Cpu sse2test;sse2test.r[ESP]=STACK_TOP;
const uint8_t sse2code[]={0xB8,0x78,0x56,0x34,0x12,0x66,0x0F,0x6E,0xC0,0x66,0x0F,0x7E,0xC3,0x66,0x0F,0x6F,0x0D,0x00,0x10,0x00,0x00,0x66,0x0F,0x7F,0x0D,0x10,0x10,0x00,0x00,0xF3,0x0F,0x6F,0x15,0x20,0x10,0x00,0x00,0xF3,0x0F,0x7F,0x15,0x30,0x10,0x00,0x00,0xF4};
for(size_t i=0;i<sizeof(sse2code);i++)sse2test.mem[i]=sse2code[i];
uint8_t sse2dataA[16],sse2dataB[16];for(unsigned i=0;i<16;i++){sse2dataA[i]=uint8_t(0x10u+i);sse2dataB[i]=uint8_t(0xA0u+i);sse2test.mem[0x1000u+i]=sse2dataA[i];sse2test.mem[0x1020u+i]=sse2dataB[i];}
bool sse2ok=false;try{run(sse2test,48);uint32_t movdValue=0;std::memcpy(&movdValue,sse2test.xmm[0],4);sse2ok=sse2test.halted&&sse2test.r[EBX]==0x12345678u&&movdValue==0x12345678u&&std::all_of(sse2test.xmm[0]+4,sse2test.xmm[0]+16,[](uint8_t v){return v==0;})&&std::equal(sse2dataA,sse2dataA+16,sse2test.mem.begin()+0x1010)&&std::equal(sse2dataB,sse2dataB+16,sse2test.mem.begin()+0x1030);}catch(...){sse2ok=false;}
Cpu sseVectorTest;sseVectorTest.r[ESP]=STACK_TOP;
const uint8_t sseVectorCode[]={0x0F,0x10,0x05,0x00,0x10,0x00,0x00,0x0F,0x51,0xC8,0x0F,0xC6,0xC8,0x1B,0x0F,0x14,0xD0,0xF3,0x0F,0x51,0xD8,0xF4};
for(size_t i=0;i<sizeof(sseVectorCode);i++)sseVectorTest.mem[i]=sseVectorCode[i];
const float sseVectorInput[4]={1.0f,4.0f,9.0f,16.0f};
std::memcpy(sseVectorTest.mem.data()+0x1000,sseVectorInput,sizeof(sseVectorInput));
const float sseDstInit[4]={10.0f,20.0f,30.0f,40.0f};
std::memcpy(sseVectorTest.xmm[2],sseDstInit,sizeof(sseDstInit));
const float sseScalarInit[4]={99.0f,7.0f,8.0f,9.0f};
std::memcpy(sseVectorTest.xmm[3],sseScalarInit,sizeof(sseScalarInit));
bool sseVectorOk=false;
try{
 run(sseVectorTest,32);
 float shuffleLanes[4]{},unpackLanes[4]{},scalarLanes[4]{};
 std::memcpy(shuffleLanes,sseVectorTest.xmm[1],16);
 std::memcpy(unpackLanes,sseVectorTest.xmm[2],16);
 std::memcpy(scalarLanes,sseVectorTest.xmm[3],16);
 sseVectorOk=sseVectorTest.halted&&shuffleLanes[0]==4.0f&&shuffleLanes[1]==3.0f&&shuffleLanes[2]==4.0f&&shuffleLanes[3]==1.0f&&
 unpackLanes[0]==10.0f&&unpackLanes[1]==1.0f&&unpackLanes[2]==20.0f&&unpackLanes[3]==4.0f&&
 scalarLanes[0]==1.0f&&scalarLanes[1]==7.0f&&scalarLanes[2]==8.0f&&scalarLanes[3]==9.0f;
}catch(...){sseVectorOk=false;}


Cpu sseShuffleTest;sseShuffleTest.r[ESP]=STACK_TOP;
const uint8_t sseShuffleCode[]={0x66,0x0F,0xC6,0xC1,0x01,0x0F,0x15,0xD3,0x66,0x0F,0x15,0xE5,0x0F,0x51,0xF7,0xF4};
for(size_t i=0;i<sizeof(sseShuffleCode);i++)sseShuffleTest.mem[i]=sseShuffleCode[i];
const double shufflePdA[2]={10.0,20.0},shufflePdB[2]={30.0,40.0};
const float unpckHighA[4]={1.0f,2.0f,3.0f,4.0f},unpckHighB[4]={5.0f,6.0f,7.0f,8.0f};
const float sqrtPackedInput[4]={1.0f,4.0f,9.0f,16.0f};
std::memcpy(sseShuffleTest.xmm[0],shufflePdA,16);std::memcpy(sseShuffleTest.xmm[1],shufflePdB,16);
std::memcpy(sseShuffleTest.xmm[2],unpckHighA,16);std::memcpy(sseShuffleTest.xmm[3],unpckHighB,16);
std::memcpy(sseShuffleTest.xmm[4],shufflePdA,16);std::memcpy(sseShuffleTest.xmm[5],shufflePdB,16);
std::memcpy(sseShuffleTest.xmm[7],sqrtPackedInput,16);
bool sseShuffleOk=false;
try{
 run(sseShuffleTest,24);
 double shufpd[2]{},unpckhpd[2]{};float unpckhps[4]{},sqrtps[4]{};
 std::memcpy(shufpd,sseShuffleTest.xmm[0],16);std::memcpy(unpckhps,sseShuffleTest.xmm[2],16);
 std::memcpy(unpckhpd,sseShuffleTest.xmm[4],16);std::memcpy(sqrtps,sseShuffleTest.xmm[6],16);
 sseShuffleOk=sseShuffleTest.halted&&shufpd[0]==20.0&&shufpd[1]==40.0&&
 unpckhps[0]==3.0f&&unpckhps[1]==7.0f&&unpckhps[2]==4.0f&&unpckhps[3]==8.0f&&
 unpckhpd[0]==20.0&&unpckhpd[1]==40.0&&
 sqrtps[0]==1.0f&&sqrtps[1]==2.0f&&sqrtps[2]==3.0f&&sqrtps[3]==4.0f;
}catch(...){sseShuffleOk=false;}


Cpu sseLogicTest;sseLogicTest.r[ESP]=STACK_TOP;
const uint8_t sseLogicCode[]={0x0F,0x54,0xC1,0x0F,0xC2,0xD3,0x00,0xF4};
for(size_t i=0;i<sizeof(sseLogicCode);i++)sseLogicTest.mem[i]=sseLogicCode[i];
const uint32_t logicA[4]={0xFF00u,0x0F0Fu,0xAAAAu,0x5555u},logicB[4]={0x0FF0u,0x00FFu,0xCCCCu,0x3333u};
const float cmpA[4]={1.0f,4.0f,9.0f,16.0f},cmpB[4]={1.0f,5.0f,8.0f,20.0f};
std::memcpy(sseLogicTest.xmm[0],logicA,16);std::memcpy(sseLogicTest.xmm[1],logicB,16);
std::memcpy(sseLogicTest.xmm[2],cmpA,16);std::memcpy(sseLogicTest.xmm[3],cmpB,16);
bool sseLogicOk=false;
try{
 run(sseLogicTest,16);uint32_t andLanes[4]{},cmpMasks[4]{};
 std::memcpy(andLanes,sseLogicTest.xmm[0],16);std::memcpy(cmpMasks,sseLogicTest.xmm[2],16);
 sseLogicOk=sseLogicTest.halted&&andLanes[0]==(logicA[0]&logicB[0])&&andLanes[1]==(logicA[1]&logicB[1])&&
 andLanes[2]==(logicA[2]&logicB[2])&&andLanes[3]==(logicA[3]&logicB[3])&&
 cmpMasks[0]==0u&&cmpMasks[1]==0xFFFFFFFFu&&cmpMasks[2]==0u&&cmpMasks[3]==0xFFFFFFFFu;
}catch(...){sseLogicOk=false;}
Cpu sseMinMaxTest;sseMinMaxTest.r[ESP]=STACK_TOP;
const uint8_t sseMinMaxCode[]={0x0F,0x5D,0xC1,0xF3,0x0F,0x5F,0xC2,0xF4};
for(size_t i=0;i<sizeof(sseMinMaxCode);i++)sseMinMaxTest.mem[i]=sseMinMaxCode[i];
const float minMaxA[4]={1.0f,5.0f,9.0f,16.0f},minMaxB[4]={2.0f,4.0f,10.0f,15.0f},minMaxC[4]={3.0f,30.0f,40.0f,50.0f};
std::memcpy(sseMinMaxTest.xmm[0],minMaxA,16);std::memcpy(sseMinMaxTest.xmm[1],minMaxB,16);std::memcpy(sseMinMaxTest.xmm[2],minMaxC,16);
bool sseMinMaxOk=false;
try{run(sseMinMaxTest,16);float out[4]{};std::memcpy(out,sseMinMaxTest.xmm[0],16);sseMinMaxOk=sseMinMaxTest.halted&&out[0]==3.0f&&out[1]==4.0f&&out[2]==9.0f&&out[3]==15.0f;}catch(...){sseMinMaxOk=false;}

Cpu sseLogicExtendedTest;sseLogicExtendedTest.r[ESP]=STACK_TOP;
const uint8_t sseLogicExtendedCode[]={0x0F,0x55,0xC1,0x0F,0x56,0xC2,0xF3,0x0F,0xC2,0xC3,0x00,0xF4};
for(size_t i=0;i<sizeof(sseLogicExtendedCode);i++)sseLogicExtendedTest.mem[i]=sseLogicExtendedCode[i];
const uint32_t logicExtA[4]={0x0F0F0F0Fu,0xAAAAAAAAu,0x12345678u,0xFFFFFFFFu};
const uint32_t logicExtB[4]={0x33333333u,0x55555555u,0x87654321u,0x0F0F0F0Fu};
const uint32_t logicExtC[4]={0x80000000u,0x01010101u,0x0000FFFFu,0xF0F0F0F0u};
uint32_t logicExtExpected[4]{};
for(unsigned i=0;i<4;i++)logicExtExpected[i]=(~logicExtA[i]&logicExtB[i])|logicExtC[i];
std::memcpy(sseLogicExtendedTest.xmm[0],logicExtA,16);
std::memcpy(sseLogicExtendedTest.xmm[1],logicExtB,16);
std::memcpy(sseLogicExtendedTest.xmm[2],logicExtC,16);
std::memcpy(sseLogicExtendedTest.xmm[3],logicExtExpected,4);
bool sseLogicExtendedOk=false;
try{
 run(sseLogicExtendedTest,24);
 uint32_t logicExtOut[4]{};
 std::memcpy(logicExtOut,sseLogicExtendedTest.xmm[0],16);
 sseLogicExtendedOk=sseLogicExtendedTest.halted&&logicExtOut[0]==0xFFFFFFFFu&&
 logicExtOut[1]==logicExtExpected[1]&&logicExtOut[2]==logicExtExpected[2]&&logicExtOut[3]==logicExtExpected[3];
}catch(...){sseLogicExtendedOk=false;}




 Cpu fxsaveTest;fxsaveTest.r[ESP]=STACK_TOP;fxsaveTest.r[EAX]=0x200u;fxsaveTest.x87_control=0x027Fu;fxsaveTest.x87_status=0x0234u;fxsaveTest.x87_top=0;fxsaveTest.mxcsr=0x1F80u;fxsaveTest.x87[0]=3.25;fxsaveTest.x87_tag=0x01u;for(unsigned i=0;i<16;i++)fxsaveTest.xmm[2][i]=uint8_t(i*7u);const uint8_t fxcode[]={0x0F,0xAE,0x00,0x0F,0xAE,0x08,0xF4};for(size_t i=0;i<sizeof(fxcode);i++)fxsaveTest.mem[i]=fxcode[i];bool fxSaved=false;try{run(fxsaveTest,1);}catch(const std::exception&){fxSaved=fxsaveTest.eip==3u&&!fxsaveTest.halted;}fxsaveTest.x87_control=0x037Fu;fxsaveTest.x87_status=0;fxsaveTest.x87_top=0;fxsaveTest.x87_tag=0;fxsaveTest.x87[0]=9.5;fxsaveTest.mxcsr=0x3F80u;std::memset(fxsaveTest.xmm,0,sizeof(fxsaveTest.xmm));run(fxsaveTest,16);bool fxsaveOk=fxSaved&&fxsaveTest.halted&&fxsaveTest.x87_control==0x027Fu&&fxsaveTest.x87_status==0x0234u&&fxsaveTest.x87_top==0u&&fxsaveTest.x87[0]==3.25&&fxsaveTest.x87_tag==0x01u&&fxsaveTest.mxcsr==0x1F80u&&fxsaveTest.xmm[2][0]==0u&&fxsaveTest.xmm[2][7]==49u&&fxsaveTest.xmm[2][15]==105u;
 Cpu imul_imm8;imul_imm8.r[ESP]=STACK_TOP;const uint8_t iim8[]={0xB8,6,0,0,0,0xBB,0xF9,0xFF,0xFF,0xFF,0x6B,0xC3,0xFE,0xF4};for(size_t i=0;i<sizeof(iim8);i++)imul_imm8.mem[i]=iim8[i];run(imul_imm8,24);bool imulImm8Ok=imul_imm8.halted&&imul_imm8.r[EAX]==14&&!imul_imm8.cf&&!imul_imm8.of;
 Cpu imul_imm32;imul_imm32.r[ESP]=STACK_TOP;const uint8_t iim32[]={0xB8,0,0,0,0,0xBB,0,0,0,0x40,0x69,0xC3,4,0,0,0,0xF4};for(size_t i=0;i<sizeof(iim32);i++)imul_imm32.mem[i]=iim32[i];run(imul_imm32,24);bool imulImm32Ok=imul_imm32.halted&&imul_imm32.r[EAX]==0&&imul_imm32.cf&&imul_imm32.of;bool imulImmediateOk=imulImm8Ok&&imulImm32Ok;
Cpu f7test;f7test.r[ESP]=STACK_TOP;const uint8_t ftcode[]={0xB8,0x10,0,0,0,0xF7,0xC0,0x0F,0,0,0,0xF4};for(size_t i=0;i<sizeof(ftcode);i++)f7test.mem[i]=ftcode[i];run(f7test,16);bool f7testOk=f7test.halted&&f7test.r[EAX]==16&&f7test.zf&&!f7test.cf&&!f7test.of;Cpu f7not;f7not.r[ESP]=STACK_TOP;f7not.r[EAX]=0x0Fu;f7not.cf=true;f7not.zf=true;const uint8_t fncode[]={0xF7,0xD0,0xF4};for(size_t i=0;i<sizeof(fncode);i++)f7not.mem[i]=fncode[i];run(f7not,8);bool f7notOk=f7not.halted&&f7not.r[EAX]==0xFFFFFFF0u&&f7not.cf&&f7not.zf;Cpu f7neg;f7neg.r[ESP]=STACK_TOP;f7neg.r[EAX]=1;const uint8_t fgcode[]={0xF7,0xD8,0xF4};for(size_t i=0;i<sizeof(fgcode);i++)f7neg.mem[i]=fgcode[i];run(f7neg,8);bool f7negOk=f7neg.halted&&f7neg.r[EAX]==0xFFFFFFFFu&&f7neg.cf&&f7neg.sf&&!f7neg.zf&&!f7neg.of;bool f7UnaryOk=f7testOk&&f7notOk&&f7negOk;
std::vector<pe32::ApiBinding> win_apis={{pe32::ApiId::QueryPerformanceFrequency,0x7FFE0600u,4,"QueryPerformanceFrequency"},{pe32::ApiId::Sleep,0x7FFE0610u,4,"Sleep"},{pe32::ApiId::QueryPerformanceCounter,0x7FFE0620u,4,"QueryPerformanceCounter"},{pe32::ApiId::GetSystemInfo,0x7FFE0630u,4,"GetSystemInfo"},{pe32::ApiId::IsDebuggerPresent,0x7FFE0640u,0,"IsDebuggerPresent"},{pe32::ApiId::GetVersion,0x7FFE0650u,0,"GetVersion"},{pe32::ApiId::GetTickCount64,0x7FFE0660u,0,"GetTickCount64"},{pe32::ApiId::GetSystemTimeAsFileTime,0x7FFE0670u,4,"GetSystemTimeAsFileTime"}};
pe32::GuestAddressSpace win_space;win_space.map(0x60013000,std::vector<uint8_t>(0x1000,0));win_space.map(0x70000000,std::vector<uint8_t>(0x10000,0));win_space.map(0x71000000,std::vector<uint8_t>(0x100,0));
std::vector<uint8_t> win_code;auto wp=[&](uint32_t v){win_code.push_back(0x68);for(int k=0;k<4;k++)win_code.push_back(uint8_t(v>>(8*k)));};auto emit_win_call=[&](uint32_t base,uint32_t target){uint32_t next=base+uint32_t(win_code.size())+5;win_code.push_back(0xE8);uint32_t d=target-next;for(int k=0;k<4;k++)win_code.push_back(uint8_t(d>>(8*k)));};wp(0x71000000);emit_win_call(0x60014000,0x7FFE0600u);win_code.push_back(0x89);win_code.push_back(0xC3);wp(125);emit_win_call(0x60014000,0x7FFE0610u);wp(0x71000008);emit_win_call(0x60014000,0x7FFE0620u);win_code.push_back(0x89);win_code.push_back(0xC6);wp(0x71000010);emit_win_call(0x60014000,0x7FFE0630u);emit_win_call(0x60014000,0x7FFE0640u);win_code.push_back(0x89);win_code.push_back(0xC7);emit_win_call(0x60014000,0x7FFE0650u);win_code.push_back(0x89);win_code.push_back(0xC1);emit_win_call(0x60014000,0x7FFE0660u);wp(0x71000040);emit_win_call(0x60014000,0x7FFE0670u);win_code.push_back(0xF4);win_space.map(0x60014000,win_code);
Cpu win_cpu;win_cpu.guest=&win_space;win_cpu.api_bindings=&win_apis;win_cpu.stack_low=0x70000000;win_cpu.stack_high=0x70010000;win_cpu.r[ESP]=0x70010000;win_cpu.eip=0x60014000;run(win_cpu,128);
uint64_t qpf=uint64_t(win_space.read32(0x71000000))|(uint64_t(win_space.read32(0x71000004))<<32);uint64_t qpc=uint64_t(win_space.read32(0x71000008))|(uint64_t(win_space.read32(0x7100000C))<<32);uint64_t ft=uint64_t(win_space.read32(0x71000040))|(uint64_t(win_space.read32(0x71000044))<<32);
bool winApiOk=win_cpu.halted&&qpf==10000000ull&&qpc>=1250000ull&&qpc<1250010ull&&win_space.read32(0x71000014)==4096&&win_space.read32(0x71000024)==1&&win_cpu.r[EDI]==0&&win_cpu.r[ECX]==0x4A65000Au&&win_cpu.r[EAX]==125&&ft==116444736001250000ull;
 // WinMM + SYSTEMTIME regression: multimedia clock, period calls, caps and virtual calendar.
 std::vector<pe32::ApiBinding> winmm_apis={
  {pe32::ApiId::GetSystemTime,0x7FFE0680u,4,"GetSystemTime"},
  {pe32::ApiId::GetLocalTime,0x7FFE0690u,4,"GetLocalTime"},
  {pe32::ApiId::TimeGetTime,0x7FFE06A0u,0,"timeGetTime"},
  {pe32::ApiId::TimeBeginPeriod,0x7FFE06B0u,4,"timeBeginPeriod"},
  {pe32::ApiId::TimeEndPeriod,0x7FFE06C0u,4,"timeEndPeriod"},
  {pe32::ApiId::TimeGetDevCaps,0x7FFE06D0u,8,"timeGetDevCaps"},
  {pe32::ApiId::TimeGetSystemTime,0x7FFE06E0u,8,"timeGetSystemTime"}
 };
 pe32::GuestAddressSpace winmm_space;
 winmm_space.map(0x60015000u,std::vector<uint8_t>(0x1000u,0u));
 winmm_space.map(0x70000000u,std::vector<uint8_t>(0x10000u,0u));
 winmm_space.map(0x71000000u,std::vector<uint8_t>(0x1000u,0u));
 std::vector<uint8_t> winmm_code;
 auto wmp=[&](uint32_t v){winmm_code.push_back(0x68);for(int k=0;k<4;k++)winmm_code.push_back(uint8_t(v>>(8*k)));};
 auto wmc=[&](uint32_t target){uint32_t next=0x60015000u+uint32_t(winmm_code.size())+5u;winmm_code.push_back(0xE8);uint32_t d=target-next;for(int k=0;k<4;k++)winmm_code.push_back(uint8_t(d>>(8*k)));};
 wmp(0x71000000u);wmc(0x7FFE0680u);
 wmp(0x71000020u);wmc(0x7FFE0690u);
 wmc(0x7FFE06A0u);winmm_code.push_back(0x89);winmm_code.push_back(0xC3);
 wmp(1u);wmc(0x7FFE06B0u);winmm_code.push_back(0x89);winmm_code.push_back(0xC6);
 wmp(1u);wmc(0x7FFE06C0u);winmm_code.push_back(0x89);winmm_code.push_back(0xC7);
 wmp(8u);wmp(0x71000040u);wmc(0x7FFE06D0u);
 wmp(12u);wmp(0x71000050u);wmc(0x7FFE06E0u);
 winmm_code.push_back(0xF4);winmm_space.map(0x60015000u,winmm_code);
 Cpu winmm_cpu;winmm_cpu.guest=&winmm_space;winmm_cpu.api_bindings=&winmm_apis;
 winmm_cpu.stack_low=0x70000000u;winmm_cpu.stack_high=0x70010000u;
 winmm_cpu.r[ESP]=0x70010000u;winmm_cpu.eip=0x60015000u;run(winmm_cpu,160u);
 const uint16_t system_year=uint16_t(winmm_space.read8(0x71000000u)|(uint16_t(winmm_space.read8(0x71000001u))<<8u));
 const uint16_t system_month=uint16_t(winmm_space.read8(0x71000002u)|(uint16_t(winmm_space.read8(0x71000003u))<<8u));
 const uint16_t system_day=uint16_t(winmm_space.read8(0x71000006u)|(uint16_t(winmm_space.read8(0x71000007u))<<8u));
 const uint16_t local_year=uint16_t(winmm_space.read8(0x71000020u)|(uint16_t(winmm_space.read8(0x71000021u))<<8u));
 const uint16_t local_month=uint16_t(winmm_space.read8(0x71000022u)|(uint16_t(winmm_space.read8(0x71000023u))<<8u));
 const uint16_t local_day=uint16_t(winmm_space.read8(0x71000026u)|(uint16_t(winmm_space.read8(0x71000027u))<<8u));
 bool winmmApiOk=winmm_cpu.halted&&winmm_cpu.r[EBX]==16u&&winmm_cpu.r[ESI]==0u&&winmm_cpu.r[EDI]==0u&&
  system_year==1970u&&system_month==1u&&system_day==1u&&
  local_year>=1969u&&local_year<=1970u&&local_month>=1u&&local_month<=12u&&local_day>=1u&&local_day<=31u&&
  winmm_space.read32(0x71000040u)==1u&&winmm_space.read32(0x71000044u)==1000u&&
  winmm_space.read32(0x71000050u)==1u&&winmm_space.read32(0x71000054u)==16u;

 // USER32 regression: desktop pseudo-window, handle validation, PID output, cursor and key-state queries.
 // Reset process-global Android input state so this self-test is deterministic even
 // when touch/gamepad events arrived before the diagnostic suite was requested.
 for (auto& key : g_virtual_keys) key.store(0u, std::memory_order_relaxed);
 g_virtual_mouse_x.store(0, std::memory_order_relaxed);
 g_virtual_mouse_y.store(0, std::memory_order_relaxed);
 std::vector<pe32::ApiBinding> user32_apis={
  {pe32::ApiId::GetDesktopWindow,0x7FFE0900u,0,"GetDesktopWindow"},
  {pe32::ApiId::IsWindow,0x7FFE0910u,4,"IsWindow"},
  {pe32::ApiId::GetWindowThreadProcessId,0x7FFE0920u,8,"GetWindowThreadProcessId"},
  {pe32::ApiId::GetCursorPos,0x7FFE0930u,4,"GetCursorPos"},
  {pe32::ApiId::SetCursorPos,0x7FFE0940u,8,"SetCursorPos"},
  {pe32::ApiId::GetDoubleClickTime,0x7FFE0950u,0,"GetDoubleClickTime"},
  {pe32::ApiId::GetKeyState,0x7FFE0960u,4,"GetKeyState"}
 };
 pe32::GuestAddressSpace user32_space;user32_space.map(0x70000000u,std::vector<uint8_t>(0x10000,0));user32_space.map(0x71000000u,std::vector<uint8_t>(0x100,0));
 std::vector<uint8_t> user32_code;
 auto u32emit32=[&](uint32_t v){for(int k=0;k<4;k++)user32_code.push_back(uint8_t(v>>(8*k)));};
 auto u32push=[&](uint32_t v){user32_code.push_back(0x68);u32emit32(v);};
 auto u32call=[&](uint32_t target){uint32_t next=0x60016000u+uint32_t(user32_code.size())+5u;user32_code.push_back(0xE8);u32emit32(target-next);};
 u32call(0x7FFE0900u);user32_code.push_back(0x89);user32_code.push_back(0xC3);
 u32push(0x10000u);u32call(0x7FFE0910u);user32_code.push_back(0x89);user32_code.push_back(0xC6);
 u32push(0x71000000u);u32push(0x10000u);u32call(0x7FFE0920u);user32_code.push_back(0x89);user32_code.push_back(0xC7);
 u32push(0x71000010u);u32call(0x7FFE0930u);user32_code.push_back(0x89);user32_code.push_back(0xC5);
 u32push(0);u32push(0);u32call(0x7FFE0940u);user32_code.push_back(0x89);user32_code.push_back(0xC1);
 u32call(0x7FFE0950u);user32_code.push_back(0x89);user32_code.push_back(0xC2);
 u32push(13u);u32call(0x7FFE0960u);user32_code.push_back(0xF4);
 user32_space.map(0x60016000u,user32_code);
 Cpu user32_cpu;user32_cpu.guest=&user32_space;user32_cpu.api_bindings=&user32_apis;user32_cpu.stack_low=0x70000000u;user32_cpu.stack_high=0x70010000u;user32_cpu.r[ESP]=0x70010000u;user32_cpu.eip=0x60016000u;run(user32_cpu,128);
 bool user32ApiOk=user32_cpu.halted&&user32_cpu.r[EBX]==0x10000u&&user32_cpu.r[ESI]==1u&&user32_cpu.r[EDI]==1u&&user32_cpu.r[EBP]==1u&&user32_cpu.r[ECX]==1u&&user32_cpu.r[EDX]==500u&&user32_cpu.r[EAX]==0u&&user32_space.read32(0x71000000u)==1u&&user32_space.read32(0x71000010u)==0u&&user32_space.read32(0x71000014u)==0u&&user32_cpu.last_error==0u;
 const std::vector<std::string> user32_dynamic_names={"GetDesktopWindow","GetActiveWindow","GetForegroundWindow","IsWindow","GetWindowThreadProcessId","GetKeyState","GetAsyncKeyState","GetCursorPos","SetCursorPos","GetDoubleClickTime"};
 bool user32DynamicOk=true;for(const auto& name:user32_dynamic_names){pe32::ApiBinding candidate;if(!make_dynamic_api(name,0x7FFE2F00u,candidate)||candidate.name!=name)user32DynamicOk=false;}
 // LoadLibraryA / GetProcAddress / indirect CALL regression.
 std::vector<pe32::ApiBinding> dynamic_apis={{pe32::ApiId::LoadLibraryA,0x7FFE0800u,4,"LoadLibraryA"},{pe32::ApiId::GetProcAddress,0x7FFE0810u,8,"GetProcAddress"},{pe32::ApiId::FreeLibrary,0x7FFE0820u,4,"FreeLibrary"}};
 pe32::GuestAddressSpace dynamic_space;dynamic_space.map(0x60015100,std::vector<uint8_t>(0x100,0));dynamic_space.map(0x70000000,std::vector<uint8_t>(0x10000,0));
 const std::string dyn_dll="KERNEL32.dll",dyn_proc="GetTickCount";
 for(size_t k=0;k<dyn_dll.size();k++)dynamic_space.write8(0x60015100u+uint32_t(k),uint8_t(dyn_dll[k]));dynamic_space.write8(0x60015100u+uint32_t(dyn_dll.size()),0);
 for(size_t k=0;k<dyn_proc.size();k++)dynamic_space.write8(0x60015120u+uint32_t(k),uint8_t(dyn_proc[k]));dynamic_space.write8(0x60015120u+uint32_t(dyn_proc.size()),0);
 std::vector<uint8_t> dynamic_code;auto demit32=[&](uint32_t v){for(int k=0;k<4;k++)dynamic_code.push_back(uint8_t(v>>(8*k)));};auto dpush=[&](uint32_t v){dynamic_code.push_back(0x68);demit32(v);};auto demit_call=[&](uint32_t target){uint32_t next=0x60015000u+uint32_t(dynamic_code.size())+5u;dynamic_code.push_back(0xE8);demit32(target-next);};
 dpush(0x60015100);demit_call(0x7FFE0800u);dynamic_code.push_back(0x89);dynamic_code.push_back(0xC3);
 dpush(0x60015120);dynamic_code.push_back(0x53);demit_call(0x7FFE0810u);dynamic_code.push_back(0x89);dynamic_code.push_back(0xC6);dynamic_code.push_back(0xFF);dynamic_code.push_back(0xD6);dynamic_code.push_back(0xF4);
 dynamic_space.map(0x60015000,dynamic_code);Cpu dynamic_cpu;dynamic_cpu.guest=&dynamic_space;dynamic_cpu.api_bindings=&dynamic_apis;dynamic_cpu.stack_low=0x70000000;dynamic_cpu.stack_high=0x70010000;dynamic_cpu.r[ESP]=0x70010000;dynamic_cpu.eip=0x60015000;run(dynamic_cpu,64);
 bool dynamicApiOk=dynamic_cpu.halted&&dynamic_cpu.r[EBX]==0x76000000u&&dynamic_cpu.r[ESI]>=0x7FFE1000u&&dynamic_cpu.r[EAX]==16&&dynamic_cpu.tick_counter==16&&dynamic_apis.size()==4&&dynamic_apis.back().name=="GetTickCount";
 const std::vector<std::string> dynamic_catalog={"memcpy","memmove","memset","memcmp","strlen","strcpy","strcmp","malloc","calloc","realloc","free","InterlockedExchange","InterlockedCompareExchange","DeleteFileA","CreateDirectoryA","RemoveDirectoryA","MoveFileA","CopyFileA","FindFirstFileA","FindNextFileA","FindClose","SetFilePointer","SetEndOfFile","FlushFileBuffers","GetFileType","GetFileSizeEx","GetFullPathNameA","GetCurrentDirectoryA","SetCurrentDirectoryA","GetEnvironmentVariableA","SetEnvironmentVariableA","GetCommandLineA","GetCommandLineW","GetEnvironmentStringsA","GetEnvironmentStringsW","FreeEnvironmentStringsA","FreeEnvironmentStringsW","GetModuleFileNameA","GetModuleHandleA","GetModuleHandleW","GetProcessHeap","LoadLibraryA","LoadLibraryW","GetProcAddress","FreeLibrary","FormatMessageW","LocalFree","CreateHardLinkW","GetACP","GetOEMCP","GetUserDefaultLCID","GetSystemDefaultLCID","GetUserDefaultLangID","GetSystemDefaultLangID","GetConsoleCP","GetConsoleOutputCP","IsProcessorFeaturePresent","GetNativeSystemInfo","GetProcessId","GetThreadId","GetExitCodeProcess","GetExitCodeThread","CreateEventA","CreateEventW","SetEvent","ResetEvent","CreateMutexA","CreateMutexW","ReleaseMutex","CreateSemaphoreA","CreateSemaphoreW","ReleaseSemaphore","WaitForSingleObject","WaitForMultipleObjects","CreateFileW","DeleteFileW","GetFileAttributesW","CreateDirectoryW","RemoveDirectoryW","GetCurrentDirectoryW","SetCurrentDirectoryW","GetEnvironmentVariableW","SetEnvironmentVariableW","GetModuleFileNameW","GetFullPathNameW"};
 bool dynamicCatalogOk=true;for(const auto& name:dynamic_catalog){pe32::ApiBinding candidate;if(!make_dynamic_api(name,0x7FFE2000u,candidate)||candidate.name!=name)dynamicCatalogOk=false;if(name=="memcpy"||name=="malloc"||name=="free")if(candidate.callee_cleanup)dynamicCatalogOk=false;}

 // Regression: GetDiskFreeSpaceExW accepts every combination of optional output pointers.
 bool diskSpaceApiOk=true;
 for(uint32_t mask=0;mask<8u;mask++) {
  try {
   pe32::GuestAddressSpace space;
   space.map(0x70000000u,std::vector<uint8_t>(0x2000,0));
   space.map(0x71000000u,std::vector<uint8_t>(0x1000,0));
   const uint32_t path=0x71000100u;
   const char16_t chars[]={u'C',u':',u'\\'};
   for(uint32_t k=0;k<3;k++){space.write8(path+k*2u,uint8_t(chars[k]));space.write8(path+k*2u+1u,uint8_t(chars[k]>>8));}
   std::vector<pe32::ApiBinding> bindings={{pe32::ApiId::GetDiskFreeSpaceExW,0x7FFE0900u,16,"GetDiskFreeSpaceExW"}};
   Cpu cpu;cpu.guest=&space;cpu.api_bindings=&bindings;cpu.stack_low=0x70000000u;cpu.stack_high=0x70002000u;cpu.r[ESP]=0x70000100u;cpu.eip=0x7FFE0900u;
   const uint32_t outputs[]={0x71000000u,0x71000010u,0x71000020u};
   space.write32(0x70000100u,0x60000000u);
   space.write32(0x70000104u,path);
   for(uint32_t k=0;k<3;k++)space.write32(0x70000108u+k*4u,(mask&(1u<<k))?outputs[k]:0u);
   if(!dispatch_api(cpu)||cpu.r[EAX]!=1u||cpu.last_error!=0u)diskSpaceApiOk=false;
   for(uint32_t k=0;k<3;k++)if(mask&(1u<<k)){
    uint64_t value=uint64_t(space.read32(outputs[k]))|(uint64_t(space.read32(outputs[k]+4u))<<32);
    if(value!=8ull*1024ull*1024ull*1024ull)diskSpaceApiOk=false;
   }
  }catch(...){diskSpaceApiOk=false;}
 }
 try {
  pe32::GuestAddressSpace space;space.map(0x70000000u,std::vector<uint8_t>(0x2000,0));
  std::vector<pe32::ApiBinding> bindings={{pe32::ApiId::GetDiskFreeSpaceExW,0x7FFE0910u,16,"GetDiskFreeSpaceExW"}};
  Cpu cpu;cpu.guest=&space;cpu.api_bindings=&bindings;cpu.stack_low=0x70000000u;cpu.stack_high=0x70002000u;cpu.r[ESP]=0x70000100u;cpu.eip=0x7FFE0910u;
  space.write32(0x70000100u,0x60000000u);space.write32(0x70000104u,0x72000000u);
  space.write32(0x70000108u,0);space.write32(0x7000010Cu,0);space.write32(0x70000110u,0);
  if(!dispatch_api(cpu)||cpu.r[EAX]!=0u)diskSpaceApiOk=false;
 }catch(...){diskSpaceApiOk=false;}

 // UTF-16 Unicode round-trip and surrogate-safe truncation regression.
 bool utf16UnicodeOk=false;try{const std::string sample="Oblivion-日本-\xF0\x9F\x90\x89";auto units=utf8_to_utf16(sample);utf16UnicodeOk=utf16_to_utf8(units)==sample&&units.size()==14u;pe32::GuestAddressSpace ws;ws.map(0x71000000u,std::vector<uint8_t>(0x1000,0));Cpu wc;wc.guest=&ws;guest_write_wide_string(wc,0x71000100u,sample,32);utf16UnicodeOk=utf16UnicodeOk&&guest_wide_string(wc,0x71000100u,32)==sample;guest_write_wide_string(wc,0x71000200u,sample,10);utf16UnicodeOk=utf16UnicodeOk&&guest_wide_string(wc,0x71000200u,10)=="Oblivion-";}catch(...){utf16UnicodeOk=false;}
 // Unicode Win32 environment regression: W APIs use UTF-16 code units and WCHAR capacities.
 bool wideEnvironmentOk=false;
 try {
  pe32::GuestAddressSpace ws;ws.map(0x70000000u,std::vector<uint8_t>(0x4000,0));
  Cpu wc;wc.guest=&ws;wc.stack_low=0x70000000u;wc.stack_high=0x70004000u;wc.r[ESP]=0x70000FFCu;
  std::vector<pe32::ApiBinding> wideApis={{pe32::ApiId::SetEnvironmentVariableW,0x7FFE3100u,8,"SetEnvironmentVariableW"},{pe32::ApiId::GetEnvironmentVariableW,0x7FFE3110u,12,"GetEnvironmentVariableW"}};
  wc.api_bindings=&wideApis;
  const uint16_t key[]={u'T',u'E',u'M',u'P',u'_','D',u'V',u'K',0};
  const uint16_t value[]={u'C',u':',u'\\',u'G',u'a',u'm',u'e',u'_',u'測',0};
  for(uint32_t i=0;i<9;i++){ws.write8(0x70000100u+i*2u,uint8_t(key[i]));ws.write8(0x70000101u+i*2u,uint8_t(key[i]>>8));}
  for(uint32_t i=0;i<10;i++){ws.write8(0x70000140u+i*2u,uint8_t(value[i]));ws.write8(0x70000141u+i*2u,uint8_t(value[i]>>8));}
  ws.write32(0x70000FFCu,0x60000000u);ws.write32(0x70001000u,0x70000100u);ws.write32(0x70001004u,0x70000140u);wc.eip=0x7FFE3100u;
  bool setOk=dispatch_api(wc)&&wc.r[EAX]==1u&&wc.last_error==0u;
  wc.r[ESP]=0x70000FFCu;ws.write32(0x70000FFCu,0x60000000u);ws.write32(0x70001000u,0x70000100u);ws.write32(0x70001004u,0x70000200u);ws.write32(0x70001008u,32u);wc.eip=0x7FFE3110u;
  bool getOk=dispatch_api(wc)&&wc.r[EAX]==9u&&wc.last_error==0u;
  wideEnvironmentOk=setOk&&getOk&&guest_wide_string(wc,0x70000200u,32)=="C:\\Game_測";
 }catch(...){wideEnvironmentOk=false;}
 // Regression: CRT cdecl calls, memory/string helpers and malloc/free.
 std::vector<pe32::ApiBinding> crt_apis={
  {pe32::ApiId::MsvcrtMemset,0x7FFE3000u,12,"memset","msvcrt.dll",false},
  {pe32::ApiId::MsvcrtMemcpy,0x7FFE3010u,12,"memcpy","msvcrt.dll",false},
  {pe32::ApiId::MsvcrtMemcmp,0x7FFE3020u,12,"memcmp","msvcrt.dll",false},
  {pe32::ApiId::MsvcrtStrlen,0x7FFE3030u,4,"strlen","msvcrt.dll",false},
  {pe32::ApiId::MsvcrtMalloc,0x7FFE3040u,4,"malloc","msvcrt.dll",false},
  {pe32::ApiId::MsvcrtFree,0x7FFE3050u,4,"free","msvcrt.dll",false}
 };
 pe32::GuestAddressSpace crt_space;
 crt_space.map(0x60020000u,std::vector<uint8_t>(0x1000,0));
 crt_space.map(0x70000000u,std::vector<uint8_t>(0x10000,0));
 std::vector<uint8_t> crt_code;
 auto crt_emit32=[&](uint32_t value){for(int k=0;k<4;k++)crt_code.push_back(uint8_t(value>>(k*8)));};
 auto crt_push=[&](uint32_t value){crt_code.push_back(0x68);crt_emit32(value);};
 auto crt_call=[&](uint32_t target){const uint32_t next=0x60021000u+uint32_t(crt_code.size())+5u;crt_code.push_back(0xE8);crt_emit32(target-next);};
 auto crt_cleanup=[&](uint8_t amount){crt_code.push_back(0x83);crt_code.push_back(0xC4);crt_code.push_back(amount);};
 crt_push(4);crt_push(0x41);crt_push(0x60020100u);crt_call(0x7FFE3000u);crt_cleanup(12);
 crt_push(4);crt_push(0x60020100u);crt_push(0x60020110u);crt_call(0x7FFE3010u);crt_cleanup(12);
 crt_push(4);crt_push(0x60020110u);crt_push(0x60020100u);crt_call(0x7FFE3020u);crt_cleanup(12);crt_code.push_back(0x89);crt_code.push_back(0xC6);
 crt_push(0x60020100u);crt_call(0x7FFE3030u);crt_cleanup(4);crt_code.push_back(0x89);crt_code.push_back(0xC7);
 crt_push(32);crt_call(0x7FFE3040u);crt_code.push_back(0x89);crt_code.push_back(0xC3);crt_cleanup(4);
 crt_code.push_back(0x53);crt_call(0x7FFE3050u);crt_cleanup(4);crt_code.push_back(0xF4);
 crt_space.map(0x60021000u,crt_code);
 Cpu crt_cpu;crt_cpu.guest=&crt_space;crt_cpu.api_bindings=&crt_apis;
 crt_cpu.stack_low=0x70000000u;crt_cpu.stack_high=0x70010000u;crt_cpu.r[ESP]=0x70010000u;crt_cpu.eip=0x60021000u;
 run(crt_cpu,256);
 bool crtApiOk=crt_cpu.halted&&crt_cpu.r[ESI]==0&&crt_cpu.r[EDI]==4&&crt_cpu.r[EBX]!=0&&
   crt_cpu.r[ESP]==0x70010000u&&crt_space.read8(0x60020100u)==0x41&&
   crt_space.read8(0x60020103u)==0x41&&crt_space.read8(0x60020110u)==0x41&&
   crt_cpu.heap_blocks.find(crt_cpu.r[EBX])==crt_cpu.heap_blocks.end();

 bool armSelfOk=false,armExtendedOk=false,armRegisterOk=false,armImmediateOk=false,armBranchOk=false,armRejectOk=false,armSampleOk=false;
 try{armSelfOk=arm64::self_test();}catch(...){}
 try{armExtendedOk=arm64::extended_test();}catch(...){}
 try{armRegisterOk=arm64::register_ops_test();}catch(...){}
 try{armImmediateOk=arm64::immediate_test();}catch(...){}
 try{armBranchOk=arm64::branch_test();}catch(...){}
 try{(void)arm64::translate_subset(std::vector<uint8_t>{0xCC,0xF4});}catch(...){armRejectOk=true;}
 try{const std::vector<uint8_t> arm_sample={0xB8,0x2A,0,0,0,0x05,8,0,0,0,0x90,0xF4};auto arm_block=arm64::translate_subset(arm_sample);armSampleOk=arm_block.guest_bytes==12&&arm_block.words.size()==5;}catch(...){}
 bool arm64TranslateOk=armSelfOk&&armExtendedOk&&armRegisterOk&&armImmediateOk&&armBranchOk&&armRejectOk&&armSampleOk;
bool arm64JitOk=arm64::jit_self_test();
#if defined(__aarch64__)
constexpr bool arm64JitRequired=true;
#else
constexpr bool arm64JitRequired=false;
#endif
bool tlsSelfOk=pe32::self_test_tls();bool d3d9FormatOk=d3d9vk::self_test();bool d3d9DrawBridgeOk=d3d9vk::self_test_draw_bridge();bool d3d9IndexedDrawOk=d3d9vk::self_test_indexed_draw();bool d3d9TransformOk=d3d9vk::self_test_transform_vertices();bool d3d9BufferOk=d3d9vk::self_test_buffer_resources();bool d3d9FvfOk=d3d9vk::self_test_fvf_decoding();bool d3d9PrimitiveDrawOk=d3d9vk::self_test_primitive_expansion();bool d3d9AbiOk=d3d9abi::self_test();bool d3d9ComDispatchOk=guest_com_dispatch_self_test();bool exportTableOk=pe32::self_test_exports();
bool processEnvironmentOk=false;bool pebModuleListOk=win32env::self_test_module_list();bool fsSegmentOk=false;bool moduleLoaderRollbackOk=pe32::ModuleLoader::self_test_failure_rollback();bool moduleLoaderImportsOk=pe32::ModuleLoader::self_test_named_and_ordinal_imports();bool moduleLoaderDeepOk=pe32::ModuleLoader::self_test_nested_rollback()&&pe32::ModuleLoader::self_test_forwarder_and_cycle()&&pe32::ModuleLoader::self_test_forwarder_to_builtin()&&pe32::ModuleLoader::self_test_relocation();
try {
 pe32::GuestAddressSpace envSpace;
 const auto env=win32env::initialize(envSpace,0x400000u,"C:\\Game\\game.exe",std::string(1,char(34))+"C:\\Game\\game.exe"+char(34),"C:\\Game",0x1000u,0x2000u);
 processEnvironmentOk=env.peb==win32env::PEB_ADDRESS&&env.teb==win32env::TEB_ADDRESS&&
   envSpace.read32(env.peb+0x08u)==0x400000u&&envSpace.read32(env.peb+0x10u)==env.parameters&&
   envSpace.read32(env.teb+0x18u)==env.teb&&envSpace.read32(env.teb+0x30u)==env.peb&&
   envSpace.read32(env.parameters+0x48u)==env.environment&&
   envSpace.read32(env.parameters+0x44u)==win32env::STRINGS_ADDRESS+0x2000u &&
   env.command_line_ansi==win32env::STRINGS_ADDRESS+0x4000u &&
   env.command_line_wide==win32env::STRINGS_ADDRESS+0x5000u &&
   env.environment_ansi==win32env::STRINGS_ADDRESS+0x6000u &&
   envSpace.read8(env.command_line_ansi)==uint8_t('"') &&
   envSpace.read8(env.command_line_ansi+1u)==uint8_t('C') &&
   envSpace.read8(env.command_line_wide)==uint8_t('"') &&
   envSpace.read8(env.command_line_wide+1u)==0 &&
   envSpace.read8(env.environment_ansi)==uint8_t('P') &&
   envSpace.read8(env.environment_ansi+1u)==uint8_t('A') &&
   envSpace.read8(env.environment)==uint8_t('P') &&
   envSpace.read8(env.environment+1u)==0 &&
   envSpace.read32(env.peb+0x0Cu)==win32env::LDR_DATA_ADDRESS &&
   envSpace.read32(win32env::LDR_DATA_ADDRESS+0x00u)==0x30u &&
   envSpace.read32(win32env::LDR_DATA_ADDRESS+0x0Cu)==win32env::MAIN_LDR_ENTRY_ADDRESS &&
   envSpace.read32(win32env::LDR_DATA_ADDRESS+0x14u)==win32env::MAIN_LDR_ENTRY_ADDRESS+0x08u &&
   envSpace.read32(win32env::LDR_DATA_ADDRESS+0x1Cu)==win32env::MAIN_LDR_ENTRY_ADDRESS+0x10u &&
   envSpace.read32(win32env::MAIN_LDR_ENTRY_ADDRESS+0x18u)==0x400000u &&
   envSpace.read32(win32env::MAIN_LDR_ENTRY_ADDRESS+0x1Cu)==0x401000u &&
   envSpace.read32(win32env::MAIN_LDR_ENTRY_ADDRESS+0x20u)==0x2000u &&
   envSpace.read32(win32env::MAIN_LDR_ENTRY_ADDRESS+0x28u)==win32env::STRINGS_ADDRESS+0x7000u &&
   envSpace.read32(win32env::MAIN_LDR_ENTRY_ADDRESS+0x30u)==win32env::STRINGS_ADDRESS+0x7800u &&
   envSpace.read8(win32env::STRINGS_ADDRESS+0x7000u)==uint8_t('C') &&
   envSpace.read8(win32env::STRINGS_ADDRESS+0x7800u)==uint8_t('g');
} catch(...) { processEnvironmentOk=false; }
try {
 pe32::GuestAddressSpace fsSpace;
 const auto fsEnv=win32env::initialize(fsSpace,0x400000u,"C:\\Game\\Oblivion.exe","Oblivion.exe","C:\\Game",0x1000u,0x2000u);
 fsSpace.map(0x00100000u,std::vector<uint8_t>{0x64,0x8B,0x05,0x30,0x00,0x00,0x00,0x64,0x8B,0x0D,0x18,0x00,0x00,0x00,0xF4});
 Cpu fsCpu; fsCpu.guest=&fsSpace; fsCpu.fs_base=fsEnv.teb; fsCpu.eip=0x00100000u;
 (void)run(fsCpu,32u);
 fsSegmentOk=fsCpu.halted&&fsCpu.r[EAX]==fsEnv.peb&&fsCpu.r[ECX]==fsEnv.teb;
} catch(...) { fsSegmentOk=false; }
bool x87RoundModesOk=
 x87_round_to_integer(2.5,0x037Fu)==2.0&&
 x87_round_to_integer(3.5,0x037Fu)==4.0&&
 x87_round_to_integer(-2.5,0x037Fu)==-2.0&&
 x87_round_to_integer(-3.5,0x037Fu)==-4.0&&
 x87_round_to_integer(2.9,uint16_t(0x037Fu|(1u<<10u)))==2.0&&
 x87_round_to_integer(-2.1,uint16_t(0x037Fu|(1u<<10u)))==-3.0&&
 x87_round_to_integer(2.1,uint16_t(0x037Fu|(2u<<10u)))==3.0&&
 x87_round_to_integer(-2.9,uint16_t(0x037Fu|(2u<<10u)))==-2.0&&
 x87_round_to_integer(2.9,uint16_t(0x037Fu|(3u<<10u)))==2.0&&
 x87_round_to_integer(-2.9,uint16_t(0x037Fu|(3u<<10u)))==-2.0;
bool x87SelfOk=x87RoundModesOk;
try {
 pe32::GuestAddressSpace x87Space;
 x87Space.map(0x00100000u,std::vector<uint8_t>{
  0xD9,0xE8,0xD9,0xEE,0xD8,0xC1,
  0xD9,0x1D,0x00,0x00,0x20,0x00,0xF4
 });
 x87Space.map(0x00200000u,std::vector<uint8_t>(16u,0u));
 Cpu x87Cpu; x87Cpu.guest=&x87Space; x87Cpu.eip=0x00100000u;
 (void)run(x87Cpu,32u);
 x87SelfOk=x87Cpu.halted&&x87Cpu.x87_top==0u&&
     x87Space.read32(0x00200000u)==0x3F800000u;
 // Signed integer round-trip: FILD dword [src] / FISTP dword [dst].
 pe32::GuestAddressSpace integerSpace;
 integerSpace.map(0x00110000u,std::vector<uint8_t>{
  0xDB,0x05,0x00,0x00,0x21,0x00,
  0xDB,0x1D,0x04,0x00,0x21,0x00,0xF4
 });
 integerSpace.map(0x00210000u,std::vector<uint8_t>(16u,0u));
 integerSpace.write32(0x00210000u,0xFFFFFFD6u); // -42
 Cpu integerCpu; integerCpu.guest=&integerSpace; integerCpu.eip=0x00110000u;
 (void)run(integerCpu,32u);
 x87SelfOk=x87SelfOk&&integerCpu.halted&&integerCpu.x87_top==0u&&
     integerSpace.read32(0x00210004u)==0xFFFFFFD6u;
 // Extended register math: FCHS/FABS/FSQRT, FSIN/FCOS, F2XM1, FYL2X and FPTAN.
 pe32::GuestAddressSpace mathSpace;
 mathSpace.map(0x00120000u,std::vector<uint8_t>{
  0xD9,0xE8,0xD9,0xE0,0xD9,0xE1,0xD9,0xFA,
  0xD9,0x1D,0x00,0x00,0x22,0x00,
  0xD9,0xEE,0xD9,0xFE,0xD9,0x1D,0x04,0x00,0x22,0x00,
  0xD9,0xEE,0xD9,0xFF,0xD9,0x1D,0x08,0x00,0x22,0x00,
  0xD9,0xE8,0xD9,0xF0,0xD9,0x1D,0x0C,0x00,0x22,0x00,
  0xD9,0xE8,0xD9,0xE8,0xD9,0xF1,0xD9,0x1D,0x10,0x00,0x22,0x00,
  0xD9,0xEE,0xD9,0xF2,0xD9,0x1D,0x14,0x00,0x22,0x00,
  0xD9,0x1D,0x18,0x00,0x22,0x00,0xF4
 });
 mathSpace.map(0x00220000u,std::vector<uint8_t>(32u,0u));
 Cpu mathCpu;mathCpu.guest=&mathSpace;mathCpu.eip=0x00120000u;(void)run(mathCpu,128u);
 x87SelfOk=x87SelfOk&&mathCpu.halted&&mathCpu.x87_top==0u&&
  mathSpace.read32(0x00220000u)==0x3F800000u&&
  mathSpace.read32(0x00220004u)==0u&&mathSpace.read32(0x00220008u)==0x3F800000u&&
  mathSpace.read32(0x0022000Cu)==0x3F800000u&&mathSpace.read32(0x00220010u)==0u&&
  mathSpace.read32(0x00220014u)==0x3F800000u&&mathSpace.read32(0x00220018u)==0u;
 // FILD/FISTP m64 round-trip and FISTTP m32 truncating conversion.
 pe32::GuestAddressSpace integer64Space;
 integer64Space.map(0x00125000u,std::vector<uint8_t>{
  0xDF,0x2D,0x00,0x00,0x25,0x00,0xDF,0x3D,0x08,0x00,0x25,0x00,
  0xD9,0xE8,0xDB,0x0D,0x10,0x00,0x25,0x00,0xF4
 });
 integer64Space.map(0x00250000u,std::vector<uint8_t>(32u,0u));
 integer64Space.write32(0x00250000u,0xFFFFFFD6u);
 integer64Space.write32(0x00250004u,0xFFFFFFFFu);
 Cpu integer64Cpu;integer64Cpu.guest=&integer64Space;integer64Cpu.eip=0x00125000u;(void)run(integer64Cpu,64u);
 x87SelfOk=x87SelfOk&&integer64Cpu.halted&&integer64Cpu.x87_top==0u&&
  integer64Space.read32(0x00250008u)==0xFFFFFFD6u&&
  integer64Space.read32(0x0025000Cu)==0xFFFFFFFFu&&
  integer64Space.read32(0x00250010u)==1u;
 // FLDCW/FNSTCW preserve the guest control word.
 pe32::GuestAddressSpace controlSpace;
 controlSpace.map(0x00126000u,std::vector<uint8_t>{
  0xD9,0x2D,0x00,0x00,0x26,0x00,0xD9,0x3D,0x02,0x00,0x26,0x00,0xF4
 });
 controlSpace.map(0x00260000u,std::vector<uint8_t>(8u,0u));
 controlSpace.write8(0x00260000u,0x7Fu);controlSpace.write8(0x00260001u,0x07u);
 Cpu controlCpu;controlCpu.guest=&controlSpace;controlCpu.eip=0x00126000u;(void)run(controlCpu,32u);
 x87SelfOk=x87SelfOk&&controlCpu.halted&&controlCpu.x87_control==0x077Fu&&
  controlSpace.read8(0x00260002u)==0x7Fu&&controlSpace.read8(0x00260003u)==0x07u;
} catch(...) { x87SelfOk=false; }
bool x87CompareOk=true;
try {
 auto runCompare=[&](std::vector<uint8_t> code,uint16_t expected,uint8_t expectedTop){
  pe32::GuestAddressSpace space;
  space.map(0x00130000u,code);
  space.map(0x00230000u,std::vector<uint8_t>(16u,0u));
  Cpu cpu;cpu.guest=&space;cpu.eip=0x00130000u;
  (void)run(cpu,64u);
  return cpu.halted&&cpu.x87_top==expectedTop&&
      (cpu.x87_status&uint16_t((1u<<8u)|(1u<<10u)|(1u<<14u)))==expected;
 };
 const uint16_t less=uint16_t(1u<<8u),equal=uint16_t(1u<<14u),unordered=uint16_t((1u<<8u)|(1u<<10u)|(1u<<14u));
 x87CompareOk=
  runCompare({0xD9,0xE8,0xD9,0xEE,0xD8,0xD1,0xF4},less,6u)&&
  runCompare({0xD9,0xE8,0xD9,0xE8,0xD8,0xD1,0xF4},equal,6u)&&
  runCompare({0xD9,0xEE,0xD9,0xE8,0xD8,0xD1,0xF4},0u,6u)&&
  runCompare({0xD9,0xE8,0xD9,0xEE,0xD8,0xD9,0xF4},less,7u)&&
  runCompare({0xD9,0xE8,0xD9,0xEE,0xDE,0xD9,0xF4},less,0u);
 // Unordered comparison: NaN must set C0, C2 and C3.
 {
  pe32::GuestAddressSpace space;
  space.map(0x00135000u,std::vector<uint8_t>{0xD9,0xE8,0xD9,0x05,0x00,0x00,0x23,0x00,0xD8,0xD1,0xF4});
  space.map(0x00230000u,std::vector<uint8_t>(16u,0u));space.write32(0x00230000u,0x7FC00000u);
  Cpu cpu;cpu.guest=&space;cpu.eip=0x00135000u;(void)run(cpu,32u);
  x87CompareOk=x87CompareOk&&cpu.halted&&
   (cpu.x87_status&uint16_t((1u<<8u)|(1u<<10u)|(1u<<14u)))==unordered;
 }
 // Memory comparisons: real m32/m64 and signed integer m32/m16.
 auto runMemoryCompare=[&](uint32_t codeAddress,uint32_t dataAddress,
                           std::vector<uint8_t> code,std::vector<uint8_t> data,
                           uint16_t expected,uint8_t expectedTop){
  pe32::GuestAddressSpace space;
  space.map(codeAddress,code);space.map(dataAddress,data);
  Cpu cpu;cpu.guest=&space;cpu.eip=codeAddress;(void)run(cpu,48u);
  return cpu.halted&&cpu.x87_top==expectedTop&&
   (cpu.x87_status&uint16_t((1u<<8u)|(1u<<10u)|(1u<<14u)))==expected;
 };
 const uint16_t memLess=uint16_t(1u<<8u);
 x87CompareOk=x87CompareOk&&
  runMemoryCompare(0x00140000u,0x00240000u,
   {0xD9,0xE8,0xD8,0x15,0x00,0x00,0x24,0x00,0xF4},
   {0x00,0x00,0x00,0x40},memLess,7u)&& // FCOM m32
  runMemoryCompare(0x00141000u,0x00241000u,
   {0xD9,0xE8,0xD8,0x1D,0x00,0x10,0x24,0x00,0xF4},
   {0x00,0x00,0x00,0x40},memLess,0u)&& // FCOMP m32
  runMemoryCompare(0x00142000u,0x00242000u,
   {0xD9,0xE8,0xDC,0x15,0x00,0x20,0x24,0x00,0xF4},
   {0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x40},memLess,7u)&& // FCOM m64
  runMemoryCompare(0x00143000u,0x00243000u,
   {0xD9,0xE8,0xDC,0x1D,0x00,0x30,0x24,0x00,0xF4},
   {0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x40},memLess,0u)&& // FCOMP m64
  runMemoryCompare(0x00144000u,0x00244000u,
   {0xD9,0xE8,0xDA,0x15,0x00,0x40,0x24,0x00,0xF4},
   {0x02,0x00,0x00,0x00},memLess,7u)&& // FICOM m32
  runMemoryCompare(0x00145000u,0x00245000u,
   {0xD9,0xE8,0xDA,0x1D,0x00,0x50,0x24,0x00,0xF4},
   {0x02,0x00,0x00,0x00},memLess,0u)&& // FICOMP m32
  runMemoryCompare(0x00146000u,0x00246000u,
   {0xD9,0xE8,0xDE,0x15,0x00,0x60,0x24,0x00,0xF4},
   {0x02,0x00},memLess,7u)&& // FICOM m16
  runMemoryCompare(0x00147000u,0x00247000u,
   {0xD9,0xE8,0xDE,0x1D,0x00,0x70,0x24,0x00,0xF4},
   {0x02,0x00},memLess,0u); // FICOMP m16
} catch(...) { x87CompareOk=false; }
x87SelfOk=x87SelfOk&&x87CompareOk;
bool logicok=c.r[EBX]==0x179&&!c.zf&&c.halted&&c.r[EAX]==0x12345678&&mv==0x12345678&&sib.r[EBX]==0x12345678&&sv==0x12345678&&branch.r[EAX]==0&&branch.zf&&branch.halted&&flags.r[EAX]==0&&flags.cf&&flags.zf&&flags.halted;bool ok=fxsaveOk&&x87SelfOk&&tlsSelfOk&&d3d9FormatOk&&d3d9DrawBridgeOk&&d3d9IndexedDrawOk&&d3d9TransformOk&&d3d9BufferOk&&d3d9FvfOk&&d3d9PrimitiveDrawOk&&d3d9AbiOk&&d3d9ComDispatchOk&&exportTableOk&&processEnvironmentOk&&pebModuleListOk&&fsSegmentOk&&moduleLoaderRollbackOk&&moduleLoaderImportsOk&&moduleLoaderDeepOk&&utf16UnicodeOk&&wideEnvironmentOk&&diskSpaceApiOk&&pushaok&&bytearithok&&bytecarryok&&adcsbbok&&leaok&&divok&&idivok&&divzerook&&mulok&&imulok&&ext2ok&&c.r[EBX]==0x179&&!c.zf&&c.halted&&c.r[EAX]==0x12345678&&mv==0x12345678&&sib.r[EBX]==0x12345678&&sv==0x12345678&&branch.r[EAX]==0&&branch.zf&&branch.halted&&flags.r[EAX]==0&&flags.cf&&flags.zf&&flags.halted&&peok&&mapok&&badpe&&entryok&&peexecok&&vaok&&relocok&&importok&&apiok&&apiStateOk&&exitApiOk&&virtualMemOk&&fileApiOk&&fileExtraApiOk&&findApiOk&&heapApiOk&&processApiOk&&moduleApiOk&&fileMetaApiOk&&pathApiOk&&windowsPathOk&&guestmemok&&guestguardok&&guestunmappedok&&guestoverflowok&&guestreadboundaryok&&guestwriteboundaryok&&byteok&&stackok&&stackguard&&stackpopguard&&extraok&&shiftok&&stringok&&extraopsok&&cpuidok&&sseok&&sse2ok&&imulImmediateOk&&f7UnaryOk&&winApiOk&&user32ApiOk&&user32DynamicOk&&dynamicApiOk&&dynamicCatalogOk&&crtApiOk&&winmmApiOk&&arm64TranslateOk&&(!arm64JitRequired||arm64JitOk);std::ostringstream o;o<<"Intérprete x87 (aritmética extendida/FILD/FIST/FISTP/FISTTP/control): "<<(x87SelfOk?"OK":"FALLO")<<"\\n";o<<"Comparaciones x87 (FCOM/FCOMP/FCOMPP/FICOM): "<<(x87CompareOk?"OK":"FALLO")<<"\\n";o<<"WinMM / reloj del sistema (timeGetTime, caps, SYSTEMTIME): "<<(winmmApiOk?"OK":"FALLO")<<"\\n";o<<(ok?"PRUEBAS x86-32 v8.1: CORRECTAS\n":"PRUEBAS x86-32 v8.1: FALLO\n")<<"Memoria base+índice*escala (SIB): "<<(sib.r[EBX]==0x12345678?"OK":"FALLO")<<"\nInmediato sign-extend 8-bit (83): "<<(branch.r[EAX]==0?"OK":"FALLO")<<"\nJZ relativo 32-bit (0F 84): "<<(branch.halted?"OK":"FALLO")<<"\nAND / OR / XOR / CMP: "<<(logicok?"OK":"FALLO")<<"\n"<<std::dec<<"Lector PE32: "<<(peok?"cabeceras y sección .text OK":"FALLO")<<"\nResolución del punto de entrada PE32: "<<(entryok?"RVA 0x1000 y bytes OK":"FALLO")<<"\nReubicación PE32 HIGHLOW: "<<(relocok?"OK":"FALLO")<<"\nTabla de importaciones PE32: "<<(importok?"KERNEL32!GetTickCount OK":"FALLO")<<"\nEnlace IAT y llamada Kernel32: "<<(apiok?"GetTickCount OK":"FALLO")<<"\nMSVCRT cdecl (memcpy/memset/memcmp/strlen/malloc/free): "<<(crtApiOk?"OK":"FALLO")<<"\nGetEnvironmentVariableW / SetEnvironmentVariableW (UTF-16 Unicode): "<<(wideEnvironmentOk?"OK":"FALLO")<<"\nGetDiskFreeSpaceExW (8 combinaciones opcionales): "<<(diskSpaceApiOk?"OK":"FALLO")<<"\nGetLastError / SetLastError: "<<(apiStateOk?"OK":"FALLO")<<"\nExitProcess: "<<(exitApiOk?"OK":"FALLO")<<"\nVirtualAlloc / VirtualFree: "<<(virtualMemOk?"OK":"FALLO")<<"\nCreateFileA / ReadFile / WriteFile / CloseHandle / SetFilePointer / GetFileSize / DeleteFileA (VFS aislado): "<<(fileApiOk?"OK":"FALLO")<<"\nGetFileAttributesA / SetEndOfFile / FlushFileBuffers: "<<(fileExtraApiOk?"OK":"FALLO")<<"\nFindFirstFileA / FindNextFileA / FindClose (*, ?, rutas absolutas): "<<(findApiOk?"OK":"FALLO")<<"\nHeap APIs GetProcessHeap / HeapAlloc / HeapSize / HeapFree: "<<(heapApiOk?"OK":"FALLO")<<"\nDirectorios y entorno Kernel32: "<<(processApiOk?"OK":"FALLO")<<"\nLínea de comandos y módulos Kernel32: "<<(moduleApiOk?"OK":"FALLO")<<"\nMetadatos y rutas de archivos Kernel32: "<<(fileMetaApiOk?"OK":"FALLO")<<"\nNormalización de rutas y bloqueo traversal: "<<(pathApiOk?"OK":"FALLO")<<"\nRechazo de memoria no mapeada / desbordamiento: "<<(guestunmappedok&&guestoverflowok&&guestreadboundaryok&&guestwriteboundaryok?"OK":"FALLO")<<"\nRechazo de archivo inválido: "<<(badpe?"OK":"FALLO")<<"\nInstrucciones: "<<(n+sn+bn)<<"\nMOVZX / MOVSX / SETcc / CMOVcc: "<<(ext2ok?"OK":"FALLO")<<"\nEjecución PE32 en memoria virtual huésped: "<<(peexecok?"OK":"FALLO")<<"\nPUSHAD / POPAD: "<<(pushaok?"OK":"FALLO")<<"\nAritmética byte / registros altos: "<<(bytearithok?"OK":"FALLO")<<"\nADC / SBB byte: "<<(bytecarryok?"OK":"FALLO")<<"\nADC / SBB con acarreo y préstamo: "<<(adcsbbok?"OK":"FALLO")<<"\nCadenas x86 MOVS / STOS / REP / DF: "<<(stringok?"OK":"FALLO")<<"\nXADD / CMPXCHG / BSF / BSWAP: "<<(extraopsok?"OK":"FALLO")<<"\nCPUID huésped: "<<(cpuidok?"OK":"FALLO")<<"\nSSE/SSE2 (MOVUPS, MOVSS/MOVSD, MOVD, MOVDQA/MOVDQU): "<<(sseok&&sse2ok?"OK":"FALLO")<<"\\nSSE vectorial SQRTPS / SHUFPS / UNPCKLPS / SQRTSS: "<<(sseVectorOk?"OK":"FALLO")<<"\\nSSE2 SHUFPD / UNPCKHPS / UNPCKHPD / SQRTPS independiente: "<<(sseShuffleOk?"OK":"FALLO")<<"\\nSSE ANDPS / CMPPS: "<<(sseLogicOk?"OK":"FALLO")<<"\\nSSE MINPS / MAXSS: "<<(sseMinMaxOk?"OK":"FALLO")<<"\\nSSE ANDNPS / ORPS / CMPSS preservación escalar: "<<(sseLogicExtendedOk?"OK":"FALLO")<<"\\nFXSAVE / FXRSTOR (x87, MXCSR, XMM): "<<(fxsaveOk?"OK":"FALLO")<<"\nIMUL inmediato 6B / 69: "<<(imulImmediateOk?"OK":"FALLO")<<"\nTEST / NOT / NEG grupo F7: "<<(f7UnaryOk?"OK":"FALLO")<<"\nAPIs Windows reloj / sistema / procesos: "<<(winApiOk?"OK":"FALLO")<<"\nUSER32 consultas de ventana/entrada virtual: "<<(user32ApiOk&&user32DynamicOk?"OK":"FALLO")<<"\nLoadLibraryA / GetProcAddress / llamada dinámica: "<<(dynamicApiOk?"OK":"FALLO")<<"\nCatálogo ampliado de APIs dinámicas Windows: "<<(dynamicCatalogOk?"OK":"FALLO")<<"\nTraductor x86-32 a AArch64 (MOV/ALU/CMP/TEST/JZ/JNZ/INC/DEC): "<<(arm64TranslateOk?"OK":"FALLO")<<"\nTraductor detalle self_test: "<<(armSelfOk?"OK":"FALLO")<<"\nTraductor detalle extended_test: "<<(armExtendedOk?"OK":"FALLO")<<"\nTraductor detalle register_ops_test: "<<(armRegisterOk?"OK":"FALLO")<<"\nTraductor detalle immediate_test: "<<(armImmediateOk?"OK":"FALLO")<<"\nTraductor detalle branch_test: "<<(armBranchOk?"OK":"FALLO")<<"\nTraductor rechazo opcode no soportado: "<<(armRejectOk?"OK":"FALLO")<<"\nTraductor bloque de muestra: "<<(armSampleOk?"OK":"FALLO")<<"\nEjecución JIT nativa AArch64 (aritmética y saltos condicionales): "<<(arm64JitRequired?(arm64JitOk?"OK":"FALLO"):"NO EJECUTADO (ABI no ARM64)")<<"\nDiagnóstico adicional LEA: "<<(leaok?"OK":"FALLO")<<"\nDIV: "<<(divok?"OK":"FALLO")<<"\nIDIV: "<<(idivok?"OK":"FALLO")<<"\nDIV por cero: "<<(divzerook?"OK":"FALLO")<<"\nMUL: "<<(mulok?"OK":"FALLO")<<"\nIMUL: "<<(imulok?"OK":"FALLO")<<"\nOperaciones extendidas: "<<(ext2ok?"OK":"FALLO")<<"\nDesplazamientos: "<<(shiftok?"OK":"FALLO")<<"\nCadenas: "<<(stringok?"OK":"FALLO")<<"\nOperaciones extra: "<<(extraopsok?"OK":"FALLO")<<"\nCPUID: "<<(cpuidok?"OK":"FALLO")<<"\nPrueba rutas Windows: "<<(windowsPathOk?"OK":"FALLO")<<"\nProtección memoria huésped: "<<(guestmemok&&guestguardok&&guestunmappedok&&guestoverflowok&&guestreadboundaryok&&guestwriteboundaryok?"OK":"FALLO")<<"\nTLS PE32 (directorio, plantilla, índice y callbacks): "<<(tlsSelfOk?"OK":"FALLO")<< "\nTraducción inicial de formatos D3D9 a Vulkan: "<<(d3d9FormatOk?"OK":"FALLO")<<"\nPuente DrawPrimitiveUP · triángulos XYZ|DIFFUSE: "<<(d3d9DrawBridgeOk?"OK":"FALLO")<<"\nTransformaciones D3D9 WVP (identidad, traslación y eje Y): "<<(d3d9TransformOk?"OK":"FALLO")<<"\nBuffers D3D9 (bloqueo, lectura/escritura, vértices e índices): "<<(d3d9BufferOk?"OK":"FALLO")<<"\\nDibujo con buffers y topologías triángulo list/strip/fan: "<<(d3d9PrimitiveDrawOk?"OK":"FALLO")<<"\\nContrato ABI COM x86 IDirect3D9 (17 slots y layout huésped): "<<(d3d9AbiOk?"OK":"FALLO")<<"\nDespachador COM x86 IUnknown: "<<(d3d9ComDispatchOk?"OK":"FALLO")<<" ("<<g_com_test_diagnostic<<")\nTabla de exportaciones PE32 y forwarders: "<<(exportTableOk?"OK":"FALLO")<<"\nEntorno PEB/TEB y parámetros de proceso: "<<(processEnvironmentOk?"OK":"FALLO")<<"\nRecorrido PEB InMemoryOrder (EXE + ntdll + kernel32 + d3dx9_27): "<<(pebModuleListOk?"OK":"FALLO")<<"\\nSegmento FS:[0x30]/FS:[0x18] con TEB huésped: "<<(fsSegmentOk?"OK":"FALLO")<<"\nCargador DLL PE32 · rollback: "<<(moduleLoaderRollbackOk?"OK":"FALLO")<<" · imports por nombre/ordinal: "<<(moduleLoaderImportsOk?"OK":"FALLO")<<" · forwarders/ciclos/reubicación/rollback anidado: "<<(moduleLoaderDeepOk?"OK":"FALLO")<<"\nAviso: JIT limitado a bloques de prueba; no ejecuta Windows ni Oblivion.";return env->NewStringUTF(o.str().c_str());}catch(const std::exception&e){return env->NewStringUTF((std::string("Fallo de prueba: ")+e.what()).c_str());}}


static std::string query_vulkan_backend() {
    void* library = dlopen("libvulkan.so", RTLD_NOW | RTLD_LOCAL);
    if (!library) return "Vulkan: NO DISPONIBLE (libvulkan.so no se pudo cargar)";
    auto close_library = [&]() { if (library) { dlclose(library); library = nullptr; } };
    auto get_proc = reinterpret_cast<PFN_vkGetInstanceProcAddr>(dlsym(library, "vkGetInstanceProcAddr"));
    if (!get_proc) { close_library(); return "Vulkan: NO DISPONIBLE (vkGetInstanceProcAddr ausente)"; }
    auto create_instance = reinterpret_cast<PFN_vkCreateInstance>(get_proc(VK_NULL_HANDLE, "vkCreateInstance"));
    if (!create_instance) { close_library(); return "Vulkan: NO DISPONIBLE (vkCreateInstance ausente)"; }
    VkApplicationInfo app{};
    app.sType = VK_STRUCTURE_TYPE_APPLICATION_INFO;
    app.pApplicationName = "Dovahkiin Emulator";
    app.applicationVersion = VK_MAKE_VERSION(0, 9, 0);
    app.pEngineName = "Dovahkiin Graphics Backend";
    app.engineVersion = VK_MAKE_VERSION(0, 1, 0);
    app.apiVersion = VK_API_VERSION_1_0;
    VkInstanceCreateInfo instance_info{};
    instance_info.sType = VK_STRUCTURE_TYPE_INSTANCE_CREATE_INFO;
    instance_info.pApplicationInfo = &app;
    VkInstance instance = VK_NULL_HANDLE;
    VkResult result = create_instance(&instance_info, nullptr, &instance);
    if (result != VK_SUCCESS || instance == VK_NULL_HANDLE) {
        close_library();
        return "Vulkan: NO DISPONIBLE (no se pudo crear VkInstance; VkResult=" + std::to_string(result) + ")";
    }
    auto destroy_instance = reinterpret_cast<PFN_vkDestroyInstance>(get_proc(instance, "vkDestroyInstance"));
    auto enumerate_devices = reinterpret_cast<PFN_vkEnumeratePhysicalDevices>(get_proc(instance, "vkEnumeratePhysicalDevices"));
    auto get_properties = reinterpret_cast<PFN_vkGetPhysicalDeviceProperties>(get_proc(instance, "vkGetPhysicalDeviceProperties"));
    auto get_queue_families = reinterpret_cast<PFN_vkGetPhysicalDeviceQueueFamilyProperties>(get_proc(instance, "vkGetPhysicalDeviceQueueFamilyProperties"));
    auto create_device = reinterpret_cast<PFN_vkCreateDevice>(get_proc(instance, "vkCreateDevice"));
    auto get_device_proc = reinterpret_cast<PFN_vkGetDeviceProcAddr>(get_proc(instance, "vkGetDeviceProcAddr"));
    std::string report;
    VkDevice device = VK_NULL_HANDLE;
    VkCommandPool pool = VK_NULL_HANDLE;
    if (!enumerate_devices || !get_properties || !get_queue_families || !create_device || !get_device_proc) {
        report = "Vulkan: instancia creada, pero faltan funciones de enumeración";
    } else {
        uint32_t device_count = 0;
        result = enumerate_devices(instance, &device_count, nullptr);
        if (result != VK_SUCCESS || device_count == 0) {
            report = "Vulkan: instancia creada; no se detectó GPU física";
        } else {
            std::vector<VkPhysicalDevice> devices(device_count);
            result = enumerate_devices(instance, &device_count, devices.data());
            VkPhysicalDevice chosen = VK_NULL_HANDLE;
            VkPhysicalDeviceProperties properties{};
            uint32_t graphics_family = UINT32_MAX;
            for (uint32_t i = 0; result == VK_SUCCESS && i < device_count; ++i) {
                VkPhysicalDeviceProperties candidate{};
                get_properties(devices[i], &candidate);
                uint32_t family_count = 0;
                get_queue_families(devices[i], &family_count, nullptr);
                std::vector<VkQueueFamilyProperties> families(family_count);
                if (family_count) get_queue_families(devices[i], &family_count, families.data());
                for (uint32_t q = 0; q < family_count; ++q) {
                    if (families[q].queueCount && (families[q].queueFlags & VK_QUEUE_GRAPHICS_BIT)) {
                        chosen = devices[i];
                        properties = candidate;
                        graphics_family = q;
                        break;
                    }
                }
                if (chosen != VK_NULL_HANDLE) break;
            }
            if (chosen == VK_NULL_HANDLE) {
                report = "Vulkan: GPU detectada, pero no hay una cola gráfica disponible";
            } else {
                const float priority = 1.0f;
                VkDeviceQueueCreateInfo queue_info{};
                queue_info.sType = VK_STRUCTURE_TYPE_DEVICE_QUEUE_CREATE_INFO;
                queue_info.queueFamilyIndex = graphics_family;
                queue_info.queueCount = 1;
                queue_info.pQueuePriorities = &priority;
                VkDeviceCreateInfo device_info{};
                device_info.sType = VK_STRUCTURE_TYPE_DEVICE_CREATE_INFO;
                device_info.queueCreateInfoCount = 1;
                device_info.pQueueCreateInfos = &queue_info;
                result = create_device(chosen, &device_info, nullptr, &device);
                if (result == VK_SUCCESS && device != VK_NULL_HANDLE) {
                    auto destroy_device = reinterpret_cast<PFN_vkDestroyDevice>(get_device_proc(device, "vkDestroyDevice"));
                    auto create_pool = reinterpret_cast<PFN_vkCreateCommandPool>(get_device_proc(device, "vkCreateCommandPool"));
                    auto destroy_pool = reinterpret_cast<PFN_vkDestroyCommandPool>(get_device_proc(device, "vkDestroyCommandPool"));
                    auto allocate_commands = reinterpret_cast<PFN_vkAllocateCommandBuffers>(get_device_proc(device, "vkAllocateCommandBuffers"));
                    auto free_commands = reinterpret_cast<PFN_vkFreeCommandBuffers>(get_device_proc(device, "vkFreeCommandBuffers"));
                    auto begin_command = reinterpret_cast<PFN_vkBeginCommandBuffer>(get_device_proc(device, "vkBeginCommandBuffer"));
                    auto end_command = reinterpret_cast<PFN_vkEndCommandBuffer>(get_device_proc(device, "vkEndCommandBuffer"));
                    auto get_queue = reinterpret_cast<PFN_vkGetDeviceQueue>(get_device_proc(device, "vkGetDeviceQueue"));
                    auto queue_submit = reinterpret_cast<PFN_vkQueueSubmit>(get_device_proc(device, "vkQueueSubmit"));
                    auto queue_wait = reinterpret_cast<PFN_vkQueueWaitIdle>(get_device_proc(device, "vkQueueWaitIdle"));
                    VkQueue queue = VK_NULL_HANDLE;
                    if (get_queue) get_queue(device, graphics_family, 0, &queue);
                    bool command_test = false;
                    if (create_pool && allocate_commands && begin_command && end_command && queue_submit && queue_wait && queue) {
                        VkCommandPoolCreateInfo pool_info{};
                        pool_info.sType = VK_STRUCTURE_TYPE_COMMAND_POOL_CREATE_INFO;
                        pool_info.queueFamilyIndex = graphics_family;
                        pool_info.flags = VK_COMMAND_POOL_CREATE_RESET_COMMAND_BUFFER_BIT;
                        if (create_pool(device, &pool_info, nullptr, &pool) == VK_SUCCESS) {
                            VkCommandBufferAllocateInfo alloc_info{};
                            alloc_info.sType = VK_STRUCTURE_TYPE_COMMAND_BUFFER_ALLOCATE_INFO;
                            alloc_info.commandPool = pool;
                            alloc_info.level = VK_COMMAND_BUFFER_LEVEL_PRIMARY;
                            alloc_info.commandBufferCount = 1;
                            VkCommandBuffer command = VK_NULL_HANDLE;
                            if (allocate_commands(device, &alloc_info, &command) == VK_SUCCESS) {
                                VkCommandBufferBeginInfo begin_info{};
                                begin_info.sType = VK_STRUCTURE_TYPE_COMMAND_BUFFER_BEGIN_INFO;
                                begin_info.flags = VK_COMMAND_BUFFER_USAGE_ONE_TIME_SUBMIT_BIT;
                                if (begin_command(command, &begin_info) == VK_SUCCESS &&
                                    end_command(command) == VK_SUCCESS) {
                                    VkSubmitInfo submit{};
                                    submit.sType = VK_STRUCTURE_TYPE_SUBMIT_INFO;
                                    submit.commandBufferCount = 1;
                                    submit.pCommandBuffers = &command;
                                    command_test = queue_submit(queue, 1, &submit, VK_NULL_HANDLE) == VK_SUCCESS &&
                                                   queue_wait(queue) == VK_SUCCESS;
                                }
                                if (free_commands) free_commands(device, pool, 1, &command);
                            }
                        }
                    }
                    report = "Vulkan: DISPOSITIVO LÓGICO CREADO\nGPU: " + std::string(properties.deviceName) +
                        "\nAPI Vulkan: " + std::to_string(VK_VERSION_MAJOR(properties.apiVersion)) + "." +
                        std::to_string(VK_VERSION_MINOR(properties.apiVersion)) + "." +
                        std::to_string(VK_VERSION_PATCH(properties.apiVersion)) +
                        "\nCola gráfica: " + std::string(queue ? "OK" : "NO DISPONIBLE") +
                        "\nPrueba de command buffer: " + std::string(command_test ? "OK" : "NO COMPLETADA") +
                        "\nLímite de imagen 2D: " + std::to_string(properties.limits.maxImageDimension2D) +
                        "\nNota: aún no hay swapchain ni traducción D3D9/10/11.";
                    if (pool && destroy_pool) destroy_pool(device, pool, nullptr);
                    if (destroy_device) destroy_device(device, nullptr);
                } else {
                    report = "Vulkan: GPU encontrada, pero no se pudo crear VkDevice (VkResult=" + std::to_string(result) + ")";
                }
            }
        }
    }
    if (destroy_instance) destroy_instance(instance, nullptr);
    close_library();
    return report;
}

extern "C" JNIEXPORT jstring JNICALL
Java_com_dovahkiin_emulator_MainActivity_nativeGraphicsBackendInfo(JNIEnv* env, jobject) {
    try {
        const std::string result = query_vulkan_backend();
        return env->NewStringUTF(result.c_str());
    } catch (const std::exception& e) {
        const std::string result = std::string("Vulkan: error de diagnóstico: ") + e.what();
        return env->NewStringUTF(result.c_str());
    } catch (...) {
        return env->NewStringUTF("Vulkan: error desconocido durante la inicialización");
    }
}


extern "C" JNIEXPORT void JNICALL
Java_com_dovahkiin_emulator_MainActivity_nativeSetVirtualKey(JNIEnv*, jobject, jint virtual_key, jboolean pressed) {
    if (virtual_key >= 0 && virtual_key < 256)
        g_virtual_keys[static_cast<uint32_t>(virtual_key)].store(pressed ? 1u : 0u, std::memory_order_relaxed);
}

extern "C" JNIEXPORT void JNICALL
Java_com_dovahkiin_emulator_MainActivity_nativeSetVirtualPointer(JNIEnv*, jobject, jint x, jint y) {
    g_virtual_mouse_x.store(static_cast<int32_t>(x), std::memory_order_relaxed);
    g_virtual_mouse_y.store(static_cast<int32_t>(y), std::memory_order_relaxed);
}
