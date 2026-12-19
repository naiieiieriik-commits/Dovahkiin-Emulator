#pragma once
#include <cstdint>
#include <cstring>
#include <string>
#include <stdexcept>
#include <vector>
#include <limits>
#include <utility>

namespace pe32 {
struct Section {
    std::string name;
    uint32_t virtual_size=0, virtual_address=0, raw_size=0, raw_offset=0, characteristics=0;
};
struct Image {
    uint32_t image_base=0, entry_rva=0, size_of_image=0, size_of_headers=0;
    uint32_t export_rva=0, export_size=0;
    uint32_t import_rva=0, import_size=0, reloc_rva=0, reloc_size=0;
    uint32_t tls_rva=0, tls_size=0;
    uint16_t section_count=0;
    bool is_dll=false;
    std::vector<Section> sections;
};
static uint16_t u16(const std::vector<uint8_t>& b, size_t p) {
    if (p>b.size() || b.size()-p<2) throw std::runtime_error("Cabecera PE32 truncada");
    return uint16_t(b[p]) | (uint16_t(b[p+1])<<8);
}
static uint32_t u32(const std::vector<uint8_t>& b, size_t p) {
    if (p>b.size() || b.size()-p<4) throw std::runtime_error("Cabecera PE32 truncada");
    return uint32_t(b[p]) | (uint32_t(b[p+1])<<8) | (uint32_t(b[p+2])<<16) | (uint32_t(b[p+3])<<24);
}
static Image parse(const std::vector<uint8_t>& b) {
    if (b.size()<64 || b[0]!='M' || b[1]!='Z') throw std::runtime_error("Firma DOS MZ no válida");
    uint32_t nt=u32(b,0x3c);
    if (nt>b.size() || b.size()-nt<24) throw std::runtime_error("Cabecera NT fuera del archivo");
    if (u32(b,nt)!=0x00004550) throw std::runtime_error("Firma PE no válida");
    size_t coff=size_t(nt)+4;
    if (u16(b,coff)!=0x014c) throw std::runtime_error("No es ejecutable x86 de 32 bits (I386)");
    uint16_t count=u16(b,coff+2), opt_size=u16(b,coff+16);
    const uint16_t file_characteristics=u16(b,coff+18);
    if (count==0 || count>96) throw std::runtime_error("Número de secciones PE no válido");
    size_t opt=coff+20;
    if (opt_size<96 || opt>b.size() || b.size()-opt<opt_size) throw std::runtime_error("Cabecera opcional PE32 incompleta");
    if (u16(b,opt)!=0x010b) throw std::runtime_error("Formato opcional no es PE32");
    Image out; out.section_count=count; out.is_dll=(file_characteristics&0x2000u)!=0;
    out.entry_rva=u32(b,opt+16); out.image_base=u32(b,opt+28);
    out.size_of_image=u32(b,opt+56); out.size_of_headers=u32(b,opt+60);
    const uint32_t directory_count=u32(b,opt+92);
    if (directory_count>0) {
        if (opt_size<96 || directory_count>(opt_size-96)/8)
            throw std::runtime_error("Directorios PE32 fuera de la cabecera opcional");
        if (directory_count>0) {
            out.export_rva=u32(b,opt+96); out.export_size=u32(b,opt+100);
        }
        if (directory_count>1) {
            out.import_rva=u32(b,opt+104); out.import_size=u32(b,opt+108);
        }
        if (directory_count>5) {
            out.reloc_rva=u32(b,opt+136); out.reloc_size=u32(b,opt+140);
        }
        if (directory_count>9) {
            out.tls_rva=u32(b,opt+168); out.tls_size=u32(b,opt+172);
        }
    }
    auto valid_directory=[&](uint32_t rva,uint32_t size,const char* label) {
        if ((rva==0)!=(size==0)) throw std::runtime_error(std::string("Directorio PE32 incompleto: ")+label);
        if (size && (rva>=out.size_of_image || size>out.size_of_image-rva))
            throw std::runtime_error(std::string("Directorio PE32 fuera de imagen: ")+label);
    };
    valid_directory(out.export_rva,out.export_size,"exportaciones");
    valid_directory(out.import_rva,out.import_size,"importaciones");
    valid_directory(out.reloc_rva,out.reloc_size,"reubicaciones");
    valid_directory(out.tls_rva,out.tls_size,"TLS");
    if (!out.size_of_image || !out.size_of_headers || out.size_of_headers>b.size() ||
        out.size_of_headers>out.size_of_image || out.entry_rva>=out.size_of_image)
        throw std::runtime_error("Tamaños o punto de entrada PE32 no válidos");
    const uint64_t image_end=uint64_t(out.image_base)+out.size_of_image;
    if (image_end>uint64_t(UINT32_MAX)+1)
        throw std::runtime_error("ImageBase + SizeOfImage desborda el espacio x86-32");
    size_t table=opt+opt_size;
    if (table>b.size() || size_t(count)>(b.size()-table)/40) throw std::runtime_error("Tabla de secciones truncada");
    bool entry_in_executable=(out.is_dll && out.entry_rva==0);
    std::vector<std::pair<uint32_t,uint32_t>> virtual_ranges;
    for (uint16_t i=0;i<count;i++) {
        size_t p=table+size_t(i)*40; Section s;
        for(int k=0;k<8 && b[p+k];k++) s.name.push_back(char(b[p+k]));
        s.virtual_size=u32(b,p+8); s.virtual_address=u32(b,p+12);
        s.raw_size=u32(b,p+16); s.raw_offset=u32(b,p+20); s.characteristics=u32(b,p+36);
        uint32_t span=s.virtual_size>s.raw_size?s.virtual_size:s.raw_size;
        if (span && (s.virtual_address<out.size_of_headers || s.virtual_address>out.size_of_image || span>out.size_of_image-s.virtual_address))
            throw std::runtime_error("Sección fuera del área virtual permitida");
        if (span) {
            uint32_t end=s.virtual_address+span;
            for (const auto& range:virtual_ranges)
                if (s.virtual_address<range.second && range.first<end)
                    throw std::runtime_error("Secciones virtuales superpuestas");
            virtual_ranges.push_back({s.virtual_address,end});
        }
        if (s.raw_size && (s.raw_offset<out.size_of_headers || s.raw_offset>b.size() || s.raw_size>b.size()-s.raw_offset))
            throw std::runtime_error("Datos de sección fuera del archivo");
        if ((s.characteristics&0x20000000u) && out.entry_rva>=s.virtual_address &&
            out.entry_rva-s.virtual_address<span) entry_in_executable=true;
        out.sections.push_back(s);
    }
    if (!entry_in_executable) throw std::runtime_error("Punto de entrada no está en sección ejecutable");
    return out;
}
struct LoadedImage {
    Image metadata;
    std::vector<uint8_t> memory;
};
static LoadedImage map_image(const std::vector<uint8_t>& file) {
    Image meta=parse(file);
    if (meta.size_of_image>128u*1024u*1024u)
        throw std::runtime_error("Imagen PE32 demasiado grande para el límite seguro");
    LoadedImage loaded;
    loaded.metadata=meta;
    loaded.memory.assign(meta.size_of_image,0);
    std::memcpy(loaded.memory.data(),file.data(),meta.size_of_headers);
    for (const Section& s:meta.sections) {
        if (s.raw_size) {
            if (s.virtual_address>loaded.memory.size() ||
                s.raw_size>loaded.memory.size()-s.virtual_address)
                throw std::runtime_error("Sección no cabe en memoria virtual");
            std::memcpy(loaded.memory.data()+s.virtual_address,file.data()+s.raw_offset,s.raw_size);
        }
    }
    return loaded;
}


struct ImportSymbol {
    std::string library;
    std::string name;
    uint16_t ordinal=0;
    uint32_t iat_rva=0;
    bool by_ordinal=false;
};
static uint32_t image_u32(const LoadedImage& image,uint32_t rva) {
    if (rva>image.memory.size() || image.memory.size()-rva<4)
        throw std::runtime_error("Lectura RVA de 32 bits fuera de imagen");
    return u32(image.memory,rva);
}
struct TlsInfo {
    bool present=false;
    uint32_t raw_start_rva=0, raw_size=0, index_rva=0, zero_fill=0;
    std::vector<uint32_t> callbacks;
};
static TlsInfo parse_tls(const LoadedImage& image) {
    TlsInfo out;
    const Image& meta=image.metadata;
    if(!meta.tls_rva && !meta.tls_size) return out;
    if(!meta.tls_rva || meta.tls_size<24u)
        throw std::runtime_error("Directorio TLS PE32 incompleto");
    const uint32_t raw_start=u32(image.memory,meta.tls_rva);
    const uint32_t raw_end=u32(image.memory,meta.tls_rva+4u);
    const uint32_t index_va=u32(image.memory,meta.tls_rva+8u);
    const uint32_t callbacks_va=u32(image.memory,meta.tls_rva+12u);
    out.zero_fill=u32(image.memory,meta.tls_rva+16u);
    if(out.zero_fill>16u*1024u*1024u)
        throw std::runtime_error("TLS PE32 solicita más de 16 MiB de zero-fill");
    if(raw_start || raw_end) {
        if(raw_start<meta.image_base || raw_end<raw_start ||
           uint64_t(raw_end)-meta.image_base>meta.size_of_image ||
           uint64_t(raw_end)-raw_start>16u*1024u*1024u)
            throw std::runtime_error("Rango de datos TLS PE32 fuera de imagen");
        out.raw_start_rva=raw_start-meta.image_base;
        out.raw_size=raw_end-raw_start;
        if(out.raw_start_rva>image.memory.size() ||
           out.raw_size>image.memory.size()-out.raw_start_rva)
            throw std::runtime_error("Plantilla TLS PE32 truncada");
    }
    if(index_va) {
        if(index_va<meta.image_base || uint64_t(index_va)-meta.image_base>meta.size_of_image-4u)
            throw std::runtime_error("AddressOfIndex TLS fuera de imagen");
        out.index_rva=index_va-meta.image_base;
    }
    if(callbacks_va) {
        if(callbacks_va<meta.image_base || uint64_t(callbacks_va)-meta.image_base>=meta.size_of_image)
            throw std::runtime_error("AddressOfCallbacks TLS fuera de imagen");
        const uint32_t callbacks_rva=callbacks_va-meta.image_base;
        bool terminated=false;
        for(uint32_t i=0;i<128u;i++) {
            if(callbacks_rva>image.memory.size() || image.memory.size()-callbacks_rva<4u*(i+1u))
                throw std::runtime_error("Lista TLS callbacks truncada");
            const uint32_t callback=u32(image.memory,callbacks_rva+i*4u);
            if(!callback) { terminated=true; break; }
            if(callback<meta.image_base || uint64_t(callback)-meta.image_base>=meta.size_of_image)
                throw std::runtime_error("TLS callback apunta fuera de la imagen");
            out.callbacks.push_back(callback);
        }
        if(!terminated) throw std::runtime_error("Lista TLS callbacks supera 128 entradas o no termina");
    }
    out.present=true;
    return out;
}

static bool self_test_tls() {
    try {
        std::vector<uint8_t> file(0x400u,0);
        auto w16=[&](size_t p,uint16_t v){file[p]=uint8_t(v);file[p+1]=uint8_t(v>>8);};
        auto w32=[&](size_t p,uint32_t v){for(unsigned i=0;i<4;i++)file[p+i]=uint8_t(v>>(8u*i));};
        file[0]='M';file[1]='Z';w32(0x3Cu,0x80u);w32(0x80u,0x00004550u);
        w16(0x84u,0x014Cu);w16(0x86u,1u);w16(0x94u,0x00E0u);
        const size_t opt=0x98u;w16(opt,0x010Bu);w32(opt+16u,0x1000u);
        w32(opt+28u,0x00400000u);w32(opt+32u,0x1000u);w32(opt+36u,0x200u);
        w32(opt+56u,0x2000u);w32(opt+60u,0x200u);w32(opt+92u,16u);
        w32(opt+168u,0x1100u);w32(opt+172u,24u);
        const size_t sh=opt+0xE0u;
        const char name[]=".text";for(unsigned i=0;i<5;i++)file[sh+i]=uint8_t(name[i]);
        w32(sh+8u,0x200u);w32(sh+12u,0x1000u);w32(sh+16u,0x200u);
        w32(sh+20u,0x200u);w32(sh+36u,0x60000020u);
        // TLS directory: template at RVA 0x1180, index at 0x1190, callbacks at 0x11A0.
        w32(0x300u,0x00401180u);w32(0x304u,0x00401184u);
        w32(0x308u,0x00401190u);w32(0x30Cu,0x004011A0u);
        w32(0x310u,8u);w32(0x314u,0u);
        file[0x380u]=0x11u;file[0x381u]=0x22u;file[0x382u]=0x33u;file[0x383u]=0x44u;
        w32(0x3A0u,0x00401000u);w32(0x3A4u,0u);
        const LoadedImage image=map_image(file);
        const TlsInfo info=parse_tls(image);
        return info.present&&info.raw_start_rva==0x1180u&&info.raw_size==4u&&
               info.index_rva==0x1190u&&info.zero_fill==8u&&
               info.callbacks.size()==1u&&info.callbacks[0]==0x00401000u;
    } catch(...) { return false; }
}
static std::string image_string(const LoadedImage& image,uint32_t rva) {
    if (rva>=image.memory.size()) throw std::runtime_error("Cadena PE32 fuera de imagen");
    std::string out;
    for (uint32_t p=rva;p<image.memory.size() && out.size()<260;p++) {
        uint8_t ch=image.memory[p];
        if (!ch) return out;
        out.push_back(char(ch));
    }
    throw std::runtime_error("Cadena PE32 sin terminador o demasiado larga");
}
static std::vector<ImportSymbol> parse_imports(const LoadedImage& image) {
    std::vector<ImportSymbol> result;
    const uint32_t dir=image.metadata.import_rva,size=image.metadata.import_size;
    if (!dir || !size) return result;
    if (size<20) throw std::runtime_error("Directorio de importaciones demasiado pequeño");
    bool terminated=false;
    for (uint32_t off=0;off<=size-20;off+=20) {
        uint32_t desc=dir+off;
        uint32_t original=image_u32(image,desc),name_rva=image_u32(image,desc+12),first=image_u32(image,desc+16);
        if (!original && !name_rva && !first && !image_u32(image,desc+4) && !image_u32(image,desc+8)) {
            terminated=true;break;
        }
        if (!name_rva || !first) throw std::runtime_error("Descriptor de importación PE32 inválido");
        std::string library=image_string(image,name_rva);
        uint32_t lookup=original?original:first;
        bool thunk_terminated=false;
        for (uint32_t index=0;index<65536;index++) {
            if (lookup>UINT32_MAX-index*4u || first>UINT32_MAX-index*4u)
                throw std::runtime_error("Tabla thunk PE32 desbordada");
            uint32_t value=image_u32(image,lookup+index*4u);
            if (!value) { thunk_terminated=true;break; }
            ImportSymbol symbol;symbol.library=library;symbol.iat_rva=first+index*4u;
            if (value&0x80000000u) {
                symbol.by_ordinal=true;symbol.ordinal=uint16_t(value&0xFFFFu);
            } else {
                if (value>UINT32_MAX-2) throw std::runtime_error("RVA de importación inválido");
                (void)u16(image.memory,value);
                symbol.name=image_string(image,value+2);
            }
            if (symbol.iat_rva>image.memory.size() || image.memory.size()-symbol.iat_rva<4)
                throw std::runtime_error("IAT fuera de imagen PE32");
            result.push_back(symbol);
        }
        if (!thunk_terminated) throw std::runtime_error("Tabla thunk sin terminador");
    }
    if (!terminated) throw std::runtime_error("Directorio de importaciones sin descriptor nulo");
    return result;
}

struct ExportSymbol { std::string name; uint16_t ordinal=0; uint32_t rva=0; bool forwarded=false; std::string forwarder; };
static std::vector<ExportSymbol> parse_exports(const LoadedImage& image) {
 std::vector<ExportSymbol> out; const uint32_t dir=image.metadata.export_rva,size=image.metadata.export_size;
 if(!dir||!size)return out; if(size<40)throw std::runtime_error("Directorio de exportaciones PE32 demasiado pequeño");
 const uint32_t base=image_u32(image,dir+16),fc=image_u32(image,dir+20),nc=image_u32(image,dir+24),fa=image_u32(image,dir+28),na=image_u32(image,dir+32),oa=image_u32(image,dir+36);
 if(fc>100000u||nc>fc)throw std::runtime_error("Cantidad de exportaciones PE32 no válida");
 auto fits=[&](uint32_t r,uint32_t n,uint32_t w){return r<image.memory.size()&&uint64_t(r)+uint64_t(n)*w<=image.memory.size();};
 if(fc&&!fits(fa,fc,4))throw std::runtime_error("Tabla de funciones exportadas fuera de imagen");
 if(nc&&(!fits(na,nc,4)||!fits(oa,nc,2)))throw std::runtime_error("Tablas de nombres exportados fuera de imagen");
 std::vector<std::string> by_index(fc);
 for(uint32_t i=0;i<nc;i++){uint32_t nr=image_u32(image,na+i*4u);uint16_t ix=u16(image.memory,oa+i*2u);if(ix>=fc)throw std::runtime_error("Índice ordinal de exportación fuera de rango");by_index[ix]=image_string(image,nr);}
 for(uint32_t i=0;i<fc;i++){uint32_t r=image_u32(image,fa+i*4u);if(!r)continue;if(uint64_t(base)+i>0xFFFFu)throw std::runtime_error("Ordinal exportado excede 16 bits");ExportSymbol e;e.name=by_index[i];e.ordinal=uint16_t(base+i);e.rva=r;
  if(r>=dir&&uint64_t(r)<uint64_t(dir)+size){e.forwarded=true;e.forwarder=image_string(image,r);if(e.forwarder.empty()||e.forwarder.find('.')==std::string::npos)throw std::runtime_error("Reenvío de exportación PE32 no válido");}
  else if(r>=image.memory.size())throw std::runtime_error("RVA de función exportada fuera de imagen");out.push_back(std::move(e));}
 return out;
}
static const ExportSymbol* find_export(const std::vector<ExportSymbol>& exports,const std::string& name,uint16_t ordinal,bool by_ordinal){
 for(const auto& e:exports)if(by_ordinal?e.ordinal==ordinal:e.name==name)return &e;return nullptr;
}
static bool self_test_exports(){
 try{LoadedImage im;im.metadata.size_of_image=0x1000;im.metadata.export_rva=0x100;im.metadata.export_size=0x100;im.memory.assign(0x1000,0);
 auto put=[&](uint32_t p,uint32_t v){for(uint32_t i=0;i<4;i++)im.memory[p+i]=uint8_t(v>>(i*8));};
 auto str=[&](uint32_t p,const char*s){while(*s)im.memory[p++]=uint8_t(*s++);im.memory[p]=0;};
 put(0x110,1);put(0x114,2);put(0x118,1);put(0x11C,0x180);put(0x120,0x188);put(0x124,0x18C);put(0x180,0x300);put(0x184,0x140);put(0x188,0x190);im.memory[0x18C]=0;str(0x190,"TestFunction");str(0x140,"KERNEL32.Sleep");
 auto ex=parse_exports(im);auto n=find_export(ex,"TestFunction",0,false);auto o=find_export(ex,"",2,true);
 return ex.size()==2&&n&&n->rva==0x300&&o&&o->forwarded&&o->forwarder=="KERNEL32.Sleep";
 }catch(...){return false;}
}

enum class ApiId { InterlockedExchange, InterlockedCompareExchange, MsvcrtMemcpy, MsvcrtMemmove, MsvcrtMemset, MsvcrtMemcmp, MsvcrtStrlen, MsvcrtStrcpy, MsvcrtStrcmp, MsvcrtMalloc, MsvcrtCalloc, MsvcrtRealloc, MsvcrtFree, GetTickCount, GetCurrentProcessId, GetCurrentThreadId, GetLastError, SetLastError, ExitProcess, VirtualAlloc, VirtualFree, CreateFileA, ReadFile, WriteFile, CloseHandle, SetFilePointer, GetFileSize, DeleteFileA, GetFileAttributesA, CreateDirectoryA, RemoveDirectoryA, MoveFileA, CopyFileA, FindFirstFileA, FindNextFileA, FindClose, SetEndOfFile, FlushFileBuffers, GetProcessHeap, HeapAlloc, HeapFree, HeapSize, GetCurrentDirectoryA, SetCurrentDirectoryA, GetEnvironmentVariableA, SetEnvironmentVariableA, GetCommandLineA, GetCommandLineW, GetEnvironmentStringsA, GetEnvironmentStringsW, FreeEnvironmentStringsA, FreeEnvironmentStringsW, GetModuleFileNameA, GetModuleHandleA, GetFileType, GetFileSizeEx, GetFullPathNameA, Sleep, QueryPerformanceCounter, QueryPerformanceFrequency, GetTickCount64, GetSystemTimeAsFileTime, GetSystemTime, GetLocalTime, TimeGetTime, TimeBeginPeriod, TimeEndPeriod, TimeGetDevCaps, TimeGetSystemTime, IsDebuggerPresent, GetCurrentProcess, GetCurrentThread, GetSystemInfo, GetNativeSystemInfo, GetProcessId, GetThreadId, GetExitCodeProcess, GetExitCodeThread, CreateEventA, CreateEventW, SetEvent, ResetEvent, CreateMutexA, CreateMutexW, ReleaseMutex, CreateSemaphoreA, CreateSemaphoreW, ReleaseSemaphore, WaitForSingleObject, WaitForMultipleObjects, GetVersion, GetACP, GetOEMCP, GetUserDefaultLCID, GetSystemDefaultLCID, GetUserDefaultLangID, GetSystemDefaultLangID, GetConsoleCP, GetConsoleOutputCP, IsProcessorFeaturePresent, FormatMessageW, LocalFree, CreateHardLinkW, LoadLibraryA, GetProcAddress, FreeLibrary, GetLongPathNameW, GetDiskFreeSpaceExW, GetUserDefaultUILanguage, SetDllDirectoryW, SetSearchPathMode, SetProcessDEPPolicy, Wow64DisableWow64FsRedirection, Wow64RevertWow64FsRedirection, GetCPInfo, RegOpenKeyExW, RegQueryValueExW, RegCloseKey, OpenProcessToken, LookupPrivilegeValueW, AdjustTokenPrivileges, InitCommonControls, GetDesktopWindow, GetActiveWindow, GetForegroundWindow, IsWindow, GetWindowThreadProcessId, GetKeyState, GetAsyncKeyState, GetCursorPos, SetCursorPos, GetDoubleClickTime, CreateFileW, DeleteFileW, GetFileAttributesW, CreateDirectoryW, RemoveDirectoryW, GetCurrentDirectoryW, SetCurrentDirectoryW, GetEnvironmentVariableW, SetEnvironmentVariableW, GetModuleFileNameW, GetFullPathNameW, LoadLibraryW, GetModuleHandleW, Direct3DCreate9 };
struct ApiBinding {
    ApiId id;
    uint32_t address=0;
    uint8_t argument_bytes=0;
    std::string name;
    std::string library;
    bool callee_cleanup=true;
};
static std::string lower_ascii(std::string value) {
    for (char& ch:value) if (ch>='A' && ch<='Z') ch=char(ch-'A'+'a');
    return value;
}
static std::vector<ApiBinding> bind_imports(LoadedImage& image,uint32_t stub_base=0x7FFE0000u) {
    const auto imports=parse_imports(image);
    std::vector<ApiBinding> bindings;
    for (const ImportSymbol& symbol:imports) {
        if (symbol.by_ordinal) continue;
        const std::string library=lower_ascii(symbol.library);
        const bool is_crt=(library=="msvcrt.dll" || library=="msvcr71.dll" || library=="msvcr80.dll" ||
            library=="msvcr90.dll" || library=="msvcr100.dll" || library=="msvcr110.dll" || library=="msvcr120.dll" ||
            library=="msvcr140.dll" || library=="ucrtbase.dll");
        if ((library!="kernel32.dll" && library!="kernelbase.dll" && library!="advapi32.dll" && library!="comctl32.dll" && library!="user32.dll" && library!="d3d9.dll" && library!="winmm.dll" && !is_crt)) continue;
        ApiBinding binding;
        binding.name=symbol.name;
        binding.library=library;
        if(is_crt && symbol.name=="memcpy") {binding.id=ApiId::MsvcrtMemcpy;binding.argument_bytes=12;}
        else if(is_crt && symbol.name=="memmove") {binding.id=ApiId::MsvcrtMemmove;binding.argument_bytes=12;}
        else if(is_crt && symbol.name=="memset") {binding.id=ApiId::MsvcrtMemset;binding.argument_bytes=12;}
        else if(is_crt && symbol.name=="memcmp") {binding.id=ApiId::MsvcrtMemcmp;binding.argument_bytes=12;}
        else if(is_crt && symbol.name=="strlen") {binding.id=ApiId::MsvcrtStrlen;binding.argument_bytes=4;}
        else if(is_crt && symbol.name=="strcpy") {binding.id=ApiId::MsvcrtStrcpy;binding.argument_bytes=8;}
        else if(is_crt && symbol.name=="strcmp") {binding.id=ApiId::MsvcrtStrcmp;binding.argument_bytes=8;}
        else if(is_crt && symbol.name=="malloc") {binding.id=ApiId::MsvcrtMalloc;binding.argument_bytes=4;}
        else if(is_crt && symbol.name=="calloc") {binding.id=ApiId::MsvcrtCalloc;binding.argument_bytes=8;}
        else if(is_crt && symbol.name=="realloc") {binding.id=ApiId::MsvcrtRealloc;binding.argument_bytes=8;}
        else if(is_crt && symbol.name=="free") {binding.id=ApiId::MsvcrtFree;binding.argument_bytes=4;}
        else if (symbol.name=="InterlockedExchange") {binding.id=ApiId::InterlockedExchange;binding.argument_bytes=8;}
        else if (symbol.name=="InterlockedCompareExchange") {binding.id=ApiId::InterlockedCompareExchange;binding.argument_bytes=12;}
        else if (symbol.name=="GetCPInfo") {binding.id=ApiId::GetCPInfo;binding.argument_bytes=8;}
        else if (library=="d3d9.dll" && symbol.name=="Direct3DCreate9") {binding.id=ApiId::Direct3DCreate9;binding.argument_bytes=4;}
        else if (library=="comctl32.dll" && symbol.name=="InitCommonControls") {binding.id=ApiId::InitCommonControls;binding.argument_bytes=0;}
        else if (library=="user32.dll" && symbol.name=="GetDesktopWindow") {binding.id=ApiId::GetDesktopWindow;binding.argument_bytes=0;}
        else if (library=="user32.dll" && symbol.name=="GetActiveWindow") {binding.id=ApiId::GetActiveWindow;binding.argument_bytes=0;}
        else if (library=="user32.dll" && symbol.name=="GetForegroundWindow") {binding.id=ApiId::GetForegroundWindow;binding.argument_bytes=0;}
        else if (library=="user32.dll" && symbol.name=="IsWindow") {binding.id=ApiId::IsWindow;binding.argument_bytes=4;}
        else if (library=="user32.dll" && symbol.name=="GetWindowThreadProcessId") {binding.id=ApiId::GetWindowThreadProcessId;binding.argument_bytes=8;}
        else if (library=="user32.dll" && symbol.name=="GetKeyState") {binding.id=ApiId::GetKeyState;binding.argument_bytes=4;}
        else if (library=="user32.dll" && symbol.name=="GetAsyncKeyState") {binding.id=ApiId::GetAsyncKeyState;binding.argument_bytes=4;}
        else if (library=="user32.dll" && symbol.name=="GetCursorPos") {binding.id=ApiId::GetCursorPos;binding.argument_bytes=4;}
        else if (library=="user32.dll" && symbol.name=="SetCursorPos") {binding.id=ApiId::SetCursorPos;binding.argument_bytes=8;}
        else if (library=="user32.dll" && symbol.name=="GetDoubleClickTime") {binding.id=ApiId::GetDoubleClickTime;binding.argument_bytes=0;}
        else if (symbol.name=="CreateFileW") {binding.id=ApiId::CreateFileW;binding.argument_bytes=28;}
        else if (symbol.name=="DeleteFileW") {binding.id=ApiId::DeleteFileW;binding.argument_bytes=4;}
        else if (symbol.name=="GetFileAttributesW") {binding.id=ApiId::GetFileAttributesW;binding.argument_bytes=4;}
        else if (symbol.name=="CreateDirectoryW") {binding.id=ApiId::CreateDirectoryW;binding.argument_bytes=8;}
        else if (symbol.name=="RemoveDirectoryW") {binding.id=ApiId::RemoveDirectoryW;binding.argument_bytes=4;}
        else if (symbol.name=="GetCurrentDirectoryW") {binding.id=ApiId::GetCurrentDirectoryW;binding.argument_bytes=8;}
        else if (symbol.name=="SetCurrentDirectoryW") {binding.id=ApiId::SetCurrentDirectoryW;binding.argument_bytes=4;}
        else if (symbol.name=="GetEnvironmentVariableW") {binding.id=ApiId::GetEnvironmentVariableW;binding.argument_bytes=12;}
        else if (symbol.name=="SetEnvironmentVariableW") {binding.id=ApiId::SetEnvironmentVariableW;binding.argument_bytes=8;}
        else if (symbol.name=="GetModuleFileNameW") {binding.id=ApiId::GetModuleFileNameW;binding.argument_bytes=12;}
        else if (symbol.name=="GetFullPathNameW") {binding.id=ApiId::GetFullPathNameW;binding.argument_bytes=16;}
        else if (library=="advapi32.dll" && symbol.name=="RegOpenKeyExW") {binding.id=ApiId::RegOpenKeyExW;binding.argument_bytes=20;}
        else if (library=="advapi32.dll" && symbol.name=="RegQueryValueExW") {binding.id=ApiId::RegQueryValueExW;binding.argument_bytes=24;}
        else if (library=="advapi32.dll" && symbol.name=="RegCloseKey") {binding.id=ApiId::RegCloseKey;binding.argument_bytes=4;}
        else if (library=="advapi32.dll" && symbol.name=="OpenProcessToken") {binding.id=ApiId::OpenProcessToken;binding.argument_bytes=12;}
        else if (library=="advapi32.dll" && symbol.name=="LookupPrivilegeValueW") {binding.id=ApiId::LookupPrivilegeValueW;binding.argument_bytes=12;}
        else if (library=="advapi32.dll" && symbol.name=="AdjustTokenPrivileges") {binding.id=ApiId::AdjustTokenPrivileges;binding.argument_bytes=24;}
        else if (symbol.name=="GetTickCount") binding.id=ApiId::GetTickCount;
        else if (symbol.name=="GetCurrentProcessId") binding.id=ApiId::GetCurrentProcessId;
        else if (symbol.name=="GetCurrentThreadId") binding.id=ApiId::GetCurrentThreadId;
        else if (symbol.name=="GetLastError") binding.id=ApiId::GetLastError;
        else if (symbol.name=="SetLastError") {binding.id=ApiId::SetLastError;binding.argument_bytes=4;}
        else if (symbol.name=="ExitProcess") {binding.id=ApiId::ExitProcess;binding.argument_bytes=4;}
        else if (symbol.name=="VirtualAlloc") {binding.id=ApiId::VirtualAlloc;binding.argument_bytes=16;}
        else if (symbol.name=="VirtualFree") {binding.id=ApiId::VirtualFree;binding.argument_bytes=12;}
        else if (symbol.name=="CreateFileA") {binding.id=ApiId::CreateFileA;binding.argument_bytes=28;}
        else if (symbol.name=="ReadFile") {binding.id=ApiId::ReadFile;binding.argument_bytes=20;}
        else if (symbol.name=="WriteFile") {binding.id=ApiId::WriteFile;binding.argument_bytes=20;}
        else if (symbol.name=="CloseHandle") {binding.id=ApiId::CloseHandle;binding.argument_bytes=4;}
        else if (symbol.name=="SetFilePointer") {binding.id=ApiId::SetFilePointer;binding.argument_bytes=16;}
        else if (symbol.name=="GetFileSize") {binding.id=ApiId::GetFileSize;binding.argument_bytes=8;}
        else if (symbol.name=="DeleteFileA") {binding.id=ApiId::DeleteFileA;binding.argument_bytes=4;}
        else if (symbol.name=="GetFileAttributesA") {binding.id=ApiId::GetFileAttributesA;binding.argument_bytes=4;}
        else if (symbol.name=="CreateDirectoryA") {binding.id=ApiId::CreateDirectoryA;binding.argument_bytes=8;}
        else if (symbol.name=="RemoveDirectoryA") {binding.id=ApiId::RemoveDirectoryA;binding.argument_bytes=4;}
        else if (symbol.name=="MoveFileA") {binding.id=ApiId::MoveFileA;binding.argument_bytes=8;}
        else if (symbol.name=="CopyFileA") {binding.id=ApiId::CopyFileA;binding.argument_bytes=12;}
        else if (symbol.name=="FindFirstFileA") {binding.id=ApiId::FindFirstFileA;binding.argument_bytes=8;}
        else if (symbol.name=="FindNextFileA") {binding.id=ApiId::FindNextFileA;binding.argument_bytes=8;}
        else if (symbol.name=="FindClose") {binding.id=ApiId::FindClose;binding.argument_bytes=4;}
        else if (symbol.name=="SetEndOfFile") {binding.id=ApiId::SetEndOfFile;binding.argument_bytes=4;}
        else if (symbol.name=="FlushFileBuffers") {binding.id=ApiId::FlushFileBuffers;binding.argument_bytes=4;}
        else if (symbol.name=="GetProcessHeap") binding.id=ApiId::GetProcessHeap;
        else if (symbol.name=="HeapAlloc") {binding.id=ApiId::HeapAlloc;binding.argument_bytes=12;}
        else if (symbol.name=="HeapFree") {binding.id=ApiId::HeapFree;binding.argument_bytes=12;}
        else if (symbol.name=="HeapSize") {binding.id=ApiId::HeapSize;binding.argument_bytes=12;}
        else if (symbol.name=="GetCurrentDirectoryA") {binding.id=ApiId::GetCurrentDirectoryA;binding.argument_bytes=8;}
        else if (symbol.name=="SetCurrentDirectoryA") {binding.id=ApiId::SetCurrentDirectoryA;binding.argument_bytes=4;}
        else if (symbol.name=="GetEnvironmentVariableA") {binding.id=ApiId::GetEnvironmentVariableA;binding.argument_bytes=12;}
        else if (symbol.name=="SetEnvironmentVariableA") {binding.id=ApiId::SetEnvironmentVariableA;binding.argument_bytes=8;}
        else if (symbol.name=="GetCommandLineA") binding.id=ApiId::GetCommandLineA;
        else if (symbol.name=="GetCommandLineW") binding.id=ApiId::GetCommandLineW;
        else if (symbol.name=="GetEnvironmentStringsA") binding.id=ApiId::GetEnvironmentStringsA;
        else if (symbol.name=="GetEnvironmentStringsW") binding.id=ApiId::GetEnvironmentStringsW;
        else if (symbol.name=="FreeEnvironmentStringsA") {binding.id=ApiId::FreeEnvironmentStringsA;binding.argument_bytes=4;}
        else if (symbol.name=="FreeEnvironmentStringsW") {binding.id=ApiId::FreeEnvironmentStringsW;binding.argument_bytes=4;}
        else if (symbol.name=="GetModuleFileNameA") {binding.id=ApiId::GetModuleFileNameA;binding.argument_bytes=12;}
        else if (symbol.name=="GetModuleHandleA") {binding.id=ApiId::GetModuleHandleA;binding.argument_bytes=4;}
        else if (symbol.name=="GetFileType") {binding.id=ApiId::GetFileType;binding.argument_bytes=4;}
        else if (symbol.name=="GetFileSizeEx") {binding.id=ApiId::GetFileSizeEx;binding.argument_bytes=8;}
        else if (symbol.name=="GetFullPathNameA") {binding.id=ApiId::GetFullPathNameA;binding.argument_bytes=16;}
        else if (symbol.name=="Sleep") {binding.id=ApiId::Sleep;binding.argument_bytes=4;}
        else if (symbol.name=="QueryPerformanceCounter") {binding.id=ApiId::QueryPerformanceCounter;binding.argument_bytes=4;}
        else if (symbol.name=="QueryPerformanceFrequency") {binding.id=ApiId::QueryPerformanceFrequency;binding.argument_bytes=4;}
        else if (symbol.name=="GetTickCount64") binding.id=ApiId::GetTickCount64;
        else if (symbol.name=="GetSystemTimeAsFileTime") {binding.id=ApiId::GetSystemTimeAsFileTime;binding.argument_bytes=4;}
        else if (library=="kernel32.dll" && symbol.name=="GetSystemTime") {binding.id=ApiId::GetSystemTime;binding.argument_bytes=4;}
        else if (library=="kernel32.dll" && symbol.name=="GetLocalTime") {binding.id=ApiId::GetLocalTime;binding.argument_bytes=4;}
        else if (library=="winmm.dll" && symbol.name=="timeGetTime") binding.id=ApiId::TimeGetTime;
        else if (library=="winmm.dll" && symbol.name=="timeBeginPeriod") {binding.id=ApiId::TimeBeginPeriod;binding.argument_bytes=4;}
        else if (library=="winmm.dll" && symbol.name=="timeEndPeriod") {binding.id=ApiId::TimeEndPeriod;binding.argument_bytes=4;}
        else if (library=="winmm.dll" && symbol.name=="timeGetDevCaps") {binding.id=ApiId::TimeGetDevCaps;binding.argument_bytes=8;}
        else if (library=="winmm.dll" && symbol.name=="timeGetSystemTime") {binding.id=ApiId::TimeGetSystemTime;binding.argument_bytes=8;}
        else if (symbol.name=="IsDebuggerPresent") binding.id=ApiId::IsDebuggerPresent;
        else if (symbol.name=="GetCurrentProcess") binding.id=ApiId::GetCurrentProcess;
        else if (symbol.name=="GetCurrentThread") binding.id=ApiId::GetCurrentThread;
        else if (symbol.name=="GetSystemInfo") {binding.id=ApiId::GetSystemInfo;binding.argument_bytes=4;}
        else if (symbol.name=="GetNativeSystemInfo") {binding.id=ApiId::GetNativeSystemInfo;binding.argument_bytes=4;}
        else if (symbol.name=="GetProcessId") {binding.id=ApiId::GetProcessId;binding.argument_bytes=4;}
        else if (symbol.name=="GetThreadId") {binding.id=ApiId::GetThreadId;binding.argument_bytes=4;}
        else if (symbol.name=="GetExitCodeProcess") {binding.id=ApiId::GetExitCodeProcess;binding.argument_bytes=8;}
        else if (symbol.name=="GetExitCodeThread") {binding.id=ApiId::GetExitCodeThread;binding.argument_bytes=8;}
        else if (symbol.name=="CreateEventA") {binding.id=ApiId::CreateEventA;binding.argument_bytes=16;}
        else if (symbol.name=="CreateEventW") {binding.id=ApiId::CreateEventW;binding.argument_bytes=16;}
        else if (symbol.name=="SetEvent") {binding.id=ApiId::SetEvent;binding.argument_bytes=4;}
        else if (symbol.name=="ResetEvent") {binding.id=ApiId::ResetEvent;binding.argument_bytes=4;}
        else if (symbol.name=="CreateMutexA") {binding.id=ApiId::CreateMutexA;binding.argument_bytes=12;}
        else if (symbol.name=="CreateMutexW") {binding.id=ApiId::CreateMutexW;binding.argument_bytes=12;}
        else if (symbol.name=="ReleaseMutex") {binding.id=ApiId::ReleaseMutex;binding.argument_bytes=4;}
        else if (symbol.name=="CreateSemaphoreA") {binding.id=ApiId::CreateSemaphoreA;binding.argument_bytes=16;}
        else if (symbol.name=="CreateSemaphoreW") {binding.id=ApiId::CreateSemaphoreW;binding.argument_bytes=16;}
        else if (symbol.name=="ReleaseSemaphore") {binding.id=ApiId::ReleaseSemaphore;binding.argument_bytes=12;}
        else if (symbol.name=="WaitForSingleObject") {binding.id=ApiId::WaitForSingleObject;binding.argument_bytes=8;}
        else if (symbol.name=="WaitForMultipleObjects") {binding.id=ApiId::WaitForMultipleObjects;binding.argument_bytes=16;}
        else if (symbol.name=="GetVersion") binding.id=ApiId::GetVersion;
        else if (symbol.name=="GetACP") binding.id=ApiId::GetACP;
        else if (symbol.name=="GetOEMCP") binding.id=ApiId::GetOEMCP;
        else if (symbol.name=="GetUserDefaultLCID") binding.id=ApiId::GetUserDefaultLCID;
        else if (symbol.name=="GetSystemDefaultLCID") binding.id=ApiId::GetSystemDefaultLCID;
        else if (symbol.name=="GetUserDefaultLangID") binding.id=ApiId::GetUserDefaultLangID;
        else if (symbol.name=="GetSystemDefaultLangID") binding.id=ApiId::GetSystemDefaultLangID;
        else if (symbol.name=="GetConsoleCP") binding.id=ApiId::GetConsoleCP;
        else if (symbol.name=="GetConsoleOutputCP") binding.id=ApiId::GetConsoleOutputCP;
        else if (symbol.name=="IsProcessorFeaturePresent") {binding.id=ApiId::IsProcessorFeaturePresent;binding.argument_bytes=4;}
        else if (symbol.name=="FormatMessageW") {binding.id=ApiId::FormatMessageW;binding.argument_bytes=28;}
        else if (symbol.name=="LocalFree") {binding.id=ApiId::LocalFree;binding.argument_bytes=4;}
        else if (symbol.name=="CreateHardLinkW") {binding.id=ApiId::CreateHardLinkW;binding.argument_bytes=12;}
        else if (symbol.name=="LoadLibraryA") {binding.id=ApiId::LoadLibraryA;binding.argument_bytes=4;}
        else if (symbol.name=="LoadLibraryW") {binding.id=ApiId::LoadLibraryW;binding.argument_bytes=4;}
        else if (symbol.name=="GetProcAddress") {binding.id=ApiId::GetProcAddress;binding.argument_bytes=8;}
        else if (symbol.name=="GetModuleHandleW") {binding.id=ApiId::GetModuleHandleW;binding.argument_bytes=4;}
        else if (symbol.name=="FreeLibrary") {binding.id=ApiId::FreeLibrary;binding.argument_bytes=4;}
        else if (symbol.name=="GetLongPathNameW") {binding.id=ApiId::GetLongPathNameW;binding.argument_bytes=12;}
        else if (symbol.name=="GetDiskFreeSpaceExW") {binding.id=ApiId::GetDiskFreeSpaceExW;binding.argument_bytes=16;}
        else if (symbol.name=="GetUserDefaultUILanguage") {binding.id=ApiId::GetUserDefaultUILanguage;binding.argument_bytes=0;}
        else if (symbol.name=="SetDllDirectoryW") {binding.id=ApiId::SetDllDirectoryW;binding.argument_bytes=4;}
        else if (symbol.name=="SetSearchPathMode") {binding.id=ApiId::SetSearchPathMode;binding.argument_bytes=4;}
        else if (symbol.name=="SetProcessDEPPolicy") {binding.id=ApiId::SetProcessDEPPolicy;binding.argument_bytes=4;}
        else if (symbol.name=="Wow64DisableWow64FsRedirection") {binding.id=ApiId::Wow64DisableWow64FsRedirection;binding.argument_bytes=4;}
        else if (symbol.name=="Wow64RevertWow64FsRedirection") {binding.id=ApiId::Wow64RevertWow64FsRedirection;binding.argument_bytes=4;}
        else throw std::runtime_error("API Windows aún no implementada: "+symbol.name);
        if(is_crt) binding.callee_cleanup=false;
        if (bindings.size()>(UINT32_MAX-stub_base-16u)/16u)
            throw std::runtime_error("Espacio de direcciones de stubs agotado");
        binding.address=stub_base+uint32_t(bindings.size())*16u;
        if (symbol.iat_rva>image.memory.size() || image.memory.size()-symbol.iat_rva<4)
            throw std::runtime_error("IAT fuera de imagen PE32");
        for(int i=0;i<4;i++) image.memory[symbol.iat_rva+i]=uint8_t(binding.address>>(i*8));
        bindings.push_back(binding);
    }
    return bindings;
}
static void apply_relocations(LoadedImage& image,uint32_t actual_base) {
    const uint32_t preferred=image.metadata.image_base;
    if (actual_base==preferred) return;
    if (!image.metadata.reloc_rva || !image.metadata.reloc_size)
        throw std::runtime_error("La imagen PE32 necesita reubicación pero no tiene tabla");
    if (uint64_t(actual_base)+image.metadata.size_of_image>uint64_t(UINT32_MAX)+1)
        throw std::runtime_error("Base de reubicación fuera del espacio x86-32");
    const int64_t delta=int64_t(actual_base)-int64_t(preferred);
    uint32_t offset=0;
    bool terminated=false;
    while (offset<image.metadata.reloc_size) {
        if (image.metadata.reloc_size-offset<8)
            throw std::runtime_error("Bloque de reubicación PE32 truncado");
        uint32_t block=image.metadata.reloc_rva+offset;
        uint32_t page=image_u32(image,block),block_size=image_u32(image,block+4);
        if (block_size<8 || (block_size&1u) || block_size>image.metadata.reloc_size-offset)
            throw std::runtime_error("Tamaño de bloque de reubicación PE32 inválido");
        if (page==0 && block_size==8) {terminated=true;offset+=block_size;break;}
        for (uint32_t p=8;p<block_size;p+=2) {
            uint16_t item=u16(image.memory,block+p);
            uint16_t type=item>>12,within=item&0x0FFFu;
            if (type==0) continue;
            if (type!=3) throw std::runtime_error("Tipo de reubicación PE32 no compatible");
            if (page>UINT32_MAX-within) throw std::runtime_error("RVA de reubicación desbordado");
            uint32_t target=page+within;
            uint32_t value=image_u32(image,target);
            uint32_t adjusted=uint32_t(int64_t(value)+delta);
            for(int i=0;i<4;i++) image.memory[target+i]=uint8_t(adjusted>>(i*8));
        }
        offset+=block_size;
    }
    (void)terminated;
    image.metadata.image_base=actual_base;
}
struct EntryPoint {
    uint32_t rva=0;
    uint32_t virtual_address=0;
    uint8_t first_byte=0;
    uint8_t second_byte=0;
};

// Espacio de direcciones del huésped: regiones acotadas y sin solapamientos.
class GuestAddressSpace {
    struct Region {
        uint32_t base;
        std::vector<uint8_t> bytes;
    };
    std::vector<Region> regions;
    std::pair<const Region*,size_t> locate(uint32_t address,size_t length) const {
        const uint64_t end=uint64_t(address)+length;
        if (end>uint64_t(UINT32_MAX)+1)
            throw std::runtime_error("Acceso huésped desborda el espacio x86-32");
        for (const Region& region:regions) {
            const uint64_t start=region.base;
            const uint64_t limit=start+region.bytes.size();
            if (uint64_t(address)>=start && end<=limit)
                return {&region,size_t(uint64_t(address)-start)};
        }
        throw std::runtime_error("Acceso a memoria huésped no mapeada");
    }
public:
    void map(uint32_t base,const std::vector<uint8_t>& bytes) {
        if (bytes.empty()) throw std::runtime_error("No se puede mapear una región vacía");
        const uint64_t end=uint64_t(base)+bytes.size();
        if (end>uint64_t(UINT32_MAX)+1)
            throw std::runtime_error("Región fuera del espacio x86-32");
        for (const Region& region:regions) {
            const uint64_t a=base,b=end,c=region.base,d=c+region.bytes.size();
            if (a<d && c<b) { const uint64_t overlap_begin=std::max(a,c); const uint64_t overlap_end=std::min(b,d); throw std::runtime_error(std::string("Regiones huésped superpuestas: nueva [0x")+[] (uint64_t v){ static const char* h="0123456789ABCDEF"; std::string s; do { s.insert(s.begin(),h[v&15u]); v>>=4; } while(v); return s; }(a)+"..0x"+[] (uint64_t v){ static const char* h="0123456789ABCDEF"; std::string s; do { s.insert(s.begin(),h[v&15u]); v>>=4; } while(v); return s; }(b)+"), existente [0x"+[] (uint64_t v){ static const char* h="0123456789ABCDEF"; std::string s; do { s.insert(s.begin(),h[v&15u]); v>>=4; } while(v); return s; }(c)+"..0x"+[] (uint64_t v){ static const char* h="0123456789ABCDEF"; std::string s; do { s.insert(s.begin(),h[v&15u]); v>>=4; } while(v); return s; }(d)+"), intersección [0x"+[] (uint64_t v){ static const char* h="0123456789ABCDEF"; std::string s; do { s.insert(s.begin(),h[v&15u]); v>>=4; } while(v); return s; }(overlap_begin)+"..0x"+[] (uint64_t v){ static const char* h="0123456789ABCDEF"; std::string s; do { s.insert(s.begin(),h[v&15u]); v>>=4; } while(v); return s; }(overlap_end)+")"); }
        }
        regions.push_back({base,bytes});
    }
    void unmap(uint32_t base) {
        for (auto it=regions.begin();it!=regions.end();++it) {
            if (it->base==base) { regions.erase(it); return; }
        }
        throw std::runtime_error("Región huésped no encontrada para liberar");
    }
    void map_image(const LoadedImage& image) {
        map(image.metadata.image_base,image.memory);
    }
    uint8_t read8(uint32_t address) const {
        auto found=locate(address,1);
        return found.first->bytes[found.second];
    }
    uint32_t read32(uint32_t address) const {
        auto found=locate(address,4);
        const auto& b=found.first->bytes; size_t p=found.second;
        return uint32_t(b[p])|(uint32_t(b[p+1])<<8)|(uint32_t(b[p+2])<<16)|(uint32_t(b[p+3])<<24);
    }
    void write8(uint32_t address,uint8_t value) {
        auto found=locate(address,1);
        regions[size_t(found.first-regions.data())].bytes[found.second]=value;
    }
    void write32(uint32_t address,uint32_t value) {
        auto found=locate(address,4);
        size_t index=size_t(found.first-regions.data()),p=found.second;
        for (int i=0;i<4;i++) regions[index].bytes[p+i]=uint8_t(value>>(i*8));
    }
    size_t region_count() const { return regions.size(); }
};
static uint32_t va_to_rva(const LoadedImage& image, uint32_t virtual_address) {
    if (virtual_address < image.metadata.image_base)
        throw std::runtime_error("Dirección virtual inferior a ImageBase");
    const uint32_t rva=virtual_address-image.metadata.image_base;
    if (rva>=image.memory.size())
        throw std::runtime_error("Dirección virtual fuera de la imagen PE32");
    return rva;
}
static uint32_t rva_to_va(const LoadedImage& image, uint32_t rva) {
    if (rva>=image.memory.size() || rva>UINT32_MAX-image.metadata.image_base)
        throw std::runtime_error("RVA no se puede convertir a dirección virtual");
    return image.metadata.image_base+rva;
}
static uint8_t read_virtual_byte(const LoadedImage& image, uint32_t rva) {
    if (rva>=image.memory.size())
        throw std::runtime_error("RVA fuera de la imagen cargada");
    return image.memory[rva];
}
static uint8_t read_virtual_byte_va(const LoadedImage& image, uint32_t virtual_address) {
    return read_virtual_byte(image,va_to_rva(image,virtual_address));
}
static EntryPoint resolve_entry_point(const LoadedImage& image) {
    const uint32_t rva=image.metadata.entry_rva;
    bool executable=false;
    for (const Section& section:image.metadata.sections) {
        const uint32_t span=section.virtual_size>section.raw_size?section.virtual_size:section.raw_size;
        if ((section.characteristics&0x20000000u) && rva>=section.virtual_address &&
            rva-section.virtual_address<span) {
            executable=true;
            break;
        }
    }
    if (!executable) throw std::runtime_error("Punto de entrada no ejecutable");
    EntryPoint out;
    out.rva=rva;
    out.virtual_address=rva_to_va(image,rva);
    out.first_byte=read_virtual_byte_va(image,out.virtual_address);
    if (rva+1<image.memory.size()) out.second_byte=read_virtual_byte(image,rva+1);
    return out;
}
}
