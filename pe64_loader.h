#pragma once
#include <cstdint>
#include <cstring>
#include <limits>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

namespace pe64 {
struct Section {
    std::string name;
    uint32_t virtual_size=0, virtual_address=0, raw_size=0, raw_offset=0, characteristics=0;
};
struct Image {
    uint64_t image_base=0;
    uint32_t entry_rva=0, size_of_image=0, size_of_headers=0;
    uint32_t import_rva=0, import_size=0, reloc_rva=0, reloc_size=0;
    uint16_t section_count=0;
    std::vector<Section> sections;
};
inline uint16_t u16(const std::vector<uint8_t>& b,size_t p) {
    if(p>b.size() || b.size()-p<2) throw std::runtime_error("Cabecera PE32+ truncada");
    return uint16_t(b[p]) | (uint16_t(b[p+1])<<8);
}
inline uint32_t u32(const std::vector<uint8_t>& b,size_t p) {
    if(p>b.size() || b.size()-p<4) throw std::runtime_error("Cabecera PE32+ truncada");
    return uint32_t(b[p]) | (uint32_t(b[p+1])<<8) | (uint32_t(b[p+2])<<16) | (uint32_t(b[p+3])<<24);
}
inline uint64_t u64(const std::vector<uint8_t>& b,size_t p) {
    return uint64_t(u32(b,p)) | (uint64_t(u32(b,p+4))<<32);
}
inline Image parse(const std::vector<uint8_t>& b) {
    if(b.size()<64 || b[0]!='M' || b[1]!='Z') throw std::runtime_error("Firma DOS MZ no válida");
    const uint32_t nt=u32(b,0x3c);
    if(nt>b.size() || b.size()-nt<24 || u32(b,nt)!=0x00004550u)
        throw std::runtime_error("Cabecera PE32+ no válida");
    const size_t coff=size_t(nt)+4;
    if(u16(b,coff)!=0x8664u) throw std::runtime_error("El archivo PE no es AMD64 x86-64");
    const uint16_t count=u16(b,coff+2), opt_size=u16(b,coff+16);
    if(!count || count>96) throw std::runtime_error("Número de secciones PE32+ no válido");
    const size_t opt=coff+20;
    if(opt>b.size() || opt_size<112 || b.size()-opt<opt_size || u16(b,opt)!=0x020bu)
        throw std::runtime_error("Cabecera opcional PE32+ incompleta o con formato incorrecto");
    Image out;
    out.section_count=count;
    out.entry_rva=u32(b,opt+16);
    out.image_base=u64(b,opt+24);
    out.size_of_image=u32(b,opt+56);
    out.size_of_headers=u32(b,opt+60);
    const uint32_t directory_count=u32(b,opt+108);
    if(directory_count>0) {
        if(directory_count>(opt_size-112)/8) throw std::runtime_error("Directorios PE32+ fuera de la cabecera opcional");
        if(directory_count>1) { out.import_rva=u32(b,opt+120); out.import_size=u32(b,opt+124); }
        if(directory_count>5) { out.reloc_rva=u32(b,opt+152); out.reloc_size=u32(b,opt+156); }
    }
    auto valid_directory=[&](uint32_t rva,uint32_t size,const char* label) {
        if((rva==0)!=(size==0)) throw std::runtime_error(std::string("Directorio PE32+ incompleto: ")+label);
        if(size && (rva>=out.size_of_image || size>out.size_of_image-rva))
            throw std::runtime_error(std::string("Directorio PE32+ fuera de imagen: ")+label);
    };
    valid_directory(out.import_rva,out.import_size,"importaciones");
    valid_directory(out.reloc_rva,out.reloc_size,"reubicaciones");
    if(!out.size_of_image || !out.size_of_headers || out.size_of_headers>b.size() ||
       out.size_of_headers>out.size_of_image || out.entry_rva>=out.size_of_image ||
       out.image_base>std::numeric_limits<uint64_t>::max()-out.size_of_image)
        throw std::runtime_error("Tamaños o punto de entrada PE32+ no válidos");
    const size_t table=opt+opt_size;
    if(table>b.size() || size_t(count)>(b.size()-table)/40)
        throw std::runtime_error("Tabla de secciones PE32+ truncada");
    bool entry_executable=false;
    std::vector<std::pair<uint32_t,uint32_t>> ranges;
    for(uint16_t i=0;i<count;i++) {
        const size_t p=table+size_t(i)*40;
        Section s;
        for(int k=0;k<8 && b[p+size_t(k)];k++) s.name.push_back(char(b[p+size_t(k)]));
        s.virtual_size=u32(b,p+8); s.virtual_address=u32(b,p+12);
        s.raw_size=u32(b,p+16); s.raw_offset=u32(b,p+20); s.characteristics=u32(b,p+36);
        const uint32_t span=s.virtual_size>s.raw_size?s.virtual_size:s.raw_size;
        if(span && (s.virtual_address<out.size_of_headers || s.virtual_address>out.size_of_image ||
                    span>out.size_of_image-s.virtual_address))
            throw std::runtime_error("Sección PE32+ fuera del área virtual permitida");
        if(span) {
            const uint32_t end=s.virtual_address+span;
            for(const auto& range:ranges)
                if(s.virtual_address<range.second && range.first<end)
                    throw std::runtime_error("Secciones PE32+ superpuestas");
            ranges.push_back({s.virtual_address,end});
        }
        if(s.raw_size && (s.raw_offset<out.size_of_headers || s.raw_offset>b.size() ||
                          s.raw_size>b.size()-s.raw_offset))
            throw std::runtime_error("Datos de sección PE32+ fuera del archivo");
        if((s.characteristics&0x20000000u) && out.entry_rva>=s.virtual_address &&
           out.entry_rva-s.virtual_address<span) entry_executable=true;
        out.sections.push_back(s);
    }
    if(!entry_executable) throw std::runtime_error("Punto de entrada PE32+ no está en sección ejecutable");
    return out;
}
struct LoadedImage { Image metadata; std::vector<uint8_t> memory; };
inline LoadedImage map_image(const std::vector<uint8_t>& file) {
    Image meta=parse(file);
    if(meta.size_of_image>256u*1024u*1024u)
        throw std::runtime_error("Imagen PE32+ demasiado grande para el límite seguro");
    LoadedImage out; out.metadata=meta; out.memory.assign(meta.size_of_image,0);
    std::memcpy(out.memory.data(),file.data(),meta.size_of_headers);
    for(const Section& s:meta.sections) if(s.raw_size)
        std::memcpy(out.memory.data()+s.virtual_address,file.data()+s.raw_offset,s.raw_size);
    return out;
}
inline void apply_relocations(LoadedImage& image,uint64_t actual_base) {
    const uint64_t preferred=image.metadata.image_base;
    if(actual_base==preferred) return;
    if(!image.metadata.reloc_rva || !image.metadata.reloc_size)
        throw std::runtime_error("La imagen PE32+ necesita reubicación pero no tiene tabla");
    if(actual_base>std::numeric_limits<uint64_t>::max()-image.metadata.size_of_image)
        throw std::runtime_error("Base de reubicación PE32+ desbordada");
    const bool moving_up=actual_base>preferred;
    const uint64_t delta=moving_up ? actual_base-preferred : preferred-actual_base;
    uint32_t offset=0;
    while(offset<image.metadata.reloc_size) {
        if(image.metadata.reloc_size-offset<8)
            throw std::runtime_error("Bloque de reubicación PE32+ truncado");
        const uint32_t block=image.metadata.reloc_rva+offset;
        const uint32_t page=u32(image.memory,block);
        const uint32_t block_size=u32(image.memory,block+4);
        if(block_size<8 || (block_size&1u) || block_size>image.metadata.reloc_size-offset)
            throw std::runtime_error("Tamaño de bloque de reubicación PE32+ inválido");
        if(page==0 && block_size==8) { offset+=block_size; break; }
        for(uint32_t p=8;p<block_size;p+=2) {
            const uint16_t item=u16(image.memory,block+p);
            const uint16_t type=item>>12;
            const uint16_t within=item&0x0FFFu;
            if(type==0) continue;
            if(type!=10) throw std::runtime_error("Tipo de reubicación PE32+ no compatible (solo DIR64)");
            if(page>UINT32_MAX-within) throw std::runtime_error("RVA de reubicación PE32+ desbordado");
            const uint32_t target=page+within;
            if(target>image.memory.size() || image.memory.size()-target<8)
                throw std::runtime_error("Destino DIR64 fuera de imagen PE32+");
            const uint64_t original=uint64_t(u32(image.memory,target)) | (uint64_t(u32(image.memory,target+4))<<32);
            uint64_t value=0;
            if(moving_up) {
                if(original>std::numeric_limits<uint64_t>::max()-delta)
                    throw std::runtime_error("Valor DIR64 desbordado");
                value=original+delta;
            } else {
                if(original<delta)
                    throw std::runtime_error("Valor DIR64 negativo tras reubicación");
                value=original-delta;
            }
            for(int i=0;i<8;i++) image.memory[target+size_t(i)]=uint8_t(value>>(i*8));
        }
        offset+=block_size;
    }
    image.metadata.image_base=actual_base;
}
inline uint64_t image_u64(const LoadedImage& image,uint32_t rva) {
    if(rva>image.memory.size() || image.memory.size()-rva<8)
        throw std::runtime_error("Lectura thunk PE32+ fuera de imagen");
    return uint64_t(u32(image.memory,rva)) | (uint64_t(u32(image.memory,rva+4))<<32);
}
inline std::string image_string(const LoadedImage& image,uint32_t rva) {
    if(rva>=image.memory.size()) throw std::runtime_error("Cadena PE32+ fuera de imagen");
    std::string out;
    for(uint32_t p=rva;p<image.memory.size() && out.size()<512;p++) {
        const uint8_t ch=image.memory[p];
        if(!ch) return out;
        out.push_back(char(ch));
    }
    throw std::runtime_error("Cadena PE32+ sin terminador o demasiado larga");
}
struct ImportSymbol {
    std::string library,name;
    uint16_t ordinal=0;
    uint32_t iat_rva=0;
    bool by_ordinal=false;
};
inline std::vector<ImportSymbol> parse_imports(const LoadedImage& image) {
    std::vector<ImportSymbol> result;
    const uint32_t dir=image.metadata.import_rva,size=image.metadata.import_size;
    if(!dir || !size) return result;
    if(size<20) throw std::runtime_error("Directorio de importaciones PE32+ demasiado pequeño");
    bool terminated=false;
    for(uint32_t off=0;off<=size-20;off+=20) {
        const uint32_t desc=dir+off;
        const uint32_t original=u32(image.memory,desc),name_rva=u32(image.memory,desc+12),first=u32(image.memory,desc+16);
        if(!original && !name_rva && !first && !u32(image.memory,desc+4) && !u32(image.memory,desc+8)) {
            terminated=true; break;
        }
        if(!name_rva || !first) throw std::runtime_error("Descriptor de importación PE32+ inválido");
        const std::string library=image_string(image,name_rva);
        const uint32_t lookup=original?original:first;
        bool thunk_terminated=false;
        for(uint32_t index=0;index<65536;index++) {
            const uint64_t lookup_at=uint64_t(lookup)+uint64_t(index)*8;
            const uint64_t iat_at=uint64_t(first)+uint64_t(index)*8;
            if(lookup_at>UINT32_MAX || iat_at>UINT32_MAX) throw std::runtime_error("Tabla thunk PE32+ desbordada");
            const uint64_t value=image_u64(image,uint32_t(lookup_at));
            if(!value) { thunk_terminated=true; break; }
            ImportSymbol symbol; symbol.library=library; symbol.iat_rva=uint32_t(iat_at);
            if(value&(uint64_t(1)<<63)) {
                symbol.by_ordinal=true; symbol.ordinal=uint16_t(value&0xFFFFu);
            } else {
                if(value>UINT32_MAX-2u) throw std::runtime_error("RVA de importación PE32+ inválido");
                if(uint64_t(value)+2>image.memory.size()) throw std::runtime_error("Importación PE32+ fuera de imagen");
                symbol.name=image_string(image,uint32_t(value)+2);
            }
            if(symbol.iat_rva>image.memory.size() || image.memory.size()-symbol.iat_rva<8)
                throw std::runtime_error("IAT PE32+ fuera de imagen");
            result.push_back(symbol);
        }
        if(!thunk_terminated) throw std::runtime_error("Tabla thunk PE32+ sin terminador");
    }
    if(!terminated) throw std::runtime_error("Directorio de importaciones PE32+ sin descriptor nulo");
    return result;
}
inline bool self_test() {
    try {
        std::vector<uint8_t> file(0x400,0);
        auto w16=[&](size_t p,uint16_t v){file[p]=uint8_t(v);file[p+1]=uint8_t(v>>8);};
        auto w32=[&](size_t p,uint32_t v){for(int i=0;i<4;i++)file[p+size_t(i)]=uint8_t(v>>(i*8));};
        auto w64=[&](size_t p,uint64_t v){for(int i=0;i<8;i++)file[p+size_t(i)]=uint8_t(v>>(i*8));};
        file[0]='M';file[1]='Z';w32(0x3c,0x80);
        w32(0x80,0x00004550u);w16(0x84,0x8664u);w16(0x86,1);w16(0x94,0xF0);
        const size_t opt=0x98;
        w16(opt,0x020B);w32(opt+16,0x1000);w64(opt+24,0x0000000140000000ull);
        w32(opt+32,0x1000);w32(opt+36,0x200);w32(opt+56,0x2000);w32(opt+60,0x200);
        w32(opt+108,16);w32(opt+152,0x1000);w32(opt+156,12);
        const size_t section=opt+0xF0;
        const char name[5]={'.','t','e','x','t'};
        for(size_t i=0;i<5;i++)file[section+i]=uint8_t(name[i]);
        w32(section+8,0x100);w32(section+12,0x1000);w32(section+16,0x200);
        w32(section+20,0x200);w32(section+36,0x60000020u);
        w32(0x200,0x1000);w32(0x204,12);w16(0x208,0xA020);w16(0x20A,0);
        w64(0x220,0x0000000140001234ull);
        const Image meta=parse(file);
        LoadedImage mapped=map_image(file);
        const auto imports=parse_imports(mapped);
        if(meta.image_base!=0x0000000140000000ull || meta.entry_rva!=0x1000 ||
           meta.section_count!=1 || mapped.memory.size()!=0x2000 || !imports.empty())
            return false;
        apply_relocations(mapped,0x0000000140100000ull);
        if(mapped.metadata.image_base!=0x0000000140100000ull ||
           image_u64(mapped,0x1020)!=0x0000000140101234ull) return false;
        bool rejected=false;
        try { (void)parse(std::vector<uint8_t>{'M','Z'}); }
        catch(...) { rejected=true; }
        return rejected;
    } catch(...) { return false; }
}

}
