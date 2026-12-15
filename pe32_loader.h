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
    uint16_t section_count=0;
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
    if (count==0 || count>96) throw std::runtime_error("Número de secciones PE no válido");
    size_t opt=coff+20;
    if (opt_size<96 || opt>b.size() || b.size()-opt<opt_size) throw std::runtime_error("Cabecera opcional PE32 incompleta");
    if (u16(b,opt)!=0x010b) throw std::runtime_error("Formato opcional no es PE32");
    Image out; out.section_count=count;
    out.entry_rva=u32(b,opt+16); out.image_base=u32(b,opt+28);
    out.size_of_image=u32(b,opt+56); out.size_of_headers=u32(b,opt+60);
    if (!out.size_of_image || !out.size_of_headers || out.size_of_headers>b.size() ||
        out.size_of_headers>out.size_of_image || out.entry_rva>=out.size_of_image)
        throw std::runtime_error("Tamaños o punto de entrada PE32 no válidos");
    const uint64_t image_end=uint64_t(out.image_base)+out.size_of_image;
    if (image_end>uint64_t(UINT32_MAX)+1)
        throw std::runtime_error("ImageBase + SizeOfImage desborda el espacio x86-32");
    size_t table=opt+opt_size;
    if (table>b.size() || size_t(count)>(b.size()-table)/40) throw std::runtime_error("Tabla de secciones truncada");
    bool entry_in_executable=false;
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
            if (a<d && c<b) throw std::runtime_error("Regiones huésped superpuestas");
        }
        regions.push_back({base,bytes});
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
