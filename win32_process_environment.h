#pragma once
#include <cstdint>
#include <string>
#include <vector>
#include <stdexcept>
#include "pe32_loader.h"

namespace win32env {
// Reserved, non-overlapping guest addresses for the initial x86 process environment.
// These are guest virtual addresses, never host pointers.
static constexpr uint32_t PEB_ADDRESS=0x7FFD0000u;
static constexpr uint32_t TEB_ADDRESS=0x7FFD1000u;
static constexpr uint32_t PARAMETERS_ADDRESS=0x7FFD2000u;
static constexpr uint32_t STRINGS_ADDRESS=0x7FFD3000u;
// Minimal x86 loader data for the main executable. DLL image mapping and
// FS:[0x30] access are separate runtime stages and are not implied here.
static constexpr uint32_t LDR_DATA_ADDRESS=0x7FFC0000u;
static constexpr uint32_t MAIN_LDR_ENTRY_ADDRESS=0x7FFC1000u;

struct ProcessEnvironment {
    uint32_t peb=PEB_ADDRESS;
    uint32_t teb=TEB_ADDRESS;
    uint32_t parameters=PARAMETERS_ADDRESS;
    uint32_t environment=0;
    uint32_t command_line_ansi=0;
    uint32_t command_line_wide=0;
    uint32_t environment_ansi=0;
};

inline std::vector<uint8_t> utf16_ascii(const std::string& value) {
    std::vector<uint8_t> out;
    out.reserve((value.size()+1u)*2u);
    for (unsigned char ch:value) {
        // Process startup paths are currently ASCII. Reject rather than silently
        // corrupt non-ASCII UTF-8 until the full UTF-8 -> UTF-16 converter is wired.
        if (ch>=0x80u) throw std::runtime_error("Ruta de inicio no ASCII: conversión UTF-16 completa pendiente");
        out.push_back(ch); out.push_back(0);
    }
    out.push_back(0); out.push_back(0);
    return out;
}

inline void write_u16(pe32::GuestAddressSpace& guest,uint32_t address,uint16_t value) {
    guest.write8(address,uint8_t(value));
    guest.write8(address+1u,uint8_t(value>>8));
}
inline void write_ansi_string(pe32::GuestAddressSpace& guest,uint32_t address,const std::string& value) {
    if (value.size()>=0x1000u || address>UINT32_MAX-uint32_t(value.size()+1u))
        throw std::runtime_error("Línea de comandos ANSI demasiado grande");
    for(size_t i=0;i<value.size();++i) guest.write8(address+uint32_t(i),uint8_t(value[i]));
    guest.write8(address+uint32_t(value.size()),0);
}

inline void write_unicode_string(pe32::GuestAddressSpace& guest,uint32_t descriptor,
                                 uint32_t buffer,const std::string& value) {
    const auto bytes=utf16_ascii(value);
    if (bytes.size()>0xFFFCu || buffer>UINT32_MAX-uint32_t(bytes.size()))
        throw std::runtime_error("Cadena de proceso demasiado grande");
    for(size_t i=0;i<bytes.size();++i) guest.write8(buffer+uint32_t(i),bytes[i]);
    write_u16(guest,descriptor,uint16_t(bytes.size()-2u));
    write_u16(guest,descriptor+2u,uint16_t(bytes.size()));
    guest.write32(descriptor+4u,buffer);
}

// Builds the initial x86 PEB/TEB, loader lists and RTL_USER_PROCESS_PARAMETERS.
// FS segment-base execution and loading additional DLL images remain separate work.
inline ProcessEnvironment initialize(pe32::GuestAddressSpace& guest,uint32_t image_base,
                                     const std::string& image_path,const std::string& command_line,
                                     const std::string& current_directory,
                                     uint32_t image_entry_rva=0,uint32_t image_size=0) {
    guest.map(PEB_ADDRESS,std::vector<uint8_t>(0x1000u,0));
    guest.map(TEB_ADDRESS,std::vector<uint8_t>(0x1000u,0));
    guest.map(PARAMETERS_ADDRESS,std::vector<uint8_t>(0x1000u,0));
    guest.map(STRINGS_ADDRESS,std::vector<uint8_t>(0x8000u,0));
    guest.map(LDR_DATA_ADDRESS,std::vector<uint8_t>(0x1000u,0));
    guest.map(MAIN_LDR_ENTRY_ADDRESS,std::vector<uint8_t>(0x1000u,0));

    // TEB: NtTib.Self and ProcessEnvironmentBlock.
    guest.write32(TEB_ADDRESS+0x18u,TEB_ADDRESS);
    guest.write32(TEB_ADDRESS+0x30u,PEB_ADDRESS);

    // PEB: BeingDebugged, ImageBaseAddress and ProcessParameters.
    guest.write8(PEB_ADDRESS+0x02u,0);
    guest.write32(PEB_ADDRESS+0x08u,image_base);
    guest.write32(PEB_ADDRESS+0x10u,PARAMETERS_ADDRESS);

    // PEB.Ldr -> PEB_LDR_DATA. The load-order list contains the main EXE.
    // x86 LIST_ENTRY is a pair of 32-bit Flink/Blink pointers.
    guest.write32(PEB_ADDRESS+0x0Cu,LDR_DATA_ADDRESS);
    guest.write32(LDR_DATA_ADDRESS+0x00u,0x30u);
    guest.write8(LDR_DATA_ADDRESS+0x04u,1u);
    // Initialize all three loader lists with the main image as their sole entry.
    guest.write32(LDR_DATA_ADDRESS+0x0Cu,MAIN_LDR_ENTRY_ADDRESS);
    guest.write32(LDR_DATA_ADDRESS+0x10u,MAIN_LDR_ENTRY_ADDRESS);
    guest.write32(LDR_DATA_ADDRESS+0x14u,MAIN_LDR_ENTRY_ADDRESS+0x08u);
    guest.write32(LDR_DATA_ADDRESS+0x18u,MAIN_LDR_ENTRY_ADDRESS+0x08u);
    guest.write32(LDR_DATA_ADDRESS+0x1Cu,MAIN_LDR_ENTRY_ADDRESS+0x10u);
    guest.write32(LDR_DATA_ADDRESS+0x20u,MAIN_LDR_ENTRY_ADDRESS+0x10u);
    guest.write32(MAIN_LDR_ENTRY_ADDRESS+0x00u,LDR_DATA_ADDRESS+0x0Cu);
    guest.write32(MAIN_LDR_ENTRY_ADDRESS+0x04u,LDR_DATA_ADDRESS+0x0Cu);
    guest.write32(MAIN_LDR_ENTRY_ADDRESS+0x08u,LDR_DATA_ADDRESS+0x14u);
    guest.write32(MAIN_LDR_ENTRY_ADDRESS+0x0Cu,LDR_DATA_ADDRESS+0x14u);
    guest.write32(MAIN_LDR_ENTRY_ADDRESS+0x10u,LDR_DATA_ADDRESS+0x1Cu);
    guest.write32(MAIN_LDR_ENTRY_ADDRESS+0x14u,LDR_DATA_ADDRESS+0x1Cu);
    guest.write32(MAIN_LDR_ENTRY_ADDRESS+0x18u,image_base);
    guest.write32(MAIN_LDR_ENTRY_ADDRESS+0x1Cu,image_entry_rva?image_base+image_entry_rva:0u);
    guest.write32(MAIN_LDR_ENTRY_ADDRESS+0x20u,image_size);
    const uint32_t full_name_buffer=STRINGS_ADDRESS+0x7000u;
    const uint32_t base_name_buffer=STRINGS_ADDRESS+0x7800u;
    write_unicode_string(guest,MAIN_LDR_ENTRY_ADDRESS+0x24u,full_name_buffer,image_path);
    const size_t slash=image_path.find_last_of("\\\\/");
    const std::string base_name=slash==std::string::npos?image_path:image_path.substr(slash+1u);
    write_unicode_string(guest,MAIN_LDR_ENTRY_ADDRESS+0x2Cu,base_name_buffer,base_name);

    // RTL_USER_PROCESS_PARAMETERS (x86): CurrentDirectory, ImagePathName,
    // CommandLine and Environment. The UNICODE_STRING descriptors are inline.
    const uint32_t current=STRINGS_ADDRESS;
    const uint32_t image=current+0x1000u;
    const uint32_t command=image+0x1000u;
    const uint32_t env=command+0x1000u;
    write_unicode_string(guest,PARAMETERS_ADDRESS+0x24u,current,current_directory);
    write_unicode_string(guest,PARAMETERS_ADDRESS+0x38u,image,image_path);
    write_unicode_string(guest,PARAMETERS_ADDRESS+0x40u,command,command_line);
    guest.write32(PARAMETERS_ADDRESS+0x48u,env);
    // Minimal double-NUL environment blocks in ANSI and UTF-16.
    const uint32_t environment_ansi=STRINGS_ADDRESS+0x6000u;
    const std::string env_a="PATH=C:\\Game";
    const std::string env_a2="TEMP=C:\\Temp";
    uint32_t ac=environment_ansi;
    for(const std::string* item : {&env_a,&env_a2}) {
        for(unsigned char ch:*item) guest.write8(ac++,ch);
        guest.write8(ac++,0);
    }
    guest.write8(ac,0);
    uint32_t wc=env;
    const std::string env_w="PATH=C:\\Game";
    const std::string env_w2="TEMP=C:\\Temp";
    for(const std::string* item : {&env_w,&env_w2}) {
        for(unsigned char ch:*item) {write_u16(guest,wc,uint16_t(ch));wc+=2u;}
        write_u16(guest,wc,0);wc+=2u;
    }
    write_u16(guest,wc,0);
    // ANSI and UTF-16 command-line pointers are distinct and stable.
    const uint32_t command_ansi=STRINGS_ADDRESS+0x4000u;
    const uint32_t command_wide=STRINGS_ADDRESS+0x5000u;
    write_ansi_string(guest,command_ansi,command_line);
    const auto command_bytes=utf16_ascii(command_line);
    for(size_t i=0;i<command_bytes.size();++i) guest.write8(command_wide+uint32_t(i),command_bytes[i]);
    return {PEB_ADDRESS,TEB_ADDRESS,PARAMETERS_ADDRESS,env,command_ansi,command_wide,environment_ansi};
}

inline void append_list_entry(pe32::GuestAddressSpace& guest,uint32_t head,uint32_t links) {
    const uint32_t tail=guest.read32(head+4u);
    if (!tail) throw std::runtime_error("Lista PEB sin inicializar");
    guest.write32(links,head);
    guest.write32(links+4u,tail);
    guest.write32(tail,links);
    guest.write32(head+4u,links);
}
inline std::string basename_windows(const std::string& path) {
    const size_t slash=path.find_last_of("\\\\/");
    return slash==std::string::npos?path:path.substr(slash+1u);
}
// Adds a mapped guest module to all three x86 PEB loader lists.
// entry_address must identify a free 4-KiB guest page reserved by the caller.
inline void append_module(pe32::GuestAddressSpace& guest,uint32_t entry_address,
                          uint32_t image_base,uint32_t entry_rva,uint32_t image_size,
                          const std::string& full_path) {
    if (!image_base || !image_size || image_base>UINT32_MAX-image_size)
        throw std::runtime_error("Imagen DLL no válida para el PEB");
    guest.map(entry_address,std::vector<uint8_t>(0x1000u,0));
    const std::string base_name=basename_windows(full_path);
    const uint32_t full_buffer=entry_address+0x100u;
    const uint32_t base_buffer=entry_address+0x500u;
    write_unicode_string(guest,entry_address+0x24u,full_buffer,full_path);
    write_unicode_string(guest,entry_address+0x2Cu,base_buffer,base_name);
    guest.write32(entry_address+0x18u,image_base); // DllBase
    guest.write32(entry_address+0x1Cu,entry_rva?image_base+entry_rva:0u); // EntryPoint
    guest.write32(entry_address+0x20u,image_size); // SizeOfImage
    append_list_entry(guest,LDR_DATA_ADDRESS+0x0Cu,entry_address+0x00u);
    append_list_entry(guest,LDR_DATA_ADDRESS+0x14u,entry_address+0x08u);
    append_list_entry(guest,LDR_DATA_ADDRESS+0x1Cu,entry_address+0x10u);
}
inline void remove_module(pe32::GuestAddressSpace& guest,uint32_t entry_address) {
    if(!entry_address) throw std::runtime_error("Entrada PEB nula al retirar DLL");
    for(uint32_t offset : {0u,8u,16u}) {
        const uint32_t links=entry_address+offset;
        const uint32_t flink=guest.read32(links);
        const uint32_t blink=guest.read32(links+4u);
        if(!flink || !blink) throw std::runtime_error("LIST_ENTRY PEB incompleta al retirar DLL");
        guest.write32(blink,flink);
        guest.write32(flink+4u,blink);
    }
    guest.unmap(entry_address);
}
inline std::string read_unicode_ascii(const pe32::GuestAddressSpace& guest,uint32_t descriptor) {
    const uint16_t length=uint16_t(guest.read8(descriptor)) |
                          (uint16_t(guest.read8(descriptor+1u))<<8);
    if ((length&1u) || length>0x400u) throw std::runtime_error("UNICODE_STRING PEB no válido");
    const uint32_t buffer=guest.read32(descriptor+4u);
    std::string result;
    for(uint32_t i=0;i<length;i+=2u) {
        const uint16_t ch=uint16_t(guest.read8(buffer+i)) |
                          (uint16_t(guest.read8(buffer+i+1u))<<8);
        if(ch>0x7Fu) throw std::runtime_error("Nombre PEB no ASCII en prueba");
        result.push_back(char(ch));
    }
    return result;
}
inline bool self_test_module_list() {
    try {
        pe32::GuestAddressSpace guest;
        initialize(guest,0x400000u,"C:\\Game\\Oblivion.exe",
                   "\\\"C:\\Game\\Oblivion.exe\\\"","C:\\Game",0x1000u,0x2000u);
        append_module(guest,0x7FFC2000u,0x77000000u,0x1000u,0x18000u,"C:\\Windows\\System32\\ntdll.dll");
        append_module(guest,0x7FFC3000u,0x76000000u,0x2000u,0x90000u,"C:\\Windows\\System32\\kernel32.dll");
        append_module(guest,0x7FFC4000u,0x75000000u,0x3000u,0x50000u,"C:\\Game\\d3dx9_27.dll");
        if(guest.read32(TEB_ADDRESS+0x30u)!=PEB_ADDRESS) return false;
        const uint32_t peb=guest.read32(TEB_ADDRESS+0x30u);
        const uint32_t ldr=guest.read32(peb+0x0Cu);
        const uint32_t head=ldr+0x14u;
        uint32_t link=guest.read32(head);
        const uint32_t expected_bases[]={0x400000u,0x77000000u,0x76000000u,0x75000000u};
        const std::string expected_names[]={"Oblivion.exe","ntdll.dll","kernel32.dll","d3dx9_27.dll"};
        size_t index=0;
        while(link!=head) {
            if(index>=4u) return false;
            const uint32_t entry=link-0x08u; // InMemoryOrderLinks is at LDR_DATA_TABLE_ENTRY + 0x08.
            if(guest.read32(entry+0x18u)!=expected_bases[index]) return false; // DllBase relative to links: +0x10.
            if(read_unicode_ascii(guest,entry+0x2Cu)!=expected_names[index]) return false; // BaseDllName descriptor relative to links: +0x24.
            link=guest.read32(link);
            ++index;
        }
        return index==4u;
    } catch(...) { return false; }
}

} // namespace win32env
