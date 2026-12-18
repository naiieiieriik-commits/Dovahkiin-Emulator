#pragma once
#include <cstdint>
#include <algorithm>
#include <functional>
#include <map>
#include <set>
#include <string>
#include <vector>
#include <stdexcept>
#include "pe32_loader.h"

namespace pe32 {

// Recursive PE32 DLL loader. File access and OS API stubs are injected by the
// Android host; guest code never receives host pointers.
class ModuleLoader {
public:
    using FileReader = std::function<std::vector<uint8_t>(const std::string&)>;
    using BuiltinResolver = std::function<uint32_t(const ImportSymbol&)>;
    using ModuleRegistrar = std::function<void(const std::string&,uint32_t,uint32_t,uint32_t)>;
    using ModuleUnregistrar = std::function<void(const std::string&,uint32_t)>;

    struct Module {
        enum State { Loading, Loaded } state=Loading;
        std::string name, path;
        uint32_t base=0;
        LoadedImage image;
        std::vector<ExportSymbol> exports;
    };

private:
    GuestAddressSpace& guest_;
    FileReader read_file_;
    BuiltinResolver builtin_;
    ModuleRegistrar register_;
    ModuleUnregistrar unregister_;
    std::vector<std::string> registered_;
    std::map<std::string,Module> modules_;
    std::vector<std::string> load_order_;
    std::vector<std::string> transaction_;
    std::set<std::string> resolving_;
    uint32_t next_base_=0x60000000u;
    static constexpr unsigned MAX_FORWARD_DEPTH=10;

    static std::string normalize(std::string value) {
        for(char& c:value) {
            if(c=='/') c='\\';
            if(c>='A'&&c<='Z') c=char(c-'A'+'a');
        }
        const size_t slash=value.find_last_of('\\');
        if(slash!=std::string::npos) value=value.substr(slash+1u);
        return value;
    }
    static std::string dll_name(std::string value) {
        value=normalize(value);
        if(value.empty()) throw std::runtime_error("Nombre de DLL vacío");
        if(value.find('.')==std::string::npos) value += ".dll";
        return value;
    }
    uint32_t reserve_base(uint32_t preferred,uint32_t size) {
        auto try_map=[&](uint32_t base)->bool {
            if(!base || uint64_t(base)+size>uint64_t(UINT32_MAX)+1u) return false;
            try { guest_.map(base,std::vector<uint8_t>(size,0)); return true; }
            catch(...) { return false; }
        };
        if(try_map(preferred)) return preferred;
        for(unsigned attempt=0;attempt<4096;attempt++) {
            uint32_t candidate=next_base_;
            if(next_base_>0xE0000000u-0x01000000u) next_base_=0x60000000u;
            else next_base_+=0x01000000u;
            if(try_map(candidate)) return candidate;
        }
        throw std::runtime_error("No hay espacio huésped para mapear otra DLL PE32");
    }
    Module& load_internal(const std::string& requested) {
        const std::string key=dll_name(requested);
        auto found=modules_.find(key);
        if(found!=modules_.end()) return found->second;
        if(!read_file_) throw std::runtime_error("No hay proveedor de archivos para DLL: "+key);
        std::vector<uint8_t> file=read_file_(key);
        if(file.empty()) throw std::runtime_error("No se encontró o no se pudo leer la DLL: "+key);
        LoadedImage image=map_image(file);
        if(!image.metadata.is_dll) throw std::runtime_error("El módulo solicitado no tiene IMAGE_FILE_DLL: "+key);
        const uint32_t base=reserve_base(image.metadata.image_base,image.metadata.size_of_image);
        bool mapped=true;
        try {
            apply_relocations(image,base);
            // Replace the temporary reservation with the actual PE image.
            guest_.unmap(base);
            mapped=false;
            guest_.map(base,image.memory);
            mapped=true;
            Module module;
            module.name=key; module.path=key; module.base=base;
            module.image=std::move(image);
            module.exports=parse_exports(module.image);
            auto inserted=modules_.emplace(key,std::move(module));
            transaction_.push_back(key);
            load_order_.push_back(key);
            Module& current=inserted.first->second;

            // A module is visible while Loading so ordinary dependency cycles
            // can resolve symbols from its already-mapped export directory.
            for(const ImportSymbol& symbol:parse_imports(current.image)) {
                uint32_t address=0;
                if(builtin_) address=builtin_(symbol);
                if(!address) {
                    Module& dependency=load_internal(symbol.library);
                    address=resolve_export(dependency,symbol.name,symbol.ordinal,
                                           symbol.by_ordinal,0);
                }
                if(!address) throw std::runtime_error("No se pudo resolver "+symbol.library+"!"+
                    (symbol.by_ordinal?("#"+std::to_string(symbol.ordinal)):symbol.name));
                const uint32_t iat=base+symbol.iat_rva;
                guest_.write32(iat,address);
                current.image.memory[symbol.iat_rva]=uint8_t(address);
                current.image.memory[symbol.iat_rva+1u]=uint8_t(address>>8);
                current.image.memory[symbol.iat_rva+2u]=uint8_t(address>>16);
                current.image.memory[symbol.iat_rva+3u]=uint8_t(address>>24);
            }
            current.state=Module::Loaded;
            return current;
        } catch(...) {
            auto it=modules_.find(key);
            if(it!=modules_.end()) modules_.erase(it);
            load_order_.erase(std::remove(load_order_.begin(),load_order_.end(),key),load_order_.end());
            if(mapped) { try { guest_.unmap(base); } catch(...) {} }
            throw;
        }
    }
    uint32_t resolve_export(Module& module,const std::string& name,uint16_t ordinal,
                            bool by_ordinal,unsigned depth) {
        if(depth>MAX_FORWARD_DEPTH) throw std::runtime_error("Forwarder PE32 supera profundidad máxima 10");
        const ExportSymbol* symbol=find_export(module.exports,name,ordinal,by_ordinal);
        if(!symbol) return 0;
        if(!symbol->forwarded) return module.base+symbol->rva;
        const std::string token=module.name+"!"+(by_ordinal?("#"+std::to_string(ordinal)):name);
        if(!resolving_.insert(token).second)
            throw std::runtime_error("Ciclo de forwarders PE32 detectado: "+token);
        const size_t dll_dot=symbol->forwarder.find(".dll.");
        const size_t dot=dll_dot==std::string::npos?symbol->forwarder.find('.'):dll_dot+4u;
        if(dot==std::string::npos || dot==0 || dot+1>=symbol->forwarder.size()) {
            resolving_.erase(token);
            throw std::runtime_error("Forwarder PE32 mal formado: "+symbol->forwarder);
        }
        const std::string target_name=symbol->forwarder.substr(0,dot);
        const std::string target_symbol=symbol->forwarder.substr(dot+1u);
        uint16_t target_ordinal=0; bool target_by_ordinal=false;
        std::string export_name=target_symbol;
        if(target_symbol[0]=='#') {
            unsigned value=0;
            for(size_t i=1;i<target_symbol.size();i++) {
                if(target_symbol[i]<'0'||target_symbol[i]>'9'||value>6553u) {
                    resolving_.erase(token);
                    throw std::runtime_error("Ordinal de forwarder no válido");
                }
                value=value*10u+unsigned(target_symbol[i]-'0');
            }
            if(value>65535u) { resolving_.erase(token); throw std::runtime_error("Ordinal de forwarder fuera de rango"); }
            target_ordinal=uint16_t(value); target_by_ordinal=true; export_name.clear();
        }
        uint32_t result=0;
        try {
            ImportSymbol forwarded;
            forwarded.library=dll_name(target_name);
            forwarded.name=export_name;
            forwarded.ordinal=target_ordinal;
            forwarded.by_ordinal=target_by_ordinal;
            if(builtin_) result=builtin_(forwarded);
            if(!result) {
                Module& target=load_internal(target_name);
                result=resolve_export(target,export_name,target_ordinal,target_by_ordinal,depth+1u);
            }
        } catch(...) { resolving_.erase(token); throw; }
        resolving_.erase(token);
        return result;
    }
    void commit() {
        if(register_) for(const std::string& key:transaction_) {
            const Module& module=modules_.at(key);
            registered_.push_back(key);
            register_(module.path,module.base,module.image.metadata.entry_rva,module.image.metadata.size_of_image);
        }
        transaction_.clear();
        registered_.clear();
    }
    void rollback() {
        for(auto it=registered_.rbegin();it!=registered_.rend();++it) {
            auto found=modules_.find(*it);
            if(found!=modules_.end() && unregister_) { try { unregister_(found->second.path,found->second.base); } catch(...) {} }
        }
        registered_.clear();
        for(auto it=transaction_.rbegin();it!=transaction_.rend();++it) {
            auto found=modules_.find(*it);
            if(found!=modules_.end()) {
                try { guest_.unmap(found->second.base); } catch(...) {}
                modules_.erase(found);
            }
            load_order_.erase(std::remove(load_order_.begin(),load_order_.end(),*it),load_order_.end());
        }
        transaction_.clear();
        resolving_.clear();
    }

public:
    ModuleLoader(GuestAddressSpace& guest,FileReader reader,
                 BuiltinResolver builtin={},ModuleRegistrar registrar={},ModuleUnregistrar unregistrar={})
        : guest_(guest),read_file_(std::move(reader)),builtin_(std::move(builtin)),
          register_(std::move(registrar)),unregister_(std::move(unregistrar)) {}

    const Module& load(const std::string& name) {
        const bool outer=transaction_.empty();
        try {
            Module& result=load_internal(name);
            if(outer) commit();
            return result;
        } catch(...) {
            if(outer) rollback();
            throw;
        }
    }
    uint32_t resolve_import(const ImportSymbol& symbol) {
        const bool outer=transaction_.empty();
        try {
            Module& loaded=load_internal(symbol.library);
            const uint32_t result=resolve_export(loaded,symbol.name,symbol.ordinal,
                                                 symbol.by_ordinal,0);
            if(!result) throw std::runtime_error("No se encontró exportación "+symbol.library+"!"+
                (symbol.by_ordinal?("#"+std::to_string(symbol.ordinal)):symbol.name));
            if(outer) commit();
            return result;
        } catch(...) {
            if(outer) rollback();
            throw;
        }
    }
    uint32_t resolve(const std::string& module,const std::string& name) {
        const bool outer=transaction_.empty();
        try {
            Module& loaded=load_internal(module);
            uint32_t result=resolve_export(loaded,name,0,false,0);
            if(outer) commit();
            return result;
        } catch(...) {
            if(outer) rollback();
            throw;
        }
    }
    size_t module_count() const { return modules_.size(); }
    bool is_loaded(const std::string& name) const {
        return modules_.find(dll_name(name))!=modules_.end();
    }
    const Module* find_loaded(const std::string& name) const {
        auto found=modules_.find(dll_name(name));
        return found==modules_.end()?nullptr:&found->second;
    }
    const Module* find_loaded_base(uint32_t base) const {
        for(const auto& item:modules_) if(item.second.base==base) return &item.second;
        return nullptr;
    }
    uint32_t resolve_loaded(uint32_t base,const std::string& name,uint16_t ordinal=0,bool by_ordinal=false) {
        for(auto& item:modules_) {
            Module& module=item.second;
            if(module.base==base) return resolve_export(module,name,ordinal,by_ordinal,0);
        }
        return 0;
    }
    const std::vector<std::string>& load_order() const { return load_order_; }
    static std::vector<uint8_t> make_test_pe(bool is_dll,bool export_func,bool import_dep,bool ordinal_import,uint32_t image_base) {
        std::vector<uint8_t> b(0x400u,0);
        auto w16=[&](size_t p,uint16_t v){b[p]=uint8_t(v);b[p+1]=uint8_t(v>>8);};
        auto w32=[&](size_t p,uint32_t v){for(unsigned i=0;i<4;i++)b[p+i]=uint8_t(v>>(i*8));};
        auto str=[&](size_t p,const char* v){while(*v)b[p++]=uint8_t(*v++);b[p]=0;};
        b[0]='M';b[1]='Z';w32(0x3c,0x80);w32(0x80,0x00004550);
        w16(0x84,0x014c);w16(0x86,1);w16(0x94,0x00e0);w16(0x96,is_dll?0x2000u:0u);
        const size_t o=0x98;w16(o,0x010b);w32(o+16,0x1000);w32(o+28,image_base);
        w32(o+32,0x1000);w32(o+36,0x200);w32(o+56,0x2000);w32(o+60,0x200);
        w32(o+92,16);
        if(export_func){w32(o+96,0x1100);w32(o+100,0x80);}
        if(import_dep){w32(o+104,0x1100);w32(o+108,40);}
        const size_t sh=o+0xe0;str(sh,".text");w32(sh+8,0x200);w32(sh+12,0x1000);
        w32(sh+16,0x200);w32(sh+20,0x200);w32(sh+36,0x60000020);
        b[0x200]=0xC3;
        if(export_func){
            const size_t x=0x300;w32(x+16,1);w32(x+20,1);w32(x+24,1);
            w32(x+28,0x1140);w32(x+32,0x1144);w32(x+36,0x1148);
            w32(0x340,0x1000);w32(0x344,0x1150);w16(0x348,0);str(0x350,"Func");
        }
        if(import_dep){
            w32(0x300,0x1140);w32(0x30c,0x1180);w32(0x310,0x1160);
            w32(0x340,ordinal_import?0x80000001u:0x1190);w32(0x344,0);
            w32(0x360,0);w32(0x364,0);
            str(0x380,"dep.dll");
            if(!ordinal_import){w16(0x390,0);str(0x392,"Func");}
        }
        return b;
    }
    static bool self_test_named_and_ordinal_imports() {
        for(bool ordinal : {false,true}) {
            try {
                GuestAddressSpace guest;
                const auto dependency=make_test_pe(true,true,false,false,0x61000000u);
                const auto application=make_test_pe(true,false,true,ordinal,0x62000000u);
                ModuleLoader loader(guest,[&](const std::string& name)->std::vector<uint8_t>{
                    if(name=="dep.dll") return dependency;
                    if(name=="app.dll") return application;
                    return {};
                });
                const Module& app=loader.load("app.dll");
                const uint32_t target=guest.read32(app.base+0x1160u);
                if(!target || target!=loader.resolve("dep.dll","Func") ||
                   target!=0x61001000u || loader.module_count()!=2u || guest.region_count()!=2u)
                    return false;
            } catch(...) { return false; }
        }
        return true;
    }
    static bool self_test_nested_rollback() {
        try {
            GuestAddressSpace guest;
            const auto application=make_test_pe(true,false,true,false,0x62000000u);
            ModuleLoader loader(guest,[&](const std::string& name)->std::vector<uint8_t>{
                if(name=="app.dll") return application;
                return {};
            });
            try { loader.load("app.dll"); return false; } catch(...) {}
            return guest.region_count()==0u && loader.module_count()==0u;
        } catch(...) { return false; }
    }
    static bool self_test_forwarder_and_cycle() {
        try {
            const auto target=make_test_pe(true,true,false,false,0x61000000u);
            auto forwarder=make_test_pe(true,true,false,false,0x62000000u);
            // Export function RVA becomes a forwarder string inside export directory.
            const char text[]="target.Func";
            for(size_t i=0;i<sizeof(text);++i) forwarder[0x360u+i]=uint8_t(text[i]);
            forwarder[0x340]=0x60; forwarder[0x341]=0x11; forwarder[0x342]=0; forwarder[0x343]=0;
            GuestAddressSpace guest;
            ModuleLoader loader(guest,[&](const std::string& name)->std::vector<uint8_t>{
                if(name=="forwarder.dll") return forwarder;
                if(name=="target.dll") return target;
                return {};
            });
            const uint32_t address=loader.resolve("forwarder.dll","Func");
            if(address!=0x61001000u || loader.module_count()!=2u) return false;
        } catch(...) { return false; }
        try {
            auto a=make_test_pe(true,true,false,false,0x63000000u);
            auto b=make_test_pe(true,true,false,false,0x64000000u);
            const char to_b[]="b.Func"; const char to_a[]="a.Func";
            for(size_t i=0;i<sizeof(to_b);++i) a[0x360u+i]=uint8_t(to_b[i]);
            for(size_t i=0;i<sizeof(to_a);++i) b[0x360u+i]=uint8_t(to_a[i]);
            a[0x340]=0x60; a[0x341]=0x11; a[0x342]=0; a[0x343]=0;
            b[0x340]=0x60; b[0x341]=0x11; b[0x342]=0; b[0x343]=0;
            GuestAddressSpace guest;
            ModuleLoader loader(guest,[&](const std::string& name)->std::vector<uint8_t>{
                if(name=="a.dll") return a;
                if(name=="b.dll") return b;
                return {};
            });
            try { (void)loader.resolve("a.dll","Func"); return false; } catch(...) {}
            return guest.region_count()==0u && loader.module_count()==0u;
        } catch(...) { return false; }
    }
    static bool self_test_forwarder_to_builtin() {
        try {
            auto image=make_test_pe(true,true,false,false,0x62000000u);
            const char forward[]="kernel32.Sleep";
            for(size_t i=0;i<sizeof(forward);++i) image[0x360u+i]=uint8_t(forward[i]);
            image[0x340]=0x60; image[0x341]=0x11; image[0x342]=0; image[0x343]=0;
            GuestAddressSpace guest;
            ModuleLoader loader(guest,
                [&](const std::string& name)->std::vector<uint8_t>{
                    return name=="forwarder.dll"?image:std::vector<uint8_t>{};
                },
                [](const ImportSymbol& symbol)->uint32_t {
                    return symbol.library=="kernel32.dll" && symbol.name=="Sleep"?0x7FFE0100u:0u;
                });
            const uint32_t address=loader.resolve("forwarder.dll","Func");
            return address==0x7FFE0100u && loader.module_count()==1u;
        } catch(...) { return false; }
    }
    static bool self_test_relocation() {
        try {
            constexpr uint32_t preferred=0x61000000u;
            auto image=make_test_pe(true,false,false,false,preferred);
            auto w32=[&](size_t p,uint32_t v){for(unsigned i=0;i<4;i++)image[p+i]=uint8_t(v>>(i*8));};
            auto w16=[&](size_t p,uint16_t v){image[p]=uint8_t(v);image[p+1]=uint8_t(v>>8);};
            w32(0x98+136,0x1180); w32(0x98+140,12);
            w32(0x220,preferred+0x1234u);
            w32(0x380,0x1000); w32(0x384,12); w16(0x388,0x3020); w16(0x38a,0);
            GuestAddressSpace guest;
            guest.map(preferred,std::vector<uint8_t>(0x1000u,0));
            ModuleLoader loader(guest,[&](const std::string& name)->std::vector<uint8_t>{
                return name=="reloc.dll"?image:std::vector<uint8_t>{};
            });
            const Module& loaded=loader.load("reloc.dll");
            const uint32_t relocated=guest.read32(loaded.base+0x1020u);
            return loaded.base!=preferred && relocated==loaded.base+0x1234u &&
                   guest.region_count()==2u && loader.module_count()==1u;
        } catch(...) { return false; }
    }
    static bool self_test_failure_rollback() {
        try {
            GuestAddressSpace guest;
            ModuleLoader loader(guest,[](const std::string&)->std::vector<uint8_t>{return {};});
            try { loader.load("missing_test.dll"); return false; }
            catch(...) {}
            return guest.region_count()==0 && loader.module_count()==0;
        } catch(...) { return false; }
    }
};

} // namespace pe32
