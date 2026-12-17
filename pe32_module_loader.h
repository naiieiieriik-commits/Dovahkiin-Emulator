#pragma once
#include <cstdint>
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
            Module& target=load_internal(target_name);
            result=resolve_export(target,export_name,target_ordinal,target_by_ordinal,depth+1u);
        } catch(...) { resolving_.erase(token); throw; }
        resolving_.erase(token);
        return result;
    }
    void commit() {
        if(register_) for(const std::string& key:transaction_) {
            const Module& module=modules_.at(key);
            register_(module.path,module.base,module.image.metadata.entry_rva,module.image.metadata.size_of_image);
            registered_.push_back(key);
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
    uint32_t resolve(const std::string& module,const std::string& name) {
        const bool outer=transaction_.empty();
        try {
            Module& loaded=load_internal(module);
            uint32_t result=resolve_export(loaded,name,0,false,0);
            if(outer) transaction_.clear();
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
