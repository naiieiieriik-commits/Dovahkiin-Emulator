#!/usr/bin/env python3
import pathlib, struct, sys
out = pathlib.Path(sys.argv[1])
items = []
for name, path in (("kTriangleVertexSpv", sys.argv[2]), ("kTriangleFragmentSpv", sys.argv[3])):
    data = pathlib.Path(path).read_bytes()
    if len(data) % 4:
        raise SystemExit(f"{path}: SPIR-V size is not word-aligned")
    words = struct.unpack("<" + "I" * (len(data)//4), data)
    rows = ["    " + ", ".join(f"0x{x:08X}u" for x in words[i:i+8]) for i in range(0,len(words),8)]
    items.append(f"inline constexpr uint32_t {name}[] = {{\n" + ",\n".join(rows) + "\n};\n")
out.write_text("#pragma once\n#include <cstdint>\nnamespace d3d9vk::shaders {\n" + "\n".join(items) + "} // namespace d3d9vk::shaders\n")
