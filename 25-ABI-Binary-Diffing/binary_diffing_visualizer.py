import argparse
import struct
import sys
from collections import defaultdict
from difflib import SequenceMatcher


ELF_MAGIC = b"\x7fELF"


def read_elf_header(data):
    if data[:4] != ELF_MAGIC:
        return None
    is_64 = data[4] == 2
    endian = ">" if data[5] == 2 else "<"
    if is_64:
        ehdr = struct.unpack_from(endian + "16sHHIIIIIHHHHHH", data, 0)
        return {
            "type": ehdr[1],
            "machine": ehdr[2],
            "entry": ehdr[3],
            "phoff": ehdr[4],
            "shoff": ehdr[5],
            "ehsize": ehdr[7],
            "phentsize": ehdr[8],
            "phnum": ehdr[9],
            "shentsize": ehdr[10],
            "shnum": ehdr[11],
            "shstrndx": ehdr[12],
            "is_64": True,
            "endian": endian,
        }
    else:
        ehdr = struct.unpack_from(endian + "16sHHIIIIIHHHHHH", data, 0)
        return {
            "type": ehdr[1],
            "machine": ehdr[2],
            "entry": ehdr[3],
            "phoff": ehdr[4],
            "shoff": ehdr[5],
            "ehsize": ehdr[7],
            "phentsize": ehdr[8],
            "phnum": ehdr[9],
            "shentsize": ehdr[10],
            "shnum": ehdr[11],
            "shstrndx": ehdr[12],
            "is_64": False,
            "endian": endian,
        }


def read_section_headers(data, ehdr):
    shoff = ehdr["shoff"]
    shentsize = ehdr["shentsize"]
    shnum = ehdr["shnum"]
    endian = ehdr["endian"]
    sections = []
    for i in range(shnum):
        offset = shoff + i * shentsize
        if ehdr["is_64"]:
            shdr = struct.unpack_from(endian + "IIQQQQIIQQ", data, offset)
            sections.append({
                "name_idx": shdr[0],
                "type": shdr[1],
                "flags": shdr[2],
                "addr": shdr[3],
                "offset": shdr[4],
                "size": shdr[5],
            })
        else:
            shdr = struct.unpack_from(endian + "IIIIIIIIII", data, offset)
            sections.append({
                "name_idx": shdr[0],
                "type": shdr[1],
                "flags": shdr[2],
                "addr": shdr[3],
                "offset": shdr[4],
                "size": shdr[5],
            })
    return sections


def get_section_names(data, sections, strtab_offset):
    names = []
    for sec in sections:
        name = ""
        pos = strtab_offset + sec["name_idx"]
        while pos < len(data) and data[pos] != 0:
            name += chr(data[pos])
            pos += 1
        names.append(name)
    return names


def extract_functions(data, sections, names):
    symtab = None
    strtab = None
    for i, sec in enumerate(sections):
        if names[i] == ".symtab":
            symtab = sec
        if names[i] == ".strtab":
            strtab = sec

    functions = []
    if not symtab or not strtab:
        return functions

    if symtab["size"] == 0:
        return functions

    entry_size = 24 if data[4] == 2 else 16
    nsyms = symtab["size"] // entry_size
    endian = ">" if data[5] == 2 else "<"

    for i in range(nsyms):
        offset = symtab["offset"] + i * entry_size
        if data[4] == 2:
            st_name, st_info, st_other, st_shndx, st_value, st_size = struct.unpack_from(
                endian + "IBBHQQ", data, offset
            )
        else:
            st_name, st_value, st_size, st_info, st_other, st_shndx = struct.unpack_from(
                endian + "IIIBBH", data, offset
            )

        bind = st_info >> 4
        sym_type = st_info & 0xF

        if sym_type == 2 and st_value != 0:
            name = ""
            pos = strtab["offset"] + st_name
            while pos < len(data) and data[pos] != 0:
                name += chr(data[pos])
                pos += 1
            functions.append({
                "name": name,
                "addr": st_value,
                "size": st_size,
            })
    return functions


def build_cfg(data, func_addr, func_size, sections, is_64):
    """Build a simplified CFG from function bytes using branch analysis."""
    if func_size == 0:
        return {"nodes": [], "edges": []}

    func_bytes = data[func_addr:func_addr + func_size]
    nodes = {}
    edges = []
    offset = 0

    while offset < len(func_bytes):
        nodes[offset] = {"offset": offset, "addr": func_addr + offset}
        if offset >= len(func_bytes):
            break

        byte0 = func_bytes[offset]

        if is_64:
            if byte0 == 0xeb:
                rel = struct.unpack_from("<b", func_bytes, offset + 1)[0]
                target = offset + 2 + rel
                if 0 <= target < func_size:
                    edges.append({"from": offset, "to": target, "type": "jmp"})
                break
            elif byte0 == 0xe8:
                rel = struct.unpack_from("<i", func_bytes, offset + 1)[0]
                target = offset + 5 + rel
                edges.append({"from": offset, "to": target, "type": "call"})
                offset += 5
                continue
            elif byte0 in (0x74, 0x75, 0x7c, 0x7d, 0x7e, 0x7f, 0x70, 0x71, 0x72, 0x73):
                rel = struct.unpack_from("<b", func_bytes, offset + 1)[0]
                target = offset + 2 + rel
                if 0 <= target < func_size:
                    edges.append({"from": offset, "to": target, "type": "jcc"})
                    edges.append({"from": offset, "to": offset + 2, "type": "fallthrough"})
                offset += 2
                continue
            elif byte0 == 0xc3:
                break
            elif byte0 == 0x90:
                offset += 1
                continue

            prefixes = {0x48, 0x4c, 0x66, 0x67, 0x0f}
            if byte0 in prefixes:
                offset += 1
                continue

            op_len = 2
            if byte0 in (0x89, 0x8b, 0x48, 0xb8, 0xb9, 0xba, 0xbb, 0xbd, 0xbe, 0xbf):
                modrm = func_bytes[offset + 1] if offset + 1 < len(func_bytes) else 0
                mod = modrm >> 6
                rm = modrm & 7
                if mod == 0 and rm == 5:
                    op_len = 7
                elif mod == 1:
                    op_len = 3
                elif mod == 2:
                    op_len = 6
                else:
                    op_len = 2
        else:
            if byte0 == 0xeb:
                rel = struct.unpack_from("<b", func_bytes, offset + 1)[0]
                target = offset + 2 + rel
                if 0 <= target < func_size:
                    edges.append({"from": offset, "to": target, "type": "jmp"})
                break
            elif byte0 == 0xe8:
                rel = struct.unpack_from("<i", func_bytes, offset + 1)[0]
                target = offset + 5 + rel
                edges.append({"from": offset, "to": target, "type": "call"})
                offset += 5
                continue
            elif byte0 in (0x74, 0x75, 0x7c, 0x7d, 0x7e, 0x7f):
                rel = struct.unpack_from("<b", func_bytes, offset + 1)[0]
                target = offset + 2 + rel
                if 0 <= target < func_size:
                    edges.append({"from": offset, "to": target, "type": "jcc"})
                    edges.append({"from": offset, "to": offset + 2, "type": "fallthrough"})
                offset += 2
                continue
            elif byte0 == 0xc3:
                break
            elif byte0 == 0x90:
                offset += 1
                continue
            op_len = 1

        offset += op_len

    return {"nodes": list(nodes.values()), "edges": edges}


def compute_graph_edit_distance(cfg1, cfg2):
    seq1 = [(e["from"], e["to"], e["type"]) for e in cfg1["edges"]]
    seq2 = [(e["from"], e["to"], e["type"]) for e in cfg2["edges"]]
    matcher = SequenceMatcher(None, seq1, seq2)
    return 1 - matcher.ratio()


def visualize_diff(funcs1, funcs2, data1, data2, sections1, sections2, is_64):
    common = set(f["name"] for f in funcs1) & set(f["name"] for f in funcs2)
    only1 = set(f["name"] for f in funcs1) - set(f["name"] for f in funcs2)
    only2 = set(f["name"] for f in funcs2) - set(f["name"] for f in funcs1)

    print(f"Common functions: {len(common)}")
    print(f"Only in binary 1: {len(only1)}")
    print(f"Only in binary 2: {len(only2)}")
    print()

    func_map1 = {f["name"]: f for f in funcs1}
    func_map2 = {f["name"]: f for f in funcs2}

    print(f"{'Function':40s} {'Size1':8s} {'Size2':8s} {'Similarity':10s}")
    print("-" * 70)
    for name in sorted(common)[:50]:
        f1 = func_map1[name]
        f2 = func_map2[name]
        cfg1 = build_cfg(data1, f1["addr"], f1["size"], sections1, is_64)
        cfg2 = build_cfg(data2, f2["addr"], f2["size"], sections2, is_64)
        dist = compute_graph_edit_distance(cfg1, cfg2)
        similarity = 1 - dist
        print(f"{name:40s} {f1['size']:8d} {f2['size']:8d} {similarity:10.4f}")


def main():
    parser = argparse.ArgumentParser(description="ABI binary diffing visualizer")
    parser.add_argument("binary1", help="First ELF binary")
    parser.add_argument("binary2", help="Second ELF binary")
    args = parser.parse_args()

    for path in (args.binary1, args.binary2):
        with open(path, "rb") as f:
            data = f.read()
        ehdr = read_elf_header(data)
        if not ehdr:
            print(f"Error: {path} is not a valid ELF")
            sys.exit(1)

        is_64 = ehdr["is_64"]
        sections = read_section_headers(data, ehdr)
        strtab_sec = sections[ehdr["shstrndx"]] if ehdr["shstrndx"] < len(sections) else None
        strtab_offset = strtab_sec["offset"] if strtab_sec else 0
        names = get_section_names(data, sections, strtab_offset)
        funcs = extract_functions(data, sections, names)
        print(f"[*] {path}: {len(funcs)} functions extracted")

    with open(args.binary1, "rb") as f:
        data1 = f.read()
    with open(args.binary2, "rb") as f:
        data2 = f.read()

    ehdr1 = read_elf_header(data1)
    ehdr2 = read_elf_header(data2)
    secs1 = read_section_headers(data1, ehdr1)
    secs2 = read_section_headers(data2, ehdr2)
    strtab1 = secs1[ehdr1["shstrndx"]]["offset"] if ehdr1["shstrndx"] < len(secs1) else 0
    strtab2 = secs2[ehdr2["shstrndx"]]["offset"] if ehdr2["shstrndx"] < len(secs2) else 0
    names1 = get_section_names(data1, secs1, strtab1)
    names2 = get_section_names(data2, secs2, strtab2)
    funcs1 = extract_functions(data1, secs1, names1)
    funcs2 = extract_functions(data2, secs2, names2)

    visualize_diff(funcs1, funcs2, data1, data2, secs1, secs2, ehdr1["is_64"])


if __name__ == "__main__":
    main()
