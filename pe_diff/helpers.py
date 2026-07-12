"""
Helper functions for pe-diff tool.
"""
import hashlib
import capstone


def va_to_file_offset(binary, va):
    """Convert a virtual address (RVA) to a file offset."""
    for section in binary.sections:
        start = section.virtual_address
        end = start + section.virtual_size

        if start <= va < end:
            delta = va - start
            return section.pointerto_raw_data + delta
    return None


def get_function_bytes(binary, raw_data, address, size):
    """Retrieve the raw bytes for a function given its virtual address and size."""
    if size <= 0:
        return b""
    file_offset = va_to_file_offset(binary, address)
    if file_offset is None:
        return b""
    end = file_offset + size
    if end > len(raw_data):
        size = len(raw_data) - file_offset
    if size <= 0:
        return b""
    return raw_data[file_offset : file_offset + size]


def checksum(data):
    """Calculate the SHA256 checksum of the given data."""
    return hashlib.sha256(data).hexdigest()


def _section_end(binary, addr):
    """Return the end offset of the section containing addr, or None."""
    for section in binary.sections:
        start = section.virtual_address
        end = start + section.virtual_size
        if start <= addr < end:
            return end
    return None


def _parse_pdata_raw(binary, raw_data):
    """Parse exception (`.pdata`) entries directly from raw data as a fallback."""
    for section in binary.sections:
        if section.name == ".pdata":
            offset = section.pointerto_raw_data
            size = section.sizeof_raw_data
            if not size or offset + size > len(raw_data):
                break
            data = raw_data[offset : offset + size]
            count = len(data) // 12
            entries = {}
            for i in range(count):
                off = i * 12
                begin = int.from_bytes(data[off : off + 4], "little")
                end = int.from_bytes(data[off + 4 : off + 8], "little")
                if end > begin:
                    entries[begin] = {"name": "", "addr": begin}
            return entries
    return {}


def parse_functions(binary, raw_data):
    """Parse and extract functions from a PE binary.

    Gathers functions from:
    - LIEF's ``binary.functions`` (unwind info)
    - The export table (for DLLs)
    - Raw ``.pdata`` parsing (fallback when LIEF doesn't expose them)
    """
    entries = {}

    for f in binary.functions:
        addr = f.address
        if addr not in entries or not entries[addr]["name"]:
            entries[addr] = {"name": f.name or "", "addr": addr}

    try:
        for exp in binary.exported_functions:
            addr = exp.address
            name = exp.name or ""
            if addr not in entries or not entries[addr]["name"]:
                entries[addr] = {"name": name, "addr": addr}
    except Exception:
        pass

    if not entries:
        entries = _parse_pdata_raw(binary, raw_data)

    if not entries:
        for section in binary.sections:
            if section.characteristics & 0x20000000:
                entries[section.virtual_address] = {
                    "name": section.name,
                    "addr": section.virtual_address,
                }

    addrs = sorted(entries)
    out = {}
    for i, addr in enumerate(addrs):
        if i + 1 < len(addrs):
            next_addr = addrs[i + 1]
            if next_addr <= addr:
                continue
            size = next_addr - addr
        else:
            sec_end = _section_end(binary, addr)
            if sec_end is None or sec_end <= addr:
                continue
            size = min(sec_end - addr, 0x10000)

        if size > 0x100000:
            continue

        name = entries[addr]["name"] or f"sub_{addr:x}"
        data = get_function_bytes(binary, raw_data, addr, size)
        if not data:
            continue
        out[addr] = {
            "name": name,
            "size": size,
            "data": data,
            "start": hex(addr),
            "end": hex(addr + size - 1),
            "checksum": checksum(data),
        }
    return out


def find_nearest_function(functions, target_addr):
    """Find the function that encompasses or immediately precedes the target address."""
    closest_addr = None
    for addr in sorted(functions.keys()):
        if addr <= target_addr:
            closest_addr = addr
        else:
            break

    if closest_addr is not None:
        return closest_addr, functions[closest_addr]
    return None, None


def get_capstone_context(binary):
    """Initialize a capstone disassembler context for the binary architecture."""
    machine = binary.header.machine.name
    if machine == "ARM64":
        arch = capstone.CS_ARCH_ARM64
        mode = capstone.CS_MODE_ARM
    elif machine in ("ARM", "ARMNT", "ARM_THUMB_MOBILE"):
        arch = capstone.CS_ARCH_ARM
        mode = capstone.CS_MODE_ARM
    elif machine == "AMD64":
        arch = capstone.CS_ARCH_X86
        mode = capstone.CS_MODE_64
    elif machine == "I386":
        arch = capstone.CS_ARCH_X86
        mode = capstone.CS_MODE_32
    else:
        raise ValueError(f"Unsupported machine type: {machine}")

    return capstone.Cs(arch, mode)


def _get_diff_blocks(src_insns, patched_insns):
    """Identify contiguous blocks of differing instructions."""
    max_len = max(len(src_insns), len(patched_insns))
    blocks = []
    current_block = []

    for i in range(max_len):
        src_i = src_insns[i] if i < len(src_insns) else None
        patch_i = patched_insns[i] if i < len(patched_insns) else None

        src_str = f"{src_i.mnemonic} {src_i.op_str}" if src_i else "<none>"
        patch_str = f"{patch_i.mnemonic} {patch_i.op_str}" if patch_i else "<none>"

        if src_str != patch_str:
            current_block.append(i)
        else:
            if current_block:
                blocks.append((current_block[0], current_block[-1]))
                current_block = []

    if current_block:
        blocks.append((current_block[0], current_block[-1]))

    return blocks


def _expand_and_format_patches(src_raw, src_insns, patched_insns, blocks):
    """Expand each differing block until unique, and return formatted hex patches."""
    patches = []
    for start_idx, end_idx in blocks:
        curr_start = start_idx
        curr_end = end_idx

        while True:
            find_bytes = b"".join(
                bytes(src_insns[j].bytes)
                for j in range(curr_start, curr_end + 1)
                if j < len(src_insns)
            )

            if src_raw.count(find_bytes) <= 1:
                break

            can_expand_left = curr_start > 0
            can_expand_right = (
                curr_end < len(src_insns) - 1 and curr_end < len(patched_insns) - 1
            )

            if not can_expand_left and not can_expand_right:
                break

            if can_expand_left:
                curr_start -= 1
            elif can_expand_right:
                curr_end += 1

        find_hex = []
        replace_hex = []
        for j in range(curr_start, curr_end + 1):
            src_i = src_insns[j] if j < len(src_insns) else None
            patch_i = patched_insns[j] if j < len(patched_insns) else None
            if src_i:
                find_hex.extend(f"{b:02X}" for b in src_i.bytes)
            if patch_i:
                replace_hex.extend(f"{b:02X}" for b in patch_i.bytes)
        patches.append((" ".join(find_hex), " ".join(replace_hex)))

    return patches


def generate_batch_patches(binary, src_raw, addr, src_bytes, patched_bytes):
    """Generate batch patches comparing two sets of function bytes."""
    md = get_capstone_context(binary)
    src_insns = list(md.disasm(src_bytes, addr))
    patched_insns = list(md.disasm(patched_bytes, addr))

    blocks = _get_diff_blocks(src_insns, patched_insns)
    return _expand_and_format_patches(src_raw, src_insns, patched_insns, blocks)


def compare_instructions(binary, addr, src_bytes, patched_bytes):
    """Print the differences between two instruction streams."""
    md = get_capstone_context(binary)
    src_insns = list(md.disasm(src_bytes, addr))
    patched_insns = list(md.disasm(patched_bytes, addr))

    max_len = max(len(src_insns), len(patched_insns))
    last_diff_idx = None
    for i in range(max_len):
        src_i = src_insns[i] if i < len(src_insns) else None
        patch_i = patched_insns[i] if i < len(patched_insns) else None

        src_str = f"{src_i.mnemonic} {src_i.op_str}" if src_i else "<none>"
        patch_str = f"{patch_i.mnemonic} {patch_i.op_str}" if patch_i else "<none>"

        if src_str != patch_str:
            if last_diff_idx is not None and i > last_diff_idx + 1:
                print("  ...")
            curr_addr = (
                src_i.address if src_i else (patch_i.address if patch_i else addr)
            )
            print(f"  {hex(curr_addr)}: {src_str:<35} | patch: {patch_str}")
            last_diff_idx = i
