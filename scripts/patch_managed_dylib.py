#!/usr/bin/env python3
# DualGram V4 LoginSafe managed-dylib patcher
import argparse, struct, shutil

MH_MAGIC_64 = 0xfeedfacf
LC_SEGMENT_64 = 0x19
SECTION_TYPE_MASK = 0x000000ff
S_REGULAR = 0x0
S_MOD_INIT_FUNC_POINTERS = 0x9
S_INIT_FUNC_OFFSETS = 0x16
INIT_TARGETS = {
    '__mod_init_func': S_MOD_INIT_FUNC_POINTERS,
    '__init_offsets': S_INIT_FUNC_OFFSETS,
}
# Objective-C runtime invokes +load for classes in __objc_nlclslist as soon as
# an injected dylib is mapped.  Feather maps all injected dylibs even when the
# manager switch says OFF, so rename this section and let Manager.mm replay it
# only for an enabled tweak.
SECTION_RENAMES = {
    '__objc_nlclslist': '__dg_nlclslist',
    '__objc_nlcatlist': '__dg_nlcatlist',
}

def cstr(b):
    return b.split(b'\0', 1)[0].decode('utf-8', 'replace')

def pack_name(name):
    raw = name.encode('utf-8')
    if len(raw) > 16:
        raise SystemExit(f'section name too long: {name}')
    return raw + b'\0' * (16 - len(raw))

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('src')
    ap.add_argument('dst')
    args = ap.parse_args()
    shutil.copy2(args.src, args.dst)

    with open(args.dst, 'r+b') as f:
        data = f.read()
        if len(data) < 32:
            raise SystemExit('file too small')
        magic, = struct.unpack_from('<I', data, 0)
        if magic != MH_MAGIC_64:
            raise SystemExit(f'unsupported Mach-O magic 0x{magic:08x}; expected thin 64-bit little-endian Mach-O')
        ncmds, _sizeofcmds = struct.unpack_from('<II', data, 16)
        off = 32
        init_patches = []
        name_patches = []

        for _ in range(ncmds):
            if off + 8 > len(data):
                raise SystemExit('truncated load command')
            cmd, cmdsize = struct.unpack_from('<II', data, off)
            if cmdsize < 8 or off + cmdsize > len(data):
                raise SystemExit('invalid load command size')

            if cmd == LC_SEGMENT_64:
                if cmdsize < 72:
                    raise SystemExit('truncated segment_command_64')
                nsects, = struct.unpack_from('<I', data, off + 64)
                sec = off + 72
                for _s in range(nsects):
                    if sec + 80 > off + cmdsize:
                        raise SystemExit('truncated section_64')
                    sectname = cstr(data[sec:sec+16])
                    segname = cstr(data[sec+16:sec+32])
                    flags, = struct.unpack_from('<I', data, sec + 64)
                    stype = flags & SECTION_TYPE_MASK

                    expected = INIT_TARGETS.get(sectname)
                    if expected is not None and stype == expected:
                        new_flags = (flags & ~SECTION_TYPE_MASK) | S_REGULAR
                        f.seek(sec + 64)
                        f.write(struct.pack('<I', new_flags))
                        init_patches.append((segname, sectname, stype, sec + 64))

                    renamed = SECTION_RENAMES.get(sectname)
                    if renamed is not None:
                        f.seek(sec)
                        f.write(pack_name(renamed))
                        name_patches.append((segname, sectname, renamed, sec))

                    sec += 80
            off += cmdsize

        if not init_patches:
            raise SystemExit('no initializer section was patched; input layout was unexpected')

    print(f'Patched {args.src} -> {args.dst}')
    for seg, sec, old, where in init_patches:
        print(f'  {seg},{sec}: section type 0x{old:x} -> S_REGULAR at file header offset 0x{where:x}')
    for seg, old, new, where in name_patches:
        print(f'  {seg},{old}: renamed -> {new} at section header offset 0x{where:x}')
    if not name_patches:
        print('  no Objective-C non-lazy +load sections found in this dylib')

if __name__ == '__main__':
    main()
