#!/usr/bin/env python3
"""Decoder for Qualcomm CLADE v1-compressed modem code (Hexagon ELF, qdsp6sw.mbn).

CLADE v1 is the dictionary codec (US9300320B2) that precedes CLADE2.  A compressed
region is a sequence of 512-bit chunks, one per 64-byte output line.  This decodes the
verified high-priority stream used by Mav25-2.10.01 / iPhone18,1 (24A437), which is the
region's code, and disassembles it as Hexagon.

Line format (little-endian, LSB-first, not bit-reversed):

    bit 0      flag F
    F == 0     dictionary line:
                 payload = bits [1,495) (494 bits) -> clade_uncompress -> 16 words
    F == 1     literal line:
                 E = bits [1,13) (12-bit index into the high exception pool)
                 words 0..14 = bits [13,493)
                 word 15     = 32-bit pool word at pd.exc_hi + E*4

Dictionary bitstream: 2-bit opcode (0/1/2 = dict, 3 = 32-bit literal), 11-bit index,
then `num_missing[op]` "exception" bits inserted back at the recorded positions.

Constants default to the 24A437 image and can be overridden.  Only the Python standard
library is required for decoding; `--verify` additionally uses llvm-objcopy/objdump.

Subcommands:
  info       MBN                 geometry and descriptor
  decompress MBN [OUT]           write the decoded code region
  verify     MBN                 decode and report the Hexagon <unknown> rate
  handlers   MBN                 map functions to referenced rodata strings
"""
import argparse
import bisect
import json
import os
import re
import struct
import subprocess
import sys

# ---------------------------------------------------------------------------
# Defaults for Mav25-2.10.01 (iPhone18,1, build 24A437)
# ---------------------------------------------------------------------------

COMP_V = 0xC3680000         # compressed pool (seg28)
COMP_SIZE = 0x29D3CC0       # compressed size (685299 chunks of 64 bytes)
DICT_V = 0xC647C000         # three 2048-entry u32 dictionaries, 0x2000 bytes each
EXC_HI_V = 0xC6054000       # high exception word pool (pd.exc_hi), 4 bytes/word
OUT_V = 0xD8000000          # decoded code base
DECLARED_LEN = 0x5400000    # config-declared uncompressed size (high+low; low not in image)
DICT_LEN = 0x2000
LINE = 64

NUM = (2, 9, 15)
POS = (
    (1, 15),
    (1, 2, 4, 5, 6, 7, 8, 9, 16),
    (0, 1, 2, 4, 5, 7, 8, 9, 10, 15, 16, 17, 18, 19, 20),
)

LLVM = os.environ.get("LLVM_BIN", "/opt/homebrew/opt/llvm/bin")

# ---------------------------------------------------------------------------
# Minimal ELF32 (little-endian) program-header parser
# ---------------------------------------------------------------------------


class Elf32:
    def __init__(self, data):
        self.data = data
        if data[:4] != b"\x7fELF" or data[4] != 1 or data[5] != 1:
            raise ValueError("not a little-endian ELF32 image")
        phoff = struct.unpack_from("<I", data, 0x1C)[0]
        phentsize = struct.unpack_from("<H", data, 0x2A)[0]
        phnum = struct.unpack_from("<H", data, 0x2C)[0]
        self.segs = []
        for i in range(phnum):
            o = phoff + i * phentsize
            p_type, p_offset, p_vaddr, _p_paddr, p_filesz = struct.unpack_from("<5I", data, o)
            if p_type == 1 and p_filesz:
                self.segs.append((i, p_offset, p_filesz, p_vaddr))

    def v2o(self, v):
        for _i, off, sz, va in self.segs:
            if va <= v < va + sz:
                return off + v - va
        return None


# ---------------------------------------------------------------------------
# CLADE v1 dictionary bitstream
# ---------------------------------------------------------------------------


def reconstruct(dw, missing, pos, n):
    """Re-insert `n` exception bits at the recorded positions (constant-position variant)."""
    for i in range(n):
        bp = pos[i]
        high = (dw & ~((1 << bp) - 1)) << 1
        low = dw & ((1 << bp) - 1)
        bit = (missing & 1) << bp
        dw = (high | low | bit) & 0xFFFFFFFF
        missing >>= 1
    return dw


def clade_uncompress(acc, valid, dicts):
    """Decode exactly 16 output words from a 494-bit payload."""
    out = []
    line = 0
    total = 0
    while len(out) < 16 and valid > 0:
        op = acc & 3
        if op < 3:
            n = NUM[op]
            idx = (acc >> 2) & 0x7FF
            missing = (acc >> 13) & 0x7FFFF
            dw = reconstruct(dicts[op][idx], missing, POS[op], n)
            k = 13 + n
        else:
            acc >>= 2
            valid -= 2
            total += 2
            dw = acc & 0xFFFFFFFF
            k = 32
        acc >>= k
        valid -= k
        total += k
        out.append(dw)
        line += 1
        if line == 16:
            pad = (-total) & 7
            if pad:
                acc >>= pad
                valid -= pad
            total = 0
    while len(out) < 16:
        out.append(0)
    return out


class Clade1:
    def __init__(self, data, comp_v=COMP_V, comp_size=COMP_SIZE,
                 dict_v=DICT_V, exc_hi_v=EXC_HI_V, out_v=OUT_V):
        self.elf = Elf32(data)
        self.data = data
        self.comp_off = self._need(self.elf.v2o(comp_v), "compressed pool")
        self.dict_off = self._need(self.elf.v2o(dict_v), "dictionaries")
        self.exc_hi_off = self._need(self.elf.v2o(exc_hi_v), "exception pool")
        self.comp_v = comp_v
        self.comp_size = comp_size
        self.out_v = out_v

    @staticmethod
    def _need(x, what):
        if x is None:
            raise ValueError("address not mapped by any PT_LOAD segment: " + what)
        return x

    @property
    def lines(self):
        return self.comp_size // LINE

    def dicts(self):
        return [list(struct.unpack_from("<%dI" % (DICT_LEN // 4), self.data,
                                         self.dict_off + i * DICT_LEN))
                for i in range(3)]

    def decode_line(self, i, dicts):
        off = self.comp_off + i * LINE
        val = int.from_bytes(self.data[off:off + LINE], "little")
        if val & 1:
            e = (val >> 1) & 0xFFF
            x = val >> 13
            words = [(x >> (32 * k)) & 0xFFFFFFFF for k in range(15)]
            o = self.exc_hi_off + e * 4
            words.append(int.from_bytes(self.data[o:o + 4], "little"))
        else:
            words = clade_uncompress(val >> 1, 494, dicts)
        return struct.pack("<16I", *words)

    def decompress(self):
        d = self.dicts()
        out = bytearray(self.lines * LINE)
        for i in range(self.lines):
            out[i * LINE:(i + 1) * LINE] = self.decode_line(i, d)
        return bytes(out)


# ---------------------------------------------------------------------------
# Optional Hexagon disassembly (for --verify / handlers)
# ---------------------------------------------------------------------------


def _llvm(name):
    return os.path.join(LLVM, "llvm-objcopy" if name == "objcopy" else "llvm-objdump")


def disassemble(bin_path, base=OUT_V):
    """Disassemble `bin_path` as elf32-hexagon; return the disassembly text."""
    elf = bin_path + ".elf"
    subprocess.run([_llvm("objcopy"), "-I", "binary", "-O", "elf32-hexagon",
                    "--rename-section", ".data=.text,alloc,load,code,readonly",
                    bin_path, elf], stderr=subprocess.DEVNULL, check=True)
    p = subprocess.run([_llvm("objdump"), "-d", "--no-show-raw-insn",
                        "--adjust-vma=%d" % base, elf],
                       stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    return p.stdout.decode("latin1", "replace")


def unknown_rate(dis):
    total = len(re.findall(r"^\s*[0-9a-f]+:", dis, re.M))
    unk = dis.count("<unknown>")
    return (100.0 * unk / total if total else 0.0), total, unk


def handler_map(dis, strings):
    """Map each function (by allocframe entry) to the rodata strings it references."""
    funcs = []
    for ln, line in enumerate(dis.split("\n"), 1):
        if "allocframe" in line:
            m = re.match(r"\s*([0-9a-f]+):", line)
            if m:
                funcs.append((ln, m.group(1)))
    fl = [f[0] for f in funcs]
    out = {}
    for ln, line in enumerate(dis.split("\n"), 1):
        for m in re.finditer(r"0x(e0[0-9a-f]{6})", line):
            v = int(m.group(1), 16)
            if v in strings:
                i = bisect.bisect_right(fl, ln) - 1
                if i >= 0:
                    out.setdefault(funcs[i][1], {})[v] = strings[v]
    return out


def load_strings(path):
    strings = {}
    if os.path.exists(path):
        for line in open(path):
            a, _, t = line.rstrip("\n").partition("\t")
            strings[int(a, 16)] = t
    return strings


def _load(path, args):
    data = open(path, "rb").read()
    return Clade1(data, comp_v=args.comp, comp_size=args.size,
                  dict_v=args.dict, exc_hi_v=args.exc, out_v=args.out), data


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--json", action="store_true")
    ap.add_argument("--comp", type=lambda s: int(s, 0), default=COMP_V)
    ap.add_argument("--size", type=lambda s: int(s, 0), default=COMP_SIZE)
    ap.add_argument("--dict", type=lambda s: int(s, 0), default=DICT_V)
    ap.add_argument("--exc", type=lambda s: int(s, 0), default=EXC_HI_V)
    ap.add_argument("--out", type=lambda s: int(s, 0), default=OUT_V)
    sub = ap.add_subparsers(dest="cmd", required=True)

    p = sub.add_parser("info"); p.add_argument("mbn")
    p = sub.add_parser("decompress"); p.add_argument("mbn"); p.add_argument("output", nargs="?", default="clade_v1_d8000000.bin")
    p = sub.add_parser("verify"); p.add_argument("mbn")
    p = sub.add_parser("handlers"); p.add_argument("mbn"); p.add_argument("--strings", default="strings.txt")

    args = ap.parse_args(argv)
    c, _data = _load(args.mbn, args)

    if args.cmd == "info":
        info = {"comp": hex(c.comp_v), "comp_size": c.comp_size, "lines": c.lines,
                "dicts": hex(DICT_V), "exc_hi": hex(EXC_HI_V),
                "out_base": hex(c.out_v), "out_size": c.lines * LINE,
                "declared_len": DECLARED_LEN}
        print(json.dumps(info, indent=2) if args.json else "\n".join(
            "%s: %s" % (k, v if isinstance(v, str) else hex(v) if k != "lines" else v)
            for k, v in info.items()))
        return 0

    if args.cmd == "decompress":
        buf = c.decompress()
        open(args.output, "wb").write(buf)
        print("wrote %s (%d bytes, base %s)" % (args.output, len(buf), hex(c.out_v)))
        return 0

    if args.cmd == "verify":
        import tempfile
        buf = c.decompress()
        with tempfile.NamedTemporaryFile(suffix=".bin", delete=False) as f:
            f.write(buf); tmp = f.name
        pct, total, unk = unknown_rate(disassemble(tmp, c.out_v))
        os.unlink(tmp)
        print("size %d (0x%x), instructions %d, <unknown> %d -> %.3f%%"
              % (len(buf), len(buf), total, unk, pct))
        return 0 if pct < 1.0 else 1

    if args.cmd == "handlers":
        import tempfile
        buf = c.decompress()
        with tempfile.NamedTemporaryFile(suffix=".bin", delete=False) as f:
            f.write(buf); tmp = f.name
        strings = load_strings(args.strings)
        hm = handler_map(disassemble(tmp, c.out_v), strings)
        os.unlink(tmp)
        rows = [{"func": "0x" + fa, "strings": [{"addr": hex(v), "text": t}
                                               for v, t in sorted(ss.items())]}
                for fa, ss in sorted(hm.items(), key=lambda kv: -len(kv[1]))]
        if args.json:
            print(json.dumps(rows, indent=2))
        else:
            print("%d functions with direct rodata refs\n" % len(rows))
            for r in rows[:80]:
                print(r["func"])
                for s in r["strings"][:20]:
                    print("    %s  %s" % (s["addr"], s["text"][:110]))
        return 0

    return 2


if __name__ == "__main__":
    sys.exit(main())
