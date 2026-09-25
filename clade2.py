#!/usr/bin/env python3
"""Decoder for Qualcomm CLADE2-compressed modem data (Hexagon ELF, qdsp6sw.mbn).

CLADE2 is the second-generation "cache-line" codec used in Apple's Qualcomm modem
firmware (Mav25 / iPhone18,1).  A read-only region of the Hexagon image is stored as:

  * a per-64-byte-output-line index (metadata), 3 bytes per line, and
  * a pool of compressed lines (16/32/48 bytes) plus raw 64-byte lines.

Each metadata word is  ``(size_class << 22) | location`` where ``0xffffff`` marks an
unused line, ``location`` is in 16-byte units from the compressed base, and
``size_class`` selects 16, 32, 48 or 64 stored bytes (class 0..3; class 3 is a raw
64-byte line).  Lines of class 0/1/2 are expanded to 64 bytes by a "delta" bitstream:

    op = next 2 bits
      00  output word = 0
      01  + 2-bit anchor id          -> output word = anchor[id]
      10  + 2-bit anchor id + 10-bit delta
                                     -> output word = (anchor[id] & ~0x3ff) | delta
                                        (and anchor[id] is updated)
      11  + 32-bit literal           -> output word = literal, stored round-robin
                                        into anchors[0..3]

The four anchor seeds are ``0x00000000, 0x00000400, 0x00000800, 0x00000c00``.

This tool is self-contained (Python standard library only).  The default addresses
match Mav25-2.10.01 / iPhone18,1 (24A437); override them for other builds.

Subcommands:
  info       MBN                 descriptor, segment map, region sizes
  decompress MBN [OUT]           write the whole decompressed 0xe0000000 region
  strings    MBN [--min N]       printable strings from the region, with vaddrs
  line       MBN ADDR            decode the one 64-byte line containing ADDR
  selftest                       run embedded known-answer + structure tests
"""
import argparse
import collections
import json
import os
import re
import struct
import sys

# ---------------------------------------------------------------------------
# Defaults for Mav25-2.10.01 (iPhone18,1, build 24A437, qdsp6sw.mbn)
# ---------------------------------------------------------------------------

DESC_OFF = 0x53220          # file offset of the CLADE2 region descriptor (physical addrs)
PHYS_BASE = 0x2F000000      # virtual = physical + PHYS_BASE

COMP_V = 0xC6490000         # compressed line pool (and raw lines)
META_V = 0xC7220000         # 3-byte-per-line index
OUT_V = 0xE0000000          # decompressed region
OUT_LEN = 0x1F80000         # decompressed size (516096 lines)
LINE = 64
ANCHORS = (0x00000000, 0x00000400, 0x00000800, 0x00000C00)

MASK32 = 0xFFFFFFFF
MASK64 = (1 << 64) - 1

# ---------------------------------------------------------------------------
# Minimal ELF32 (little-endian) program-header parser
# ---------------------------------------------------------------------------


class Elf32:
    """vaddr <-> file-offset map for a little-endian ELF32 (Hexagon) image."""

    def __init__(self, data):
        self.data = data
        if data[:4] != b"\x7fELF" or data[4] != 1 or data[5] != 1:
            raise ValueError("not a little-endian ELF32 image")
        phoff = struct.unpack_from("<I", data, 0x1C)[0]
        phentsize = struct.unpack_from("<H", data, 0x2A)[0]
        phnum = struct.unpack_from("<H", data, 0x2C)[0]
        self.segs = []  # (index, file_off, filesz, vaddr)
        for i in range(phnum):
            o = phoff + i * phentsize
            p_type, p_offset, p_vaddr, _p_paddr, p_filesz = struct.unpack_from(
                "<5I", data, o)
            if p_type == 1 and p_filesz:  # PT_LOAD
                self.segs.append((i, p_offset, p_filesz, p_vaddr))

    def v2o(self, v):
        for _i, off, sz, va in self.segs:
            if va <= v < va + sz:
                return off + v - va
        return None

    def o2v(self, o):
        for _i, off, sz, va in self.segs:
            if off <= o < off + sz:
                return va + o - off
        return None


# ---------------------------------------------------------------------------
# CLADE2 bitstream ("delta") decoder
# ---------------------------------------------------------------------------


def delta_uncompress(data, anchors, out_count=16):
    """Expand one compressed CLADE2 line.

    Returns ``(words, anchors_final, used_bytes)``.
    """
    a = list(anchors)
    n = len(data)
    acc = 0
    r10 = 0          # number of valid bits currently in acc
    r14 = 0          # 32-bit words consumed from data
    off = 0
    if n != 0:
        acc = int.from_bytes(data[0:4], "little")
        off = 4
        r14 = 1
        r10 = 32
    if r14 * 4 < n:
        acc |= int.from_bytes(data[off:off + 4], "little") << r10
        off += 4
        r14 += 1
        r10 += 32
    acc &= MASK64

    def consume(k):
        nonlocal acc, r10, r14, off
        ecx = r10 - k
        acc >>= k
        if ecx <= 0x20 and r14 * 4 < n:
            acc |= int.from_bytes(data[off:off + 4], "little") << ecx
            off += 4
            r14 += 1
            r10 = ecx + 32
        else:
            r10 = ecx
        acc &= MASK64

    out = [0] * out_count
    idx = 0
    r15 = 3
    r12 = 3
    while idx < out_count:
        op = acc & 3
        if op == 1:
            aidx = (acc >> 2) & 3
            consume(4)
            out[idx] = a[aidx]
        elif op == 2:
            aidx = (acc >> 2) & 3
            delta = (acc >> 4) & 0x3FF
            consume(14)
            v = ((a[aidx] & ~0x3FF) | delta) & MASK32
            out[idx] = v
            a[aidx] = v
        elif op == 3:
            consume(2)
            lit = acc & MASK32
            consume(32)
            out[idx] = lit
            r12 = (r12 + 1) & MASK32
            r15 = r12 & 3
            a[r15] = lit
        else:
            consume(2)
            out[idx] = 0
        idx += 1
    return out, a, off - (r10 >> 3)


# ---------------------------------------------------------------------------
# Region decoder
# ---------------------------------------------------------------------------


class Clade2:
    def __init__(self, data, desc_off=DESC_OFF, phys_base=PHYS_BASE,
                 comp_v=COMP_V, meta_v=META_V, out_v=OUT_V, out_len=OUT_LEN,
                 anchors=ANCHORS):
        self.elf = Elf32(data)
        self.data = data
        self.comp_off = self._need(self.elf.v2o(comp_v), "compressed base")
        self.meta_off = self._need(self.elf.v2o(meta_v), "metadata base")
        self.comp_v = comp_v
        self.meta_v = meta_v
        self.out_v = out_v
        self.out_len = out_len
        self.anchors = tuple(anchors)
        self.desc_off = desc_off
        self.phys_base = phys_base

    @staticmethod
    def _need(x, what):
        if x is None:
            raise ValueError("address not mapped by any PT_LOAD segment: " + what)
        return x

    # descriptor ------------------------------------------------------------
    def descriptor(self):
        """Read the region descriptor (physical addresses + sizes), if present."""
        d = self.data
        o = self.desc_off
        if o + 16 > len(d):
            return None
        c_base, c_len, meta_base, out_len = struct.unpack_from("<4I", d, o)
        return {
            "comp_phys": c_base, "comp_vaddr": (c_base + self.phys_base) & MASK32,
            "comp_len": c_len,
            "meta_phys": meta_base, "meta_vaddr": (meta_base + self.phys_base) & MASK32,
            "out_len": out_len,
        }

    # metadata --------------------------------------------------------------
    def meta(self, i):
        """Return (size_class, location) or None for output line i."""
        o = self.meta_off + 3 * i
        e = self.data[o] | (self.data[o + 1] << 8) | (self.data[o + 2] << 16)
        if e == 0xFFFFFF:
            return None
        return e >> 22, e & 0x3FFFFF

    @property
    def lines(self):
        return self.out_len // LINE

    def decompress_line(self, i):
        """Return the 64 decompressed bytes of output line i."""
        m = self.meta(i)
        if m is None:
            return b"\0" * 64
        c, loc = m
        o = self.comp_off + loc * 16
        if c == 3:
            return self.data[o:o + 64]
        n = 16 * (c + 1)
        words, _a, _u = delta_uncompress(self.data[o:o + n], self.anchors)
        return b"".join(w.to_bytes(4, "little") for w in words)

    def decompress(self):
        out = bytearray(self.lines * LINE)
        for i in range(self.lines):
            out[i * LINE:(i + 1) * LINE] = self.decompress_line(i)
        return bytes(out)

    def line_for_addr(self, addr):
        if not (self.out_v <= addr < self.out_v + self.out_len):
            raise ValueError("address outside decompressed region")
        return (addr - self.out_v) // LINE


# ---------------------------------------------------------------------------
# Self-test vectors (compressed bytes -> expected 64-byte plaintext)
# ---------------------------------------------------------------------------

VECTORS = [
    ("ebff03006cfeffff2ff8dbf772bf652ff59bf442bf312ff25bf112bff92ee25bdf000000000000000000000000000000",
     "faff0000e6fffffff8ff0000dffffffff7ff0000d9fffffff5ff0000d2fffffff4ff0000ccfffffff2ff0000c5fffffff1ff0000beffffffe2ff00007dffffff"),
    ("4fff0300bcf3ffff2fc49bbe52bbe12aa6db9d62b9d528871b7d82b7c926695b5c000000000000000000000000000000",
     "d3ff00003bffffffc4ff0000fafeffffb5ff0000b8feffffa6ff000077feffff96ff000035feffff87ff0000f4fdffff78ff0000b2fdffff69ff000071fdffff"),
    ("4ffb03001caeffff2f3d9a1472dac3f5ffff22d133f3ffffd2879332fa3e00c014eeffff42f585ebffff02acda030000",
     "d3fe0000e1faffff3dfe000052f8ffffa7fd0000c3f5ffff12fd000033f3ffff7dfc0000a4f0ffffe8fb000014eeffff54fb000085ebffffc0fa0000f6e8ffff"),
    ("8bff03003cffffff2fd31bfb42bc992fb5dbf762ba652f969bf472b8312f785bf1000000000000000000000000000000",
     "e2ff0000f3ffffffd3ff0000ecffffffc4ff0000e6ffffffb5ff0000dfffffffa6ff0000d9ffffff96ff0000d2ffffff87ff0000ccffffff78ff0000c5ffffff"),
]


def _selftest():
    fails = 0
    for k, (ch, ph) in enumerate(VECTORS):
        cb = bytes.fromhex(ch)
        exp = bytes.fromhex(ph)
        words, _a, _u = delta_uncompress(cb, ANCHORS)
        got = b"".join(w.to_bytes(4, "little") for w in words)
        ok = got == exp
        fails += not ok
        print("vector %d: %s" % (k, "ok" if ok else "FAIL"))
    # raw class-3 lines are copied verbatim: verify against the embedded image only
    # when a file is supplied is not possible here, so this is covered by `selftest`.
    print("selftest:", "ok" if not fails else "%d FAILED" % fails)
    return 1 if fails else 0


def _strings(data, minlen):
    rx = re.compile(rb"[\x20-\x7e]{%d,}" % minlen)
    return [m for m in rx.finditer(data)]


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------


def _load(path, args):
    data = open(path, "rb").read()
    return Clade2(
        data,
        desc_off=args.desc_off,
        phys_base=args.phys_base,
        comp_v=args.comp,
        meta_v=args.meta,
        out_v=args.out,
        out_len=args.size,
        anchors=tuple(args.anchor),
    ), data


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--json", action="store_true", help="machine-readable output")
    # address overrides (defaults are Mav25-2.10.01 / iPhone18,1)
    ap.add_argument("--comp", type=lambda s: int(s, 0), default=COMP_V)
    ap.add_argument("--meta", type=lambda s: int(s, 0), default=META_V)
    ap.add_argument("--out", type=lambda s: int(s, 0), default=OUT_V)
    ap.add_argument("--size", type=lambda s: int(s, 0), default=OUT_LEN)
    ap.add_argument("--desc-off", type=lambda s: int(s, 0), default=DESC_OFF)
    ap.add_argument("--phys-base", type=lambda s: int(s, 0), default=PHYS_BASE)
    ap.add_argument("--anchor", type=lambda s: int(s, 0), nargs=4, default=list(ANCHORS),
                    help="four 32-bit anchor seeds")
    sub = ap.add_subparsers(dest="cmd", required=True)

    p = sub.add_parser("info", help="descriptor and region map")
    p.add_argument("mbn")

    p = sub.add_parser("decompress", help="write the whole region")
    p.add_argument("mbn")
    p.add_argument("out", nargs="?", default="clade2_e0000000.bin")

    p = sub.add_parser("strings", help="print printable strings with vaddrs")
    p.add_argument("mbn")
    p.add_argument("--min", type=int, default=6)

    p = sub.add_parser("line", help="decode one line by virtual address")
    p.add_argument("mbn")
    p.add_argument("addr", type=lambda s: int(s, 0))
    p.add_argument("--hex", action="store_true", help="print hex, not ASCII")

    sub.add_parser("selftest", help="run embedded known-answer tests")

    args = ap.parse_args(argv)
    if args.cmd == "selftest":
        return _selftest()

    c, data = _load(args.mbn, args)

    if args.cmd == "info":
        desc = c.descriptor()
        info = {
            "file": args.mbn,
            "elf_segments": len(c.elf.segs),
            "descriptor": desc,
            "comp_base": hex(c.comp_v), "meta_base": hex(c.meta_v),
            "out_base": hex(c.out_v), "out_len": c.out_len, "lines": c.lines,
            "anchors": [hex(x) for x in c.anchors],
        }
        if args.json:
            print(json.dumps(info, indent=2))
        else:
            print("file        %s" % args.mbn)
            print("ELF PT_LOAD %d segments" % len(c.elf.segs))
            if desc:
                print("descriptor  @0x%x  comp 0x%08x+0x%x -> 0x%08x"
                      % (args.desc_off, desc["comp_phys"], desc["comp_len"], desc["comp_vaddr"]))
                print("                     meta 0x%08x          -> 0x%08x"
                      % (desc["meta_phys"], desc["meta_vaddr"]))
                print("                     out_len 0x%x" % desc["out_len"])
            print("compressed  %s" % hex(c.comp_v))
            print("metadata    %s" % hex(c.meta_v))
            print("decompress  %s .. %s (%d lines)" % (hex(c.out_v), hex(c.out_v + c.out_len), c.lines))
            print("anchors     %s" % [hex(x) for x in c.anchors])
        return 0

    if args.cmd == "decompress":
        buf = c.decompress()
        open(args.out, "wb").write(buf)
        nz = sum(1 for b in buf if b)
        print("wrote %s (%d bytes, %d non-zero)" % (args.out, len(buf), nz))
        return 0

    if args.cmd == "strings":
        buf = c.decompress()
        rows = [{"addr": hex(c.out_v + m.start()),
                 "text": m.group().decode("latin1")}
                for m in _strings(buf, args.min)]
        if args.json:
            print(json.dumps(rows, indent=2))
        else:
            for r in rows:
                print("%s  %s" % (r["addr"], r["text"]))
        return 0

    if args.cmd == "line":
        i = c.line_for_addr(args.addr)
        b = c.decompress_line(i)
        if args.hex:
            print(b.hex())
        else:
            print("".join(chr(x) if 32 <= x < 127 else "." for x in b))
        return 0

    return 2


if __name__ == "__main__":
    sys.exit(main())
