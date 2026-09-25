# qualcomm-clade2

Decoders for the Qualcomm **CLADE** family of cache-line codecs, as used in Apple's
Qualcomm modem firmware (`qdsp6sw.mbn`). Two tools, both Python standard library only:

- **`clade.py`** — CLADE **v1** (dictionary codec): decodes the compressed **code**
  region to Hexagon and can map functions to the rodata strings they use.
- **`clade2.py`** — CLADE **v2** (delta codec): decodes the compressed **read-only data**
  region (strings, tables) and extracts strings.

They slot into the modem toolchain as the last step of the pipeline:

```
carrier bundle (bbcfg / .der.pri) -> bbfw package -> qdsp6sw.mbn -> clade / clade2 -> code + rodata
```

Hexagon based qualcomm firmware usually has two compressed sections; Apple's newer modem
images add a third.

| sectiontype | content | compression algorithm | tool |
|---|---|---|---|
| rx | data / code | `q6zip_uncompress` | *(external)* |
| rw | data | `deltaCompress` / `deltaUncompress` | *(external)* |
| ro | strings and tables | `clade2` (a `delta` stream per 64-byte line) | `clade2.py` |
| code | code | `clade` / v1 (dictionary + `Packer` per-line container) | `clade.py` |

Both codecs chunk data into 64-byte lines and share the same 2-bit-opcode dictionary
bitstream, but differ in the container and seed. These algorithms have several
pre-configured parameters, which may vary between firmware versions; the defaults here
are for Mav25-2.10.01 / iPhone18,1 (24A437) and can be overridden.

## clade / v1 parameters

- line size ( 64 bytes )
- dictionary count ( 3 ) and size ( 2048 entries / `0x2000` bytes each )
- index size ( 11 bits ), opcode ( 2 bits )
- missing-bit counts `[2, 9, 15]` at positions
  `[1,15]`, `[1,2,4,5,6,7,8,9,16]`, `[0,1,2,4,5,7,8,9,10,15,16,17,18,19,20]`
- per-line container: bit 0 flag; `0` = dictionary stream (494-bit payload),
  `1` = literal (12-bit exception index + 15 words + 1 word from the exception pool)

## clade2 / v2 parameters

- delta size ( usually 10 bits )
- anchor size ( usually 2 bits )
- anchor seeds ( four 32 bit values; `0, 0x400, 0x800, 0xc00` on Mav25-2.10.01 )
- line size ( 64 bytes )
- line classes ( 16 / 32 / 48 / 64 stored bytes )
- metadata ( 3 bytes per output line, holding `sizeclass<<22 | location` )

The standalone rw `delta` sections use the same bitstream as clade2, but with anchors
seeded to zero and a page/pointer-list container.

# usage

```
# CLADE v1 (code) -> Hexagon, at 0xd8000000
python3 clade.py info       qdsp6sw.mbn                 # geometry
python3 clade.py decompress qdsp6sw.mbn code.bin        # write the decoded code region
python3 clade.py verify     qdsp6sw.mbn                 # decode + report Hexagon <unknown> %
python3 clade.py handlers   qdsp6sw.mbn --strings strings.txt   # functions -> rodata strings

# CLADE v2 (rodata) -> strings/tables, at 0xe0000000
python3 clade2.py selftest                        # embedded known-answer tests
python3 clade2.py info    qdsp6sw.mbn             # descriptor, region map, sizes
python3 clade2.py decompress qdsp6sw.mbn rodata.bin
python3 clade2.py strings qdsp6sw.mbn --min 20    # printable strings with vaddrs
python3 clade2.py line    qdsp6sw.mbn 0xe0884ad4  # decode one 64-byte line
```

Add global `--json` before the subcommand for machine-readable output. `clade.py
decompress/verify/handlers` needs `llvm-objcopy`/`llvm-objdump` (with the `hexagon`
target) for disassembly; decoding itself is pure Python. Set `LLVM_BIN` to override
`/opt/homebrew/opt/llvm/bin`.

# format

## clade2 (v2) region

The descriptor is in the image at file offset `0x53220`:

```
            .long 0x97490000   << clade2 compressed data (phys; +0x2f000000 = 0xc6490000)
            .long 0x00d86000   << compressed size
            .long 0x98220000   << metadata (phys; +0x2f000000 = 0xc7220000)
            .long 0x01f80000   << decompressed size
```

Decompressed region `0xe0000000 .. 0xe1f80000` (33 MB, 516096 lines of 64 bytes).

| Item | Layout | Confidence |
|---|---|---|
| Compressed pool | `0xc6490000`, 16-byte units (`comp_len` `0xd86000`) | high |
| Index (metadata) | `0xc7220000`, 3 bytes per line, `0xffffff` = unused | high |
| Index word | `(size_class << 22) \| location`; `location` in 16-byte units | high |
| `size_class` | 0/1/2/3 = 16/32/48/64 stored bytes; class 3 is raw | high |
| Free lists | `0xc739a000..0xc74c5f40` | high |
| Anchor seeds | `0, 0x400, 0x800, 0xc00` | high (1–3), med (0) |

Anchor/delta line bitstream (clade2):

| op | bits | effect |
|---|---|---|
| `00` | 2 | output `0` |
| `01` | 2 + 2 | output `anchor[id]` |
| `10` | 2 + 2 + 10 | `w = (anchor[id] & ~0x3ff) \| delta`; output `w`; `anchor[id] = w` |
| `11` | 2 + 32 | output literal; store into anchors round-robin |

## clade (v1) region

seg28: `0xc3680000`, `0x29d3cc0` compressed bytes (685,299 chunks). Dictionaries at
`0xc647c000`; high exception pool at `0xc6054000`. The config block at file `0x53200`
declares `0x5400000` uncompressed bytes but the image only contains the high-priority
input stream, so the decoded code is `0x29d3cc0` bytes at `0xd8000000` (0.18% llvm
`<unknown>`; the remaining low-priority half is not present in this image).

Dictionary line bitstream (clade v1): `2-bit op` (`0/1/2` = dict, `3` = literal) +
`11-bit index` + `num_missing[op]` exception bits; rebuild by re-inserting the exception
bits at the recorded positions; 8-bit align every 16 words.

# TODO

- Re-compressor (clade v1 and v2).
- The missing low-priority half of the v1 region (not present in `qdsp6sw.mbn`).
- Other firmware builds (addresses are build specific; the codecs are version independent).

# Author

Alec Dusheck <alec@simplyalec.com>
