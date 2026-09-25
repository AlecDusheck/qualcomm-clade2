# clade2uncomp

Hexagon based qualcomm firmware usually has two sections with compressed code and data. Apple's newer modem images add a third, `clade2` compressed read-only region.

sectiontype | content | compression algorithm
---|---|---
rx | code | `q6zip_uncompress`
rw | data | `deltaCompress` / `deltaUncompress`
ro | strings and tables | `clade2` ( a `delta` stream per 64-byte line )

`clade2` is the successor to the dictionary based `clade` codec. It is still a delta codec, but the compressed pool is indexed per output line instead of per page, and each line is seeded with non-zero anchors.

These algorithms have several pre-configured parameters, which may vary between firmware versions. These parameters need to be guessed, or found by reverse engineering.

## clade2 parameters

- delta size ( usually 10 bits )
- anchor size ( usually 2 bits )
- anchor seeds ( four 32 bit values; `0, 0x400, 0x800, 0xc00` on Mav25-2.10.01 )
- line size ( 64 bytes )
- line classes ( 16 / 32 / 48 / 64 stored bytes )
- metadata ( 3 bytes per output line, holding `sizeclass<<22 | location` )

## delta parameters

- delta size ( usually 10 bits )
- anchor size ( usually 2 bits )

The standalone rw `delta` sections use the same line bitstream, but with anchors seeded to zero and a page/pointer-list container. `clade2` reuses the bitstream with the seeds above, one stream per line.

# usage

`clade2.py` decompresses the whole `clade2` region. The addresses default to Mav25-2.10.01 / iPhone18,1 (24A437) and can be overridden on the command line.

```
python3 clade2.py selftest                       # embedded known-answer tests
python3 clade2.py info    qdsp6sw.mbn            # descriptor, region map, sizes
python3 clade2.py decompress qdsp6sw.mbn OUT.bin # write the whole 0xe0000000 region
python3 clade2.py strings qdsp6sw.mbn --min 20   # printable strings with vaddrs
python3 clade2.py line    qdsp6sw.mbn 0xe0884ad4 # decode the one line containing an address
```

Add global `--json` before the subcommand for machine-readable output. Only the Python standard library is required.

# format

The region descriptor is in the image at file offset `0x53220`:

```
virtaddr fileofs
            .long 0x97490000   << clade2 compressed data (phys; +0x2f000000 = 0xc6490000)
            .long 0x00d86000   << compressed size
            .long 0x98220000   << metadata (phys; +0x2f000000 = 0xc7220000)
            .long 0x01f80000   << decompressed size
```

The decompressed region is `0xe0000000 .. 0xe1f80000` (33 MB, 516096 lines of 64 bytes).

| Item | Layout | Confidence |
|---|---|---|
| Region descriptor | file `0x53220`: `{u32 comp_phys, u32 comp_len, u32 meta_phys, u32 out_len}`; virtual = physical + `0x2f000000` | high |
| Compressed pool | `0xc6490000`, 16-byte units; `0xc6490000..0xc7216000` (`comp_len` `0xd86000`) | high |
| Index (metadata) | `0xc7220000`, 3 bytes per 64-byte output line, `0xffffff` = unused | high |
| Index word | `(size_class << 22) \| location`; `location` in 16-byte units from the pooled base | high |
| `size_class` | 0/1/2/3 = 16/32/48/64 stored bytes; class 3 is a raw 64-byte line | high |
| Free lists | `0xc739a000..0xc74c5f40`, four (base,end) pairs for the 16/32/48/64 B classes | high |
| Anchor seeds | `0x00000000, 0x00000400, 0x00000800, 0x00000c00` | high (1–3), med (0) |

### line bitstream

Each compressed line is a little-endian bitstream of exactly 16 words. Each word is introduced by a 2 bit opcode:

op | bits | effect
---|---|---
`00` | 2 | output `0`
`01` | 2 + 2 | output `anchor[id]` (`id` = next 2 bits)
`10` | 2 + 2 + 10 | `w = (anchor[id] & ~0x3ff) \| delta`; output `w`; `anchor[id] = w`
`11` | 2 + 32 | output the 32-bit literal; store it into the anchors round-robin

The anchor write order for op `11` continues from 3 (`curanchor = (curanchor + 1) & 3`), and anchors are reset from the seeds for each line. Trailing stored bytes are zero padding.

# TODO

- Re-compressor.
- `clade` (v1) dictionary codec.
- Other firmware builds (addresses and the descriptor offset are build specific; the codec itself is version independent).

# Author

Alec Dusheck <alec@simplyalec.com>
