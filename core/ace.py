# language: Python 3.12, file: core/ace.py
# ACE-protected global-metadata.dat decoder (marker 0x12724394).
# *The AES-CBC key d96603c0d96603c0 and IV 02..11 are fixed for this ACE
#  profile. Each 0x800-byte block in [0x1000,0x5000) is decrypted independently;
#  the rest of the file uses XOR-0x66 stripes from 0x11000 in 0x10000 steps,
#  with a full 0x4000-byte window while >= 0x10000 bytes remain, then the tail.
#  The decrypted header is the standard v29 pair layout, so the marker/version
#  word (24 in ACE files) is normalized to SANITY + version 29.*
from __future__ import annotations

import struct

from .deps import ensure

ACE_MARKER = 0x12724394
SANITY = 0xFAB11BAF
NORMALIZED_VERSION = 29
XOR66_TABLE = bytes(b ^ 0x66 for b in range(256))
AES_KEY = b"d96603c0d96603c0"
AES_IV = bytes(range(2, 18))


def is_ace_metadata(head: bytes) -> bool:
    return len(head) >= 4 and struct.unpack_from("<I", head, 0)[0] == ACE_MARKER


def _xor66(data: bytearray, offset: int, count: int) -> None:
    if count > 0:
        data[offset:offset + count] = data[offset:offset + count].translate(XOR66_TABLE)


def _aes_cbc_decrypt(key: bytes, iv: bytes, block: bytes) -> bytes:
    errors = []
    try:
        ensure("cryptography", "cryptography>=42")
        from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
        dec = Cipher(algorithms.AES(key), modes.CBC(iv)).decryptor()
        return dec.update(block) + dec.finalize()
    except Exception as exc:
        errors.append("cryptography: %s" % exc)
    try:
        ensure("Crypto", "pycryptodome>=3.20")
        from Crypto.Cipher import AES
        return AES.new(key, AES.MODE_CBC, iv).decrypt(block)
    except Exception as exc:
        errors.append("pycryptodome: %s" % exc)
    raise RuntimeError(
        "ACE metadata needs the 'cryptography' or 'pycryptodome' package "
        "(auto-install failed: %s)" % "; ".join(errors))


def decode_ace_metadata(source: bytes) -> bytes:
    if len(source) < 0x17c:
        raise ValueError("ACE metadata too small")
    if not is_ace_metadata(source[:4]):
        raise ValueError("not ACE metadata (bad marker)")
    data = bytearray(source)
    if len(data) < 0x100000:
        _xor66(data, 8, len(data) - 8)
    else:
        _xor66(data, 8, 0xff8)
        for off in range(0x1000, 0x5000, 0x800):
            data[off:off + 0x800] = _aes_cbc_decrypt(
                AES_KEY, AES_IV, bytes(data[off:off + 0x800]))
        cursor = 0x11000
        n = len(data)
        while n - cursor >= 0x10000:
            _xor66(data, cursor, 0x4000)
            cursor += 0x10000
        _xor66(data, cursor, n - cursor)
    data[0:8] = struct.pack("<Ii", SANITY, NORMALIZED_VERSION)
    return bytes(data)
