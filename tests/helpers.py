"""Test helpers: build ZIP / CRX2 / CRX3 containers without Chrome."""
from __future__ import annotations

import hashlib
import io
import os
import struct
import zipfile

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa

FIXTURE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "fixtures", "evil-ext")
ID_CHARS = "abcdefghijklmnop"


def zip_dir(path: str) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        for root, _, files in os.walk(path):
            for name in files:
                full = os.path.join(root, name)
                zf.write(full, os.path.relpath(full, path))
    return buf.getvalue()


def id_from_bytes(raw: bytes) -> str:
    out = []
    for byte in raw:
        out.append(ID_CHARS[(byte >> 4) & 0xF])
        out.append(ID_CHARS[byte & 0xF])
    return "".join(out)


def _varint(value: int) -> bytes:
    out = b""
    while True:
        chunk = value & 0x7F
        value >>= 7
        if value:
            out += bytes([chunk | 0x80])
        else:
            return out + bytes([chunk])


def make_crx3(zip_bytes: bytes, key=None):
    key = key or rsa.generate_private_key(public_exponent=65537, key_size=2048)
    spki = key.public_key().public_bytes(
        serialization.Encoding.DER,
        serialization.PublicFormat.SubjectPublicKeyInfo)
    crx_id = hashlib.sha256(spki).digest()[:16]
    signed_header = b"\x0a" + _varint(16) + crx_id
    payload = (b"CRX3 SignedData\x00" + struct.pack("<I", len(signed_header))
               + signed_header + zip_bytes)
    signature = key.sign(payload, padding.PKCS1v15(), hashes.SHA256())
    proof = (b"\x0a" + _varint(len(spki)) + spki
             + b"\x12" + _varint(len(signature)) + signature)
    header = b"\x12" + _varint(len(proof)) + proof
    header += _varint((10000 << 3) | 2) + _varint(len(signed_header)) + signed_header
    crx = (b"Cr24" + struct.pack("<I", 3) + struct.pack("<I", len(header))
           + header + zip_bytes)
    return crx, id_from_bytes(crx_id)


def make_crx2(zip_bytes: bytes, key=None):
    key = key or rsa.generate_private_key(public_exponent=65537, key_size=2048)
    spki = key.public_key().public_bytes(
        serialization.Encoding.DER,
        serialization.PublicFormat.SubjectPublicKeyInfo)
    sig_len = 256
    payload = (b"CRX2 SignedData\x00" + struct.pack("<II", len(spki), sig_len)
               + spki + zip_bytes)
    signature = key.sign(payload, padding.PKCS1v15(), hashes.SHA256())
    crx = (b"Cr24" + struct.pack("<I", 2)
           + struct.pack("<II", len(spki), sig_len) + spki + signature + zip_bytes)
    return crx, id_from_bytes(hashlib.sha256(spki).digest()[:16])
