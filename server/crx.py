"""CRX2 / CRX3 / ZIP parsing and safe unpacking.

Only the pieces needed for audit are implemented: signature envelope, public
key, extension id, and a guarded extraction. No network access.
"""
from __future__ import annotations

import base64
import hashlib
import io
import os
import struct
import zipfile
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple

MAX_TOTAL_BYTES = 256 * 1024 * 1024
MAX_FILES = 20000
MAX_FILE_BYTES = 64 * 1024 * 1024

ID_CHARS = "abcdefghijklmnop"


class CrxError(Exception):
    pass


@dataclass
class CrxInfo:
    container: str = "zip"          # crx2 | crx3 | zip
    signed: bool = False
    signature_valid: Optional[bool] = None
    signer: str = ""
    crx_id: str = ""                # 32-char Chrome extension id
    public_key_sha256: str = ""
    public_key_b64: str = ""
    header_size: int = 0
    zip_offset: int = 0
    zip_sha256: str = ""
    notes: List[str] = field(default_factory=list)


@dataclass
class UnpackResult:
    root: str
    info: CrxInfo
    files: List[Dict[str, object]]
    total_bytes: int
    manifest_path: str = ""


def _varint(buf: bytes, pos: int) -> Tuple[int, int]:
    result = 0
    shift = 0
    while True:
        if pos >= len(buf):
            raise CrxError("truncated varint")
        b = buf[pos]
        pos += 1
        result |= (b & 0x7F) << shift
        if not (b & 0x80):
            return result, pos
        shift += 7


def _fields(buf: bytes):
    pos = 0
    while pos < len(buf):
        key, pos = _varint(buf, pos)
        field_no, wire = key >> 3, key & 7
        if wire == 0:
            val, pos = _varint(buf, pos)
            yield field_no, wire, val
        elif wire == 1:
            yield field_no, wire, buf[pos:pos + 8]
            pos += 8
        elif wire == 2:
            length, pos = _varint(buf, pos)
            yield field_no, wire, buf[pos:pos + length]
            pos += length
        elif wire == 5:
            yield field_no, wire, buf[pos:pos + 4]
            pos += 4
        else:
            raise CrxError("unsupported protobuf wire type %d" % wire)


def _id_from_bytes(raw: bytes) -> str:
    out = []
    for byte in raw:
        out.append(ID_CHARS[(byte >> 4) & 0xF])
        out.append(ID_CHARS[byte & 0xF])
    return "".join(out)


def _id_from_public_key(pubkey: bytes) -> str:
    digest = hashlib.sha256(pubkey).digest()
    return _id_from_bytes(digest[:16])


def _parse_crx3_header(header: bytes):
    pubkey = b""
    signature = b""
    signed_header = b""
    crx_id = ""
    for field_no, wire, val in _fields(header):
        if field_no == 2 and wire == 2:
            for sub_no, sub_wire, sub_val in _fields(val):
                if sub_no == 1 and sub_wire == 2:
                    pubkey = sub_val
                elif sub_no == 2 and sub_wire == 2:
                    signature = sub_val
        elif field_no in (3, 10000) and wire == 2:
            signed_header = val
            for sub_no, sub_wire, sub_val in _fields(val):
                if sub_no == 1 and sub_wire == 2 and len(sub_val) == 16:
                    crx_id = _id_from_bytes(sub_val)
    return pubkey, signature, signed_header, crx_id


def _verify_rsa(pubkey_der: bytes, signature: bytes, data: bytes) -> Optional[bool]:
    try:
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import padding
    except Exception:
        return None
    try:
        key = serialization.load_der_public_key(pubkey_der)
        key.verify(signature, data, padding.PKCS1v15(), hashes.SHA256())
        return True
    except Exception:
        return False


def parse_container(data: bytes) -> Tuple[CrxInfo, bytes]:
    """Return (info, zip_bytes). Accepts CRX2, CRX3 and plain ZIP."""
    info = CrxInfo()
    if len(data) < 4:
        raise CrxError("file is empty or too small")

    if data[:4] == b"PK\x03\x04" or data[:4] == b"PK\x05\x06":
        info.container = "zip"
        info.zip_sha256 = hashlib.sha256(data).hexdigest()
        info.notes.append("普通 ZIP 包，无 CRX 签名信封")
        return info, data

    if data[:4] != b"Cr24":
        raise CrxError("not a CRX/ZIP container (missing Cr24 magic)")

    if len(data) < 12:
        raise CrxError("truncated CRX header")
    version = struct.unpack("<I", data[4:8])[0]

    if version == 2:
        if len(data) < 16:
            raise CrxError("truncated CRX2 header")
        pubkey_len, sig_len = struct.unpack("<II", data[8:16])
        pubkey = data[16:16 + pubkey_len]
        signature = data[16 + pubkey_len:16 + pubkey_len + sig_len]
        zip_offset = 16 + pubkey_len + sig_len
        info.container = "crx2"
        info.signed = True
        info.public_key_sha256 = hashlib.sha256(pubkey).hexdigest()
        info.public_key_b64 = base64.b64encode(pubkey).decode()
        info.crx_id = _id_from_public_key(pubkey)
        info.zip_offset = zip_offset
        zip_bytes = data[zip_offset:]
        # CRX2 signature covers "CRX2 SignedData" + lengths + payload.
        signed = (b"CRX2 SignedData\x00" + struct.pack("<II", pubkey_len, sig_len)
                  + pubkey + zip_bytes)
        info.signature_valid = _verify_rsa(pubkey, signature, signed)
        info.notes.append("CRX2 已被 Chrome 弃用")
    elif version == 3:
        if len(data) < 12:
            raise CrxError("truncated CRX3 header")
        header_len = struct.unpack("<I", data[8:12])[0]
        header = data[12:12 + header_len]
        zip_offset = 12 + header_len
        pubkey, signature, signed_header, crx_id = _parse_crx3_header(header)
        if not pubkey:
            raise CrxError("CRX3 header has no public key")
        info.container = "crx3"
        info.signed = True
        info.header_size = header_len
        info.zip_offset = zip_offset
        info.public_key_sha256 = hashlib.sha256(pubkey).hexdigest()
        info.public_key_b64 = base64.b64encode(pubkey).decode()
        info.crx_id = crx_id or _id_from_public_key(pubkey)
        zip_bytes = data[zip_offset:]
        # CRX3 signs: "CRX3 SignedData\x00" + len(signed_header) + signed_header + zip
        signed = (b"CRX3 SignedData\x00" + struct.pack("<I", len(signed_header))
                  + signed_header + zip_bytes)
        info.signature_valid = _verify_rsa(pubkey, signature, signed)
    else:
        raise CrxError("unsupported CRX version %d" % version)

    info.zip_sha256 = hashlib.sha256(zip_bytes).hexdigest()
    if info.signature_valid is False:
        info.notes.append("RSA 签名与内置公钥不匹配")
    elif info.signature_valid is None:
        info.notes.append("未安装 cryptography，跳过签名验证")
    else:
        info.notes.append("RSA-SHA256 签名验证通过")
    return info, zip_bytes


def extension_id_from_manifest(manifest: Dict[str, object]) -> str:
    key = manifest.get("key")
    if not isinstance(key, str) or not key.strip():
        return ""
    try:
        der = base64.b64decode(key)
    except Exception:
        return ""
    return _id_from_public_key(der)


def _safe_name(name: str) -> str:
    name = name.replace("\\", "/")
    parts = [p for p in name.split("/") if p not in ("", ".", "..")]
    if not parts:
        return ""
    return "/".join(parts)


def unpack(crx_bytes: bytes, dest: str) -> UnpackResult:
    info, zip_bytes = parse_container(crx_bytes)
    try:
        zf = zipfile.ZipFile(io.BytesIO(zip_bytes))
    except zipfile.BadZipFile as exc:
        raise CrxError("payload is not a valid ZIP archive: %s" % exc)

    os.makedirs(dest, exist_ok=True)
    files: List[Dict[str, object]] = []
    total = 0
    for entry in zf.infolist():
        if entry.is_dir():
            continue
        rel = _safe_name(entry.filename)
        if not rel or rel.startswith("__MACOSX/"):
            continue
        if entry.file_size > MAX_FILE_BYTES:
            info.notes.append("跳过超大文件：%s" % rel)
            continue
        if len(files) >= MAX_FILES:
            info.notes.append("文件数超过上限，其余文件已跳过")
            break
        if total + entry.file_size > MAX_TOTAL_BYTES:
            info.notes.append("解包体积超过上限，其余文件已跳过")
            break
        target = os.path.join(dest, rel)
        os.makedirs(os.path.dirname(target) or dest, exist_ok=True)
        with zf.open(entry) as src, open(target, "wb") as out:
            chunk_total = 0
            while True:
                chunk = src.read(1024 * 256)
                if not chunk:
                    break
                chunk_total += len(chunk)
                if chunk_total > MAX_FILE_BYTES:
                    break
                out.write(chunk)
        total += entry.file_size
        files.append({"path": rel, "size": entry.file_size,
                      "sha256": _hash_file(target)})

    manifest_path = ""
    for candidate in ("manifest.json",):
        if os.path.exists(os.path.join(dest, candidate)):
            manifest_path = candidate
            break
    if not manifest_path:
        # Some packages wrap everything in a single top folder.
        for entry in sorted(os.listdir(dest)):
            sub = os.path.join(dest, entry, "manifest.json")
            if os.path.isfile(sub):
                manifest_path = entry.rstrip("/") + "/manifest.json"
                info.notes.append("在子目录中发现 manifest：%s" % entry)
                break
    if not manifest_path:
        raise CrxError("no manifest.json found in package")

    root = dest
    # Chrome loads the directory that directly contains manifest.json.
    # Packages wrapped in a single folder must be rebased, and file paths
    # rewritten so static scan and dynamic load see the same layout.
    manifest_dir = os.path.dirname(manifest_path).replace("\\", "/")
    if manifest_dir:
        root = os.path.join(dest, manifest_dir)
        prefix = manifest_dir.rstrip("/") + "/"
        rebased = []
        for item in files:
            path = str(item.get("path") or "").replace("\\", "/")
            if path.startswith(prefix):
                cloned = dict(item)
                cloned["path"] = path[len(prefix):]
                rebased.append(cloned)
        files = rebased
        manifest_path = "manifest.json"
        info.notes.append("已将扩展根目录定位到 %s" % manifest_dir)

    return UnpackResult(root=root, info=info, files=files, total_bytes=total,
                        manifest_path=manifest_path)


def _hash_file(path: str) -> str:
    h = hashlib.sha256()
    try:
        with open(path, "rb") as fh:
            for chunk in iter(lambda: fh.read(1024 * 256), b""):
                h.update(chunk)
    except OSError:
        return ""
    return h.hexdigest()
