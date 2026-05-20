import base64
from typing import Iterable


HASH_NAME_MAP = {
    "sha1": "sha1",
    "sha-1": "sha1",
    "sha256": "sha256",
    "sha-256": "sha256",
    "sha3": "sha3_256",
    "sha3-256": "sha3_256",
    "ripemd160": "ripemd160",
    "ripemd-160": "ripemd160",
}


def normalize_name(value: str | None) -> str:
    if value is None:
        return ""
    return value.strip().lower().replace("_", "-")


def resolve_hash_name(name: str) -> str:
    normalized = normalize_name(name)
    if normalized not in HASH_NAME_MAP:
        raise ValueError(f"unsupported hash algorithm: {name}")
    return HASH_NAME_MAP[normalized]


def strip_hex_prefix(value: str) -> str:
    return value[2:] if value.lower().startswith("0x") else value


def to_bytes(value, fmt: str = "utf8") -> bytes:
    fmt = normalize_name(fmt) or "utf8"
    if isinstance(value, bytes):
        return value
    if value is None:
        return b""
    if fmt in {"utf8", "utf-8", "text", "string"}:
        return str(value).encode("utf-8")
    if fmt == "hex":
        cleaned = strip_hex_prefix(str(value)).replace(" ", "").replace("\n", "")
        return bytes.fromhex(cleaned)
    if fmt == "base64":
        cleaned = "".join(str(value).split())
        return base64.b64decode(cleaned, validate=True)
    raise ValueError(f"unsupported input format: {fmt}")


def from_bytes(data: bytes, fmt: str = "hex") -> str:
    fmt = normalize_name(fmt) or "hex"
    if fmt == "hex":
        return data.hex()
    if fmt == "base64":
        return base64.b64encode(data).decode("ascii")
    if fmt in {"utf8", "utf-8", "text", "string"}:
        try:
            return data.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise ValueError("binary result cannot be represented as UTF-8; please choose hex or Base64 output format") from exc
    raise ValueError(f"unsupported output format: {fmt}")


def auto_decode_bytes(data: bytes) -> str:
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        return data.hex()


def xor_bytes(left: bytes, right: bytes) -> bytes:
    if len(left) != len(right):
        raise ValueError("xor requires equal-length byte strings")
    return bytes(a ^ b for a, b in zip(left, right))


def chunks(data: bytes, size: int) -> Iterable[bytes]:
    for index in range(0, len(data), size):
        yield data[index:index + size]


def pkcs7_pad(data: bytes, block_size: int) -> bytes:
    pad_len = block_size - (len(data) % block_size)
    if pad_len == 0:
        pad_len = block_size
    return data + bytes([pad_len]) * pad_len


def pkcs7_unpad(data: bytes, block_size: int) -> bytes:
    if not data or len(data) % block_size != 0:
        raise ValueError("invalid padded data length")
    pad_len = data[-1]
    if pad_len < 1 or pad_len > block_size:
        raise ValueError("invalid PKCS7 padding")
    if data[-pad_len:] != bytes([pad_len]) * pad_len:
        raise ValueError("invalid PKCS7 padding bytes")
    return data[:-pad_len]


def int_to_fixed_hex(value: int, byte_length: int) -> str:
    return value.to_bytes(byte_length, "big").hex()
