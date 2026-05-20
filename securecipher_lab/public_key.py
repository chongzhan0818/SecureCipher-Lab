import secrets

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.serialization import load_pem_private_key, load_pem_public_key

from .encoding_hash import digest_bytes
from .utils import from_bytes, int_to_fixed_hex, normalize_name, to_bytes


CURVE_P = int("FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF7FFFFFFF", 16)
CURVE_A = int("FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF7FFFFFFC", 16)
CURVE_B = int("1C97BEFC54BD7A8B65ACF89F81D4D4ADC565FA45", 16)
CURVE_GX = int("4A96B5688EF573284664698968C38BB913CBFC82", 16)
CURVE_GY = int("23A628553168947D59DCC912042351377AC5FB32", 16)
CURVE_N = int("0100000000000000000001F4C8F927AED3CA752257", 16)
CURVE_H = 1
CURVE_G = (CURVE_GX, CURVE_GY)
FIELD_BYTES = (CURVE_P.bit_length() + 7) // 8
ORDER_BYTES = (CURVE_N.bit_length() + 7) // 8


def _mod_inverse(value: int, modulus: int) -> int:
    return pow(value % modulus, -1, modulus)


def _is_on_curve(point) -> bool:
    if point is None:
        return True
    x_value, y_value = point
    return (y_value * y_value - (x_value * x_value * x_value + CURVE_A * x_value + CURVE_B)) % CURVE_P == 0


def _point_add(point_a, point_b):
    if point_a is None:
        return point_b
    if point_b is None:
        return point_a

    x1, y1 = point_a
    x2, y2 = point_b
    if x1 == x2 and (y1 + y2) % CURVE_P == 0:
        return None

    if point_a == point_b:
        if y1 == 0:
            return None
        slope = ((3 * x1 * x1 + CURVE_A) * _mod_inverse(2 * y1, CURVE_P)) % CURVE_P
    else:
        slope = ((y2 - y1) * _mod_inverse(x2 - x1, CURVE_P)) % CURVE_P

    x3 = (slope * slope - x1 - x2) % CURVE_P
    y3 = (slope * (x1 - x3) - y1) % CURVE_P
    return (x3, y3)


def _scalar_multiply(scalar: int, point):
    if scalar % CURVE_N == 0 or point is None:
        return None
    result = None
    addend = point
    k_value = scalar
    while k_value:
        if k_value & 1:
            result = _point_add(result, addend)
        addend = _point_add(addend, addend)
        k_value >>= 1
    return result


def _private_key_hex(private_key: int) -> str:
    return int_to_fixed_hex(private_key, ORDER_BYTES)


def _public_key_hex(point) -> str:
    if point is None:
        raise ValueError("point at infinity cannot be encoded as a public key")
    x_value, y_value = point
    return "04" + int_to_fixed_hex(x_value, FIELD_BYTES) + int_to_fixed_hex(y_value, FIELD_BYTES)


def _decode_private_key(value: str | int) -> int:
    if isinstance(value, int):
        candidate = value
    else:
        cleaned = value.strip().lower()
        if cleaned.startswith("0x"):
            cleaned = cleaned[2:]
        candidate = int(cleaned, 16)
    if not 1 <= candidate < CURVE_N:
        raise ValueError("ECC private key must be in the range [1, n-1]")
    return candidate


def _decode_public_key(value: str):
    cleaned = value.strip().lower()
    if cleaned.startswith("0x"):
        cleaned = cleaned[2:]
    if not cleaned.startswith("04"):
        raise ValueError("only uncompressed ECC public keys are supported")
    body = cleaned[2:]
    coord_hex_len = FIELD_BYTES * 2
    if len(body) != coord_hex_len * 2:
        raise ValueError("invalid ECC public key length")
    x_value = int(body[:coord_hex_len], 16)
    y_value = int(body[coord_hex_len:], 16)
    point = (x_value, y_value)
    if not _is_on_curve(point):
        raise ValueError("ECC public key is not on the curve")
    if _scalar_multiply(CURVE_N, point) is not None:
        raise ValueError("ECC public key has invalid order")
    return point


def _hash_to_int(data: bytes, hash_name: str) -> int:
    digest = digest_bytes(hash_name, data)
    value = int.from_bytes(digest, "big")
    extra_bits = len(digest) * 8 - CURVE_N.bit_length()
    if extra_bits > 0:
        value >>= extra_bits
    return value


def _ecdsa_sign(private_key: int, data: bytes, hash_name: str = "sha1") -> tuple[int, int]:
    z_value = _hash_to_int(data, hash_name)
    for _ in range(256):
        k_value = secrets.randbelow(CURVE_N - 1) + 1
        point = _scalar_multiply(k_value, CURVE_G)
        if point is None:
            continue
        r_value = point[0] % CURVE_N
        if r_value == 0:
            continue
        s_value = (_mod_inverse(k_value, CURVE_N) * (z_value + r_value * private_key)) % CURVE_N
        if s_value != 0:
            return r_value, s_value
    raise RuntimeError("unable to generate a valid ECDSA signature")


def _ecdsa_verify(public_key, data: bytes, signature: tuple[int, int], hash_name: str = "sha1") -> bool:
    r_value, s_value = signature
    if not (1 <= r_value < CURVE_N and 1 <= s_value < CURVE_N):
        return False

    z_value = _hash_to_int(data, hash_name)
    w_value = _mod_inverse(s_value, CURVE_N)
    u1 = (z_value * w_value) % CURVE_N
    u2 = (r_value * w_value) % CURVE_N
    point = _point_add(_scalar_multiply(u1, CURVE_G), _scalar_multiply(u2, public_key))
    if point is None:
        return False
    return point[0] % CURVE_N == r_value


def _signature_to_bytes(r_value: int, s_value: int) -> bytes:
    return r_value.to_bytes(ORDER_BYTES, "big") + s_value.to_bytes(ORDER_BYTES, "big")


def _signature_from_request(request: dict) -> tuple[int, int]:
    if request.get("r") is not None and request.get("s") is not None:
        return _decode_private_key(request["r"]), _decode_private_key(request["s"])

    signature_format = request.get("signature_format", "hex")
    signature_bytes = to_bytes(request.get("signature"), signature_format)
    expected_length = ORDER_BYTES * 2
    if len(signature_bytes) != expected_length:
        raise ValueError("invalid ECDSA signature length")
    r_value = int.from_bytes(signature_bytes[:ORDER_BYTES], "big")
    s_value = int.from_bytes(signature_bytes[ORDER_BYTES:], "big")
    return r_value, s_value


def _rsa_padding(name: str):
    normalized = normalize_name(name) or "pkcs1v15"
    if normalized == "pkcs1v15":
        return padding.PKCS1v15()
    if normalized in {"oaep", "oaep-sha1"}:
        return padding.OAEP(mgf=padding.MGF1(hashes.SHA1()), algorithm=hashes.SHA1(), label=None)
    if normalized == "oaep-sha256":
        return padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None)
    raise ValueError(f"unsupported RSA padding mode: {name}")


def _pem_candidates(value: str, labels: tuple[str, ...]):
    text = str(value or "").strip()
    if not text:
        return []

    if "-----BEGIN" in text:
        normalized_lines = [line.strip() for line in text.splitlines() if line.strip()]
        return ["\n".join(normalized_lines) + "\n"]

    cleaned = "".join(text.split())
    wrapped = "\n".join(cleaned[index:index + 64] for index in range(0, len(cleaned), 64))
    return [f"-----BEGIN {label}-----\n{wrapped}\n-----END {label}-----\n" for label in labels]


def _load_rsa_public_key(value: str):
    for candidate in _pem_candidates(value, ("PUBLIC KEY", "RSA PUBLIC KEY")):
        try:
            return load_pem_public_key(candidate.encode("utf-8"))
        except Exception:
            continue
    raise ValueError("unable to parse RSA public key; provide a complete PEM or the Base64 body of the key")


def _load_rsa_private_key(value: str):
    for candidate in _pem_candidates(value, ("PRIVATE KEY", "RSA PRIVATE KEY")):
        try:
            return load_pem_private_key(candidate.encode("utf-8"), password=None)
        except Exception:
            continue
    raise ValueError("unable to parse RSA private key; provide a complete PEM or the Base64 body of the key")


def _rsa_generate() -> dict:
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=1024)
    private_pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    ).decode("utf-8")
    public_pem = private_key.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    ).decode("utf-8")
    return {"private_key_pem": private_pem, "public_key_pem": public_pem}


def _rsa_encrypt(request: dict) -> dict:
    public_key = _load_rsa_public_key(request["public_key_pem"])
    plaintext = to_bytes(request.get("data"), request.get("input_format", "utf8"))
    ciphertext = public_key.encrypt(plaintext, _rsa_padding(request.get("padding", "pkcs1v15")))
    output_format = request.get("output_format", "base64")
    return {"ciphertext": from_bytes(ciphertext, output_format), "padding": normalize_name(request.get("padding", "pkcs1v15"))}


def _rsa_decrypt(request: dict) -> dict:
    private_key = _load_rsa_private_key(request["private_key_pem"])
    ciphertext = to_bytes(request.get("data"), request.get("input_format", "base64"))
    plaintext = private_key.decrypt(ciphertext, _rsa_padding(request.get("padding", "pkcs1v15")))
    output_format = request.get("output_format", "utf8")
    return {"plaintext": from_bytes(plaintext, output_format), "padding": normalize_name(request.get("padding", "pkcs1v15"))}


def _rsa_sha1_sign(request: dict) -> dict:
    private_key = _load_rsa_private_key(request["private_key_pem"])
    data = to_bytes(request.get("data"), request.get("input_format", "utf8"))
    signature = private_key.sign(data, padding.PKCS1v15(), hashes.SHA1())
    output_format = request.get("output_format", "base64")
    return {"signature": from_bytes(signature, output_format), "signature_format": normalize_name(output_format) or "base64"}


def _rsa_sha1_verify(request: dict) -> dict:
    public_key = _load_rsa_public_key(request["public_key_pem"])
    data = to_bytes(request.get("data"), request.get("input_format", "utf8"))
    signature = to_bytes(request.get("signature"), request.get("signature_format", "base64"))
    try:
        public_key.verify(signature, data, padding.PKCS1v15(), hashes.SHA1())
        verified = True
    except Exception:
        verified = False
    return {"verified": verified}


def _ecc_generate() -> dict:
    private_key = secrets.randbelow(CURVE_N - 1) + 1
    public_key = _scalar_multiply(private_key, CURVE_G)
    return {
        "curve": "secp160r1",
        "private_key_hex": _private_key_hex(private_key),
        "public_key_hex": _public_key_hex(public_key),
        "cofactor": CURVE_H,
    }


def _ecc_shared_secret(request: dict) -> dict:
    private_key = _decode_private_key(request["private_key_hex"])
    peer_public_key = _decode_public_key(request["peer_public_key_hex"])
    shared_point = _scalar_multiply(private_key, peer_public_key)
    if shared_point is None:
        raise ValueError("shared secret point is at infinity")
    return {"shared_secret_hex": int_to_fixed_hex(shared_point[0], FIELD_BYTES), "curve": "secp160r1"}


def _ecdsa_sign_request(request: dict) -> dict:
    private_key = _decode_private_key(request["private_key_hex"])
    data = to_bytes(request.get("data"), request.get("input_format", "utf8"))
    hash_name = request.get("hash", "sha1")
    r_value, s_value = _ecdsa_sign(private_key, data, hash_name=hash_name)
    signature_bytes = _signature_to_bytes(r_value, s_value)
    output_format = request.get("output_format", "hex")
    return {
        "curve": "secp160r1",
        "hash": normalize_name(hash_name) or "sha1",
        "signature": from_bytes(signature_bytes, output_format),
        "signature_format": normalize_name(output_format) or "hex",
        "r": int_to_fixed_hex(r_value, ORDER_BYTES),
        "s": int_to_fixed_hex(s_value, ORDER_BYTES),
    }


def _ecdsa_verify_request(request: dict) -> dict:
    public_key = _decode_public_key(request["public_key_hex"])
    data = to_bytes(request.get("data"), request.get("input_format", "utf8"))
    signature = _signature_from_request(request)
    verified = _ecdsa_verify(public_key, data, signature, hash_name=request.get("hash", "sha1"))
    return {"verified": verified, "curve": "secp160r1"}


def process_asymmetric_request(request: dict) -> dict:
    algorithm = normalize_name(request.get("algorithm"))
    action = normalize_name(request.get("action"))

    if algorithm in {"rsa-1024", "rsa"}:
        if action == "generate":
            return _rsa_generate()
        if action == "encrypt":
            return _rsa_encrypt(request)
        if action == "decrypt":
            return _rsa_decrypt(request)
        raise ValueError("RSA-1024 supports generate, encrypt, and decrypt actions")

    if algorithm == "rsa-sha1":
        if action == "sign":
            return _rsa_sha1_sign(request)
        if action == "verify":
            return _rsa_sha1_verify(request)
        raise ValueError("RSA-SHA1 supports sign and verify actions")

    if algorithm in {"ecc-160", "ecc160"}:
        if action == "generate":
            return _ecc_generate()
        if action in {"shared-secret", "shared_secret"}:
            return _ecc_shared_secret(request)
        raise ValueError("ECC-160 supports generate and shared-secret actions")

    if algorithm == "ecdsa":
        if action == "sign":
            return _ecdsa_sign_request(request)
        if action == "verify":
            return _ecdsa_verify_request(request)
        raise ValueError("ECDSA supports sign and verify actions")

    raise ValueError(f"unsupported asymmetric algorithm: {request.get('algorithm')}")
