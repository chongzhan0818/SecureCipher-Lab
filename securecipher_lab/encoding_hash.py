import hashlib
import hmac

from .utils import auto_decode_bytes, from_bytes, normalize_name, resolve_hash_name, to_bytes


def digest_bytes(algorithm: str, data: bytes) -> bytes:
    return hashlib.new(resolve_hash_name(algorithm), data).digest()


def hmac_bytes(algorithm: str, key: bytes, data: bytes) -> bytes:
    return hmac.new(key, data, resolve_hash_name(algorithm)).digest()


def pbkdf2_bytes(
    password: bytes,
    salt: bytes,
    iterations: int = 100_000,
    dklen: int = 32,
    algorithm: str = "sha256",
) -> bytes:
    if iterations <= 0:
        raise ValueError("iterations must be a positive integer")
    if dklen <= 0:
        raise ValueError("dklen must be a positive integer")
    return hashlib.pbkdf2_hmac(resolve_hash_name(algorithm), password, salt, iterations, dklen)


def process_encoding_request(request: dict) -> dict:
    algorithm = normalize_name(request.get("algorithm"))
    action = normalize_name(request.get("action"))

    if algorithm == "base64":
        if action == "encode":
            raw = to_bytes(request.get("data", request.get("text")), request.get("input_format", "utf8"))
            return {"output": from_bytes(raw, "base64")}
        if action == "decode":
            raw = to_bytes(request.get("data"), request.get("input_format", "base64"))
            output_format = normalize_name(request.get("output_format")) or "utf8"
            output = auto_decode_bytes(raw) if output_format == "auto" else from_bytes(raw, output_format)
            return {"output": output}
        raise ValueError("base64 only supports encode and decode actions")

    if algorithm in {"utf8", "utf-8"}:
        if action == "encode":
            raw = to_bytes(request.get("data", request.get("text")), "utf8")
            output_format = normalize_name(request.get("output_format")) or "hex"
            return {"output": from_bytes(raw, output_format)}
        if action == "decode":
            raw = to_bytes(request.get("data"), request.get("input_format", "hex"))
            output_format = normalize_name(request.get("output_format")) or "utf8"
            output = auto_decode_bytes(raw) if output_format == "auto" else from_bytes(raw, output_format)
            return {"output": output}
        raise ValueError("utf-8 only supports encode and decode actions")

    raise ValueError(f"unsupported encoding algorithm: {request.get('algorithm')}")


def process_hash_request(request: dict) -> dict:
    algorithm = normalize_name(request.get("algorithm"))
    action = normalize_name(request.get("action")) or "digest"
    output_format = normalize_name(request.get("output_format")) or "hex"

    if algorithm in {"sha1", "sha-1", "sha256", "sha-256", "sha3", "sha3-256", "ripemd160", "ripemd-160"}:
        if action != "digest":
            raise ValueError(f"{request.get('algorithm')} only supports digest action")
        raw = to_bytes(request.get("data"), request.get("input_format", "utf8"))
        return {"digest": from_bytes(digest_bytes(algorithm, raw), output_format)}

    if algorithm in {"hmac-sha1", "hmacsha1"}:
        key = to_bytes(request.get("key"), request.get("key_format", "utf8"))
        raw = to_bytes(request.get("data"), request.get("input_format", "utf8"))
        return {"digest": from_bytes(hmac_bytes("sha1", key, raw), output_format)}

    if algorithm in {"hmac-sha256", "hmacsha256"}:
        key = to_bytes(request.get("key"), request.get("key_format", "utf8"))
        raw = to_bytes(request.get("data"), request.get("input_format", "utf8"))
        return {"digest": from_bytes(hmac_bytes("sha256", key, raw), output_format)}

    if algorithm == "pbkdf2":
        password = to_bytes(request.get("password"), request.get("password_format", "utf8"))
        salt = to_bytes(request.get("salt"), request.get("salt_format", "utf8"))
        hash_name = request.get("hash", "sha256")
        iterations = int(request.get("iterations", 100_000))
        dklen = int(request.get("dklen", 32))
        return {
            "derived_key": from_bytes(
                pbkdf2_bytes(password, salt, iterations=iterations, dklen=dklen, algorithm=hash_name),
                output_format,
            )
        }

    raise ValueError(f"unsupported hash algorithm: {request.get('algorithm')}")
