from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

from .utils import chunks, from_bytes, normalize_name, pkcs7_pad, pkcs7_unpad, to_bytes, xor_bytes


BLOCK_SIZE = 16
MASK32 = 0xFFFFFFFF
RC6_ROUNDS = 20
RC6_P = 0xB7E15163
RC6_Q = 0x9E3779B9


def _rotl32(value: int, amount: int) -> int:
    amount &= 31
    if amount == 0:
        return value & MASK32
    return ((value << amount) & MASK32) | ((value & MASK32) >> (32 - amount))


def _rotr32(value: int, amount: int) -> int:
    amount &= 31
    if amount == 0:
        return value & MASK32
    return ((value & MASK32) >> amount) | ((value << (32 - amount)) & MASK32)


def _build_mode(mode_name: str, iv: bytes | None):
    mode_name = normalize_name(mode_name) or "ecb"
    if mode_name == "ecb":
        return modes.ECB()
    if mode_name == "cbc":
        if iv is None:
            raise ValueError("CBC mode requires an IV")
        if len(iv) != BLOCK_SIZE:
            raise ValueError("IV must be 16 bytes for CBC mode")
        return modes.CBC(iv)
    raise ValueError(f"unsupported block mode: {mode_name}")


def _cryptography_block_cipher(
    algorithm_name: str,
    key: bytes,
    data: bytes,
    action: str,
    mode_name: str = "ecb",
    iv: bytes | None = None,
) -> bytes:
    algorithm_name = normalize_name(algorithm_name)
    action = normalize_name(action)
    if algorithm_name == "aes":
        algorithm = algorithms.AES(key)
    elif algorithm_name == "sm4":
        if len(key) != BLOCK_SIZE:
            raise ValueError("SM4 requires a 16-byte key")
        algorithm = algorithms.SM4(key)
    else:
        raise ValueError(f"unsupported algorithm: {algorithm_name}")

    cipher = Cipher(algorithm, _build_mode(mode_name, iv))
    if action == "encrypt":
        encryptor = cipher.encryptor()
        return encryptor.update(pkcs7_pad(data, BLOCK_SIZE)) + encryptor.finalize()
    if action == "decrypt":
        if len(data) % BLOCK_SIZE != 0:
            raise ValueError("ciphertext length must be a multiple of 16 bytes")
        decryptor = cipher.decryptor()
        return pkcs7_unpad(decryptor.update(data) + decryptor.finalize(), BLOCK_SIZE)
    raise ValueError("action must be encrypt or decrypt")


def _rc6_key_schedule(key: bytes) -> list[int]:
    if not key:
        raise ValueError("RC6 key cannot be empty")
    c = max(1, (len(key) + 3) // 4)
    padded = key + b"\x00" * (c * 4 - len(key))
    l_words = [int.from_bytes(padded[index:index + 4], "little") for index in range(0, len(padded), 4)]
    s_words = [0] * (2 * RC6_ROUNDS + 4)
    s_words[0] = RC6_P
    for index in range(1, len(s_words)):
        s_words[index] = (s_words[index - 1] + RC6_Q) & MASK32

    a = b = i = j = 0
    for _ in range(3 * max(c, len(s_words))):
        a = s_words[i] = _rotl32((s_words[i] + a + b) & MASK32, 3)
        b = l_words[j] = _rotl32((l_words[j] + a + b) & MASK32, (a + b) & 31)
        i = (i + 1) % len(s_words)
        j = (j + 1) % c
    return s_words


def _rc6_encrypt_block(block: bytes, s_words: list[int]) -> bytes:
    a, b, c, d = (int.from_bytes(block[offset:offset + 4], "little") for offset in range(0, BLOCK_SIZE, 4))
    b = (b + s_words[0]) & MASK32
    d = (d + s_words[1]) & MASK32

    for round_index in range(1, RC6_ROUNDS + 1):
        t_value = _rotl32((b * ((b << 1) + 1)) & MASK32, 5)
        u_value = _rotl32((d * ((d << 1) + 1)) & MASK32, 5)
        a = (_rotl32(a ^ t_value, u_value & 31) + s_words[2 * round_index]) & MASK32
        c = (_rotl32(c ^ u_value, t_value & 31) + s_words[2 * round_index + 1]) & MASK32
        a, b, c, d = b, c, d, a

    a = (a + s_words[2 * RC6_ROUNDS + 2]) & MASK32
    c = (c + s_words[2 * RC6_ROUNDS + 3]) & MASK32
    words = [a, b, c, d]
    return b"".join(word.to_bytes(4, "little") for word in words)


def _rc6_decrypt_block(block: bytes, s_words: list[int]) -> bytes:
    a, b, c, d = (int.from_bytes(block[offset:offset + 4], "little") for offset in range(0, BLOCK_SIZE, 4))
    c = (c - s_words[2 * RC6_ROUNDS + 3]) & MASK32
    a = (a - s_words[2 * RC6_ROUNDS + 2]) & MASK32

    for round_index in range(RC6_ROUNDS, 0, -1):
        a, b, c, d = d, a, b, c
        u_value = _rotl32((d * ((d << 1) + 1)) & MASK32, 5)
        t_value = _rotl32((b * ((b << 1) + 1)) & MASK32, 5)
        c = _rotr32((c - s_words[2 * round_index + 1]) & MASK32, t_value & 31) ^ u_value
        a = _rotr32((a - s_words[2 * round_index]) & MASK32, u_value & 31) ^ t_value

    d = (d - s_words[1]) & MASK32
    b = (b - s_words[0]) & MASK32
    words = [a, b, c, d]
    return b"".join(word.to_bytes(4, "little") for word in words)


def _rc6_crypt(data: bytes, key: bytes, action: str, mode_name: str = "ecb", iv: bytes | None = None) -> bytes:
    action = normalize_name(action)
    mode_name = normalize_name(mode_name) or "ecb"
    s_words = _rc6_key_schedule(key)

    if action == "encrypt":
        data = pkcs7_pad(data, BLOCK_SIZE)
    elif len(data) % BLOCK_SIZE != 0:
        raise ValueError("ciphertext length must be a multiple of 16 bytes")

    output = bytearray()
    previous = None
    if mode_name == "cbc":
        if iv is None:
            raise ValueError("CBC mode requires an IV")
        if len(iv) != BLOCK_SIZE:
            raise ValueError("IV must be 16 bytes for CBC mode")
        previous = iv
    elif mode_name != "ecb":
        raise ValueError(f"unsupported block mode: {mode_name}")

    for block in chunks(data, BLOCK_SIZE):
        if action == "encrypt":
            if previous is not None:
                block = xor_bytes(block, previous)
            encrypted = _rc6_encrypt_block(block, s_words)
            output.extend(encrypted)
            if previous is not None:
                previous = encrypted
        else:
            decrypted = _rc6_decrypt_block(block, s_words)
            if previous is not None:
                decrypted = xor_bytes(decrypted, previous)
                previous = block
            output.extend(decrypted)

    result = bytes(output)
    if action == "decrypt":
        return pkcs7_unpad(result, BLOCK_SIZE)
    return result


def process_symmetric_request(request: dict) -> dict:
    algorithm = normalize_name(request.get("algorithm"))
    action = normalize_name(request.get("action"))
    mode_name = request.get("mode", "ecb")

    default_input_format = "hex" if action == "decrypt" else "utf8"
    default_output_format = "utf8" if action == "decrypt" else "hex"

    data = to_bytes(request.get("data"), request.get("input_format", default_input_format))
    key = to_bytes(request.get("key"), request.get("key_format", "hex"))
    iv = request.get("iv")
    iv_bytes = to_bytes(iv, request.get("iv_format", "hex")) if iv is not None else None
    output_format = normalize_name(request.get("output_format")) or default_output_format

    if algorithm in {"aes", "sm4"}:
        result = _cryptography_block_cipher(algorithm, key, data, action, mode_name=mode_name, iv=iv_bytes)
    elif algorithm == "rc6":
        result = _rc6_crypt(data, key, action, mode_name=mode_name, iv=iv_bytes)
    else:
        raise ValueError(f"unsupported symmetric algorithm: {request.get('algorithm')}")

    return {
        "output": from_bytes(result, output_format),
        "mode": normalize_name(mode_name) or "ecb",
    }
