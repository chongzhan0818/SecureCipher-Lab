from .encoding_hash import process_encoding_request, process_hash_request
from .public_key import process_asymmetric_request
from .symmetric import process_symmetric_request
from .utils import normalize_name


ALGORITHM_TO_CATEGORY = {
    "base64": "encoding",
    "utf8": "encoding",
    "utf-8": "encoding",
    "sha1": "hash",
    "sha-1": "hash",
    "sha256": "hash",
    "sha-256": "hash",
    "sha3": "hash",
    "sha3-256": "hash",
    "ripemd160": "hash",
    "ripemd-160": "hash",
    "hmac-sha1": "hash",
    "hmacsha1": "hash",
    "hmac-sha256": "hash",
    "hmacsha256": "hash",
    "pbkdf2": "hash",
    "aes": "symmetric",
    "sm4": "symmetric",
    "rc6": "symmetric",
    "rsa-1024": "asymmetric",
    "rsa": "asymmetric",
    "rsa-sha1": "asymmetric",
    "ecc-160": "asymmetric",
    "ecc160": "asymmetric",
    "ecdsa": "asymmetric",
}


def infer_category(algorithm: str) -> str:
    category = ALGORITHM_TO_CATEGORY.get(algorithm)
    if not category:
        raise ValueError(f"unable to infer category for algorithm: {algorithm}")
    return category


def run_operation(request: dict) -> dict:
    if not isinstance(request, dict):
        raise TypeError("request must be a dictionary")

    algorithm = normalize_name(request.get("algorithm"))
    action = normalize_name(request.get("action"))
    category = normalize_name(request.get("category")) or infer_category(algorithm)
    normalized_request = dict(request)
    normalized_request["algorithm"] = algorithm
    normalized_request["action"] = action
    normalized_request["category"] = category

    try:
        if category == "encoding":
            result = process_encoding_request(normalized_request)
        elif category == "hash":
            result = process_hash_request(normalized_request)
        elif category == "symmetric":
            result = process_symmetric_request(normalized_request)
        elif category in {"asymmetric", "public-key", "publickey"}:
            result = process_asymmetric_request(normalized_request)
        else:
            raise ValueError(f"unsupported category: {category}")
        return {
            "status": 0,
            "message": "success",
            "category": category,
            "algorithm": algorithm,
            "action": action,
            "result": result,
        }
    except Exception as exc:
        return {
            "status": 1,
            "message": str(exc),
            "category": category,
            "algorithm": algorithm,
            "action": action,
            "result": None,
        }
