import hashlib
import hmac
import unittest

from app import create_app
from securecipher_lab import run_operation


class SecureCipherLabTests(unittest.TestCase):
    def _assert_success(self, response):
        self.assertEqual(response["status"], 0, response.get("message"))
        return response["result"]

    @staticmethod
    def _pem_body(pem_text):
        return "".join(
            line.strip()
            for line in pem_text.splitlines()
            if line.strip() and "BEGIN" not in line and "END" not in line
        )

    def test_base64_and_utf8(self):
        encoded = self._assert_success(
            run_operation(
                {
                    "algorithm": "base64",
                    "action": "encode",
                    "data": "密码算法实验",
                    "input_format": "utf8",
                }
            )
        )
        decoded = self._assert_success(
            run_operation(
                {
                    "algorithm": "base64",
                    "action": "decode",
                    "data": encoded["output"],
                    "input_format": "base64",
                    "output_format": "utf8",
                }
            )
        )
        self.assertEqual(decoded["output"], "密码算法实验")

        utf8_encoded = self._assert_success(
            run_operation({"algorithm": "utf-8", "action": "encode", "data": "SecureCipher"})
        )
        utf8_decoded = self._assert_success(
            run_operation(
                {
                    "algorithm": "utf-8",
                    "action": "decode",
                    "data": utf8_encoded["output"],
                    "input_format": "hex",
                }
            )
        )
        self.assertEqual(utf8_decoded["output"], "SecureCipher")

    def test_hashes_and_pbkdf2(self):
        sha256 = self._assert_success(
            run_operation({"algorithm": "sha256", "action": "digest", "data": "hello world"})
        )
        self.assertEqual(sha256["digest"], hashlib.sha256(b"hello world").hexdigest())

        ripemd160 = self._assert_success(
            run_operation({"algorithm": "ripemd160", "action": "digest", "data": "hello world"})
        )
        self.assertEqual(ripemd160["digest"], hashlib.new("ripemd160", b"hello world").hexdigest())

        hmac_result = self._assert_success(
            run_operation(
                {
                    "algorithm": "hmac-sha256",
                    "action": "digest",
                    "data": "hello world",
                    "key": "secret",
                }
            )
        )
        self.assertEqual(
            hmac_result["digest"],
            hmac.new(b"secret", b"hello world", hashlib.sha256).hexdigest(),
        )

        pbkdf2_result = self._assert_success(
            run_operation(
                {
                    "algorithm": "pbkdf2",
                    "action": "derive",
                    "password": "hunter2",
                    "salt": "NaCl",
                    "iterations": 5000,
                    "dklen": 24,
                }
            )
        )
        self.assertEqual(
            pbkdf2_result["derived_key"],
            hashlib.pbkdf2_hmac("sha256", b"hunter2", b"NaCl", 5000, 24).hex(),
        )

    def test_aes_sm4_and_rc6(self):
        plaintext = "Network Security"
        aes_key = "00112233445566778899aabbccddeeff"
        sm4_key = "0123456789abcdeffedcba9876543210"
        iv = "000102030405060708090a0b0c0d0e0f"
        rc6_key = "000102030405060708090a0b0c0d0e0f"

        for algorithm, key, mode in [
            ("aes", aes_key, "cbc"),
            ("sm4", sm4_key, "cbc"),
            ("rc6", rc6_key, "cbc"),
        ]:
            encrypted = self._assert_success(
                run_operation(
                    {
                        "algorithm": algorithm,
                        "action": "encrypt",
                        "data": plaintext,
                        "input_format": "utf8",
                        "key": key,
                        "key_format": "hex",
                        "iv": iv,
                        "iv_format": "hex",
                        "mode": mode,
                    }
                )
            )
            decrypted = self._assert_success(
                run_operation(
                    {
                        "algorithm": algorithm,
                        "action": "decrypt",
                        "data": encrypted["output"],
                        "input_format": "hex",
                        "key": key,
                        "key_format": "hex",
                        "iv": iv,
                        "iv_format": "hex",
                        "mode": mode,
                        "output_format": "utf8",
                    }
                )
            )
            self.assertEqual(decrypted["output"], plaintext)

    def test_rsa_and_rsa_sha1(self):
        keypair = self._assert_success(run_operation({"algorithm": "rsa-1024", "action": "generate"}))
        public_body = self._pem_body(keypair["public_key_pem"])
        private_body = self._pem_body(keypair["private_key_pem"])

        encrypted = self._assert_success(
            run_operation(
                {
                    "algorithm": "rsa-1024",
                    "action": "encrypt",
                    "data": "hello rsa",
                    "public_key_pem": keypair["public_key_pem"],
                }
            )
        )
        decrypted = self._assert_success(
            run_operation(
                {
                    "algorithm": "rsa-1024",
                    "action": "decrypt",
                    "data": encrypted["ciphertext"],
                    "input_format": "base64",
                    "output_format": "utf8",
                    "private_key_pem": keypair["private_key_pem"],
                }
            )
        )
        self.assertEqual(decrypted["plaintext"], "hello rsa")

        encrypted_with_body = self._assert_success(
            run_operation(
                {
                    "algorithm": "rsa-1024",
                    "action": "encrypt",
                    "data": "hello rsa",
                    "public_key_pem": public_body,
                }
            )
        )
        decrypted_with_body = self._assert_success(
            run_operation(
                {
                    "algorithm": "rsa-1024",
                    "action": "decrypt",
                    "data": encrypted_with_body["ciphertext"],
                    "input_format": "base64",
                    "output_format": "utf8",
                    "private_key_pem": private_body,
                }
            )
        )
        self.assertEqual(decrypted_with_body["plaintext"], "hello rsa")

        invalid_output = run_operation(
            {
                "algorithm": "rsa-1024",
                "action": "encrypt",
                "data": "hello rsa",
                "public_key_pem": keypair["public_key_pem"],
                "output_format": "utf8",
            }
        )
        self.assertEqual(invalid_output["status"], 1)
        self.assertIn("choose hex or Base64 output format", invalid_output["message"])

        signature = self._assert_success(
            run_operation(
                {
                    "algorithm": "rsa-sha1",
                    "action": "sign",
                    "data": "signature payload",
                    "private_key_pem": private_body,
                }
            )
        )
        verification = self._assert_success(
            run_operation(
                {
                    "algorithm": "rsa-sha1",
                    "action": "verify",
                    "data": "signature payload",
                    "signature": signature["signature"],
                    "signature_format": signature["signature_format"],
                    "public_key_pem": public_body,
                }
            )
        )
        self.assertTrue(verification["verified"])

    def test_ecc160_and_ecdsa(self):
        alice = self._assert_success(run_operation({"algorithm": "ecc-160", "action": "generate"}))
        bob = self._assert_success(run_operation({"algorithm": "ecc-160", "action": "generate"}))

        alice_secret = self._assert_success(
            run_operation(
                {
                    "algorithm": "ecc-160",
                    "action": "shared-secret",
                    "private_key_hex": alice["private_key_hex"],
                    "peer_public_key_hex": bob["public_key_hex"],
                }
            )
        )
        bob_secret = self._assert_success(
            run_operation(
                {
                    "algorithm": "ecc-160",
                    "action": "shared-secret",
                    "private_key_hex": bob["private_key_hex"],
                    "peer_public_key_hex": alice["public_key_hex"],
                }
            )
        )
        self.assertEqual(alice_secret["shared_secret_hex"], bob_secret["shared_secret_hex"])

        signature = self._assert_success(
            run_operation(
                {
                    "algorithm": "ecdsa",
                    "action": "sign",
                    "data": "elliptic curve",
                    "private_key_hex": alice["private_key_hex"],
                    "hash": "sha1",
                }
            )
        )
        verification = self._assert_success(
            run_operation(
                {
                    "algorithm": "ecdsa",
                    "action": "verify",
                    "data": "elliptic curve",
                    "public_key_hex": alice["public_key_hex"],
                    "signature": signature["signature"],
                    "signature_format": signature["signature_format"],
                    "hash": "sha1",
                }
            )
        )
        self.assertTrue(verification["verified"])

    def test_flask_routes(self):
        app = create_app()
        client = app.test_client()

        index_response = client.get("/")
        self.assertEqual(index_response.status_code, 200)
        self.assertIn("密码算法演示平台", index_response.get_data(as_text=True))

        api_response = client.post(
            "/api/run",
            json={"algorithm": "sha256", "action": "digest", "data": "abc"},
        )
        self.assertEqual(api_response.status_code, 200)
        payload = api_response.get_json()
        self.assertEqual(payload["status"], 0)
        self.assertEqual(
            payload["result"]["digest"],
            hashlib.sha256(b"abc").hexdigest(),
        )


if __name__ == "__main__":
    unittest.main(verbosity=2)
