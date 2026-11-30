import hmac

from cipher_labs.core.ciphers.rsa import RSAKey
from .base import BaseSignature
from .validators import SignatureValidator

# DER-заголовок DigestInfo для SHA-1
SHA1_DIGEST_INFO = bytes.fromhex("3021300906052b0e03021a05000414")
SHA1_SIZE = 20

MIN_RSA_SIGNATURE_BITS = (len(SHA1_DIGEST_INFO) + SHA1_SIZE + 11) * 8 - 7  # 361 біт


class RSASignature(BaseSignature):
    """ЕЦП RSA за схемою PKCS#1 v1.5 з SHA-1 – сумісна з RSACryptoServiceProvider.SignHash(h, "sha1").

    Підпис: s = EM^d mod n, де EM – доповнений DigestInfo(SHA-1(m)).
    Перевірка: s^e mod n має дорівнювати EM, обчисленому для отриманого повідомлення."""

    algorithm = "RSA"

    def signature_size(self, key) -> int:
        key = SignatureValidator.require_key(key, RSAKey, need_private=False, algorithm=self.algorithm)
        return (key.n.bit_length() + 7) // 8

    @staticmethod
    def encode_digest(digest: bytes, size: int) -> bytes:
        """EMSA-PKCS1-v1_5: доповнення дайджесту до довжини модуля"""
        if len(digest) != SHA1_SIZE:
            raise ValueError(f"Дайджест SHA-1 має містити {SHA1_SIZE} байт, отримано {len(digest)}.")
        t = SHA1_DIGEST_INFO + digest
        if size < len(t) + 11:
            raise ValueError(
                f"Модуль n замалий для підпису PKCS#1 з SHA-1: потрібно щонайменше "
                f"{MIN_RSA_SIGNATURE_BITS} біт (рекомендовано 1024). Згенеруйте більший ключ."
            )
        return b"\x00\x01" + b"\xff" * (size - len(t) - 3) + b"\x00" + t

    def sign_hash(self, digest: bytes, key) -> bytes:
        key = SignatureValidator.require_key(key, RSAKey, need_private=True, algorithm=self.algorithm)
        size = self.signature_size(key)
        m = int.from_bytes(self.encode_digest(digest, size), "big")
        return pow(m, key.d, key.n).to_bytes(size, "big")

    def verify_hash(self, digest: bytes, signature: bytes, key) -> bool:
        size = self.signature_size(key)
        if len(signature) != size:
            return False
        s = int.from_bytes(signature, "big")
        if s >= key.n:
            return False
        try:
            expected = self.encode_digest(digest, size)
        except ValueError:
            return False
        recovered = pow(s, key.e, key.n).to_bytes(size, "big")
        return hmac.compare_digest(recovered, expected)
