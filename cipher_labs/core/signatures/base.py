import hashlib
from abc import ABC, abstractmethod

from .validators import SignatureValidator

HASH_NAME = "SHA-1"


def message_digest(message) -> bytes:
    """160-бітний дайджест повідомлення SHA-1 (рядок кодується в UTF-8)"""
    return hashlib.sha1(SignatureValidator.message_bytes(message)).digest()


class BaseSignature(ABC):
    """Схема ЕЦП: підпис створюється для дайджесту повідомлення закритим ключем,
    перевіряється відкритим ключем (аналог SignHash / VerifyHash з .NET)"""

    algorithm: str = ""

    @abstractmethod
    def signature_size(self, key) -> int:
        """Довжина підпису в байтах для заданого ключа"""

    @abstractmethod
    def sign_hash(self, digest: bytes, key) -> bytes:
        pass

    @abstractmethod
    def verify_hash(self, digest: bytes, signature: bytes, key) -> bool:
        pass

    def sign(self, message, key) -> bytes:
        return self.sign_hash(message_digest(message), key)

    def verify(self, message, signature, key) -> bool:
        """signature – байти або рядок у Base64/hex"""
        size = self.signature_size(key)
        raw = SignatureValidator.parse_signature(signature, size)
        return self.verify_hash(message_digest(message), raw, key)
