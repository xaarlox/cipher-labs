import base64
import secrets
import xml.etree.ElementTree as ET
from dataclasses import dataclass

from cipher_labs.core.ciphers.rsa.numtheory import generate_prime, is_probable_prime, mod_inverse
from .base import BaseSignature
from .validators import SignatureValidator

DSA_Q_BITS = 160
MIN_DSA_BITS = 512
MAX_DSA_BITS = 1024
DSA_BITS_STEP = 64
DEFAULT_DSA_BITS = 1024
DSA_KEY_SIZES = tuple(range(MIN_DSA_BITS, MAX_DSA_BITS + 1, DSA_BITS_STEP))


def _int_to_b64(value: int) -> str:
    raw = value.to_bytes(max(1, (value.bit_length() + 7) // 8), "big")
    return base64.b64encode(raw).decode("ascii")


def _b64_to_int(text: str, tag: str) -> int:
    try:
        return int.from_bytes(base64.b64decode(text.strip(), validate=True), "big")
    except ValueError:
        raise ValueError(f"Поле <{tag}> містить некоректний Base64.") from None


@dataclass(frozen=True)
class DSAKey:
    """Ключ DSA. Загальні параметри (p, q, g), відкритий ключ y = g^x mod p, закритий – x"""
    p: int
    q: int
    g: int
    y: int
    x: int | None = None

    @property
    def has_private(self) -> bool:
        return self.x is not None

    @property
    def bits(self) -> int:
        return self.p.bit_length()

    def public_key(self) -> "DSAKey":
        return DSAKey(p=self.p, q=self.q, g=self.g, y=self.y)

    def validate(self) -> "DSAKey":
        p, q, g, y, x = self.p, self.q, self.g, self.y, self.x
        if not is_probable_prime(q):
            raise ValueError("Параметр q не є простим числом.")
        if not is_probable_prime(p):
            raise ValueError("Параметр p не є простим числом.")
        if (p - 1) % q:
            raise ValueError("Параметр q має бути дільником p - 1.")
        if not 1 < g < p or pow(g, q, p) != 1:
            raise ValueError("Генератор g має задовольняти 1 < g < p і g^q mod p = 1.")
        if not 1 < y < p or pow(y, q, p) != 1:
            raise ValueError("Відкритий ключ y має задовольняти 1 < y < p і y^q mod p = 1.")
        if x is not None and (not 0 < x < q or pow(g, x, p) != y):
            raise ValueError("Закритий ключ x не відповідає відкритому ключу y = g^x mod p.")
        return self

    # Аналоги ToXmlString / FromXmlString з .NET
    def to_xml(self, include_private: bool = False) -> str:
        root = ET.Element("DSAKeyValue")
        for tag, value in (("P", self.p), ("Q", self.q), ("G", self.g), ("Y", self.y),
                           ("J", (self.p - 1) // self.q)):
            ET.SubElement(root, tag).text = _int_to_b64(value)
        if include_private:
            if self.x is None:
                raise ValueError("Закритий ключ x невідомий.")
            ET.SubElement(root, "X").text = _int_to_b64(self.x)
        return ET.tostring(root, encoding="unicode")

    @classmethod
    def from_xml(cls, xml_text: str) -> "DSAKey":
        if not isinstance(xml_text, str) or not xml_text.strip():
            raise ValueError("XML ключа порожній.")
        try:
            root = ET.fromstring(xml_text.strip())
        except ET.ParseError as err:
            raise ValueError(f"Некоректний XML ключа: {err}") from None
        if root.tag != "DSAKeyValue":
            raise ValueError("Очікувався елемент <DSAKeyValue>.")

        def field(tag: str, required: bool) -> int | None:
            node = root.find(tag)
            if node is None or not (node.text or "").strip():
                if required:
                    raise ValueError(f"У XML відсутнє поле <{tag}>.")
                return None
            return _b64_to_int(node.text, tag)

        # J, Seed, PgenCounter – допоміжні поля генерації, для підпису не потрібні
        return cls(
            p=field("P", True), q=field("Q", True), g=field("G", True), y=field("Y", True),
            x=field("X", False),
        ).validate()


def validate_dsa_bits(bits) -> int:
    if isinstance(bits, bool):
        raise ValueError("Розмір ключа DSA має бути цілим числом.")
    try:
        bits = int(str(bits).strip())
    except ValueError:
        raise ValueError(f"Розмір ключа DSA '{bits}' не є цілим числом.") from None
    if bits not in DSA_KEY_SIZES:
        raise ValueError(
            f"Розмір ключа DSA має бути від {MIN_DSA_BITS} до {MAX_DSA_BITS} біт з кроком {DSA_BITS_STEP}."
        )
    return bits


def generate_dsa_key(bits=DEFAULT_DSA_BITS) -> DSAKey:
    """Генерує параметри (p, q, g) і пару ключів (x, y)"""
    bits = validate_dsa_bits(bits)
    q = generate_prime(DSA_Q_BITS)
    while True:
        # p = k*2q + 1 рівно з `bits` бітами
        candidate = secrets.randbits(bits) | (1 << (bits - 1))
        p = candidate - candidate % (2 * q) + 1
        if p.bit_length() == bits and is_probable_prime(p):
            break

    exponent = (p - 1) // q
    h, g = 2, 1
    while g == 1:
        g = pow(h, exponent, p)
        h += 1

    x = secrets.randbelow(q - 1) + 1
    return DSAKey(p=p, q=q, g=g, y=pow(g, x, p), x=x)


class DSASignature(BaseSignature):
    """ЕЦП DSA з SHA-1 – сумісна з DSACryptoServiceProvider.SignHash(h, "sha1").

    Підпис: r = (g^k mod p) mod q, s = k^-1 (H + x*r) mod q, k – випадкове 0 < k < q.
    Перевірка: w = s^-1, v = (g^(H*w) * y^(r*w) mod p) mod q, підпис дійсний, якщо v = r.
    Підпис записується як r || s (по |q| байт кожне, 40 байт для q = 160 біт)."""

    algorithm = "DSA"

    @staticmethod
    def _part_size(key: DSAKey) -> int:
        return (key.q.bit_length() + 7) // 8

    def signature_size(self, key) -> int:
        key = SignatureValidator.require_key(key, DSAKey, need_private=False, algorithm=self.algorithm)
        return 2 * self._part_size(key)

    @staticmethod
    def _digest_to_int(digest: bytes, q: int) -> int:
        """Ліві min(|q|, |H|) бітів дайджесту (FIPS 186)"""
        z = int.from_bytes(digest, "big")
        excess = len(digest) * 8 - q.bit_length()
        return z >> excess if excess > 0 else z

    def sign_hash(self, digest: bytes, key) -> bytes:
        key = SignatureValidator.require_key(key, DSAKey, need_private=True, algorithm=self.algorithm)
        p, q, g, x = key.p, key.q, key.g, key.x
        z = self._digest_to_int(digest, q)
        size = self._part_size(key)
        while True:
            k = secrets.randbelow(q - 1) + 1
            r = pow(g, k, p) % q
            if r == 0:
                continue
            s = mod_inverse(k, q) * (z + x * r) % q
            if s == 0:
                continue
            return r.to_bytes(size, "big") + s.to_bytes(size, "big")

    def verify_hash(self, digest: bytes, signature: bytes, key) -> bool:
        size = self.signature_size(key)
        if len(signature) != size:
            return False
        half = size // 2
        r = int.from_bytes(signature[:half], "big")
        s = int.from_bytes(signature[half:], "big")
        p, q, g, y = key.p, key.q, key.g, key.y
        if not (0 < r < q and 0 < s < q):
            return False
        w = mod_inverse(s, q)
        z = self._digest_to_int(digest, q)
        v = pow(g, z * w % q, p) * pow(y, r * w % q, p) % p % q
        return v == r
