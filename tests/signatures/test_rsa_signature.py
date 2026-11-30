import unittest

from Crypto.Hash import SHA1
from Crypto.PublicKey import RSA
from Crypto.Signature import pkcs1_15

from cipher_labs.core.ciphers.rsa import RSAKey, build_key, generate_keypair
from cipher_labs.core.signatures import RSASignature, SignatureValidator, message_digest
from cipher_labs.core.signatures import examples as ex

EXAMPLE_KEY = RSAKey.from_xml(ex.RSA_EXAMPLE_KEY_XML)
SIGNER = RSASignature()


class TestMethodologyExample(unittest.TestCase):
    """Числовий приклад з методички: ключ, повідомлення та підпис згенеровані RSACryptoServiceProvider"""

    def test_sha1_digest(self):
        self.assertEqual(message_digest(ex.EXAMPLE_MESSAGE).hex().upper(), ex.EXAMPLE_SHA1_HEX)

    def test_example_key(self):
        self.assertEqual(EXAMPLE_KEY.bits, 1024)
        self.assertEqual(EXAMPLE_KEY.e, 65537)
        self.assertEqual(EXAMPLE_KEY.n, EXAMPLE_KEY.p * EXAMPLE_KEY.q)

    def test_verify_base64_signature(self):
        self.assertTrue(SIGNER.verify(ex.EXAMPLE_MESSAGE, ex.RSA_EXAMPLE_SIGNATURE_BASE64, EXAMPLE_KEY.public_key()))

    def test_verify_hex_signature(self):
        self.assertTrue(SIGNER.verify(ex.EXAMPLE_MESSAGE, ex.RSA_EXAMPLE_SIGNATURE_HEX, EXAMPLE_KEY.public_key()))

    def test_hex_and_base64_are_same_signature(self):
        self.assertEqual(
            SignatureValidator.parse_signature(ex.RSA_EXAMPLE_SIGNATURE_HEX, 128),
            SignatureValidator.parse_signature(ex.RSA_EXAMPLE_SIGNATURE_BASE64, 128),
        )

    def test_signing_reproduces_dotnet_signature(self):
        # PKCS#1 v1.5 детермінований: підпис має збігтися з методичкою побайтово
        signature = SIGNER.sign(ex.EXAMPLE_MESSAGE, EXAMPLE_KEY)
        self.assertEqual(SignatureValidator.format_signature(signature), ex.RSA_EXAMPLE_SIGNATURE_BASE64)
        self.assertEqual(SignatureValidator.format_signature(signature, "hex"), ex.RSA_EXAMPLE_SIGNATURE_HEX)

    def test_modified_message_is_rejected(self):
        for message in ("Hello world", "hello world!", "Hello world!!", "Hello world! "):
            with self.subTest(message=message):
                self.assertFalse(SIGNER.verify(message, ex.RSA_EXAMPLE_SIGNATURE_BASE64, EXAMPLE_KEY))

    def test_modified_signature_is_rejected(self):
        raw = bytearray(SignatureValidator.parse_signature(ex.RSA_EXAMPLE_SIGNATURE_BASE64, 128))
        raw[-1] ^= 1
        self.assertFalse(SIGNER.verify(ex.EXAMPLE_MESSAGE, bytes(raw), EXAMPLE_KEY))

    def test_other_key_is_rejected(self):
        other = generate_keypair(1024)
        self.assertFalse(SIGNER.verify(ex.EXAMPLE_MESSAGE, ex.RSA_EXAMPLE_SIGNATURE_BASE64, other))


class TestSignVerify(unittest.TestCase):
    def test_roundtrip(self):
        for bits in (512, 1024, 2048):
            with self.subTest(bits=bits):
                key = generate_keypair(bits)
                for message in ("Hello world!", "Привіт, світ! ЄЇҐ", "a\nb\tc", b"\x00\xffbinary"):
                    signature = SIGNER.sign(message, key)
                    self.assertEqual(len(signature), (bits + 7) // 8)
                    self.assertTrue(SIGNER.verify(message, signature, key.public_key()))

    def test_matches_pycryptodome(self):
        key = generate_keypair(1024)
        reference = RSA.construct((key.n, key.e, key.d, key.p, key.q))
        message = "Електронно-цифровий підпис".encode("utf-8")
        h = SHA1.new(message)
        self.assertEqual(SIGNER.sign(message, key), pkcs1_15.new(reference).sign(h))
        pkcs1_15.new(reference.public_key()).verify(h, SIGNER.sign(message, key))

    def test_public_key_cannot_sign(self):
        with self.assertRaisesRegex(ValueError, "закритий ключ"):
            SIGNER.sign("text", EXAMPLE_KEY.public_key())

    def test_missing_key(self):
        with self.assertRaisesRegex(ValueError, "не задано"):
            SIGNER.sign("text", None)
        with self.assertRaises(TypeError):
            SIGNER.sign("text", "17, 3233")

    def test_too_small_modulus(self):
        with self.assertRaisesRegex(ValueError, "замалий"):
            SIGNER.sign("text", build_key(61, 53, 17))

    def test_empty_message(self):
        with self.assertRaises(ValueError):
            SIGNER.sign("", EXAMPLE_KEY)

    def test_wrong_signature_length(self):
        with self.assertRaisesRegex(ValueError, "Довжина підпису"):
            SIGNER.verify(ex.EXAMPLE_MESSAGE, "AAAA", EXAMPLE_KEY)

    def test_signature_not_less_than_n_is_rejected(self):
        too_big = (EXAMPLE_KEY.n + 1).to_bytes(128, "big")
        self.assertFalse(SIGNER.verify(ex.EXAMPLE_MESSAGE, too_big, EXAMPLE_KEY))
