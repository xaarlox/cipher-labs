import unittest

from Crypto.Hash import SHA1
from Crypto.PublicKey import DSA
from Crypto.Signature import DSS

from cipher_labs.core.ciphers.rsa.numtheory import is_probable_prime
from cipher_labs.core.signatures import DSAKey, DSASignature, generate_dsa_key, validate_dsa_bits
from cipher_labs.core.signatures import examples as ex

EXAMPLE_KEY = DSAKey.from_xml(ex.DSA_EXAMPLE_KEY_XML)
KEY_1024 = generate_dsa_key(1024)
SIGNER = DSASignature()


class TestMethodologyExample(unittest.TestCase):
    """Додаткове завдання: приклад DSACryptoServiceProvider з методички (лише відкритий ключ)"""

    def test_example_parameters(self):
        self.assertEqual(EXAMPLE_KEY.bits, 1024)
        self.assertEqual(EXAMPLE_KEY.q.bit_length(), 160)
        self.assertFalse(EXAMPLE_KEY.has_private)

    def test_verify_example(self):
        self.assertTrue(SIGNER.verify(ex.EXAMPLE_MESSAGE, ex.DSA_EXAMPLE_SIGNATURE_BASE64, EXAMPLE_KEY))

    def test_modified_message_is_rejected(self):
        self.assertFalse(SIGNER.verify("Hello world?", ex.DSA_EXAMPLE_SIGNATURE_BASE64, EXAMPLE_KEY))

    def test_cannot_sign_without_x(self):
        with self.assertRaisesRegex(ValueError, "закритий ключ"):
            SIGNER.sign(ex.EXAMPLE_MESSAGE, EXAMPLE_KEY)


class TestKeyGeneration(unittest.TestCase):
    def test_generated_parameters(self):
        for bits in (512, 768, 1024):
            with self.subTest(bits=bits):
                key = KEY_1024 if bits == 1024 else generate_dsa_key(bits)
                self.assertEqual(key.bits, bits)
                self.assertEqual(key.q.bit_length(), 160)
                self.assertTrue(is_probable_prime(key.p) and is_probable_prime(key.q))
                self.assertEqual((key.p - 1) % key.q, 0)
                self.assertEqual(pow(key.g, key.q, key.p), 1)
                self.assertEqual(pow(key.g, key.x, key.p), key.y)
                key.validate()

    def test_invalid_sizes(self):
        for bits in (256, 500, 1025, 2048, "abc", True):
            with self.subTest(bits=bits):
                with self.assertRaises(ValueError):
                    validate_dsa_bits(bits)

    def test_xml_roundtrip(self):
        self.assertEqual(DSAKey.from_xml(KEY_1024.to_xml(include_private=True)), KEY_1024)
        public = DSAKey.from_xml(KEY_1024.to_xml(include_private=False))
        self.assertEqual(public, KEY_1024.public_key())
        self.assertFalse(public.has_private)

    def test_xml_errors(self):
        broken_y = KEY_1024.to_xml().replace("<Y>", "<Y>AQ").replace("</Y>", "AQ==</Y>", 1)
        for xml in ("", "<x/>", "<DSAKeyValue><P>AQ==</P></DSAKeyValue>", "<<", broken_y):
            with self.subTest(xml=xml[:30]):
                with self.assertRaises(ValueError):
                    DSAKey.from_xml(xml)

    def test_wrong_private_key_rejected(self):
        bad = DSAKey(KEY_1024.p, KEY_1024.q, KEY_1024.g, KEY_1024.y, KEY_1024.x + 1)
        with self.assertRaisesRegex(ValueError, "не відповідає"):
            bad.validate()


class TestSignVerify(unittest.TestCase):
    def test_roundtrip(self):
        for message in ("Hello world!", "Привіт, світ!", b"\x01\x02\x03"):
            with self.subTest(message=message):
                signature = SIGNER.sign(message, KEY_1024)
                self.assertEqual(len(signature), 40)
                self.assertTrue(SIGNER.verify(message, signature, KEY_1024.public_key()))
                self.assertFalse(SIGNER.verify(message + (b"!" if isinstance(message, bytes) else "!"),
                                               signature, KEY_1024))

    def test_signatures_are_randomized(self):
        a = SIGNER.sign("same", KEY_1024)
        b = SIGNER.sign("same", KEY_1024)
        self.assertNotEqual(a, b)
        self.assertTrue(SIGNER.verify("same", a, KEY_1024) and SIGNER.verify("same", b, KEY_1024))

    def test_compatible_with_pycryptodome(self):
        reference = DSA.construct((KEY_1024.y, KEY_1024.g, KEY_1024.p, KEY_1024.q, KEY_1024.x))
        message = "Перевірка сумісності".encode("utf-8")
        # Наш підпис перевіряє pycryptodome
        DSS.new(reference.public_key(), "fips-186-3").verify(SHA1.new(message), SIGNER.sign(message, KEY_1024))
        # І навпаки
        theirs = DSS.new(reference, "fips-186-3").sign(SHA1.new(message))
        self.assertTrue(SIGNER.verify(message, theirs, KEY_1024.public_key()))

    def test_out_of_range_signature_rejected(self):
        zero = bytes(40)
        self.assertFalse(SIGNER.verify("x", zero, KEY_1024))
        q_bytes = KEY_1024.q.to_bytes(20, "big")
        self.assertFalse(SIGNER.verify("x", q_bytes + q_bytes, KEY_1024))

    def test_other_key_rejected(self):
        signature = SIGNER.sign("text", KEY_1024)
        other = generate_dsa_key(512)
        self.assertFalse(SIGNER.verify("text", signature, other))
