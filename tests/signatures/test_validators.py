import unittest

from cipher_labs.core.signatures import SignatureValidator

RAW = bytes(range(40))


class TestParseSignature(unittest.TestCase):
    def test_formats(self):
        variants = {
            "base64": SignatureValidator.format_signature(RAW),
            "hex": SignatureValidator.format_signature(RAW, "hex"),
            "hex lower": RAW.hex(),
            "BitConverter": "-".join(f"{b:02X}" for b in RAW),
            "base64 with line breaks": SignatureValidator.format_signature(RAW)[:20] + "\n  "
                                       + SignatureValidator.format_signature(RAW)[20:],
            "bytes": RAW,
        }
        for name, text in variants.items():
            with self.subTest(name=name):
                self.assertEqual(SignatureValidator.parse_signature(text, 40), RAW)

    def test_errors(self):
        for text in ("", "   ", "не base64!", "ZZZZ$$"):
            with self.subTest(text=text):
                with self.assertRaises(ValueError):
                    SignatureValidator.parse_signature(text, 40)
        with self.assertRaisesRegex(ValueError, "Довжина підпису"):
            SignatureValidator.parse_signature(RAW.hex(), 41)
        with self.assertRaises(TypeError):
            SignatureValidator.parse_signature(123, 40)

    def test_unknown_format(self):
        with self.assertRaises(ValueError):
            SignatureValidator.format_signature(RAW, "pem")


class TestMessage(unittest.TestCase):
    def test_message_bytes(self):
        self.assertEqual(SignatureValidator.message_bytes("Привіт"), "Привіт".encode("utf-8"))
        self.assertEqual(SignatureValidator.message_bytes(b"abc"), b"abc")
        for bad in ("", b""):
            with self.subTest(bad=bad):
                with self.assertRaises(ValueError):
                    SignatureValidator.message_bytes(bad)
        with self.assertRaises(TypeError):
            SignatureValidator.message_bytes(123)
