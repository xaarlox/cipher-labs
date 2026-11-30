import base64
import binascii
import re

from cipher_labs.core.common_validators import DataValidator

SIGNATURE_FORMATS = ("base64", "hex")

_HEX_NOISE_RE = re.compile(r"[\s-]")  # Пробіли та дефіси (формат BitConverter.ToString: 47-25-D1...)
_WHITESPACE_RE = re.compile(r"\s+")
_HEX_RE = re.compile(r"^[0-9A-Fa-f]*$")


class SignatureValidator:
    @staticmethod
    def message_bytes(message) -> bytes:
        """Повідомлення як послідовність байтів (аналог Encoding.UTF8.GetBytes)"""
        if isinstance(message, (bytes, bytearray)):
            return DataValidator.validate_bytes(message)
        return DataValidator.validate_text(message).encode("utf-8")

    @staticmethod
    def require_key(key, key_type: type, need_private: bool, algorithm: str):
        if key is None:
            raise ValueError(f"Ключі {algorithm} не задано. Сформуйте їх кнопкою «Ключі {algorithm}...».")
        if not isinstance(key, key_type):
            raise TypeError(f"Очікувався ключ {algorithm} ({key_type.__name__}).")
        if need_private and not key.has_private:
            raise ValueError(
                "Для створення підпису потрібен закритий ключ. "
                "Задано лише відкритий ключ – ним можна тільки перевіряти підписи."
            )
        return key

    @staticmethod
    def parse_signature(text, expected_size: int) -> bytes:
        """Розбирає підпис у Base64 або hex (зокрема у форматі 47-25-D1-...)"""
        if isinstance(text, (bytes, bytearray)):
            raw = bytes(text)
        elif isinstance(text, str):
            if not text.strip():
                raise ValueError("Підпис не задано. Вставте підпис у форматі Base64 або hex.")
            compact_hex = _HEX_NOISE_RE.sub("", text)
            if _HEX_RE.match(compact_hex) and len(compact_hex) == 2 * expected_size:
                raw = bytes.fromhex(compact_hex)
            else:
                try:
                    raw = base64.b64decode(_WHITESPACE_RE.sub("", text), validate=True)
                except (binascii.Error, ValueError):
                    raise ValueError(
                        "Підпис має бути записаний у Base64 або шістнадцятковим рядком (hex)."
                    ) from None
        else:
            raise TypeError("Підпис має бути рядком або байтами.")

        if len(raw) != expected_size:
            raise ValueError(
                f"Довжина підпису – {len(raw)} байт, а для заданого ключа очікується {expected_size} байт. "
                "Можливо, підпис створено іншим ключем або іншим алгоритмом."
            )
        return raw

    @staticmethod
    def format_signature(signature: bytes, fmt: str = "base64") -> str:
        if fmt == "base64":
            return base64.b64encode(signature).decode("ascii")
        if fmt == "hex":
            return signature.hex().upper()
        raise ValueError(f"Невідомий формат підпису '{fmt}'. Оберіть з {SIGNATURE_FORMATS}.")
