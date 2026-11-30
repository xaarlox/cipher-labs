from dataclasses import dataclass

import customtkinter as ctk

from .colors import Colors


def _button(parent, text, cmd, width=100, **kw):
    b = ctk.CTkButton(parent, text=text, width=width, command=cmd, **kw)
    b.pack(side="left", padx=4, pady=6)
    return b


def build_file_toolbar(parent, *, on_new, on_open, on_save, on_print, on_exit, on_about):
    bar = ctk.CTkFrame(parent)

    _button(bar, "Створити", on_new)
    _button(bar, "Відкрити", on_open)
    _button(bar, "Зберегти", on_save)
    _button(bar, "Друк", on_print)

    ctk.CTkButton(
        bar, text="Вихід", width=90, command=on_exit, fg_color=Colors.DANGER, hover_color=Colors.DANGER_HOVER,
    ).pack(side="right", padx=4)

    ctk.CTkButton(
        bar, text="Про розробника", width=130, command=on_about, fg_color=Colors.NEUTRAL,
        hover_color=Colors.NEUTRAL_HOVER,
    ).pack(side="right", padx=4)

    return bar


@dataclass
class CryptoBar:
    frame: ctk.CTkFrame
    key_label: ctk.CTkLabel
    key_entry: ctk.CTkEntry
    key_button: ctk.CTkButton  # Кнопка задання ключа (вірш, текст книги, ключі RSA/DSA)
    iv_holder: ctk.CTkFrame
    iv_entry: ctk.CTkEntry
    encrypt_btn: ctk.CTkButton
    decrypt_btn: ctk.CTkButton
    attack_btn: ctk.CTkButton
    signature_holder: ctk.CTkFrame
    signature_entry: ctk.CTkEntry
    signature_format: ctk.CTkSegmentedButton


def build_crypto_bar(parent, *, on_encrypt, on_decrypt, on_attack, on_book_key, on_signature_example) -> CryptoBar:
    bar = ctk.CTkFrame(parent)

    key_label = ctk.CTkLabel(bar, text="Ключ:")
    key_label.pack(side="left", padx=(8, 2))

    key_holder = ctk.CTkFrame(bar, fg_color="transparent")
    key_holder.pack(side="left")

    key_entry = ctk.CTkEntry(key_holder, width=140, placeholder_text="Введіть ключ")
    key_entry.pack(side="left", padx=4, pady=6)

    book_btn = ctk.CTkButton(
        key_holder, text="Вибрати вірш...", width=210, command=on_book_key,
        fg_color=Colors.PURPLE, hover_color=Colors.PURPLE_HOVER,
    )

    iv_holder = ctk.CTkFrame(bar, fg_color="transparent")  # показується лише для DES/3DES/AES (крім ECB)
    ctk.CTkLabel(iv_holder, text="IV:").pack(side="left", padx=(8, 2))
    iv_entry = ctk.CTkEntry(iv_holder, width=140, placeholder_text="Вектор ініціалізації")
    iv_entry.pack(side="left", padx=4, pady=6)

    encrypt_btn = _button(
        bar, "Зашифрувати", on_encrypt, width=130,
        fg_color=Colors.SUCCESS, hover_color=Colors.SUCCESS_HOVER,
    )
    decrypt_btn = _button(
        bar, "Розшифрувати", on_decrypt, width=140,
        fg_color=Colors.WARNING, hover_color=Colors.WARNING_HOVER,
    )

    attack_btn = ctk.CTkButton(
        bar, text="Атака (Аналіз)", width=130, command=on_attack,
        fg_color=Colors.DANGER, hover_color=Colors.DANGER_HOVER,
    )
    attack_btn.pack(side="right", padx=4, pady=6)

    # Рядок підпису: показується лише в режимі ЕЦП
    signature_holder = ctk.CTkFrame(parent)
    ctk.CTkLabel(signature_holder, text="Підпис (Base64 або hex):").pack(side="left", padx=(8, 2))
    signature_entry = ctk.CTkEntry(
        signature_holder, placeholder_text="З'явиться після підписування або вставте отриманий підпис",
    )
    signature_entry.pack(side="left", fill="x", expand=True, padx=4, pady=6)
    ctk.CTkButton(
        signature_holder, text="Приклад з методички", width=170, command=on_signature_example,
        fg_color=Colors.NEUTRAL, hover_color=Colors.NEUTRAL_HOVER,
    ).pack(side="right", padx=4, pady=6)
    signature_format = ctk.CTkSegmentedButton(signature_holder, values=["Base64", "Hex"])
    signature_format.set("Base64")
    signature_format.pack(side="right", padx=4, pady=6)

    return CryptoBar(
        frame=bar, key_label=key_label, key_entry=key_entry, key_button=book_btn,
        iv_holder=iv_holder, iv_entry=iv_entry, encrypt_btn=encrypt_btn, decrypt_btn=decrypt_btn,
        attack_btn=attack_btn, signature_holder=signature_holder, signature_entry=signature_entry,
        signature_format=signature_format,
    )


def build_binary_tools_bar(parent, *, on_encrypt_file, on_decrypt_file):
    bar = ctk.CTkFrame(parent)

    ctk.CTkLabel(
        bar, text="Файл будь-якого формату (jpg, pdf, docx тощо):",
    ).pack(side="left", padx=(8, 2))

    encrypt_btn = _button(
        bar, "Зашифрувати файл", on_encrypt_file, width=160,
        fg_color=Colors.TEAL, hover_color=Colors.TEAL_HOVER,
    )
    decrypt_btn = _button(
        bar, "Розшифрувати файл", on_decrypt_file, width=170,
        fg_color=Colors.PURPLE, hover_color=Colors.PURPLE_HOVER,
    )

    return bar, encrypt_btn, decrypt_btn
