from pathlib import Path
from tkinter import filedialog, messagebox

import customtkinter as ctk

from cipher_labs.core import (
    DEFAULT_WIDTH,
    HASH_NAME,
    DSAKey,
    DSASignature,
    FileManager,
    RSAKey,
    RSASignature,
    SignatureValidator,
    message_digest,
    PoemCipher,
    RSACipher,
    SymmetricCipher,
    TextCaesarCipher,
    TextTrithemiusCipher,
    UniversalByteCaesarCipher,
    WordBookCipher,
)
from cipher_labs.core.signatures import examples as signature_examples
from .cipher_selector import CipherSelector
from .dialogs import AttackDialog, BookKeyDialog, DSAKeyDialog, RSAAttackDialog, RSAKeyDialog
from .editor import Editor
from .mode_info import (
    BOOK_MODES,
    BOOK_POEM,
    CAESAR,
    MODE_INFO,
    RSA_MODES,
    SIGNATURE_MODES,
    SIGNATURE_RSA,
    SYMMETRIC_HINTS,
    parse_symmetric,
)
from .statusbar import StatusBar
from .toolbar import build_binary_tools_bar, build_crypto_bar, build_file_toolbar
from .utils import hide_hidden_files_in_dialogs, pick_monospace_font, scale_native_fonts

FILE_TYPES = [("Текстові файли", "*.txt"), ("Усі файли", "*.*")]
ANY_FILE_TYPES = [("Усі файли", "*.*")]

UI_SCALE = 2.0
ctk.set_widget_scaling(UI_SCALE)


class CipherApp(ctk.CTk):
    def __init__(self):
        super().__init__()
        scale_native_fonts(UI_SCALE)

        self.geometry("1800x1000")
        self.minsize(1100, 600)

        ctk.set_appearance_mode("system")
        ctk.set_default_color_theme("blue")

        self.byte_cipher = UniversalByteCaesarCipher()
        self.current_file: Path | None = None
        self.editor_font = pick_monospace_font(self)
        hide_hidden_files_in_dialogs(self)

        self.book_text = ""
        self.book_width = DEFAULT_WIDTH

        self.rsa_key = None
        self.dsa_key = None

        self._build_ui()
        self._bind_shortcuts()

        self.protocol("WM_DELETE_WINDOW", self.exit_app)
        self._on_mode_change(CAESAR)

    def _build_ui(self):
        self.cipher_selector = CipherSelector(self, on_change=self._on_mode_change)
        self.cipher_selector.pack(pady=(10, 4))

        file_toolbar = build_file_toolbar(
            self,
            on_new=self.new_file,
            on_open=self.open_file,
            on_save=self.save_file,
            on_print=self.print_file,
            on_exit=self.exit_app,
            on_about=self.show_about,
        )
        file_toolbar.pack(fill="x", padx=8, pady=(4, 4))

        crypto_bar = build_crypto_bar(
            self, on_encrypt=self.encrypt, on_decrypt=self.decrypt,
            on_attack=self.show_attack_dialog, on_book_key=self.show_key_dialog,
            on_signature_example=self.load_signature_example,
        )
        crypto_bar.frame.pack(fill="x", padx=8, pady=(0, 4))
        self.crypto_bar_frame = crypto_bar.frame
        self.key_label, self.key_entry = crypto_bar.key_label, crypto_bar.key_entry
        self.book_btn, self.attack_btn = crypto_bar.key_button, crypto_bar.attack_btn
        self.iv_holder, self.iv_entry = crypto_bar.iv_holder, crypto_bar.iv_entry
        self.encrypt_btn, self.decrypt_btn = crypto_bar.encrypt_btn, crypto_bar.decrypt_btn
        self.signature_holder = crypto_bar.signature_holder
        self.signature_entry = crypto_bar.signature_entry
        self.signature_format = crypto_bar.signature_format

        binary_bar, self.encrypt_file_btn, self.decrypt_file_btn = build_binary_tools_bar(
            self, on_encrypt_file=self.encrypt_file, on_decrypt_file=self.decrypt_file,
        )
        binary_bar.pack(fill="x", padx=8, pady=(0, 4))

        self.editor = Editor(self, on_modified=self._update_title)
        self.editor.pack(fill="both", expand=True, padx=8, pady=4)

        self.status = StatusBar(self)
        self.status.pack(fill="x", padx=12, pady=(0, 6))

    def _bind_shortcuts(self):
        self.bind("<Control-n>", lambda e: self.new_file())
        self.bind("<Control-o>", lambda e: self.open_file())
        self.bind("<Control-s>", lambda e: self.save_file())
        self.bind("<Control-S>", lambda e: self.save_file_as())
        self.bind("<Control-p>", lambda e: self.print_file())
        self.bind("<Control-q>", lambda e: self.exit_app())
        self.bind("<Control-e>", lambda e: self.encrypt())
        self.bind("<Control-d>", lambda e: self.decrypt())

    def _current_mode_info(self) -> dict:
        return MODE_INFO[self.cipher_selector.choice]

    def _update_title(self):
        name = self.current_file.name if self.current_file else "Без назви"
        star = "*" if self.editor.is_modified() else ""
        suffix = self._current_mode_info()["title_suffix"]
        self.title(f"{name}{star} ({suffix})")

    def _set_status(self, msg: str):
        self.status.set_text(msg)

    def _confirm_discard(self) -> bool:
        if not self.editor.is_modified():
            return True
        answer = messagebox.askyesnocancel("Незбережені зміни", "Зберегти зміни перед продовженням?")
        if answer is None:
            return False
        if answer:
            return self.save_file()
        return True

    def new_file(self):
        if not self._confirm_discard():
            return
        self.current_file = None
        self.editor.set_text("")
        self._set_status("Створено новий файл")
        self._update_title()

    def open_file(self):
        if not self._confirm_discard():
            return
        path = filedialog.askopenfilename(filetypes=FILE_TYPES)
        if not path:
            return
        try:
            content = FileManager.read_file(path)
        except (OSError, UnicodeDecodeError) as err:
            messagebox.showerror("Помилка", f"Не вдалося відкрити файл:\n{err}")
            return
        self.current_file = Path(path)
        self.editor.set_text(content)
        self._set_status(f"Відкрито: {path}")
        self._update_title()

    def save_file(self) -> bool:
        if self.current_file is None:
            return self.save_file_as()
        return self._write(self.current_file)

    def save_file_as(self) -> bool:
        path = filedialog.asksaveasfilename(defaultextension=".txt", filetypes=FILE_TYPES)
        if not path:
            return False
        return self._write(Path(path))

    def _write(self, path: Path) -> bool:
        try:
            FileManager.save_file(path, self.editor.get_text())
        except OSError as err:
            messagebox.showerror("Помилка", f"Не вдалося зберегти файл:\n{err}")
            return False
        self.current_file = path
        self.editor.mark_modified(False)
        self._set_status(f"Збережено: {path}")
        self._update_title()
        return True

    def print_file(self):
        if self.current_file is None or self.editor.is_modified():
            if not messagebox.askyesno("Друк", "Перед друком файл потрібно зберегти. Зберегти?"):
                return
            if not self.save_file():
                return
        try:
            FileManager.print_file_to_system(self.current_file)
            self._set_status("Файл надіслано на друк")
        except Exception as err:
            messagebox.showerror("Помилка друку", str(err))

    def show_attack_dialog(self):
        choice = self.cipher_selector.choice
        if choice in RSA_MODES:
            RSAAttackDialog(
                self, public_key=self.rsa_key, ciphertext=self.editor.get_text(), mode=RSA_MODES[choice],
            )
        else:
            AttackDialog(self)

    def show_key_dialog(self):
        choice = self.cipher_selector.choice
        if choice in RSA_MODES or choice == SIGNATURE_RSA:
            RSAKeyDialog(self, key=self.rsa_key, on_apply=self._set_rsa_key)
        elif choice in SIGNATURE_MODES:
            DSAKeyDialog(self, key=self.dsa_key, on_apply=self._set_dsa_key)
        else:
            self.show_book_key_dialog()

    def _set_rsa_key(self, key):
        self.rsa_key = key
        kind = "пару ключів" if key.has_private else "лише відкритий ключ"
        self._set_status(f"RSA: задано {kind}, n = {key.bits} біт")

    def _set_dsa_key(self, key):
        self.dsa_key = key
        kind = "пару ключів" if key.has_private else "лише відкритий ключ"
        self._set_status(f"DSA: задано {kind}, p = {key.bits} біт")

    def show_book_key_dialog(self):
        BookKeyDialog(
            self, text=self.book_text, width=self.book_width,
            poem_mode=self.cipher_selector.choice == BOOK_POEM, on_apply=self._set_book_key,
        )

    def _set_book_key(self, text, width):
        self.book_text, self.book_width = text, width
        self._set_status("Ключ-текст задано")

    def _current_key(self):
        if self.cipher_selector.choice in BOOK_MODES:
            return self.book_text
        if self.cipher_selector.choice in RSA_MODES:
            return self.rsa_key
        return self.key_entry.get().strip()

    def _on_mode_change(self, choice: str):
        is_book = choice in BOOK_MODES
        is_rsa = choice in RSA_MODES
        is_signature = choice in SIGNATURE_MODES
        symmetric = parse_symmetric(choice)

        if is_signature:
            self.signature_holder.pack(fill="x", padx=8, pady=(0, 4), after=self.crypto_bar_frame)
            self.encrypt_btn.configure(text="Підписати")
            self.decrypt_btn.configure(text="Перевірити підпис")
        else:
            self.signature_holder.pack_forget()
            self.encrypt_btn.configure(text="Зашифрувати")
            self.decrypt_btn.configure(text="Розшифрувати")

        if symmetric and symmetric[1] != "ECB":
            self.iv_holder.pack(side="left", after=self.key_entry.master)
        else:
            self.iv_holder.pack_forget()

        if is_book or is_rsa or is_signature:
            self.key_entry.pack_forget()
            self.book_btn.pack(side="left", padx=4, pady=6)
            if is_signature:
                self.book_btn.configure(text=f"Ключі {SIGNATURE_MODES[choice]}...")
            elif is_rsa:
                self.book_btn.configure(text="Ключі RSA...")
            else:
                self.book_btn.configure(
                    text="Вибрати вірш..." if choice == BOOK_POEM else "Вибрати текст книги.."
                )
        else:
            self.book_btn.pack_forget()
            self.key_entry.pack(side="left", padx=4, pady=6)

        if choice == CAESAR:
            self.key_label.configure(text="Ключ (ціле число):")
            self.key_entry.configure(placeholder_text="Наприклад: 3")
            self.attack_btn.configure(state="disabled")

        elif is_book:
            self.key_label.configure(text="Ключ задається кнопкою:")
            self.attack_btn.configure(state="disabled")

        elif is_rsa:
            self.key_label.configure(text="Ключі задаються кнопкою:")
            self.attack_btn.configure(state="normal")

        elif is_signature:
            self.key_label.configure(text=f"Хеш {HASH_NAME}, ключі задаються кнопкою:")
            self.attack_btn.configure(state="disabled")

        elif symmetric:
            label, key_example, iv_example = SYMMETRIC_HINTS[symmetric[0]]
            self.key_label.configure(text=label)
            self.key_entry.configure(placeholder_text=f"{key_example} або hex:...")
            self.iv_entry.configure(placeholder_text=iv_example)
            self.attack_btn.configure(state="disabled")

        else:
            self.attack_btn.configure(state="normal")

            if choice == "Тритеміус (Лінійний)":
                self.key_label.configure(text="Ключ (A, B):")
                self.key_entry.configure(placeholder_text="Наприклад: 2, 5")
            elif choice == "Тритеміус (Нелінійний)":
                self.key_label.configure(text="Ключ (A, B, C):")
                self.key_entry.configure(placeholder_text="Наприклад: 1, 2, 3")
            elif choice == "Тритеміус (Гасло)":
                self.key_label.configure(text="Гасло:")
                self.key_entry.configure(placeholder_text="Ваше слово")

        state = "normal" if MODE_INFO[choice]["supports_binary_files"] else "disabled"
        self.encrypt_file_btn.configure(state=state)
        self.decrypt_file_btn.configure(state=state)

        self._update_title()

    def _get_active_cipher(self):
        choice = self.cipher_selector.choice

        symmetric = parse_symmetric(choice)
        if symmetric:
            algorithm, mode = symmetric
            return SymmetricCipher(algorithm, mode, iv=self.iv_entry.get().strip())

        if choice in RSA_MODES:
            return RSACipher(RSA_MODES[choice])

        if choice == "Цезар":
            return TextCaesarCipher()
        elif choice == "Тритеміус (Лінійний)":
            return TextTrithemiusCipher(mode="linear")
        elif choice == "Тритеміус (Нелінійний)":
            return TextTrithemiusCipher(mode="quadratic")
        elif choice == "Тритеміус (Гасло)":
            return TextTrithemiusCipher(mode="passphrase")
        elif choice == BOOK_POEM:
            return PoemCipher(width=self.book_width)
        elif choice == BOOK_MODES[1]:
            return WordBookCipher()

    def _run_cipher(self, is_encrypt: bool, done_msg: str):
        cipher = self._get_active_cipher()
        key = self._current_key()
        text = self.editor.get_text()

        try:
            if is_encrypt:
                result = cipher.encrypt(text, key)
            else:
                result = cipher.decrypt(text, key)
        except (ValueError, TypeError) as err:
            messagebox.showerror("Помилка", str(err))
            return

        self.editor.set_text(result)
        self.editor.mark_modified(True)
        self._set_status(done_msg)

    def encrypt(self):
        if self.cipher_selector.choice in SIGNATURE_MODES:
            self.sign()
            return
        self._run_cipher(is_encrypt=True, done_msg="Текст зашифровано")

    def decrypt(self):
        if self.cipher_selector.choice in SIGNATURE_MODES:
            self.verify_signature()
            return
        self._run_cipher(is_encrypt=False, done_msg="Текст розшифровано")

    # ЕЦП (ЛР8)
    def _signature_context(self):
        """Повертає (алгоритм, об'єкт підпису, ключ) для поточного режиму ЕЦП"""
        algorithm = SIGNATURE_MODES[self.cipher_selector.choice]
        if algorithm == "RSA":
            return algorithm, RSASignature(), self.rsa_key
        return algorithm, DSASignature(), self.dsa_key

    def sign(self):
        algorithm, signer, key = self._signature_context()
        text = self.editor.get_text()
        try:
            signature = signer.sign(text, key)
        except (ValueError, TypeError) as err:
            messagebox.showerror("Помилка", str(err))
            return

        fmt = "hex" if self.signature_format.get() == "Hex" else "base64"
        self.signature_entry.delete(0, "end")
        self.signature_entry.insert(0, SignatureValidator.format_signature(signature, fmt))
        digest = message_digest(text).hex().upper()
        self._set_status(f"Підпис {algorithm} сформовано ({len(signature)} байт). {HASH_NAME}: {digest}")

    def verify_signature(self):
        algorithm, signer, key = self._signature_context()
        text = self.editor.get_text()
        try:
            valid = signer.verify(text, self.signature_entry.get(), key)
            digest = message_digest(text).hex().upper()
        except (ValueError, TypeError) as err:
            messagebox.showerror("Помилка", str(err))
            return

        details = f"Алгоритм: {algorithm}, {HASH_NAME}\n{HASH_NAME} повідомлення:\n{digest}"
        if valid:
            self._set_status(f"Підпис {algorithm} дійсний")
            messagebox.showinfo("Перевірка підпису", f"Підпис ДІЙСНИЙ (True).\n\n{details}")
        else:
            self._set_status(f"Підпис {algorithm} НЕ дійсний")
            messagebox.showwarning(
                "Перевірка підпису",
                "Підпис НЕ дійсний (False).\n\nПовідомлення змінено після підписування, "
                f"або підпис створено іншим ключем.\n\n{details}",
            )

    def load_signature_example(self):
        """Дані з методички: повідомлення 'Hello world!', ключ і підпис, згенеровані в .NET"""
        if not self._confirm_discard():
            return
        algorithm = SIGNATURE_MODES[self.cipher_selector.choice]
        if algorithm == "RSA":
            self.rsa_key = RSAKey.from_xml(signature_examples.RSA_EXAMPLE_KEY_XML)
            signature = signature_examples.RSA_EXAMPLE_SIGNATURE_BASE64
        else:
            self.dsa_key = DSAKey.from_xml(signature_examples.DSA_EXAMPLE_KEY_XML)
            signature = signature_examples.DSA_EXAMPLE_SIGNATURE_BASE64

        self.current_file = None
        self.editor.set_text(signature_examples.EXAMPLE_MESSAGE)
        self.signature_entry.delete(0, "end")
        self.signature_entry.insert(0, signature)
        self._update_title()
        self._set_status(
            f"Завантажено приклад {algorithm} з методички: натисніть «Перевірити підпис»"
        )

    def _process_file(self, action, done_word: str, suggested_suffix: str = "", strip_suffix: str = ""):
        src_path = filedialog.askopenfilename(filetypes=ANY_FILE_TYPES)
        if not src_path:
            return

        name = Path(src_path).name
        if strip_suffix and name.endswith(strip_suffix):
            name = name[: -len(strip_suffix)]
        default_name = name + suggested_suffix

        dest_path = filedialog.asksaveasfilename(initialfile=default_name, filetypes=ANY_FILE_TYPES)
        if not dest_path:
            return

        try:
            data = FileManager.read_bytes(src_path)
            result = action(data, self.key_entry.get().strip())
            FileManager.save_bytes(dest_path, result)
        except (ValueError, TypeError) as err:
            messagebox.showerror("Помилка", str(err))
            return
        except OSError as err:
            messagebox.showerror("Помилка файлу", str(err))
            return

        self._set_status(f"Файл {done_word}: {dest_path}")
        messagebox.showinfo("Готово", f"Файл успішно {done_word} та збережено:\n{dest_path}")

    def _bytes_action(self, is_encrypt: bool):
        if parse_symmetric(self.cipher_selector.choice):
            cipher = self._get_active_cipher()
            return cipher.encrypt_bytes if is_encrypt else cipher.decrypt_bytes
        return self.byte_cipher.encrypt if is_encrypt else self.byte_cipher.decrypt

    def encrypt_file(self):
        if not self._current_mode_info()["supports_binary_files"]:
            return
        self._process_file(self._bytes_action(True), "зашифровано", suggested_suffix=".enc")

    def decrypt_file(self):
        if not self._current_mode_info()["supports_binary_files"]:
            return
        self._process_file(self._bytes_action(False), "розшифровано", strip_suffix=".enc")

    def show_about(self):
        messagebox.showinfo("Про розробника", self._current_mode_info()["about"])

    def exit_app(self):
        if self._confirm_discard():
            self.destroy()
