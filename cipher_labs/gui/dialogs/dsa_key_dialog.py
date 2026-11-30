from tkinter import filedialog, messagebox

import customtkinter as ctk

from cipher_labs.core import DEFAULT_DSA_BITS, DSA_KEY_SIZES, DSAKey, FileManager, generate_dsa_key
from cipher_labs.core.signatures.examples import DSA_EXAMPLE_KEY_XML
from cipher_labs.gui.colors import Colors

XML_FILE_TYPES = [("XML-файли", "*.xml"), ("Усі файли", "*.*")]


class DSAKeyDialog(ctk.CTkToplevel):
    """Діалог формування ключів DSA: генерація параметрів і пари ключів,
    імпорт/експорт у XML (аналог ToXmlString/FromXmlString з .NET)"""

    def __init__(self, parent, *, key: DSAKey | None, on_apply):
        super().__init__(parent)
        self._key = key
        self._on_apply = on_apply

        self.title("Ключі DSA")
        self.geometry("1700x1100")
        self.transient(parent)

        self._build_generate_section()
        self._build_import_section()

        self.output = ctk.CTkTextbox(self, wrap="word", font=("Courier New", 14), state="disabled")
        self.output.pack(fill="both", expand=True, padx=12, pady=(8, 4))

        bar = ctk.CTkFrame(self, fg_color="transparent")
        bar.pack(fill="x", padx=12, pady=(4, 12))
        ctk.CTkButton(bar, text="Копіювати XML", width=150,
                      command=self._copy_public).pack(side="left", padx=4)
        ctk.CTkButton(bar, text="Експорт відкритого ключа...", width=220,
                      command=lambda: self._export(include_private=False)).pack(side="left", padx=4)
        ctk.CTkButton(bar, text="Експорт пари ключів...", width=190,
                      command=lambda: self._export(include_private=True)).pack(side="left", padx=4)
        ctk.CTkButton(
            bar, text="Застосувати", width=130, command=self._apply,
            fg_color=Colors.SUCCESS, hover_color=Colors.SUCCESS_HOVER,
        ).pack(side="right", padx=4)

        self._show(key)
        self.after(150, self._grab)

    # Побудова інтерфейсу
    def _section(self, title: str) -> ctk.CTkFrame:
        frame = ctk.CTkFrame(self)
        frame.pack(fill="x", padx=12, pady=(8, 0))
        ctk.CTkLabel(frame, text=title, font=("Arial", 14, "bold"), anchor="w").pack(
            fill="x", padx=8, pady=(6, 0))
        row = ctk.CTkFrame(frame, fg_color="transparent")
        row.pack(fill="x", padx=4, pady=(0, 6))
        return row

    def _build_generate_section(self):
        row = self._section("1. Генерація параметрів (p, q, g) і пари ключів (x, y)")
        ctk.CTkLabel(row, text="Розмір p (біт):").pack(side="left", padx=(6, 2))
        self.bits_menu = ctk.CTkOptionMenu(row, values=[str(b) for b in DSA_KEY_SIZES], width=110)
        self.bits_menu.set(str(DEFAULT_DSA_BITS))
        self.bits_menu.pack(side="left", padx=4, pady=6)
        ctk.CTkLabel(row, text="|q| = 160 біт").pack(side="left", padx=(8, 2))
        ctk.CTkButton(
            row, text="Згенерувати", width=140, command=self._generate,
            fg_color=Colors.TEAL, hover_color=Colors.TEAL_HOVER,
        ).pack(side="left", padx=8)

    def _build_import_section(self):
        row = self._section("2. Ключ іншої сторони (відкритий – для перевірки її підпису)")
        ctk.CTkButton(row, text="З файлу XML...", width=140, command=self._import_xml).pack(
            side="left", padx=(6, 4), pady=6)
        ctk.CTkButton(
            row, text="Приклад з методички", width=170, command=self._load_example,
            fg_color=Colors.NEUTRAL, hover_color=Colors.NEUTRAL_HOVER,
        ).pack(side="left", padx=4)

    def _grab(self):
        try:
            self.lift()
            self.grab_set()
        except Exception:
            pass

    # Дії
    def _error(self, err: Exception):
        messagebox.showerror("Помилка", str(err), parent=self)

    def _generate(self):
        self.configure(cursor="watch")
        self.update_idletasks()
        try:
            key = generate_dsa_key(self.bits_menu.get())
        except (ValueError, TypeError) as err:
            self._error(err)
            return
        finally:
            self.configure(cursor="")
        self._show(key)

    def _import_xml(self):
        path = filedialog.askopenfilename(filetypes=XML_FILE_TYPES, parent=self)
        if not path:
            return
        try:
            key = DSAKey.from_xml(FileManager.read_file(path))
        except (OSError, UnicodeDecodeError, ValueError) as err:
            self._error(err)
            return
        self._show(key)

    def _load_example(self):
        self._show(DSAKey.from_xml(DSA_EXAMPLE_KEY_XML))

    def _require_key(self) -> DSAKey | None:
        if self._key is None:
            messagebox.showwarning("Увага", "Спочатку згенеруйте або імпортуйте ключі.", parent=self)
        return self._key

    def _copy_public(self):
        key = self._require_key()
        if key is None:
            return
        self.clipboard_clear()
        self.clipboard_append(key.to_xml(include_private=False))

    def _export(self, include_private: bool):
        key = self._require_key()
        if key is None:
            return
        if include_private and not key.has_private:
            messagebox.showwarning("Увага", "Закритий ключ x невідомий – можна експортувати лише відкритий.",
                                   parent=self)
            return
        name = "dsa_keypair.xml" if include_private else "dsa_public_key.xml"
        path = filedialog.asksaveasfilename(
            defaultextension=".xml", initialfile=name, filetypes=XML_FILE_TYPES, parent=self,
        )
        if not path:
            return
        try:
            FileManager.save_file(path, key.to_xml(include_private=include_private))
        except OSError as err:
            self._error(err)
            return
        kind = "Пару ключів" if include_private else "Відкритий ключ"
        messagebox.showinfo("Готово", f"{kind} збережено:\n{path}", parent=self)

    def _apply(self):
        key = self._require_key()
        if key is None:
            return
        self._on_apply(key)
        self.destroy()

    # Відображення
    def _show(self, key: DSAKey | None):
        self._key = key
        if key is None:
            text = "Ключі ще не задано."
        else:
            lines = [
                f"p = {key.p}",
                f"    ({key.bits} біт)",
                f"q = {key.q}",
                f"    ({key.q.bit_length()} біт, q | p-1)",
                f"g = h^((p-1)/q) mod p = {key.g}",
                "",
                f"Відкритий ключ y = g^x mod p = {key.y}",
            ]
            if key.has_private:
                lines.append(f"Закритий ключ x = {key.x}")
            else:
                lines.append("Закритий ключ x: невідомий (можна лише перевіряти підписи)")
            lines += ["", "XML відкритого ключа (ToXmlString(false)):", key.to_xml(include_private=False)]
            text = "\n".join(lines)

        self.output.configure(state="normal")
        self.output.delete("1.0", "end")
        self.output.insert("1.0", text)
        self.output.configure(state="disabled")
