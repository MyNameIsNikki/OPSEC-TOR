"""Small composed widgets and helpers shared by every OPSEC-TOR page."""
from __future__ import annotations

import queue
import threading
import tkinter as tk
from pathlib import Path
from tkinter import filedialog, messagebox, ttk
from typing import Callable, Optional

from . import theme as T


# ---------------------------------------------------------------- basic blocks

def text_area(parent, height=10, mono=True, wrap="word") -> tk.Text:
    frame = tk.Frame(parent, bg=T.LINE, bd=0, highlightthickness=0)
    txt = tk.Text(frame, height=height, bg=T.SURFACE, fg=T.TEXT, insertbackground=T.EMBER,
                  selectbackground=T.EMBER_DIM, selectforeground=T.TEXT, relief="flat",
                  bd=0, padx=12, pady=10, wrap=wrap, undo=True,
                  font=T.FONT_MONO if mono else T.FONT_UI,
                  highlightthickness=1, highlightbackground=T.LINE, highlightcolor=T.EMBER_DIM)
    bar = ttk.Scrollbar(frame, orient="vertical", command=txt.yview)
    txt.configure(yscrollcommand=bar.set)
    txt.pack(side="left", fill="both", expand=True, padx=(1, 0), pady=1)
    bar.pack(side="right", fill="y")
    txt._frame = frame  # type: ignore[attr-defined]
    return txt


def field(parent, label, show=None, width=44) -> tuple[ttk.Entry, ttk.Frame]:
    row = ttk.Frame(parent)
    ttk.Label(row, text=label, style="Dim.TLabel").pack(anchor="w")
    ent = ttk.Entry(row, show=show, width=width)
    ent.pack(fill="x", expand=True, pady=(3, 0))
    return ent, row


def rule(parent) -> tk.Frame:
    f = tk.Frame(parent, bg=T.LINE, height=1)
    f.pack(fill="x")
    return f


def copy_autoclear(widget, text, seconds: int = 30):
    """Copy text to the clipboard and clear it again after `seconds` if unchanged."""
    top = widget.winfo_toplevel()
    prev = getattr(top, "_clip_after", None)
    if prev:
        try:
            top.after_cancel(prev)
        except tk.TclError:
            pass
    top.clipboard_clear()
    top.clipboard_append(text)
    top.update_idletasks()

    def _clear():
        try:
            if top.clipboard_get() == text:
                top.clipboard_clear()
                top.update_idletasks()
        except tk.TclError:
            pass
        top._clip_after = None

    top._clip_after = top.after(max(5, int(seconds)) * 1000, _clear)


class PathRow(ttk.Frame):
    """Entry + Browse button for a file or folder path."""

    def __init__(self, parent, label, kind="file", filetypes=None, placeholder=""):
        super().__init__(parent)
        self.kind = kind
        self.filetypes = filetypes or [("All files", "*.*")]
        ttk.Label(self, text=label, style="Dim.TLabel").pack(anchor="w")
        row = ttk.Frame(self)
        row.pack(fill="x", pady=(3, 0))
        self.var = tk.StringVar()
        self.entry = ttk.Entry(row, textvariable=self.var)
        self.entry.pack(side="left", fill="x", expand=True)
        ttk.Button(row, text="Browse", style="Quiet.TButton", command=self._pick).pack(side="left", padx=(4, 0))

    def _pick(self):
        if self.kind == "dir":
            p = filedialog.askdirectory(parent=self.winfo_toplevel())
        elif self.kind == "save":
            p = filedialog.asksaveasfilename(parent=self.winfo_toplevel(), filetypes=self.filetypes)
        else:
            p = filedialog.askopenfilename(parent=self.winfo_toplevel(), filetypes=self.filetypes)
        if p:
            self.var.set(str(Path(p)))

    def get(self) -> Optional[Path]:
        v = self.var.get().strip().strip('"')
        return Path(v) if v else None

    def set(self, path):
        self.var.set(str(path) if path else "")


# ---------------------------------------------------------------- task runner

class TaskRunner:
    """Runs a callable off the UI thread and pumps callbacks through root.after."""

    def __init__(self, root: tk.Misc, tick_ms: int = 60):
        self.root = root
        self.q: "queue.Queue[tuple[Callable, tuple, dict]]" = queue.Queue()
        self.tick_ms = tick_ms
        self._after = root.after(tick_ms, self._pump)

    def _pump(self):
        try:
            while True:
                fn, args, kw = self.q.get_nowait()
                try:
                    fn(*args, **kw)
                except Exception as exc:  # callback bug must not kill the pump
                    messagebox.showerror("OPSEC-TOR", f"UI callback failed:\n{exc}")
        except queue.Empty:
            pass
        self._after = self.root.after(self.tick_ms, self._pump)

    def ui(self, fn, *args, **kwargs):
        """Schedule fn on the Tk thread."""
        self.q.put((fn, args, kwargs))

    def run(self, work: Callable, on_done: Callable, on_error: Optional[Callable] = None):
        def _worker():
            try:
                result = work()
            except Exception as exc:  # surfaced to the page
                if on_error:
                    self.ui(on_error, exc)
                else:
                    self.ui(lambda e: messagebox.showerror("OPSEC-TOR", str(e)), exc)
            else:
                self.ui(on_done, result)
        threading.Thread(target=_worker, daemon=True).start()


# ---------------------------------------------------------------- page base

class Page(ttk.Frame):
    title = "Page"
    subtitle = ""

    def __init__(self, parent, app):
        super().__init__(parent, padding=(36, 28, 36, 24))
        self.app = app
        self.runner: TaskRunner = app.runner
        self.busy = False

        head = ttk.Frame(self)
        head.pack(fill="x")
        ttk.Label(head, text=self.title, style="Title.TLabel").pack(anchor="w")
        if self.subtitle:
            ttk.Label(head, text=self.subtitle, style="Dim.TLabel", wraplength=760,
                      justify="left").pack(anchor="w", pady=(6, 0))
        ttk.Frame(self, height=18).pack(fill="x")
        tk.Frame(self, bg=T.LINE, height=1).pack(fill="x", pady=(0, 18))

        self.body = ttk.Frame(self)
        self.body.pack(fill="both", expand=True)

    # helpers pages reuse
    def status(self, text, tone="dim"):
        style = {"dim": "Dim.TLabel", "ember": "Ember.TLabel", "moss": "Moss.TLabel"}.get(tone, "Dim.TLabel")
        self._status.configure(text=text, style=style)

    def make_status_bar(self, parent):
        self._status = ttk.Label(parent, text="Ready.", style="Dim.TLabel", wraplength=760, justify="left")
        self._status.pack(anchor="w", pady=(12, 0))
        return self._status

    def progress_bar(self, parent):
        pb = ttk.Progressbar(parent, mode="determinate", maximum=100)
        pb.pack(fill="x", pady=(10, 0))
        return pb
