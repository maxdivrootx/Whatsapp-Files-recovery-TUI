"""Tkinter desktop GUI for WhatsApp Desktop media recovery (no PowerShell)."""

from __future__ import annotations

import os
import queue
import tempfile
import threading
import tkinter as tk
from pathlib import Path
from tkinter import filedialog, messagebox, ttk

from .cli import prepare_layout, run_recovery
from .db_decrypt import BackupLayout
from .indexeddb_parser import AttachmentRecord, ChatSummary, scan_chats_and_attachments
from .media_recovery import default_dest_dir
from .win_keys import discover_whatsapp_paths


class RecoveryApp(tk.Tk):
    def __init__(self) -> None:
        super().__init__()
        self.title("WhatsApp Desktop Media Recovery")
        self.geometry("1040x720")
        self.minsize(880, 600)

        self._queue: queue.Queue[tuple[str, object]] = queue.Queue()
        self._layout: BackupLayout | None = None
        self._chats: list[ChatSummary] = []
        self._filtered_chats: list[ChatSummary] = []
        self._atts_by_chat: dict[str, list[AttachmentRecord]] = {}
        self._work_dir = Path(tempfile.mkdtemp(prefix="wa_recovery_gui_"))

        self.source_mode = tk.StringVar(value="live")
        self.backup_path_var = tk.StringVar(value="")
        self.dest_path_var = tk.StringVar(value=str(default_dest_dir()))
        self.search_var = tk.StringVar(value="")
        self.top_n_var = tk.IntVar(value=2)
        self.only_media_var = tk.BooleanVar(value=True)
        self.status_var = tk.StringVar(value="Ready. Works strictly on copies; live WhatsApp is never modified.")

        self._build_ui()
        self._detect_live_install()
        self.after(100, self._poll_queue)

    def _build_ui(self) -> None:
        pad = {"padx": 10, "pady": 6}

        # Top source & destination frame
        cfg = ttk.LabelFrame(self, text="Source & Destination")
        cfg.pack(fill="x", **pad)

        row0 = ttk.Frame(cfg)
        row0.pack(fill="x", padx=8, pady=4)
        ttk.Radiobutton(row0, text="Live WhatsApp Desktop (copy safely)", variable=self.source_mode, value="live").pack(side="left")
        ttk.Radiobutton(row0, text="Existing backup folder:", variable=self.source_mode, value="backup").pack(side="left", padx=(14, 4))
        ttk.Entry(row0, textvariable=self.backup_path_var, width=48).pack(side="left", fill="x", expand=True, padx=4)
        ttk.Button(row0, text="Browse...", command=self._browse_backup).pack(side="left")

        row1 = ttk.Frame(cfg)
        row1.pack(fill="x", padx=8, pady=4)
        ttk.Label(row1, text="Destination folder:").pack(side="left")
        ttk.Entry(row1, textvariable=self.dest_path_var, width=54).pack(side="left", fill="x", expand=True, padx=6)
        ttk.Button(row1, text="Browse...", command=self._browse_dest).pack(side="left", padx=(0, 6))
        self.scan_btn = ttk.Button(row1, text="1. Scan Chats", command=self._start_scan)
        self.scan_btn.pack(side="left")

        # Filter & quick-select bar
        bar = ttk.Frame(self)
        bar.pack(fill="x", padx=10, pady=(2, 4))
        ttk.Label(bar, text="Filter:").pack(side="left")
        search_entry = ttk.Entry(bar, textvariable=self.search_var, width=28)
        search_entry.pack(side="left", padx=(4, 12))
        self.search_var.trace_add("write", lambda *_: self._refresh_tree())

        ttk.Checkbutton(
            bar,
            text="Only chats with attachments",
            variable=self.only_media_var,
            command=self._refresh_tree,
        ).pack(side="left", padx=(0, 12))

        ttk.Label(bar, text="Top N:").pack(side="left")
        ttk.Spinbox(bar, from_=1, to=50, textvariable=self.top_n_var, width=4).pack(side="left", padx=4)
        ttk.Button(bar, text="Select Top N", command=self._select_top_n).pack(side="left", padx=(2, 8))

        self.recover_btn = ttk.Button(bar, text="2. Recover Selected Chats", command=self._start_recovery, state="disabled")
        self.recover_btn.pack(side="right")
        ttk.Button(bar, text="Open Output", command=self._open_dest).pack(side="right", padx=(0, 6))

        # Chats table
        tree_frame = ttk.Frame(self)
        tree_frame.pack(fill="both", expand=True, padx=10, pady=4)

        cols = ("name", "kind", "last_seen", "atts", "msgs", "jid")
        self.tree = ttk.Treeview(tree_frame, columns=cols, show="headings", selectmode="extended")
        headings = {
            "name": ("Chat Name", 260),
            "kind": ("Type", 70),
            "last_seen": ("Last Activity (IST)", 140),
            "atts": ("Attachments", 90),
            "msgs": ("Messages", 80),
            "jid": ("Chat JID", 260),
        }
        for col, (label, width) in headings.items():
            self.tree.heading(col, text=label)
            anchor = "e" if col in ("atts", "msgs") else "w"
            self.tree.column(col, width=width, anchor=anchor)

        ysb = ttk.Scrollbar(tree_frame, orient="vertical", command=self.tree.yview)
        self.tree.configure(yscrollcommand=ysb.set)
        self.tree.pack(side="left", fill="both", expand=True)
        ysb.pack(side="right", fill="y")

        # Log output
        log_frame = ttk.LabelFrame(self, text="Recovery Log")
        log_frame.pack(fill="both", expand=False, padx=10, pady=(4, 6))
        self.log_text = tk.Text(log_frame, height=10, state="disabled", wrap="word", font=("Consolas", 9))
        self.log_text.pack(fill="both", expand=True, padx=6, pady=4)

        # Status bar
        status_bar = ttk.Label(self, textvariable=self.status_var, relief="sunken", anchor="w")
        status_bar.pack(fill="x", side="bottom")

    def _detect_live_install(self) -> None:
        try:
            wa = discover_whatsapp_paths()
            self._append_log(f"Detected WhatsApp Desktop package: {wa.package_dir.name}")
        except Exception as exc:
            self._append_log(f"Live WhatsApp Desktop not auto-detected ({exc}). Select a backup folder if offline.")

    def _browse_backup(self) -> None:
        chosen = filedialog.askdirectory(title="Select WhatsApp Backup Directory (containing LocalState & EBWebView)")
        if chosen:
            self.backup_path_var.set(chosen)
            self.source_mode.set("backup")

    def _browse_dest(self) -> None:
        chosen = filedialog.askdirectory(title="Select Destination Root Folder")
        if chosen:
            self.dest_path_var.set(chosen)

    def _open_dest(self) -> None:
        dest = Path(self.dest_path_var.get().strip() or r"D:\whatsapp-recovery")
        if dest.exists():
            os.startfile(str(dest))  # type: ignore[attr-defined]
        else:
            messagebox.showinfo("Folder Not Created Yet", f"Destination folder does not exist yet:\n{dest}")

    def _append_log(self, msg: str) -> None:
        self.log_text.configure(state="normal")
        self.log_text.insert("end", msg + "\n")
        self.log_text.see("end")
        self.log_text.configure(state="disabled")

    def _start_scan(self) -> None:
        backup_dir = None
        if self.source_mode.get() == "backup":
            raw = self.backup_path_var.get().strip()
            if not raw:
                messagebox.showwarning("Missing Backup Path", "Please choose an existing backup directory.")
                return
            backup_dir = Path(raw)

        self.scan_btn.configure(state="disabled")
        self.recover_btn.configure(state="disabled")
        self.status_var.set("Copying & decrypting database copies and scanning IndexedDB...")
        self._append_log("Starting backup & decryption on copies...")

        def worker() -> None:
            try:
                layout, db_status = prepare_layout(backup_dir, self._work_dir)
                self._queue.put(("log", f"SQLite integrity check OK: {', '.join(sorted(db_status.keys()))}"))
                chats, atts = scan_chats_and_attachments(layout)
                self._queue.put(("scan_done", (layout, chats, atts)))
            except Exception as exc:
                self._queue.put(("error", f"Scan failed: {exc}"))

        threading.Thread(target=worker, daemon=True).start()

    def _refresh_tree(self) -> None:
        q = self.search_var.get().strip().lower()
        only_media = self.only_media_var.get()
        self.tree.delete(*self.tree.get_children())
        self._filtered_chats = []
        for c in self._chats:
            if only_media and c.attachment_count == 0:
                continue
            if q and q not in c.display_name.lower() and q not in c.jid.lower():
                continue
            self._filtered_chats.append(c)
            self.tree.insert(
                "",
                "end",
                iid=c.jid,
                values=(
                    c.display_name,
                    c.kind,
                    c.last_activity_ist or "n/a",
                    c.attachment_count,
                    c.total_messages,
                    c.jid,
                ),
            )

    def _select_top_n(self) -> None:
        if not self._filtered_chats:
            return
        n = max(1, self.top_n_var.get())
        top_ids = [c.jid for c in self._filtered_chats[:n]]
        self.tree.selection_set(top_ids)
        self.tree.see(top_ids[0])
        self._append_log(f"Selected top {len(top_ids)} chat(s) from current list.")

    def _start_recovery(self) -> None:
        if self._layout is None:
            return
        selected_jids = list(self.tree.selection())
        if not selected_jids:
            messagebox.showwarning("No Chats Selected", "Select one or more chats (or click 'Select Top N').")
            return
        by_jid = {c.jid: c for c in self._chats}
        selected = [by_jid[j] for j in selected_jids if j in by_jid]
        dest_root = Path(self.dest_path_var.get().strip() or r"D:\whatsapp-recovery")

        self.scan_btn.configure(state="disabled")
        self.recover_btn.configure(state="disabled")
        self.status_var.set(f"Recovering {len(selected)} chat(s) into {dest_root}...")

        layout = self._layout
        atts_by_chat = self._atts_by_chat

        def worker() -> None:
            try:
                manifests = run_recovery(
                    layout=layout,
                    selected=selected,
                    attachments_by_chat=atts_by_chat,
                    dest_root=dest_root,
                    log_cb=lambda m: self._queue.put(("log", m)),
                )
                self._queue.put(("recover_done", manifests))
            except Exception as exc:
                self._queue.put(("error", f"Recovery failed: {exc}"))

        threading.Thread(target=worker, daemon=True).start()

    def _poll_queue(self) -> None:
        try:
            while True:
                kind, payload = self._queue.get_nowait()
                if kind == "log":
                    self._append_log(str(payload))
                elif kind == "scan_done":
                    layout, chats, atts = payload  # type: ignore[misc]
                    self._layout = layout
                    self._chats = chats
                    self._atts_by_chat = atts
                    self._refresh_tree()
                    self.scan_btn.configure(state="normal")
                    self.recover_btn.configure(state="normal")
                    self.status_var.set(f"Loaded {len(chats)} chats. Select chats or click 'Select Top N'.")
                    self._append_log(f"Loaded {len(chats)} chats from IndexedDB.")
                elif kind == "recover_done":
                    manifests = payload  # type: ignore[assignment]
                    self.scan_btn.configure(state="normal")
                    self.recover_btn.configure(state="normal")
                    tot_rec = sum(m["summary"]["recovered_total"] for m in manifests)
                    tot_att = sum(m["summary"]["total_attachments"] for m in manifests)
                    self.status_var.set(f"Done: {tot_rec}/{tot_att} attachment(s) recovered.")
                    self._append_log(f"\nCompleted: {tot_rec}/{tot_att} attachment(s) recovered.")
                    messagebox.showinfo("Recovery Complete", f"Recovered {tot_rec} of {tot_att} attachment(s).")
                elif kind == "error":
                    self.scan_btn.configure(state="normal")
                    if self._layout is not None:
                        self.recover_btn.configure(state="normal")
                    self.status_var.set("Error occurred. Check log.")
                    self._append_log(f"ERROR: {payload}")
                    messagebox.showerror("Error", str(payload))
        except queue.Empty:
            pass
        self.after(100, self._poll_queue)


def main() -> None:
    app = RecoveryApp()
    app.mainloop()


if __name__ == "__main__":
    main()
