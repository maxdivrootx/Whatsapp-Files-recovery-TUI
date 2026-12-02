"""Textual TUI for WhatsApp Desktop media recovery (no PowerShell)."""

from __future__ import annotations

import argparse
import tempfile
import traceback
from pathlib import Path

from rich.text import Text
from textual import on, work
from textual.app import App, ComposeResult
from textual.binding import Binding
from textual.containers import Horizontal, Vertical
from textual.widgets import Button, Checkbox, DataTable, Footer, Header, Input, Label, RichLog

from .cli import run_recovery
from .db_decrypt import (
    BackupLayout,
    create_working_backup,
    decrypt_backed_up_databases,
    layout_from_existing_backup,
)
from .indexeddb_parser import AttachmentRecord, ChatSummary, scan_chats_and_attachments
from .media_recovery import default_dest_dir
from .win_keys import discover_whatsapp_paths


class WhatsAppRecoveryTUI(App[None]):
    """Interactive terminal UI for selecting WhatsApp chats and recovering verified media."""

    TITLE = "WhatsApp Desktop Media Recovery"
    SUB_TITLE = "Works on copies • Preserves live session"

    CSS = """
    Screen {
        layout: vertical;
    }
    #config-bar, #filter-bar {
        height: auto;
        padding: 0 1;
        margin-top: 1;
    }
    .field-label {
        width: auto;
        padding: 1 1 0 0;
        color: $text-muted;
    }
    #backup-input {
        width: 1fr;
    }
    #dest-input {
        width: 1fr;
    }
    #search-input {
        width: 1fr;
    }
    #topn-input {
        width: 7;
    }
    #only-media-cb {
        width: auto;
        margin: 0 1;
    }
    Button {
        margin-left: 1;
    }
    #main-split {
        height: 1fr;
        margin: 1 1 0 1;
    }
    #chats-table {
        height: 2fr;
        border: solid $accent;
    }
    #log-panel {
        height: 1fr;
        min-height: 8;
        border: solid $panel;
        margin-top: 1;
    }
    """

    BINDINGS = [
        Binding("s", "scan_chats", "Scan Chats"),
        Binding("space", "toggle_row", "Toggle Chat"),
        Binding("t", "select_top_n", "Select Top N"),
        Binding("c", "clear_selection", "Clear"),
        Binding("r", "recover_selected", "Recover"),
        Binding("q", "quit", "Quit"),
    ]

    def __init__(
        self,
        initial_backup_dir: Path | None = None,
        initial_dest_dir: Path | None = None,
    ) -> None:
        super().__init__()
        self._initial_backup = str(initial_backup_dir) if initial_backup_dir else ""
        self._initial_dest = str(initial_dest_dir or default_dest_dir())
        self._work_dir = Path(tempfile.mkdtemp(prefix="wa_recovery_tui_"))
        self._layout: BackupLayout | None = None
        self._chats: list[ChatSummary] = []
        self._filtered_chats: list[ChatSummary] = []
        self._atts_by_chat: dict[str, list[AttachmentRecord]] = {}
        self._selected_jids: set[str] = set()
        self._busy = False

    def compose(self) -> ComposeResult:
        yield Header()
        with Horizontal(id="config-bar"):
            yield Label("Backup (blank=live):", classes="field-label")
            yield Input(value=self._initial_backup, placeholder="Optional existing backup path", id="backup-input")
            yield Label("Dest:", classes="field-label")
            yield Input(value=self._initial_dest, id="dest-input")
            yield Button("Scan Chats", id="scan-btn", variant="primary")
        with Horizontal(id="filter-bar"):
            yield Label("Filter:", classes="field-label")
            yield Input(placeholder="Filter by name or JID...", id="search-input")
            yield Checkbox("Only media", value=True, id="only-media-cb")
            yield Label("Top N:", classes="field-label")
            yield Input(value="2", id="topn-input")
            yield Button("Select Top N", id="topn-btn")
            yield Button("Clear", id="clear-btn")
            yield Button("Recover Selected", id="recover-btn", variant="success", disabled=True)
        with Vertical(id="main-split"):
            yield DataTable(id="chats-table", cursor_type="row")
            yield RichLog(id="log-panel", highlight=False, markup=False)
        yield Footer()

    def on_mount(self) -> None:
        table = self.query_one("#chats-table", DataTable)
        table.add_column("Sel", key="sel", width=5)
        table.add_column("Chat Name", key="name", width=28)
        table.add_column("Type", key="kind", width=8)
        table.add_column("Last Activity (IST)", key="last", width=18)
        table.add_column("Atts", key="atts", width=6)
        table.add_column("Msgs", key="msgs", width=7)
        table.add_column("JID", key="jid")

        log = self.query_one("#log-panel", RichLog)
        try:
            wa = discover_whatsapp_paths()
            log.write(f"Detected WhatsApp Desktop: {wa.package_dir.name}")
        except Exception as exc:
            log.write(f"Live WhatsApp not auto-detected ({exc}). Provide a backup path above.")
        log.write("Press 's' or click 'Scan Chats' to copy & decrypt databases on copies.")

    def _write_log(self, msg: str) -> None:
        self.query_one("#log-panel", RichLog).write(msg)

    def _set_busy(self, busy: bool) -> None:
        self._busy = busy
        self.query_one("#scan-btn", Button).disabled = busy
        self.query_one("#recover-btn", Button).disabled = busy or (self._layout is None)

    def _refresh_table(self) -> None:
        table = self.query_one("#chats-table", DataTable)
        table.clear()
        q = self.query_one("#search-input", Input).value.strip().lower()
        only_media = self.query_one("#only-media-cb", Checkbox).value

        self._filtered_chats = []
        for c in self._chats:
            if only_media and c.attachment_count == 0:
                continue
            if q and q not in c.display_name.lower() and q not in c.jid.lower():
                continue
            self._filtered_chats.append(c)
            mark = Text("[x]", style="bold green") if c.jid in self._selected_jids else Text("[ ]", style="dim")
            name_disp = f"{c.display_name} [PIN]" if c.pinned else c.display_name
            table.add_row(
                mark,
                Text(name_disp),
                c.kind,
                c.last_activity_ist or "n/a",
                str(c.attachment_count),
                str(c.total_messages),
                c.jid,
                key=c.jid,
            )

    def _update_row_mark(self, jid: str) -> None:
        table = self.query_one("#chats-table", DataTable)
        mark = Text("[x]", style="bold green") if jid in self._selected_jids else Text("[ ]", style="dim")
        try:
            table.update_cell(jid, "sel", mark)
        except Exception:
            pass

    @on(Input.Changed, "#search-input")
    def _on_search_changed(self) -> None:
        if self._chats:
            self._refresh_table()

    @on(Checkbox.Changed, "#only-media-cb")
    def _on_only_media_changed(self) -> None:
        if self._chats:
            self._refresh_table()

    @on(Button.Pressed, "#scan-btn")
    def action_scan_chats(self) -> None:
        if self._busy:
            return
        raw_backup = self.query_one("#backup-input", Input).value.strip()
        backup_dir = Path(raw_backup) if raw_backup else None
        self._set_busy(True)
        self._write_log("Starting safe copy, database decryption, and IndexedDB scan...")
        self._run_scan_worker(backup_dir)

    @work(thread=True)
    def _run_scan_worker(self, backup_dir: Path | None) -> None:
        try:
            if backup_dir:
                self.call_from_thread(self._write_log, f"Step 1/4: Using backup folder: {backup_dir}")
                layout = layout_from_existing_backup(backup_dir, self._work_dir)
            else:
                wa_paths = discover_whatsapp_paths()
                self.call_from_thread(self._write_log, f"Step 1/4: Copying from {wa_paths.package_dir}...")
                layout = create_working_backup(wa_paths, self._work_dir)
            self.call_from_thread(self._write_log, f"Step 2/4: Decrypting DB copies in {self._work_dir}...")
            layout, db_status = decrypt_backed_up_databases(layout)
            self.call_from_thread(
                self._write_log,
                f"Step 3/4: SQLite integrity OK: {', '.join(sorted(db_status.keys()))}",
            )
            self.call_from_thread(self._write_log, "Step 4/4: Parsing IndexedDB chats...")
            chats, atts = scan_chats_and_attachments(layout)
            self.call_from_thread(self._on_scan_finished, layout, chats, atts)
        except Exception as exc:
            err_file = self._work_dir / "wa_tui_last_error.log"
            try:
                err_file.write_text(traceback.format_exc(), encoding="utf-8")
            except Exception:
                pass
            self.call_from_thread(self._on_worker_error, f"Scan failed: {exc} (details: {err_file})")

    def _on_scan_finished(
        self,
        layout: BackupLayout,
        chats: list[ChatSummary],
        atts: dict[str, list[AttachmentRecord]],
    ) -> None:
        self._layout = layout
        self._chats = chats
        self._atts_by_chat = atts
        self._selected_jids.clear()
        self._refresh_table()
        self._set_busy(False)
        self._write_log(f"Loaded {len(chats)} chats. Use Space/Enter to toggle, or 't' for Top N.")
        self.query_one("#chats-table", DataTable).focus()

    def _on_worker_error(self, message: str) -> None:
        self._set_busy(False)
        self._write_log(f"ERROR: {message}")

    @on(DataTable.RowSelected, "#chats-table")
    def _on_row_selected(self, event: DataTable.RowSelected) -> None:
        if event.row_key and event.row_key.value:
            jid = str(event.row_key.value)
            if jid in self._selected_jids:
                self._selected_jids.remove(jid)
            else:
                self._selected_jids.add(jid)
            self._update_row_mark(jid)

    def action_toggle_row(self) -> None:
        table = self.query_one("#chats-table", DataTable)
        if not self._filtered_chats or table.cursor_row < 0 or table.cursor_row >= len(self._filtered_chats):
            return
        jid = self._filtered_chats[table.cursor_row].jid
        if jid in self._selected_jids:
            self._selected_jids.remove(jid)
        else:
            self._selected_jids.add(jid)
        self._update_row_mark(jid)

    @on(Button.Pressed, "#topn-btn")
    def action_select_top_n(self) -> None:
        if not self._filtered_chats:
            return
        raw_n = self.query_one("#topn-input", Input).value.strip()
        try:
            n = max(1, int(raw_n))
        except ValueError:
            n = 2
        self._selected_jids = {c.jid for c in self._filtered_chats[:n]}
        self._refresh_table()
        self._write_log(f"Selected top {min(n, len(self._filtered_chats))} chat(s).")

    @on(Button.Pressed, "#clear-btn")
    def action_clear_selection(self) -> None:
        self._selected_jids.clear()
        self._refresh_table()

    @on(Button.Pressed, "#recover-btn")
    def action_recover_selected(self) -> None:
        if self._busy or self._layout is None:
            return
        selected = [c for c in self._chats if c.jid in self._selected_jids]
        if not selected:
            self._write_log("No chats selected. Press Space/Enter on rows or 't' for Top N.")
            return
        dest_raw = self.query_one("#dest-input", Input).value.strip()
        dest_root = Path(dest_raw) if dest_raw else default_dest_dir()
        self._set_busy(True)
        self._write_log(f"Starting recovery for {len(selected)} chat(s) into {dest_root}...")
        self._run_recover_worker(self._layout, selected, self._atts_by_chat, dest_root)

    @work(thread=True)
    def _run_recover_worker(
        self,
        layout: BackupLayout,
        selected: list[ChatSummary],
        atts_by_chat: dict[str, list[AttachmentRecord]],
        dest_root: Path,
    ) -> None:
        try:
            manifests = run_recovery(
                layout=layout,
                selected=selected,
                attachments_by_chat=atts_by_chat,
                dest_root=dest_root,
                log_cb=lambda m: self.call_from_thread(self._write_log, m),
            )
            self.call_from_thread(self._on_recover_finished, manifests)
        except Exception as exc:
            self.call_from_thread(self._on_worker_error, f"Recovery failed: {exc}")

    def _on_recover_finished(self, manifests: list[dict]) -> None:
        self._set_busy(False)
        tot_rec = sum(m["summary"]["recovered_total"] for m in manifests)
        tot_att = sum(m["summary"]["total_attachments"] for m in manifests)
        self._write_log(f"Recovery complete: {tot_rec}/{tot_att} attachment(s) saved.")


def main(argv: list[str] | None = None) -> None:
    p = argparse.ArgumentParser(prog="wa-tui", description="Launch WhatsApp Desktop Recovery TUI.")
    p.add_argument("--backup-dir", type=Path, default=None, help="Optional existing backup path.")
    p.add_argument("--dest", type=Path, default=default_dest_dir(), help="Default destination folder.")
    args = p.parse_args(argv)
    app = WhatsAppRecoveryTUI(initial_backup_dir=args.backup_dir, initial_dest_dir=args.dest)
    app.run()


if __name__ == "__main__":
    main()
