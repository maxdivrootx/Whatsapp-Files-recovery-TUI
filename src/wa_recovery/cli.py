"""CLI entrypoint for WhatsApp Desktop recovery."""

from __future__ import annotations

import argparse
import sys
import tempfile
from pathlib import Path

from .db_decrypt import (
    BackupLayout,
    create_working_backup,
    decrypt_backed_up_databases,
    layout_from_existing_backup,
)
from .indexeddb_parser import AttachmentRecord, ChatSummary, scan_chats_and_attachments
from .media_recovery import default_dest_dir, index_local_caches, recover_chat_attachments, sanitize_name
from .win_keys import discover_whatsapp_paths


def prepare_layout(backup_dir: Path | None, work_dir: Path) -> tuple[BackupLayout, dict[str, str]]:
    if backup_dir:
        layout = layout_from_existing_backup(backup_dir, work_dir)
    else:
        wa_paths = discover_whatsapp_paths()
        layout = create_working_backup(wa_paths, work_dir)
    return decrypt_backed_up_databases(layout)


def select_chats(
    chats: list[ChatSummary],
    chat_queries: list[str],
    top_n: int | None,
    only_with_media: bool,
) -> list[ChatSummary]:
    pool = [c for c in chats if (c.attachment_count > 0 if only_with_media else True)]
    selected: list[ChatSummary] = []
    seen_jids: set[str] = set()

    for q in chat_queries:
        ql = q.strip().lower()
        matches = [c for c in chats if c.jid.lower() == ql or c.display_name.lower() == ql]
        if not matches:
            matches = [c for c in chats if ql in c.display_name.lower()]
        if not matches:
            raise ValueError(f"No chat matched query: {q!r}")
        for m in matches:
            if m.jid not in seen_jids:
                selected.append(m)
                seen_jids.add(m.jid)

    if top_n is not None and top_n > 0:
        for c in pool[:top_n]:
            if c.jid not in seen_jids:
                selected.append(c)
                seen_jids.add(c.jid)

    return selected


def run_recovery(
    layout: BackupLayout,
    selected: list[ChatSummary],
    attachments_by_chat: dict[str, list[AttachmentRecord]],
    dest_root: Path,
    log_cb=print,
) -> list[dict]:
    all_atts = [a for c in selected for a in attachments_by_chat.get(c.jid, [])]
    fhashes = {a.filehash_b64 for a in all_atts if a.filehash_b64}
    ehashes = {a.enc_filehash_b64 for a in all_atts if a.enc_filehash_b64}

    log_cb(f"Scanning local caches for {len(all_atts)} attachment(s) across {len(selected)} chat(s)...")
    plain_hits, enc_hits, cache_stats = index_local_caches(layout, fhashes, ehashes)
    log_cb(f"Cache scan complete: {cache_stats} (plain_hits={len(plain_hits)}, enc_hits={len(enc_hits)})")

    manifests = []
    used_folders: set[str] = set()
    for chat in selected:
        folder_name = sanitize_name(chat.display_name, sanitize_name(chat.jid))
        if folder_name.lower() in used_folders:
            folder_name = sanitize_name(f"{folder_name}_{chat.jid.split('@')[0]}")
        used_folders.add(folder_name.lower())
        chat_dest = dest_root / folder_name
        atts = attachments_by_chat.get(chat.jid, [])
        log_cb(f"\n=== Recovering '{chat.display_name}' ({chat.jid}) -> {chat_dest} ({len(atts)} attachments) ===")
        manifest = recover_chat_attachments(
            chat=chat,
            attachments=atts,
            dest_chat_dir=chat_dest,
            plain_hits=plain_hits,
            enc_hits=enc_hits,
            cache_stats=cache_stats,
            log_cb=log_cb,
        )
        manifests.append(manifest)
    return manifests


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="wa-recover",
        description="Recover verified media and documents from Windows WhatsApp Desktop (no PowerShell).",
    )
    p.add_argument("--list-chats", action="store_true", help="List detected chats and attachment counts.")
    p.add_argument("--limit", type=int, default=30, help="Max chats to display with --list-chats (default: 30).")
    p.add_argument("--chat", action="append", default=[], help="Target chat display name or JID (repeatable).")
    p.add_argument("--top", type=int, default=None, help="Select top N most recent chats.")
    p.add_argument(
        "--only-with-media",
        action="store_true",
        help="When using --top or --list-chats, skip chats with 0 attachments.",
    )
    p.add_argument("--dest", type=Path, default=default_dest_dir(), help="Destination root directory.")
    p.add_argument("--backup-dir", type=Path, default=None, help="Use an existing backup directory instead of live WhatsApp.")
    p.add_argument("--work-dir", type=Path, default=None, help="Working directory for copies and decrypted DBs.")
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if not args.list_chats and not args.chat and args.top is None:
        build_parser().print_help()
        return 2

    work_dir = args.work_dir or Path(tempfile.mkdtemp(prefix="wa_recovery_"))
    print(f"Preparing backup & decrypting SQLite/WAL copies in: {work_dir}")
    layout, db_status = prepare_layout(args.backup_dir, work_dir)
    print(f"Decrypted DB integrity: {db_status}")

    chats, attachments_by_chat = scan_chats_and_attachments(layout)
    print(f"IndexedDB parsed: {len(chats)} chats found.")

    if args.list_chats:
        shown = [c for c in chats if (c.attachment_count > 0 if args.only_with_media else True)][: args.limit]
        print(f"\n{'#':>3}  {'Last Activity (IST)':<17}  {'Atts':>5}  {'Msgs':>6}  {'Kind':<6}  {'Display Name'} (JID)")
        print("-" * 95)
        for i, c in enumerate(shown, 1):
            flags = []
            if c.pinned:
                flags.append("PIN")
            if c.archived:
                flags.append("ARC")
            flag_str = f" [{'/'.join(flags)}]" if flags else ""
            print(
                f"{i:>3}  {(c.last_activity_ist or 'n/a'):<17}  {c.attachment_count:>5}  {c.total_messages:>6}  "
                f"{c.kind:<6}  {c.display_name}{flag_str} ({c.jid})"
            )
        if not args.chat and args.top is None:
            return 0

    selected = select_chats(chats, args.chat, args.top, args.only_with_media)
    if not selected:
        print("No matching chats selected.")
        return 1

    manifests = run_recovery(layout, selected, attachments_by_chat, args.dest)
    print("\n=== Recovery Complete ===")
    for m in manifests:
        s = m["summary"]
        print(
            f"- {m['target_chat']['display_name']}: "
            f"{s['recovered_total']}/{s['total_attachments']} recovered "
            f"(failed={s['failed_total']}) -> {m['destination']}"
        )
    return 0


if __name__ == "__main__":
    sys.exit(main())
