"""Parse WhatsApp WebView2 IndexedDB (model-storage) and contacts.db metadata."""

from __future__ import annotations

import sqlite3
from collections import defaultdict
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from zoneinfo import ZoneInfo

from ccl_chromium_reader import ccl_chromium_indexeddb

from .db_decrypt import BackupLayout

IST = ZoneInfo("Asia/Kolkata")
MEDIA_TYPES = ("image", "document", "video", "audio", "ptt", "sticker")


def safe_val(val):
    if val is None or "Undefined" in type(val).__name__:
        return None
    return val


def to_jid_str(val) -> str | None:
    val = safe_val(val)
    if isinstance(val, str):
        return val
    if isinstance(val, dict) and "_serialized" in val:
        return safe_val(val["_serialized"])
    return None


def _latest_live_records(store) -> list:
    latest = {}
    for rec in store.iterate_records(bad_deserializer_data_handler=lambda k, b: None):
        k = rec.key.value
        if k not in latest or rec.ldb_seq_no > latest[k].ldb_seq_no:
            latest[k] = rec
    return [r for r in latest.values() if r.is_live and r.value is not None]


@dataclass(frozen=True)
class ChatSummary:
    jid: str
    display_name: str
    kind: str  # "group" | "direct" | "other"
    last_activity_ts: float
    last_activity_ist: str | None
    pinned: bool
    archived: bool
    total_messages: int
    attachment_count: int
    counts_by_type: dict[str, int]


@dataclass(frozen=True)
class AttachmentRecord:
    chat_jid: str
    chat_name: str
    message_id: str
    timestamp: float | None
    timestamp_utc: str | None
    timestamp_ist: str | None
    date_folder: str
    type: str
    filename: str | None
    mimetype: str | None
    size: int | None
    media_key_b64: str | None
    filehash_b64: str | None
    enc_filehash_b64: str | None
    direct_path: str | None
    deprecated_mms3_url: str | None


def _load_contacts_db_names(layout: BackupLayout) -> dict[str, str]:
    names: dict[str, str] = {}
    if not layout.session_dir_name:
        return names
    cdb = layout.sqlite_dir / "sessions" / layout.session_dir_name / "contacts.db"
    if not cdb.exists():
        return names
    conn = sqlite3.connect(str(cdb))
    try:
        rows = conn.execute(
            "SELECT Jid, Wid, DbLid, ContactName, FirstName, PushName, DisplayNameFromServer FROM UserStatuses"
        ).fetchall()
        for jid, wid, lid, cname, fname, pname, dname in rows:
            best = cname or fname or dname or pname
            if not best:
                continue
            for ident in (jid, wid, lid):
                if isinstance(ident, str) and ident and ident not in names:
                    names[ident] = best
    finally:
        conn.close()
    return names


def _extract_remote_chat_jid(msg: dict) -> str | None:
    mid = safe_val(msg.get("id"))
    if isinstance(mid, str) and "_" in mid:
        parts = mid.split("_", 2)
        if len(parts) >= 2 and "@" in parts[1]:
            return parts[1]
    m_from = to_jid_str(msg.get("from"))
    m_to = to_jid_str(msg.get("to"))
    return m_from or m_to


def _is_attachment_msg(msg: dict) -> bool:
    mtype = safe_val(msg.get("type"))
    if mtype in MEDIA_TYPES:
        return True
    return any(
        safe_val(msg.get(f)) is not None
        for f in ("mediaKey", "filehash", "encFilehash", "directPath", "deprecatedMms3Url")
    )


def scan_chats_and_attachments(
    layout: BackupLayout,
    tz: ZoneInfo = IST,
) -> tuple[list[ChatSummary], dict[str, list[AttachmentRecord]]]:
    """Read IndexedDB + contacts.db to list all chats and extract attachment metadata per chat."""
    sqlite_names = _load_contacts_db_names(layout)

    with ccl_chromium_indexeddb.WrappedIndexDB(
        layout.indexeddb_leveldb, layout.indexeddb_blob
    ) as idb:
        db = idb["model-storage"]

        group_names: dict[str, str] = {}
        if "group-metadata" in db:
            for r in _latest_live_records(db["group-metadata"]):
                v = r.value
                if isinstance(v, dict):
                    jid = to_jid_str(v.get("id")) or str(r.key.value)
                    subj = safe_val(v.get("subject"))
                    if isinstance(subj, str) and subj.strip():
                        group_names[jid] = subj.strip()

        contact_names: dict[str, str] = {}
        if "contact" in db:
            for r in _latest_live_records(db["contact"]):
                v = r.value
                if isinstance(v, dict):
                    jid = to_jid_str(v.get("id")) or str(r.key.value)
                    for fld in ("name", "shortName", "formattedTitle", "pushname"):
                        cand = safe_val(v.get(fld))
                        if isinstance(cand, str) and cand.strip():
                            contact_names[jid] = cand.strip()
                            break

        chat_rows: dict[str, dict] = {}
        if "chat" in db:
            for r in _latest_live_records(db["chat"]):
                v = r.value
                if isinstance(v, dict):
                    jid = to_jid_str(v.get("id")) or str(r.key.value)
                    chat_rows[jid] = v

        msg_counts: dict[str, int] = defaultdict(int)
        type_counts: dict[str, dict[str, int]] = defaultdict(lambda: defaultdict(int))
        raw_attachments: dict[str, list[dict]] = defaultdict(list)

        if "message" in db:
            for r in _latest_live_records(db["message"]):
                v = r.value
                if not isinstance(v, dict):
                    continue
                chat_jid = _extract_remote_chat_jid(v)
                if not chat_jid:
                    continue
                msg_counts[chat_jid] += 1
                if _is_attachment_msg(v):
                    mtype = str(safe_val(v.get("type")) or "unknown")
                    type_counts[chat_jid][mtype] += 1
                    raw_attachments[chat_jid].append(v)

    all_jids = set(chat_rows.keys()) | set(raw_attachments.keys())
    summaries: list[ChatSummary] = []
    attachments_by_chat: dict[str, list[AttachmentRecord]] = {}

    for jid in all_jids:
        if jid == "status@broadcast" or jid.endswith("@newsletter") or jid.endswith("@broadcast"):
            continue
        crow = chat_rows.get(jid, {})
        cname = safe_val(crow.get("name"))
        display_name = (
            (cname.strip() if isinstance(cname, str) and cname.strip() else None)
            or group_names.get(jid)
            or contact_names.get(jid)
            or sqlite_names.get(jid)
            or jid
        )
        t_val = safe_val(crow.get("t"))
        ts = float(t_val) if isinstance(t_val, (int, float)) else 0.0
        dt_ist_str = (
            datetime.fromtimestamp(ts, tz=timezone.utc).astimezone(tz).strftime("%d-%m-%Y %H:%M")
            if ts > 0
            else None
        )
        pin_val = safe_val(crow.get("pin"))
        pinned = bool(pin_val) and pin_val != 0
        archived = bool(safe_val(crow.get("archive")))
        kind = "group" if jid.endswith("@g.us") else ("direct" if ("@lid" in jid or "@c.us" in jid) else "other")

        att_list: list[AttachmentRecord] = []
        for v in raw_attachments.get(jid, []):
            mt_val = safe_val(v.get("t"))
            mt_float = float(mt_val) if isinstance(mt_val, (int, float)) else None
            dt_utc = datetime.fromtimestamp(mt_float, tz=timezone.utc) if mt_float is not None else None
            dt_ist = dt_utc.astimezone(tz) if dt_utc else None
            sz_val = safe_val(v.get("size"))
            att_list.append(
                AttachmentRecord(
                    chat_jid=jid,
                    chat_name=display_name,
                    message_id=str(safe_val(v.get("id")) or ""),
                    timestamp=mt_float,
                    timestamp_utc=dt_utc.isoformat() if dt_utc else None,
                    timestamp_ist=dt_ist.isoformat() if dt_ist else None,
                    date_folder=dt_ist.strftime("%d-%m-%Y") if dt_ist else "unknown-date",
                    type=str(safe_val(v.get("type")) or "unknown"),
                    filename=safe_val(v.get("filename")),
                    mimetype=safe_val(v.get("mimetype")),
                    size=int(sz_val) if isinstance(sz_val, (int, float)) else None,
                    media_key_b64=safe_val(v.get("mediaKey")),
                    filehash_b64=safe_val(v.get("filehash")),
                    enc_filehash_b64=safe_val(v.get("encFilehash")),
                    direct_path=safe_val(v.get("directPath")),
                    deprecated_mms3_url=safe_val(v.get("deprecatedMms3Url")),
                )
            )
        att_list.sort(key=lambda a: (a.timestamp or 0.0, a.message_id))
        attachments_by_chat[jid] = att_list

        summaries.append(
            ChatSummary(
                jid=jid,
                display_name=display_name,
                kind=kind,
                last_activity_ts=ts,
                last_activity_ist=dt_ist_str,
                pinned=pinned,
                archived=archived,
                total_messages=msg_counts.get(jid, 0),
                attachment_count=len(att_list),
                counts_by_type=dict(type_counts.get(jid, {})),
            )
        )

    summaries.sort(key=lambda c: (not c.archived, c.pinned, c.last_activity_ts), reverse=True)
    return summaries, attachments_by_chat
